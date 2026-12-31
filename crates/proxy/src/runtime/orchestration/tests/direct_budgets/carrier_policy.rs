//! Hot-reload of Host carrier coordination fields (`carrier_reserved_critical_originals`,
//! `carrier_fair_rebalance_rounds`, and `carrier_max_total_originals`) must trigger
//! idle Source StopOld cleanly before installing the new Host policy (#158).
use super::*;

#[tokio::test]
async fn reload_only_critical_reserve_or_rebalance_rounds_stops_idle_socks_source_and_applies() {
    timeout(Duration::from_secs(25), async {
        let initial = RuntimeConfig::parse(
            r#"{
                "inbounds":[{"tag":"entry","listen":{"address":"127.0.0.1","port":0},"protocol":{"type":"socks5"}}],
                "route":{"final":{"type":"direct"}}
            }"#,
        )
        .unwrap();
        let proxy = Proxy::new(initial.clone()).unwrap();
        let running = proxy.clone().spawn();
        let handle = ProxyHandle::new(
            zero_engine::EngineHandle::new(proxy.engine().clone()),
            proxy.clone(),
        );
        let first_source = ready(&proxy).await;
        let address = *first_source.original_listener_address.get().unwrap();
        let carrier = proxy.protocols.runtime_host().original_budgets().carrier.clone();
        assert_eq!(carrier.policy().limit.get(), 1024);
        assert_eq!(carrier.policy().reserved_critical, 64);
        assert_eq!(carrier.policy().fair_rebalance_rounds.get(), 1);

        // 1. Change ONLY `carrier_reserved_critical_originals` (64 -> 128).
        let mut reserve_only = (*proxy.engine().config()).clone();
        reserve_only.runtime.carrier_reserved_critical_originals = Some(128);
        handle
            .apply_runtime_config_and_wait(reserve_only, Duration::from_secs(5))
            .await
            .expect("changing only carrier_reserved_critical_originals must stop idle SOCKS5 Source and succeed");
        assert_eq!(carrier.policy().limit.get(), 1024);
        assert_eq!(carrier.policy().reserved_critical, 128);
        assert_eq!(carrier.policy().fair_rebalance_rounds.get(), 1);
        let second_source = ready(&proxy).await;
        assert!(!Arc::ptr_eq(&first_source, &second_source));

        // 2. Change ONLY `carrier_fair_rebalance_rounds` (1 -> 3).
        let mut rounds_only = (*proxy.engine().config()).clone();
        rounds_only.runtime.carrier_fair_rebalance_rounds = Some(3);
        handle
            .apply_runtime_config_and_wait(rounds_only, Duration::from_secs(5))
            .await
            .expect("changing only carrier_fair_rebalance_rounds must stop idle SOCKS5 Source and succeed");
        assert_eq!(carrier.policy().limit.get(), 1024);
        assert_eq!(carrier.policy().reserved_critical, 128);
        assert_eq!(carrier.policy().fair_rebalance_rounds.get(), 3);
        let third_source = ready(&proxy).await;
        assert!(!Arc::ptr_eq(&second_source, &third_source));

        // 3. Control case: change ONLY `carrier_max_total_originals` (1024 -> 768).
        let mut total_only = (*proxy.engine().config()).clone();
        total_only.runtime.carrier_max_total_originals = Some(768);
        handle
            .apply_runtime_config_and_wait(total_only, Duration::from_secs(5))
            .await
            .expect("changing carrier_max_total_originals must also stop idle SOCKS5 Source and succeed");
        assert_eq!(carrier.policy().limit.get(), 768);
        assert_eq!(carrier.policy().reserved_critical, 128);
        assert_eq!(carrier.policy().fair_rebalance_rounds.get(), 3);
        let fourth_source = ready(&proxy).await;
        assert!(!Arc::ptr_eq(&third_source, &fourth_source));
        let fourth_address = *fourth_source.original_listener_address.get().unwrap();
        assert_ne!(first_source.identity(), fourth_source.identity());
        assert_ne!(address.port(), 0);
        assert_ne!(fourth_address.port(), 0);

        // Verify live traffic still flows cleanly through the replaced SOCKS5 listener.
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap();
        let (mut front, back) = tokio::join!(connect(fourth_address, target), echo.accept());
        let mut back = back.unwrap().0;
        live(&mut front, &mut back).await;
        drop((front, back));

        running.shutdown().await.unwrap();
        assert_eq!(carrier.snapshot().charged, 0);
    })
    .await
    .unwrap();
}
