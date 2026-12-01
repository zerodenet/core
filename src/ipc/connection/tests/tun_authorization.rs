use super::super::*;
use serde_json::{json, Value};
use tokio::{io::AsyncReadExt, time::timeout};
use zero_api::{ApiError, ApiErrorCode, ApiResult, CommandResponse};
use zero_platform_tokio::contract::BoxFuture;

#[tokio::test]
async fn pending_tun_authorization_keeps_ipc_responsive_and_mutations_ordered() {
    check_pending_authorization("tun.start").await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn pending_config_tun_authorization_keeps_ipc_responsive_and_mutations_ordered() {
    check_pending_authorization("config.apply").await;
    check_pending_authorization("config.apply_runtime").await;
}

async fn check_pending_authorization(method: &str) {
    let proxy = zero_proxy::Proxy::new(
        zero_config::RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap(),
    )
    .unwrap();
    let handle = ProxyHandle::new(
        zero_engine::EngineHandle::new(proxy.engine().clone()),
        proxy,
    );
    let budget = ControlBudget::new(ControlBudgetLimits::from_runtime(
        &zero_config::RuntimeOptionsConfig::default(),
    ));
    let original = budget.reserve(ControlCharge::Connection).unwrap();
    let local = original.connection_budget().unwrap();
    let (client, server) = tokio::io::duplex(4096);
    let (mut decision, authorization) = tokio::io::duplex(1);
    let (entered, wait_entered) = tokio::sync::oneshot::channel();
    let authorization = Arc::new(std::sync::Mutex::new(Some((authorization, entered))));
    let execute = move |handle, command| -> BoxFuture<'static, ApiResult<CommandResponse>> {
        if matches!(
            &command,
            CommandRequest::TunStart(_)
                | CommandRequest::ConfigApply(_)
                | CommandRequest::ConfigApplyRuntime(_)
        ) {
            let (mut authorization, entered) = authorization.lock().unwrap().take().unwrap();
            Box::pin(async move {
                entered.send(()).unwrap();
                authorization.read_u8().await.unwrap();
                Err(ApiError::new(
                    ApiErrorCode::PermissionDenied,
                    "authorization fixture denied",
                ))
            })
        } else {
            execute_ipc_command(handle, command)
        }
    };
    let auth = AuthContext {
        subject: None,
        permissions: vec![
            Permission::Read,
            Permission::Control,
            Permission::Config,
            Permission::Admin,
        ],
    };
    let task = tokio::spawn(async move {
        let _original = original;
        run::run_with_executor(
            server,
            handle,
            auth,
            CancellationToken::new(),
            budget,
            local,
            execute,
        )
        .await
    });
    let mut client = BufReader::new(client);
    send(
        &mut client,
        json!({"type":"command","id":"start","method":method,"params":{}}),
    )
    .await;
    timeout(Duration::from_secs(2), wait_entered)
        .await
        .unwrap()
        .unwrap();

    send(
        &mut client,
        json!({"type":"command","id":"after","method":"mode.set","params":{"mode":"direct"}}),
    )
    .await;
    send(&mut client, json!({"type":"ping","id":"alive"})).await;
    send(
        &mut client,
        json!({"type":"query","id":"state","request":{"runtime":{}}}),
    )
    .await;
    let reply = read(&mut client).await;
    assert_eq!(reply["id"], "alive");
    assert_eq!(reply["result"], "pong");
    let reply = read(&mut client).await;
    assert_eq!(reply["id"], "state");
    assert_eq!(reply["ok"], true);
    decision.write_u8(0).await.unwrap();
    let rejected = read(&mut client).await;
    assert_eq!(rejected["id"], "start");
    assert_eq!(rejected["error"]["code"], "permission_denied");
    let after = read(&mut client).await;
    assert_eq!(after["id"], "after");
    assert_eq!(after["ok"], true);
    drop(client);
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

async fn send(client: &mut BufReader<tokio::io::DuplexStream>, frame: Value) {
    client
        .get_mut()
        .write_all(format!("{frame}\n").as_bytes())
        .await
        .unwrap();
}

async fn read(client: &mut BufReader<tokio::io::DuplexStream>) -> Value {
    let mut line = String::new();
    let read = timeout(Duration::from_secs(2), client.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(read, 0);
    serde_json::from_str(&line).unwrap()
}
