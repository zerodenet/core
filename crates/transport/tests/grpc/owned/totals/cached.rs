use super::*;
use std::{future::Future, sync::OnceLock, task::Poll};
use zero_platform_tokio::{
    contract::{
        datagram::{BoxDatagramSession, DatagramRequest},
        network::{CarrierContext, UpstreamOpener},
        stream::BoxStream,
        DeliveryState,
    },
    controlled_carrier::CarrierAdoption,
};

#[derive(Default)]
struct Waiting(OnceLock<CarrierAdoption>);

impl UpstreamOpener for Waiting {
    fn retain_pending_carrier(
        &self,
        _: &UpstreamBinding,
        adoption: CarrierAdoption,
    ) -> Result<(), ChannelError> {
        assert!(self.0.set(adoption).is_ok(), "duplicate retention");
        Ok(())
    }

    fn open_stream(
        &self,
        _: &UpstreamBinding,
        _: Destination,
        _: CarrierContext,
    ) -> BoxFuture<'_, Result<BoxStream, ChannelError>> {
        panic!("the waiting observer cannot dial")
    }

    fn open_datagram(
        &self,
        _: &UpstreamBinding,
        _: DatagramRequest,
        _: CarrierContext,
    ) -> BoxFuture<'_, Result<BoxDatagramSession, ChannelError>> {
        panic!("the waiting observer cannot dial")
    }
}

#[tokio::test]
async fn cached_opens_retain_the_original_or_reject_a_revoked_waiter() {
    timeout(Duration::from_secs(8), async {
        let (peer, stop, server) = server().await;
        let mut fixture = Fixture::cold(peer, 1, 2, None, None);
        fixture.start().await;
        let managed = fixture.managed();
        let guard = managed.serialize_binding(&fixture.demand()).await.unwrap();
        let revoked = UpstreamTransport::new(fixture.binding.clone(), Arc::new(Waiting::default()))
            .pending_carrier_observer();
        let mut first = Box::pin(fixture.options.open(fixture.actual, fixture.demand()));
        let mut queued = Box::pin(fixture.options.open_observed(
            fixture.actual,
            fixture.demand(),
            Some(revoked),
        ));
        // Queue both misses on the same FIFO mutex before publishing the client.
        std::future::poll_fn(|cx| {
            assert!(first.as_mut().poll(cx).is_pending());
            assert!(queued.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(managed.budget.retained(), 2);
        drop(guard);
        let mut first = first.await.unwrap();
        echo(&mut first).await;
        let failure = queued.await.err().unwrap();
        assert_eq!(failure.reason, Reason::Revoked);
        assert_eq!(failure.delivery, DeliveryState::NotSubmitted);
        assert_eq!(managed.budget.retained(), 1);

        // Hold the lane again so only the pre-lock cache hit can complete.
        let guard = managed.serialize_binding(&fixture.demand()).await.unwrap();
        let waiting = Arc::new(Waiting::default());
        let caller = UpstreamTransport::new(fixture.binding.clone(), waiting.clone());
        let mut second = fixture
            .options
            .open_observed(
                fixture.actual,
                fixture.demand(),
                Some(caller.pending_carrier_observer()),
            )
            .await
            .unwrap();
        drop(guard);
        let retained = waiting.0.get().unwrap();
        let original = managed.records.lock().unwrap()[0].clone();
        assert!(retained.same_slot(&original.adoption));
        echo(&mut second).await;
        assert_eq!(fixture.traffic.boundaries.load(Ordering::SeqCst), 1);
        drop((first, second));
        let (native, tasks) = fixture.close().await;
        assert!(native.is_complete() && tasks.is_complete());
        assert!(retained.closed().unwrap().matches(&original.adoption));
        stop.cancel();
        server.await.unwrap();
    })
    .await
    .unwrap();
}
