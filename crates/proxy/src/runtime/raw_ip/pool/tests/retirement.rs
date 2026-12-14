use std::{io, net::IpAddr, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use tokio::sync::{OnceCell, RwLock};
use zero_engine::EngineError;
use zero_platform_tokio::{contract::CancellationToken, TokioDatagramSocket};

use super::super::{RawIpDevicePool, SharedRawIpDevice};
use crate::runtime::raw_ip::{
    carrier::CarrierWorkerCompletion, DirectRawIpWireCarrier, RawIpAction, RawIpTunnel,
    RawIpWireCarrier,
};

struct IdleTunnel;

impl RawIpTunnel for IdleTunnel {
    fn initiate_handshake(&mut self) -> Result<Vec<RawIpAction>, EngineError> {
        Ok(Vec::new())
    }

    fn send_ip_packet(&mut self, _: &[u8]) -> Result<Vec<RawIpAction>, EngineError> {
        Ok(Vec::new())
    }

    fn receive_datagram(
        &mut self,
        _: Option<SocketAddr>,
        _: &[u8],
    ) -> Result<Vec<RawIpAction>, EngineError> {
        Ok(Vec::new())
    }

    fn tick(&mut self) -> Result<Vec<RawIpAction>, EngineError> {
        Ok(Vec::new())
    }

    fn allows_source(&self, _: IpAddr) -> bool {
        false
    }
}

struct BorrowedCarrier {
    original: DirectRawIpWireCarrier,
    borrower: Arc<RwLock<()>>,
    closing: CancellationToken,
    closed: CancellationToken,
}

#[async_trait]
impl RawIpWireCarrier for BorrowedCarrier {
    fn stop_background(&self) -> Option<CarrierWorkerCompletion> {
        self.original.stop_background()
    }

    async fn close_native(&self) -> Result<(), EngineError> {
        self.closing.cancel();
        let _returned = self.borrower.write().await;
        self.original.close_native().await?;
        self.closed.cancel();
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
        self.original.recv(buf).await
    }

    async fn send(&self, packet: &[u8], endpoint: SocketAddr) -> io::Result<()> {
        self.original.send(packet, endpoint).await
    }
}

async fn start_peer(borrower: Arc<RwLock<()>>) -> (Arc<SharedRawIpDevice>, Arc<BorrowedCarrier>) {
    let original = TokioDatagramSocket::bind_addr("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let endpoint = original.local_addr().unwrap();
    let carrier = Arc::new(BorrowedCarrier {
        original: DirectRawIpWireCarrier::new(original),
        borrower,
        closing: CancellationToken::new(),
        closed: CancellationToken::new(),
    });
    let device = SharedRawIpDevice::start_with_carrier(
        vec![endpoint.ip()],
        1420,
        endpoint,
        carrier.clone(),
        Box::new(IdleTunnel),
    )
    .unwrap();
    device.wait_ready().await.unwrap();
    (device, carrier)
}

#[tokio::test]
async fn independent_peer_retires_while_shared_borrower_blocks_two_originals() {
    let pool = Arc::new(RawIpDevicePool::default());
    let borrower = Arc::new(RwLock::new(()));
    let borrowed = borrower.read().await;
    let (a, carrier_a) = start_peer(borrower.clone()).await;
    let (b, carrier_b) = start_peer(Arc::default()).await;
    let (c, carrier_c) = start_peer(borrower.clone()).await;
    let mut staged = pool.begin_stage();
    for (index, peer) in [&a, &b, &c].into_iter().enumerate() {
        let cell = Arc::new(OnceCell::new());
        assert!(cell.set(peer.clone()).is_ok());
        staged
            .insert("wg".into(), index, [1; 32], 1, cell, true)
            .unwrap();
    }
    // The dropped candidate retains A, B, C in that order. A FIFO drain
    // cannot reach B while the shared borrower still holds A.
    drop(staged);
    let draining = {
        let pool = pool.clone();
        tokio::spawn(async move { pool.close_discarded().await })
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            carrier_a.closing.cancelled(),
            carrier_b.closed.cancelled(),
            carrier_c.closing.cancelled(),
        );
    })
    .await
    .expect("both shared originals must reach their close gate and B must close");
    assert!(!carrier_a.closed.is_cancelled());
    assert!(!carrier_c.closed.is_cancelled());
    assert!(!draining.is_finished());
    {
        let state = pool.state.lock().unwrap();
        assert_eq!(state.retiring.len(), 2);
        assert!(Arc::ptr_eq(&state.retiring[0], &a));
        assert!(Arc::ptr_eq(&state.retiring[1], &c));
    }

    drop(borrowed);
    tokio::time::timeout(Duration::from_secs(5), draining)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(carrier_a.closed.is_cancelled());
    assert!(carrier_c.closed.is_cancelled());
    assert!(pool.state.lock().unwrap().retiring.is_empty());
}
