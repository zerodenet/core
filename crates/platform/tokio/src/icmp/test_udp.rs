//! Gated tests run the same connect/send locking and real native UDP I/O.
use super::*;
use crate::socket_protector::SocketProtectorHandle;
use std::{
    num::NonZeroU16,
    sync::{mpsc, Mutex},
};
use tokio::sync::oneshot;

type ConnectGate = (oneshot::Sender<()>, mpsc::Receiver<()>);

pub(super) struct Fixture {
    pub(super) port: NonZeroU16,
    connect_pause: Mutex<Option<ConnectGate>>,
    send_blocked: Mutex<Option<oneshot::Sender<()>>>,
}

impl IcmpSocket {
    pub(crate) fn from_test_udp(
        socket: tokio::net::UdpSocket,
        peer_port: NonZeroU16,
        egress_control: EgressInterfaceControl,
        bound_protector: SocketProtectorHandle,
    ) -> Self {
        let ipv6 = socket.local_addr().expect("bound test original").is_ipv6();
        Self {
            socket,
            ipv6,
            ping_datagram: true,
            egress_control: Some(egress_control),
            bound_protector: Some(bound_protector),
            protected_at_bind: true,
            connected_peer: RwLock::new(None),
            test_udp: Some(Fixture {
                port: peer_port,
                connect_pause: Mutex::default(),
                send_blocked: Mutex::default(),
            }),
        }
    }

    pub(crate) fn test_connect_and_send_gate(
        &self,
    ) -> (
        oneshot::Receiver<()>,
        mpsc::Sender<()>,
        oneshot::Receiver<()>,
    ) {
        let fixture = self.test_udp.as_ref().expect("test UDP fixture");
        let (entered, entered_rx) = oneshot::channel();
        let (release, release_rx) = mpsc::channel();
        let (blocked, blocked_rx) = oneshot::channel();
        *fixture.connect_pause.lock().unwrap() = Some((entered, release_rx));
        *fixture.send_blocked.lock().unwrap() = Some(blocked);
        (entered_rx, release, blocked_rx)
    }

    pub(super) fn pause_test_connect_under_peer_lock(&self) {
        let pause = self
            .test_udp
            .as_ref()
            .and_then(|fixture| fixture.connect_pause.lock().unwrap().take());
        if let Some((entered, release)) = pause {
            let _ = entered.send(());
            // Also release on sender drop so a panicking test cannot strand a worker.
            let _ = release.recv();
        }
    }

    pub(super) fn observe_test_send_waiting_for_peer_lock(&self) {
        if let Some(fixture) = &self.test_udp {
            if matches!(
                self.connected_peer.try_read(),
                Err(std::sync::TryLockError::WouldBlock)
            ) {
                if let Some(blocked) = fixture.send_blocked.lock().unwrap().take() {
                    let _ = blocked.send(());
                }
            }
        }
    }

    pub(crate) fn recorded_connected_peer(&self) -> Option<IpAddr> {
        *self.connected_peer.read().unwrap()
    }

    pub(crate) fn close_test_udp(self) -> io::Result<()> {
        assert!(self.test_udp.is_some());
        crate::datagram::native_close(self.socket.into_std()?)
    }
}
