//! Protocol-owned shared client sessions. The owning adapter supplies carriers.
mod datagram;
mod driver;
#[cfg(feature = "runtime")]
pub(crate) mod native_io;
#[cfg(feature = "runtime")]
mod native_stream;
mod packet;
#[cfg(feature = "runtime")]
pub use native_stream::NativeTcpStream;
pub(crate) mod pool;
mod tcp;

use crate::inbound::multiplex::stream::MieruLogicalStream;
pub use datagram::ClientDatagramCarrier;
#[cfg(feature = "runtime")]
pub(crate) use datagram::ObservedClientDatagramCarrier;
pub(crate) use datagram::UdpClientDatagramCarrier;
use driver::DriverHandle;
pub use pool::{ClientPool, ClientPoolPolicy, ClientPoolSnapshot, PoolKey};
use std::{
    io,
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::sync::{mpsc, oneshot};

pub(crate) type OpenRequest = oneshot::Sender<io::Result<MieruLogicalStream>>;
pub struct ClientConnection {
    first: Mutex<Option<MieruLogicalStream>>,
    opens: mpsc::Sender<OpenRequest>,
    task: DriverHandle,
    activity: Mutex<ConnectionActivity>,
    max_streams: usize,
    created_at: Instant,
}

#[derive(Default)]
struct ConnectionActivity {
    active_streams: usize,
    pending_opens: usize,
    #[cfg(feature = "runtime")]
    retiring: bool,
}

struct ConnectionLease {
    connection: Arc<ClientConnection>,
}

impl Drop for ConnectionLease {
    fn drop(&mut self) {
        self.connection.activity.lock().unwrap().active_streams -= 1;
    }
}

struct PendingOpen<'a>(&'a Mutex<ConnectionActivity>);

impl Drop for PendingOpen<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap().pending_opens -= 1;
    }
}
impl Drop for ClientConnection {
    fn drop(&mut self) {
        self.task.cancel();
    }
}
impl ClientConnection {
    #[cfg(feature = "runtime")]
    fn native_stream(
        &self,
        stream: MieruLogicalStream,
        user: pool::managed::UserLease,
    ) -> io::Result<NativeTcpStream> {
        let join = self.task.native_witness().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Mieru connection has no native driver registration",
            )
        })?;
        Ok(NativeTcpStream::new(
            stream,
            join,
            self.opens.clone(),
            user,
            self.task.native_origin(),
        ))
    }
    pub fn is_closed(&self) -> bool {
        self.task.is_finished() || self.opens.is_closed()
    }
    pub(crate) fn activity(&self) -> (usize, usize) {
        let activity = self.activity.lock().unwrap();
        (activity.active_streams, activity.pending_opens)
    }
    pub(crate) fn load(&self) -> usize {
        let (active, pending) = self.activity();
        active.saturating_add(pending)
    }
    #[cfg(feature = "runtime")]
    fn fence_idle(&self) -> bool {
        // Cached Arc clones and logical loans share the admission lock.
        let mut activity = self.activity.lock().unwrap();
        if activity.retiring || activity.active_streams != 0 || activity.pending_opens != 0 {
            return false;
        }
        activity.retiring = true;
        true
    }
    pub(crate) fn max_streams(&self) -> usize {
        self.max_streams
    }
    pub(crate) fn age(&self) -> std::time::Duration {
        self.created_at.elapsed()
    }
    pub async fn open(self: &Arc<Self>) -> io::Result<MieruLogicalStream> {
        {
            let mut activity = self.activity.lock().unwrap();
            #[cfg(feature = "runtime")]
            if activity.retiring {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            activity.pending_opens += 1;
        }
        let pending = PendingOpen(&self.activity);
        let mut stream = self.next().await?;
        self.activity.lock().unwrap().active_streams += 1;
        drop(pending);
        stream.keep_alive(Arc::new(ConnectionLease {
            connection: self.clone(),
        }));
        Ok(stream)
    }
    async fn next(&self) -> io::Result<MieruLogicalStream> {
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let first = self.first.lock().unwrap().take();
            let stream = if let Some(stream) = first {
                stream
            } else {
                let (send, receive) = oneshot::channel();
                self.opens
                    .send(send)
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                receive.await.map_err(|_| io::ErrorKind::BrokenPipe)??
            };
            stream.status.wait_open().await?;
            Ok(stream)
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }
}

impl ClientConnection {
    pub async fn udp(
        socket: Arc<tokio::net::UdpSocket>,
        peer: std::net::SocketAddr,
        username: &str,
        password: &str,
    ) -> io::Result<Arc<Self>> {
        Self::udp_with_options(socket, peer, username, password, &Default::default()).await
    }
    pub async fn udp_with_options(
        socket: Arc<tokio::net::UdpSocket>,
        peer: std::net::SocketAddr,
        username: &str,
        password: &str,
        options: &mieru_config::MieruTransportOptions,
    ) -> io::Result<Arc<Self>> {
        Self::datagram_with_options(
            Arc::new(UdpClientDatagramCarrier::new(socket, peer)),
            peer.is_ipv6(),
            username,
            password,
            options,
        )
        .await
    }

    pub async fn datagram_with_options(
        carrier: Arc<dyn ClientDatagramCarrier>,
        conservative_ipv6_budget: bool,
        username: &str,
        password: &str,
        options: &mieru_config::MieruTransportOptions,
    ) -> io::Result<Arc<Self>> {
        let prepared = packet::prepare(
            carrier,
            conservative_ipv6_budget,
            username,
            password,
            options,
        )?;
        let first = prepared.first;
        let opens = prepared.opens;
        let task = tokio::spawn(async move {
            let _ = prepared.driver.await;
        });
        let connection = Self::from_packet(opens, DriverHandle::Legacy(task));
        let stream = match first {
            Some(stream) => stream,
            None => connection.next().await?,
        };
        *connection.first.lock().unwrap() = Some(stream);
        Ok(connection)
    }
}
