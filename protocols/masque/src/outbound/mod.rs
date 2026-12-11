//! MASQUE outbound connection pool, Stream/Datagram roles, and HTTP/3 session driver.

mod datagram;
mod driver;
mod pool;
mod profile;
mod session;

pub use pool::{
    MasqueQuicDatagram, MasqueQuicPool, Pool, PoolFactory, PoolOptions, RoleFactory, RoleOptions,
};
pub use profile::{hash_identity, MasqueOutboundOptionsRef, Profile};
pub use session::{MasquePendingSession, MasqueSession, MasqueUdpChannel};
