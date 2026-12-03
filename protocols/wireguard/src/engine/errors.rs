//! WireGuard protocol engine error types.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WireGuardError {
    InvalidPacket,
    InvalidMac,
    InvalidKey,
    InvalidAeadTag,
    InvalidCounter,
    WrongKey,
    WrongIndex,
    WrongTai64nTimestamp,
    UnexpectedPacket,
    NoCurrentSession,
    ConnectionExpired,
    #[cfg(test)]
    LockFailed,
}
