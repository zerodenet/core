//! Typed Tailscale keys and their `prefix:hex` text encodings (`types/key`).
//!
//! Every public key is 32 bytes and encoded as `<prefix><64 lowercase hex>`.
//! Parsing is case-insensitive. Private keys are clamped X25519 scalars and
//! never expose their bytes through `Debug`.

use core::fmt;
use core::str::FromStr;

use rand::RngCore;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// Errors produced when parsing key text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// The text does not start with the expected prefix.
    Prefix,
    /// The hex body is not exactly 64 hexadecimal characters.
    Hex,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prefix => f.write_str("key text has an unexpected prefix"),
            Self::Hex => f.write_str("key text must contain 64 hexadecimal characters"),
        }
    }
}

impl std::error::Error for KeyError {}

/// Private key text prefix shared by machine and node keys.
pub const PRIVATE_PREFIX: &str = "privkey:";

fn parse_prefixed(text: &str, prefix: &str) -> Result<[u8; 32], KeyError> {
    let body = text
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &text[prefix.len()..])
        .ok_or(KeyError::Prefix)?;
    parse_hex32(body)
}

/// Parses exactly 64 hexadecimal characters into 32 bytes.
pub fn parse_hex32(body: &str) -> Result<[u8; 32], KeyError> {
    if body.len() != 64 {
        return Err(KeyError::Hex);
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(body, &mut out).map_err(|_| KeyError::Hex)?;
    Ok(out)
}

fn write_prefixed(f: &mut fmt::Formatter<'_>, prefix: &str, bytes: &[u8; 32]) -> fmt::Result {
    f.write_str(prefix)?;
    for byte in bytes {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

/// Clamps a raw X25519 scalar as Curve25519 requires.
pub fn clamp(mut bytes: [u8; 32]) -> [u8; 32] {
    bytes[0] &= 248;
    bytes[31] = (bytes[31] & 127) | 64;
    bytes
}

macro_rules! public_key {
    ($(#[$meta:meta])* $name:ident, $prefix:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
        pub struct $name([u8; 32]);

        impl $name {
            /// Text prefix of this key type.
            pub const PREFIX: &'static str = $prefix;

            /// Wraps raw key bytes.
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            /// Raw key bytes.
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            /// Returns true for the all-zero key.
            pub fn is_zero(&self) -> bool {
                self.0 == [0u8; 32]
            }

            /// Parses the bare 64-hex body without a prefix.
            pub fn from_untyped_hex(body: &str) -> Result<Self, KeyError> {
                parse_hex32(body).map(Self)
            }

            /// Lowercase hex body without a prefix.
            pub fn untyped_hex(&self) -> String {
                hex::encode(self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write_prefixed(f, $prefix, &self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }

        impl FromStr for $name {
            type Err = KeyError;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                parse_prefixed(text, $prefix).map(Self)
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = <std::borrow::Cow<'de, str> as serde::Deserialize>::deserialize(deserializer)?;
                text.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

public_key!(
    /// Machine public key (`mkey:`); the persistent Noise static identity.
    MachinePublic,
    "mkey:"
);
public_key!(
    /// Node public key (`nodekey:`); equals the WireGuard public key and DERP identity.
    NodePublic,
    "nodekey:"
);
public_key!(
    /// Disco public key (`discokey:`).
    DiscoPublic,
    "discokey:"
);
public_key!(
    /// Tailnet-lock public key (`nlpub:`).
    NlPublic,
    "nlpub:"
);
public_key!(
    /// Node key challenge public key (`chalpub:`) from the ts2021 early payload.
    ChallengePublic,
    "chalpub:"
);

macro_rules! private_key {
    ($(#[$meta:meta])* $name:ident, $public:ident, $prefix:literal) => {
        $(#[$meta])*
        #[derive(Clone)]
        pub struct $name(StaticSecret);

        impl $name {
            /// Text prefix of this key type.
            pub const PREFIX: &'static str = $prefix;

            /// Generates a fresh random key.
            pub fn generate() -> Self {
                let mut bytes = [0u8; 32];
                rand::rng().fill_bytes(&mut bytes);
                let key = Self::from_bytes(bytes);
                bytes.zeroize();
                key
            }

            /// Builds a key from raw scalar bytes, applying X25519 clamping.
            pub fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(StaticSecret::from(clamp(bytes)))
            }

            /// Clamped raw scalar bytes.
            pub fn to_bytes(&self) -> [u8; 32] {
                self.0.to_bytes()
            }

            /// The matching public key.
            pub fn public(&self) -> $public {
                $public(PublicKey::from(&self.0).to_bytes())
            }

            /// X25519 Diffie-Hellman with a peer public key.
            pub fn shared_secret(&self, peer: &[u8; 32]) -> [u8; 32] {
                self.0.diffie_hellman(&PublicKey::from(*peer)).to_bytes()
            }

            /// The underlying X25519 secret.
            pub fn as_secret(&self) -> &StaticSecret {
                &self.0
            }

            /// Encodes as `<prefix><hex>`. The result is secret material.
            pub fn to_text(&self) -> String {
                let mut text = String::with_capacity($prefix.len() + 64);
                text.push_str($prefix);
                text.push_str(&hex::encode(self.0.to_bytes()));
                text
            }
        }

        impl FromStr for $name {
            type Err = KeyError;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                let mut bytes = parse_prefixed(text, $prefix)?;
                let key = Self::from_bytes(bytes);
                bytes.zeroize();
                Ok(key)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}([REDACTED] {})", stringify!($name), self.public())
            }
        }
    };
}

private_key!(
    /// Machine private key; the Noise IK static key used with control.
    MachinePrivate,
    MachinePublic,
    "privkey:"
);
private_key!(
    /// Node private key; the WireGuard static key and DERP identity.
    NodePrivate,
    NodePublic,
    "privkey:"
);
private_key!(
    /// Disco private key; sealing key for disco messages.
    DiscoPrivate,
    DiscoPublic,
    "discoprivkey:"
);

impl NodePrivate {
    /// Converts to the WireGuard engine key type.
    pub fn to_wireguard_key(&self) -> wireguard::validation::Key {
        wireguard::validation::Key::from_bytes(self.to_bytes())
    }
}

impl NodePublic {
    /// Converts to the WireGuard engine key type.
    pub fn to_wireguard_key(&self) -> wireguard::validation::Key {
        wireguard::validation::Key::from_bytes(self.0)
    }
}

/// Returns a random tailnet-lock public key placeholder.
///
/// Tailnet lock is not supported; control only requires a well-formed key.
pub fn random_nl_public() -> NlPublic {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    NlPublic(bytes)
}
