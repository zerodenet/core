pub(crate) mod trie;

use core::net::IpAddr;

use crate::validation::{ValidatedInbound, ValidatedOutbound};
use trie::PrefixTrie;

/// Protocol-owned allowed-IP selection for encrypted outbound and authenticated inbound packets.
///
/// The table holds no key material. It is built only from a validated profile,
/// where identical prefixes across peers have already been rejected.
#[derive(Debug, Clone)]
pub struct PeerRoutes {
    trie: PrefixTrie<usize>,
}

impl PeerRoutes {
    pub fn from_validated(profile: &ValidatedOutbound<'_>) -> Self {
        let mut trie = PrefixTrie::new();
        for (peer, entry) in profile.peers.iter().enumerate() {
            for &network in &entry.allowed_ips {
                trie.insert_with(network, |slot| *slot = Some(peer));
            }
        }
        Self { trie }
    }

    pub fn from_validated_inbound(profile: &ValidatedInbound) -> Self {
        let mut trie = PrefixTrie::new();
        for (peer, entry) in profile.peers.iter().enumerate() {
            for &network in &entry.allowed_ips {
                trie.insert_with(network, |slot| *slot = Some(peer));
            }
        }
        Self { trie }
    }

    /// Select the peer owning the longest matching prefix for an outbound IP packet.
    pub fn peer_for_destination(&self, destination: IpAddr) -> Option<usize> {
        self.trie.lookup(destination).copied()
    }

    /// Accept an inbound source only if its longest matching prefix belongs to
    /// the peer that authenticated and decrypted the WireGuard packet.
    pub fn allows_authenticated_source(&self, peer: usize, source: IpAddr) -> bool {
        self.trie.lookup(source).copied() == Some(peer)
    }
}
