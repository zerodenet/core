//! Compact `#![no_std]` binary prefix trie for O(prefix-bits) longest-prefix
//! IPv4/IPv6 matching without per-lookup allocations.

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::validation::IpNetwork;

const EMPTY: u32 = u32::MAX;

#[derive(Debug, Clone)]
struct Node<V> {
    children: [u32; 2],
    value: Option<V>,
}

impl<V> Node<V> {
    const fn empty() -> Self {
        Self {
            children: [EMPTY, EMPTY],
            value: None,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PrefixTrie<V> {
    v4: Vec<Node<V>>,
    v6: Vec<Node<V>>,
}

impl<V> Default for PrefixTrie<V> {
    fn default() -> Self {
        Self {
            v4: Vec::new(),
            v6: Vec::new(),
        }
    }
}

impl<V> PrefixTrie<V> {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn clear(&mut self) {
        self.v4.clear();
        self.v6.clear();
    }

    pub(crate) fn insert_with(&mut self, network: IpNetwork, update: impl FnOnce(&mut Option<V>)) {
        let prefix_len = network.prefix_len();
        match network.network_address() {
            IpAddr::V4(ip) => {
                let bits = u32::from(ip);
                if self.v4.is_empty() {
                    self.v4.push(Node::empty());
                }
                let mut cur = 0usize;
                for depth in 0..prefix_len {
                    let bit = ((bits >> (31 - depth)) & 1) as usize;
                    let next = self.v4[cur].children[bit];
                    cur = if next == EMPTY {
                        let idx = u32::try_from(self.v4.len()).expect("prefix trie node overflow");
                        self.v4.push(Node::empty());
                        self.v4[cur].children[bit] = idx;
                        idx as usize
                    } else {
                        next as usize
                    };
                }
                update(&mut self.v4[cur].value);
            }
            IpAddr::V6(ip) => {
                let bits = u128::from(ip);
                if self.v6.is_empty() {
                    self.v6.push(Node::empty());
                }
                let mut cur = 0usize;
                for depth in 0..prefix_len {
                    let bit = ((bits >> (127 - depth)) & 1) as usize;
                    let next = self.v6[cur].children[bit];
                    cur = if next == EMPTY {
                        let idx = u32::try_from(self.v6.len()).expect("prefix trie node overflow");
                        self.v6.push(Node::empty());
                        self.v6[cur].children[bit] = idx;
                        idx as usize
                    } else {
                        next as usize
                    };
                }
                update(&mut self.v6[cur].value);
            }
        }
    }

    pub(crate) fn lookup(&self, address: IpAddr) -> Option<&V> {
        match address {
            IpAddr::V4(ip) => {
                if self.v4.is_empty() {
                    return None;
                }
                let bits = u32::from(ip);
                let mut cur = 0usize;
                let mut best = self.v4[0].value.as_ref();
                for depth in 0..32u8 {
                    let bit = ((bits >> (31 - depth)) & 1) as usize;
                    let next = self.v4[cur].children[bit];
                    if next == EMPTY {
                        break;
                    }
                    cur = next as usize;
                    if let Some(val) = self.v4[cur].value.as_ref() {
                        best = Some(val);
                    }
                }
                best
            }
            IpAddr::V6(ip) => {
                if self.v6.is_empty() {
                    return None;
                }
                let bits = u128::from(ip);
                let mut cur = 0usize;
                let mut best = self.v6[0].value.as_ref();
                for depth in 0..128u8 {
                    let bit = ((bits >> (127 - depth)) & 1) as usize;
                    let next = self.v6[cur].children[bit];
                    if next == EMPTY {
                        break;
                    }
                    cur = next as usize;
                    if let Some(val) = self.v6[cur].value.as_ref() {
                        best = Some(val);
                    }
                }
                best
            }
        }
    }
}
