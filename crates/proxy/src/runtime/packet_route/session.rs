//! Pin an ingress IP conversation to one data plane across route reloads.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use zero_stack::packet;

const MAX_PINNED_ROUTES: usize = 4_096;
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PacketPlane {
    Packet(String),
    TranslatedPacket(String),
    Flow,
    DirectEcho,
}

type RouteKey = (packet::PacketConversationKey, Option<std::sync::Arc<str>>);

type MeterProvider = std::sync::Arc<
    dyn Fn(&str, Option<&str>, Option<&str>) -> Vec<zero_engine::TrafficMeter> + Send + Sync,
>;

struct RoutePin {
    _traffic: Vec<zero_engine::TrafficRouteLease>,
    observer: Option<std::sync::Arc<dyn zero_traits::IoObserver>>,
    plane: PacketPlane,
    outbound_peer: Option<std::sync::Arc<str>>,
    touched: Instant,
    accepted: bool,
    managed: Option<zero_engine::PacketRouteLease>,
    control: Option<zero_engine::PacketRouteControl>,
    #[cfg(test)]
    replies: Option<zero_stack::packet_output::PacketSender>,
    standard: Option<standard::StandardRoute>,
}

#[derive(Default)]
pub(crate) struct PacketSessionPins {
    entries: HashMap<RouteKey, RoutePin>,
    // A lower bound: touching/removing a pin may leave an earlier deadline,
    // but inserting a pin must never move this past its actual expiry.
    next_expiry: Option<Instant>,
    #[cfg(test)]
    expiry_scans: usize,
    meters: Option<MeterProvider>,
    management: Option<(zero_engine::Engine, String)>,
    management_changed: std::sync::Arc<tokio::sync::Notify>,
    policy_generation: u64,
}

#[cfg(test)]
#[path = "session/tests/legacy_reply.rs"]
mod legacy_reply;
mod management;
mod standard;

impl PacketSessionPins {
    /// L3 Packet admissions have no per-flow socket owner: their real managed
    /// pin remains business custody until the original route is closed.
    /// Flow/DirectEcho entries only pin selection. Source quiescence separately
    /// requires its actual TCP/UDP stacks, echo workers, native obligations,
    /// child joins and queued sends to be empty. Their old selection metadata
    /// (including a rejected late FIN/RST) cannot invent a live operation.
    /// This method neither removes a pin nor grants Source/native closure.
    pub(crate) fn packet_routes_quiescent(&self) -> bool {
        !self.entries.values().any(|pin| {
            matches!(
                pin.plane,
                PacketPlane::Packet(_) | PacketPlane::TranslatedPacket(_)
            )
        })
    }

    /// Reuse the observation handle for an admitted conversation. New paths
    /// prepare once; ordinary packets do not visit the statistics registry.
    pub(crate) fn inner_io(
        &self,
        packet: &[u8],
        plane: &PacketPlane,
        peer: Option<std::sync::Arc<str>>,
        prepare: impl FnOnce() -> Option<std::sync::Arc<dyn zero_traits::IoObserver>>,
    ) -> Option<std::sync::Arc<dyn zero_traits::IoObserver>> {
        if let Some(pin) = key(packet, peer).and_then(|key| self.entries.get(&key)) {
            if &pin.plane == plane {
                return pin.observer.clone();
            }
        }
        prepare()
    }

    #[cfg(test)]
    pub(crate) fn record_observed_peers(
        &mut self,
        packet: &[u8],
        plane: PacketPlane,
        inbound_peer: Option<std::sync::Arc<str>>,
        outbound_peer: Option<std::sync::Arc<str>>,
        observer: Option<std::sync::Arc<dyn zero_traits::IoObserver>>,
    ) -> bool {
        self.record_observed_key(
            packet::packet_conversation_key(packet),
            plane,
            inbound_peer,
            outbound_peer,
            observer,
        )
    }

    pub(crate) fn record_observed_key(
        &mut self,
        packet_key: Option<packet::PacketConversationKey>,
        plane: PacketPlane,
        inbound_peer: Option<std::sync::Arc<str>>,
        outbound_peer: Option<std::sync::Arc<str>>,
        observer: Option<std::sync::Arc<dyn zero_traits::IoObserver>>,
    ) -> bool {
        if !self.record_peers_key(packet_key, plane, inbound_peer.clone(), outbound_peer) {
            return false;
        }
        if let Some(pin) = packet_key
            .map(|key| (key, inbound_peer))
            .and_then(|key| self.entries.get_mut(&key))
        {
            pin.observer = observer;
        }
        true
    }

    pub(crate) fn with_meters(meters: MeterProvider) -> Self {
        Self {
            meters: Some(meters),
            ..Self::default()
        }
    }
    pub(crate) fn expire(&mut self) {
        self.retire_closed();
        self.expire_at(Instant::now());
    }

    fn expire_at(&mut self, now: Instant) {
        #[cfg(test)]
        {
            self.expiry_scans += 1;
        }
        let mut next_expiry = None;
        self.entries.retain(|_, pin| {
            let expiry = pin.touched + IDLE_TIMEOUT;
            if expiry <= now {
                return false;
            }
            next_expiry = Some(next_expiry.map_or(expiry, |next: Instant| next.min(expiry)));
            true
        });
        self.next_expiry = next_expiry;
    }

    pub(crate) fn retain_admitted(&mut self, mut admitted: impl FnMut(&PacketPlane) -> bool) {
        self.entries.retain(|_, pin| admitted(&pin.plane));
        self.expire();
    }
    #[cfg(test)]
    pub(crate) fn permits(&mut self, packet: &[u8], plane: &PacketPlane) -> bool {
        self.permits_peer(packet, plane, None)
    }
    pub(crate) fn permits_peer(
        &mut self,
        packet: &[u8],
        plane: &PacketPlane,
        peer: Option<std::sync::Arc<str>>,
    ) -> bool {
        let Some(key) = key(packet, peer) else {
            return false;
        };
        self.permits_key_at(&key, plane, Instant::now())
    }

    fn permits_key_at(&mut self, key: &RouteKey, plane: &PacketPlane, now: Instant) -> bool {
        if self.next_expiry.is_some_and(|expiry| expiry <= now) {
            self.expire_at(now);
        }
        match self.entries.get(key) {
            Some(pin) => {
                &pin.plane == plane && !pin.control.as_ref().is_some_and(|c| c.is_closed())
            }
            None => self.entries.len() < MAX_PINNED_ROUTES,
        }
    }

    #[cfg(test)]
    pub(crate) fn record(&mut self, packet: &[u8], plane: PacketPlane) -> bool {
        self.record_peers(packet, plane, None, None)
    }
    pub(crate) fn record_peers(
        &mut self,
        packet: &[u8],
        plane: PacketPlane,
        inbound_peer: Option<std::sync::Arc<str>>,
        outbound_peer: Option<std::sync::Arc<str>>,
    ) -> bool {
        self.record_peers_key(
            packet::packet_conversation_key(packet),
            plane,
            inbound_peer,
            outbound_peer,
        )
    }

    fn record_peers_key(
        &mut self,
        packet_key: Option<packet::PacketConversationKey>,
        plane: PacketPlane,
        inbound_peer: Option<std::sync::Arc<str>>,
        outbound_peer: Option<std::sync::Arc<str>>,
    ) -> bool {
        self.record_peers_key_at(
            packet_key,
            plane,
            inbound_peer,
            outbound_peer,
            Instant::now(),
        )
    }

    fn record_peers_key_at(
        &mut self,
        packet_key: Option<packet::PacketConversationKey>,
        plane: PacketPlane,
        inbound_peer: Option<std::sync::Arc<str>>,
        outbound_peer: Option<std::sync::Arc<str>>,
        now: Instant,
    ) -> bool {
        let Some(key) = packet_key.map(|key| (key, inbound_peer.clone())) else {
            return false;
        };
        if let Some(pin) = self.entries.get_mut(&key) {
            if pin.plane != plane {
                return false;
            }
            if pin.outbound_peer != outbound_peer {
                pin._traffic = leases(
                    self.meters.as_ref(),
                    &plane,
                    inbound_peer.as_deref(),
                    outbound_peer.as_deref(),
                    std::mem::take(&mut pin._traffic),
                );
                pin.outbound_peer = outbound_peer;
            }
            pin.accepted = true;
            pin.touched = now;
            return true;
        }
        if self.entries.len() >= MAX_PINNED_ROUTES {
            return false;
        }
        self.entries.insert(
            key,
            RoutePin {
                _traffic: leases(
                    self.meters.as_ref(),
                    &plane,
                    inbound_peer.as_deref(),
                    outbound_peer.as_deref(),
                    Vec::new(),
                ),
                outbound_peer,
                observer: None,
                plane,
                touched: now,
                accepted: true,
                managed: None,
                control: None,
                #[cfg(test)]
                replies: None,
                standard: None,
            },
        );
        let expiry = now + IDLE_TIMEOUT;
        self.next_expiry = Some(self.next_expiry.map_or(expiry, |next| next.min(expiry)));
        true
    }
}

fn leases(
    provider: Option<&MeterProvider>,
    plane: &PacketPlane,
    input: Option<&str>,
    output: Option<&str>,
    mut previous: Vec<zero_engine::TrafficRouteLease>,
) -> Vec<zero_engine::TrafficRouteLease> {
    match (provider, plane) {
        (Some(provider), PacketPlane::Packet(tag) | PacketPlane::TranslatedPacket(tag)) => {
            provider(tag, input, output)
                .into_iter()
                .map(
                    |meter| match previous.iter().position(|lease| lease.belongs_to(&meter)) {
                        Some(index) => previous.swap_remove(index),
                        None => meter.packet_route(),
                    },
                )
                .collect()
        }
        _ => Vec::new(),
    }
}

fn key(packet: &[u8], peer: Option<std::sync::Arc<str>>) -> Option<RouteKey> {
    packet::packet_conversation_key(packet).map(|key| (key, peer))
}

#[cfg(test)]
#[path = "session/tests.rs"]
mod tests;
