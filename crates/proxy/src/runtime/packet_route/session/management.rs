use super::*;
impl PacketSessionPins {
    pub(crate) fn managed(mut self, engine: zero_engine::Engine, inbound: String) -> Self {
        self.policy_generation = engine.packet_route_policy_generation();
        self.management = Some((engine, inbound));
        self
    }
    pub(crate) async fn management_changed(&mut self) {
        let changed = self.management_changed.clone();
        let engine = self.management.as_ref().map(|(engine, _)| engine.clone());
        let mut policy_generation = self.policy_generation;
        let policy = async {
            match engine {
                Some(engine) => {
                    engine
                        .wait_packet_route_policy_changed(&mut policy_generation)
                        .await;
                }
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = changed.notified() => {},
            _ = policy => {
                self.policy_generation = policy_generation;
            },
            _ = self.standard_management_changed() => {},
        }
    }
    #[cfg(test)]
    pub(crate) fn reject_unaccepted(&mut self, packet: &[u8], peer: Option<std::sync::Arc<str>>) {
        self.reject_unaccepted_key(packet::packet_conversation_key(packet), peer);
    }
    pub(crate) fn reject_unaccepted_key(
        &mut self,
        packet_key: Option<packet::PacketConversationKey>,
        peer: Option<std::sync::Arc<str>>,
    ) {
        if let Some(key) = packet_key.map(|key| (key, peer)) {
            if self.entries.get(&key).is_some_and(|p| !p.accepted) {
                self.entries.remove(&key);
            }
        }
    }
    pub(super) fn retire_closed(&mut self) {
        for pin in self.entries.values_mut() {
            if pin.control.as_ref().is_some_and(|c| c.is_closed()) {
                pin._traffic.clear();
                pin.managed.take();
                pin.observer.take();
            }
        }
    }
}
