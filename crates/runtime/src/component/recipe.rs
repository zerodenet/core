use std::sync::Arc;
use zero_platform_tokio::contract::{
    component::{BuildContext, ComponentFactory, ComponentInstance, ComponentSpec},
    lifecycle::BuildError,
};

pub(in crate::component) mod accounting;
mod bound_datagram;
mod inbound_dependencies;
mod packet_path;
pub use packet_path::PacketPathFacts;

trait BuildRecipe: Send + Sync {
    fn build(&self, context: BuildContext) -> Result<ComponentInstance, BuildError>;
}
struct Prepared<F: ComponentFactory> {
    factory: Arc<F>,
    options: Arc<F::Options>,
}
impl<F: ComponentFactory> BuildRecipe for Prepared<F> {
    fn build(&self, context: BuildContext) -> Result<ComponentInstance, BuildError> {
        self.factory.build(self.options.clone(), context)
    }
}

/// Protocol-neutral cold recipe; shared resource owners need no fake protocol
/// capability descriptor, callable role or recovery through Any.
#[derive(Clone)]
pub struct ComponentRecipe {
    spec: Arc<ComponentSpec>,
    lifecycle_owner: Option<zero_core::component::ComponentId>,
    recipe: Arc<dyn BuildRecipe>,
    bound_datagrams: Arc<[bound_datagram::NativeBinding]>,
    carrier_total: Option<usize>,
    carrier_policy: Option<zero_platform_tokio::controlled_carrier::CarrierTotalsPolicy>,
    process_limits: Option<accounting::ProcessLimits>,
    preparation_limits: Option<accounting::PreparationLimits>,
    buffer_limits: Option<zero_platform_tokio::controlled_carrier::CarrierBufferLimits>,
    component_task_total: Option<usize>,
    packet_windows_ring_limits: Option<accounting::PacketWindowsRingLimits>,
    packet_path: Option<PacketPathFacts>,
    packet_metadata_limits: Option<accounting::PacketDriverMetadataLimits>,
}
impl ComponentRecipe {
    /// Options have already been validated by their owning factory/adapter.
    /// Construction and describe perform no runtime I/O or resource start.
    pub fn from_validated<F: ComponentFactory>(factory: Arc<F>, options: Arc<F::Options>) -> Self {
        let spec = Arc::new(factory.describe(&options));
        Self {
            spec,
            lifecycle_owner: None,
            recipe: Arc::new(Prepared { factory, options }),
            bound_datagrams: Arc::from([]),
            carrier_total: None,
            carrier_policy: None,
            process_limits: None,
            preparation_limits: None,
            buffer_limits: None,
            component_task_total: None,
            packet_windows_ring_limits: None,
            packet_path: None,
            packet_metadata_limits: None,
        }
    }
    pub(in crate::component) fn lifecycle_owner(
        &self,
    ) -> Option<zero_core::component::ComponentId> {
        self.lifecycle_owner
    }
    pub(in crate::component) fn with_lifecycle_owner(
        mut self,
        owner: zero_core::component::ComponentId,
    ) -> Self {
        self.lifecycle_owner = Some(owner);
        self
    }
    pub fn spec(&self) -> &ComponentSpec {
        &self.spec
    }
    pub fn build(&self, context: BuildContext) -> Result<ComponentInstance, BuildError> {
        crate::configuration::confirm_preparation_io_closed().map_err(|source| {
            zero_platform_tokio::contract::ChannelError::new(
                zero_platform_tokio::contract::Stage::Prepare,
                zero_platform_tokio::contract::Reason::Revoked,
                zero_platform_tokio::contract::Impact::Component,
            )
            .with_source(source)
        })?;
        super::bindings::validate_ids(&self.spec, &context)?;
        let instance = self.recipe.build(context)?;
        super::bindings::validate_roles(&self.spec, &instance.roles)?;
        Ok(instance)
    }
}
