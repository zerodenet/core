//! Principal-scoped policy, source IP, quota, and cancellation management.

mod cancellation;
mod device;
mod policy;
mod quota;

pub(crate) use cancellation::PrincipalCancellationRegistry;
pub(crate) use device::PrincipalSourceIpRegistry;
pub(crate) use policy::{PrincipalPolicyQueryGuard, PrincipalPolicyRegistry};
pub(crate) use quota::{PrincipalQuotaRegistration, PrincipalQuotaRegistry};

pub use cancellation::PrincipalCancellationRegistration;
pub use device::PrincipalDeviceRegistration;
pub use quota::{
    inspect_principal_quota_state, inspect_principal_quota_state_with_source,
    PrincipalQuotaStateReport, PrincipalQuotaStateStatus,
};
