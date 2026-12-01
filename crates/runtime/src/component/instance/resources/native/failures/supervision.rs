//! Pure scan of the original receiver's pending causes, not a second archive.
use super::*;
impl DeclaredReceiver {
    pub(in crate::component) fn source_branches(
        error: &(dyn Error + 'static),
    ) -> Option<(*const (), Vec<RetainedError>)> {
        let causes = error
            .downcast_ref::<Causes>()
            .or_else(|| error.downcast_ref::<Arc<Causes>>().map(AsRef::as_ref))?;
        let sources = causes
            .sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Some((
            std::ptr::from_ref(causes).cast(),
            sources
                .into_iter()
                .map(|cause| match cause {
                    Cause::Original(source) => source,
                    Cause::Child(resource) | Cause::ReportResource(resource) => {
                        resource.source.clone()
                    }
                    Cause::ReportTask { source, .. } => source.into(),
                })
                .collect(),
        ))
    }
    pub(in crate::component) fn unsafe_failure(
        &self,
    ) -> Option<(RetainedError, Arc<ResourceFailure>)> {
        let causes = self
            .causes
            .sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        // Foreign Error::source must never execute under this original lock.
        causes.into_iter().find_map(|cause| {
            let (source, resource) = match cause {
                Cause::Child(resource) | Cause::ReportResource(resource) => {
                    (resource.source.clone(), resource)
                }
                Cause::Original(source) => (source, self.canonical.get()?.clone()),
                Cause::ReportTask { source, .. } => (source.into(), self.canonical.get()?.clone()),
            };
            (!crate::component::catalog::supervision::safe_component_source(source.as_ref()))
                .then_some((source, resource))
        })
    }
}
