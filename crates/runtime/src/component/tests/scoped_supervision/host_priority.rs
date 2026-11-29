//! Two original Critical tasks fail at separate, real I/O suspension points.
use super::*;
#[path = "resource_priority.rs"]
mod resource_priority;
use std::num::NonZeroUsize;
use tokio::{
    io::{AsyncReadExt, DuplexStream},
    sync::Notify,
};
use zero_core::component::TaskId;
use zero_platform_tokio::contract::{
    component::{
        BuildContext, ComponentFactory, ComponentInstance, ComponentRoles, ComponentSpec,
        ResourceOwner,
    },
    lifecycle::{erase_lifecycle, BuildError, CloseReport, ResourceLifecycle, TaskClass},
    scope::TaskRegistrar,
    CloseReason,
};
#[derive(Default)]
struct State {
    foreign_component: Option<ComponentId>,
    peers: Mutex<[Option<DuplexStream>; 2]>,
    entered: [Notify; 2],
    ids: Mutex<[Option<TaskId>; 2]>,
    resources:
        std::sync::OnceLock<Arc<dyn zero_platform_tokio::contract::component::ResourceAccess>>,
    scope: std::sync::OnceLock<zero_platform_tokio::contract::scope::TaskScopeIdentity>,
}
struct Factory(Arc<State>);
struct Owner {
    state: Arc<State>,
    streams: [Option<DuplexStream>; 2],
    registrar: TaskRegistrar,
}
impl ComponentFactory for Factory {
    type Options = ();
    fn describe(&self, _: &()) -> ComponentSpec {
        ComponentSpec {
            owner: ResourceOwner::Component,
            roles: vec![],
            dependencies: vec![],
            static_identity: Arc::from([]),
            resources: vec![],
            task_limit: NonZeroUsize::new(2),
        }
    }
    fn build(&self, _: Arc<()>, context: BuildContext) -> Result<ComponentInstance, BuildError> {
        assert!(self.0.resources.set(context.resources.clone()).is_ok());
        assert!(self.0.scope.set(context.tasks.scope_identity()).is_ok());
        let (a, pa) = tokio::io::duplex(8);
        let (b, pb) = tokio::io::duplex(8);
        *self.0.peers.lock().unwrap() = [Some(pa), Some(pb)];
        Ok(ComponentInstance {
            lifecycle: erase_lifecycle(Owner {
                state: self.0.clone(),
                streams: [Some(a), Some(b)],
                registrar: context.tasks,
            }),
            roles: ComponentRoles::default(),
        })
    }
}
impl ResourceLifecycle for Owner {
    async fn start(&mut self, _: tokio::time::Instant) -> Result<(), BuildError> {
        for (index, impact) in [Impact::Component, Impact::Host].into_iter().enumerate() {
            let state = self.state.clone();
            let mut stream = self.streams[index].take().unwrap();
            let id = self
                .registrar
                .spawn(TaskClass::Critical, async move {
                    let read = stream.read_u8();
                    tokio::pin!(read);
                    let result = std::future::poll_fn(|cx| {
                        let result = read.as_mut().poll(cx);
                        if result.is_pending() {
                            state.entered[index].notify_one();
                        }
                        result
                    })
                    .await;
                    let source = result.expect_err("the original peer must establish actual EOF");
                    assert_eq!(source.kind(), std::io::ErrorKind::UnexpectedEof);
                    let foreign = (index == 1).then_some(state.foreign_component).flatten();
                    let impact = if foreign.is_some() {
                        Impact::Component
                    } else {
                        impact
                    };
                    let mut error =
                        ChannelError::new(Stage::Receive, Reason::Io, impact).with_source(source);
                    error.component = foreign;
                    Err(error)
                })
                .unwrap();
            self.state.ids.lock().unwrap()[index] = Some(id);
        }
        Ok(())
    }
    fn revoke(&self, _: CloseReason) {}
    async fn shutdown(&mut self, _: tokio::time::Instant) -> Result<CloseReport, BuildError> {
        Ok(CloseReport::default())
    }
}
#[tokio::test]
async fn isolated_first_component_fault_cannot_hide_later_critical_host_original() {
    later_unsafe_original(None).await;
}

#[tokio::test]
async fn isolated_first_component_fault_cannot_hide_later_foreign_critical_original() {
    later_unsafe_original(Some(ComponentId(999))).await;
}

async fn later_unsafe_original(foreign_component: Option<ComponentId>) {
    let state = Arc::new(State {
        foreign_component,
        ..State::default()
    });
    let mut registry = ComponentRegistry::<()>::default();
    registry
        .register(
            zero_proxy::component::direct_descriptor(),
            Factory(state.clone()),
            |_| Ok(()),
        )
        .unwrap();
    let owner = Arc::new(ComponentSlot::new(
        ComponentId(730),
        ResourceGeneration(1),
        registry.prepare("direct", &()).unwrap(),
        Default::default(),
    ));
    let catalog = ComponentCatalog::default();
    owner.bind_original_budgets(catalog.original_budgets());
    owner.bind_admission(catalog.admission.clone());
    catalog
        .admission
        .stage(std::iter::once(owner.admission_grant()));
    current(&catalog, plan(vec![owner.clone()]));
    catalog.drive_supervised(owner.start(end())).await.unwrap();
    tokio::time::timeout_at(
        end(),
        catalog.drive_supervised(async {
            tokio::join!(state.entered[0].notified(), state.entered[1].notified());
        }),
    )
    .await
    .unwrap();
    drop(state.peers.lock().unwrap()[0].take());
    let first = tokio::time::timeout_at(
        end(),
        catalog.drive_supervised(catalog.next_supervision_failure()),
    )
    .await
    .unwrap();
    assert!(first.isolated);
    let SupervisionFailureKind::Task(original) = first.kind else {
        panic!("actual first task required")
    };
    assert_eq!(original.id, state.ids.lock().unwrap()[0].unwrap());
    assert!(Arc::ptr_eq(&owner.task_fault().unwrap(), &original));
    drop(state.peers.lock().unwrap()[1].take());
    let second = tokio::time::timeout_at(
        end(),
        catalog.drive_supervised(catalog.next_supervision_failure()),
    )
    .await
    .unwrap();
    assert!(
        !second.isolated,
        "a later unsafe original must stop the Host"
    );
    assert_eq!(
        second.source.impact,
        if foreign_component.is_some() {
            Impact::Component
        } else {
            Impact::Host
        }
    );
    if let Some(component) = foreign_component {
        assert_eq!(second.source.component, Some(component));
    }
    let SupervisionFailureKind::Task(host) = second.kind else {
        panic!("actual second task required")
    };
    assert_eq!(host.id, state.ids.lock().unwrap()[1].unwrap());
    assert!(
        Arc::ptr_eq(&owner.task_fault().unwrap(), &original),
        "legacy first-fault identity must remain unchanged"
    );
    assert!(Arc::ptr_eq(owner.faulted_failure().unwrap(), &first.source));
    let legacy = catalog.drive_supervised(catalog.next_failure()).await;
    assert_eq!(
        legacy.impact,
        Impact::Component,
        "legacy first-failure semantics cannot change"
    );
    let report = catalog
        .drive_supervised(owner.shutdown(end()))
        .await
        .unwrap();
    assert_eq!(
        report.failed_tasks.len(),
        2,
        "only original cleanup consumes both actual exits"
    );
    assert!(report
        .failed_tasks
        .iter()
        .any(|task| task.id == original.id));
    assert!(report.failed_tasks.iter().any(|task| task.id == host.id));
}
