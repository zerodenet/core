use super::*;
#[path = "control_budget/encoded.rs"]
mod encoded;
fn limits() -> ControlBudgetLimits {
    ControlBudgetLimits {
        connections: 1,
        subscriptions: 1,
        queued_event_bytes: 4,
        pipe_workspace_bytes: 2 * 1024 * 1024,
        messages: Default::default(),
    }
}
#[test]
fn independent_actual_charges_are_lazy_and_remain_until_original_return() {
    let owner = ControlBudget::new(limits());
    assert_eq!(owner.usage(), ControlBudgetUsage::default());
    let socket = owner.reserve(ControlCharge::Connection).unwrap();
    assert!(owner.reserve(ControlCharge::Connection).is_err());
    let worker = owner.reserve(ControlCharge::Subscription).unwrap();
    let bytes = owner.reserve(ControlCharge::QueuedEventBytes(4)).unwrap();
    assert!(owner.reserve(ControlCharge::QueuedEventBytes(1)).is_err());
    let independent = ControlBudget::new(limits());
    let other = independent.reserve(ControlCharge::Connection).unwrap();
    owner.close_admission();
    assert!(owner.confirm_released().is_err());
    drop((socket, worker, bytes));
    owner.confirm_released().unwrap();
    assert_eq!(independent.usage().connections, 1);
    drop(other);
}
#[test]
fn candidate_shrink_fences_new_occupancy_and_grow_waits_for_commit() {
    let owner = ControlBudget::new(limits());
    let old = owner.reserve(ControlCharge::Connection).unwrap();
    let mut grow = limits();
    grow.connections = 2;
    let attempt = owner.prepare(grow).unwrap();
    assert!(owner.reserve(ControlCharge::Connection).is_err());
    attempt.retire().unwrap();
    assert_eq!(owner.usage().connections, 1);
    let attempt = owner.prepare(grow).unwrap();
    attempt.commit().unwrap();
    let second = owner.reserve(ControlCharge::Connection).unwrap();
    assert!(owner.prepare(limits()).is_err());
    drop(second);
    let attempt = owner.prepare(limits()).unwrap();
    assert!(owner.reserve(ControlCharge::Connection).is_err());
    attempt.retire().unwrap();
    let second = owner.reserve(ControlCharge::Connection).unwrap();
    drop((old, second));
}

#[test]
fn pipe_workspaces_share_one_total_and_candidate_without_borrowing_event_bytes() {
    let mut initial = limits();
    initial.pipe_workspace_bytes = 6;
    let owner = ControlBudget::new(initial);
    let original = owner.reserve(ControlCharge::PipeWorkspaceBytes(4)).unwrap();
    let event = owner.reserve(ControlCharge::QueuedEventBytes(4)).unwrap();
    assert_eq!(owner.usage().pipe_workspace_bytes, 4);
    assert!(owner.reserve(ControlCharge::PipeWorkspaceBytes(3)).is_err());
    let mut too_small = initial;
    too_small.pipe_workspace_bytes = 3;
    assert!(owner.prepare(too_small).is_err());
    assert_eq!(owner.usage().pipe_workspace_bytes, 4);
    let mut next = initial;
    next.pipe_workspace_bytes = 5;
    let pending = owner.prepare(next).unwrap();
    assert!(owner.reserve(ControlCharge::PipeWorkspaceBytes(2)).is_err());
    let tail = owner.reserve(ControlCharge::PipeWorkspaceBytes(1)).unwrap();
    pending.retire().unwrap();
    assert_eq!(owner.limits(), initial);
    drop(tail);
    assert_eq!(owner.usage().queued_event_bytes, 4);
    // These are only ledger permits. Concrete Windows original/Scope/ACK
    // cleanup is exercised by the actual provider regression before release.
    drop((original, event));
    owner.close_admission();
    owner.confirm_released().unwrap();
}

#[path = "control_budget/messages.rs"]
mod messages;

#[path = "control_budget/connection.rs"]
mod connection;

#[test]
fn ipc_background_respects_pending_shrink_and_leaves_real_foreground_capacity() {
    let mut active = limits();
    active.connections = 4;
    active.subscriptions = 4;
    active.messages.pending_commands = 4;
    active.messages.ipc_pending_commands = 4;
    active.messages.response_bytes_total = 2048;
    let owner = ControlBudget::new(active);
    let first = owner.reserve(ControlCharge::Connection).unwrap();
    let local = first.connection_budget().unwrap();
    let mut next = active;
    next.connections = 2;
    next.messages.pending_commands = 2;
    next.messages.response_bytes_total = 1024;
    let pending = owner.prepare(next).unwrap();
    let subscription = owner.reserve_ipc_subscription().unwrap();
    assert!(owner.reserve_ipc_subscription().is_err());
    let second = owner.reserve(ControlCharge::Connection).unwrap();
    let probe = local.reserve_background_command().unwrap();
    assert!(second
        .connection_budget()
        .unwrap()
        .reserve_background_command()
        .is_err());
    let control = local
        .reserve(ControlConnectionCharge::PendingCommand)
        .unwrap();
    assert_eq!(owner.usage().pending_commands, 2);
    let mut snapshot = owner.reserve_snapshot_bytes(896).unwrap();
    assert!(snapshot.grow(1).is_err());
    assert!(owner.reserve_snapshot_bytes(1).is_err());
    let health = owner.reserve(ControlCharge::ResponseBytes(128)).unwrap();
    assert_eq!(owner.usage().response_bytes, 1024);
    assert!(owner.reserve(ControlCharge::ResponseBytes(1)).is_err());
    pending.retire().unwrap();
    snapshot.grow(1).unwrap();
    drop((
        snapshot,
        health,
        subscription,
        control,
        probe,
        first,
        second,
    ));
    owner.close_admission();
    owner.confirm_released().unwrap();
}

#[test]
fn single_slot_is_usable_and_local_probe_limit_cannot_starve_control() {
    let mut active = limits();
    active.messages.ipc_pending_commands = 1;
    active.messages.pending_commands = 1;
    let book = ControlBudget::new(active);
    let socket = book.reserve(ControlCharge::Connection).unwrap();
    let local = socket.connection_budget().unwrap();
    let sub = book.reserve_ipc_subscription().unwrap();
    drop(local.reserve_background_command().unwrap());
    active.messages.ipc_pending_commands = 2;
    active.messages.pending_commands = 8;
    book.prepare(active).unwrap().commit().unwrap();
    let probe = local.reserve_background_command().unwrap();
    assert!(local.reserve_background_command().is_err());
    let control = local
        .reserve(ControlConnectionCharge::PendingCommand)
        .unwrap();
    drop((probe, control, sub, socket));
    assert_eq!(book.usage(), ControlBudgetUsage::default());
}
