//! HTTP HEAD observations live with one configuration's group identities.
//! An observation is visible immediately. Only a settled batch participates
//! in selection, so a concurrently finishing round cannot use half a batch.
use super::{Engine, EngineRuntimeSnapshot};
use crate::{GroupSelectionBinding, TargetId, UrlTestMemberState};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use zero_api::event_type;

mod decision;
mod view;

const MAX_KEYS: usize = 2048;
const MAX_TASKS: usize = 64;
const WINDOW: usize = 20;
type Key = (TargetId, Arc<str>, Vec<TargetId>);

fn next() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Allocate once per physical invocation, before I/O, not once per waiter.
#[derive(Debug, Clone, Copy)]
pub struct Invocation(u64);
impl Default for Invocation {
    fn default() -> Self {
        Self(next())
    }
}

#[derive(Debug, Clone)]
pub struct Path {
    pub target: TargetId,
    bindings: Vec<GroupSelectionBinding>,
    pub nested: Vec<TargetId>,
}

impl EngineRuntimeSnapshot {
    pub fn probe_path(&self, mut target: TargetId) -> Option<Path> {
        let mut bindings = Vec::new();
        let mut seen = HashSet::new();
        // Preserve relay, fallback and load-balance identities. Never consume
        // a scheduling pick just to render or index a group.
        while let Some(binding) = self.group_selection_binding(target) {
            if !seen.insert(target) {
                return None;
            }
            target = binding.selected();
            bindings.push(binding);
        }
        let mut nested = Vec::new();
        self.capture_nested(target, &mut seen, &mut bindings, &mut nested)?;
        Some(Path {
            target,
            bindings,
            nested,
        })
    }

    // Capture choices inside a composite without consuming a load balancer
    // pick. Static parts of the chain are already bound to this plan's ID.
    fn capture_nested(
        &self,
        target: TargetId,
        seen: &mut HashSet<TargetId>,
        bindings: &mut Vec<GroupSelectionBinding>,
        nested: &mut Vec<TargetId>,
    ) -> Option<()> {
        if !seen.insert(target) {
            return Some(());
        }
        let node = self.plan().target(target)?;
        if let Some(binding) = self.group_selection_binding(target) {
            let selected = binding.selected();
            nested.extend([target, selected]);
            bindings.push(binding);
            return self.capture_nested(selected, seen, bindings, nested);
        }
        let members = if let Some(g) = node.as_relay() {
            g.chain()
        } else if let Some(g) = node.as_loadbalance() {
            g.members()
        } else if let Some(g) = node.as_fallback() {
            g.members()
        } else {
            return Some(());
        };
        for &child in members {
            self.capture_nested(child, seen, bindings, nested)?;
        }
        Some(())
    }
}

#[derive(Debug, Clone, Serialize)]
struct Sample {
    #[serde(skip)]
    order: u64,
    version: u64,
    operation_id: String,
    source: &'static str,
    completed_at_unix_ms: u64,
    latency_ms: Option<u64>,
    outcome: &'static str,
    error_code: Option<&'static str>,
    #[serde(skip)]
    detail: Option<String>,
}

#[derive(Debug, Default)]
struct Row {
    history: VecDeque<Sample>,
    success: Option<Sample>,
    settled: Option<Sample>,
    valid: Option<Sample>,
}

#[derive(Serialize)]
struct Task {
    #[serde(skip)]
    ticket: u64,
    operation_id: String,
    source: &'static str,
    total: usize,
    completed: usize,
    failed: usize,
    status: &'static str,
    completed_at_unix_ms: Option<u64>,
    #[serde(skip)]
    cancel: Option<Box<dyn Fn() + Send + Sync>>,
}

#[derive(Default)]
pub(crate) struct Book {
    network: u64,
    version: u64,
    rows: HashMap<Key, Row>,
    tasks: VecDeque<Task>,
    decisions: HashMap<TargetId, Value>,
}
impl std::fmt::Debug for Book {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Book")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

pub struct Batch<'a> {
    engine: &'a Engine,
    snapshot: &'a EngineRuntimeSnapshot,
    network: u64,
    url: Arc<str>,
    id: String,
    ticket: u64,
    touched: HashMap<Key, Sample>,
    done: bool,
}

impl Engine {
    pub fn begin_probes<'a>(
        &'a self,
        snapshot: &'a EngineRuntimeSnapshot,
        network: u64,
        url: &str,
        task: ProbeTask,
    ) -> Result<Batch<'a>, &'static str> {
        let current = self.runtime_snapshot.read().expect("runtime snapshot");
        if !Arc::ptr_eq(current.config(), snapshot.config()) {
            return Err("configuration changed");
        }
        if task.cancel.is_some() && (url.len() > 4096 || task.id.len() > 128 || task.id.is_empty())
        {
            return Err("invalid probe url or operation id length");
        }
        let mut book = snapshot
            .outbound_group_state
            .probes
            .lock()
            .expect("probe book");
        if network < book.network {
            return Err("network changed");
        }
        if network != book.network {
            *book = Book {
                network,
                ..Default::default()
            };
        }
        if task.cancel.is_some() && book.tasks.iter().any(|t| t.operation_id == task.id) {
            return Err("duplicate operation id");
        }
        if book.tasks.len() >= MAX_TASKS {
            let index = book.tasks.iter().position(|t| t.status != "running");
            if let Some(index) = index {
                book.tasks.remove(index);
            } else if task.cancel.is_some() {
                return Err("probe task capacity");
            }
        }
        let ticket = next();
        book.tasks.push_back(Task {
            ticket,
            operation_id: task.id.clone(),
            source: task.source,
            total: task.total,
            completed: 0,
            failed: 0,
            status: "running",
            completed_at_unix_ms: None,
            cancel: task.cancel,
        });
        Ok(Batch {
            engine: self,
            snapshot,
            network,
            url: Arc::from(url),
            id: task.id,
            ticket,
            touched: HashMap::new(),
            done: false,
        })
    }

    pub fn cancel_probes(&self, id: &str) -> bool {
        let snapshot = self.runtime_snapshot();
        let mut book = snapshot
            .outbound_group_state
            .probes
            .lock()
            .expect("probe book");
        let cancel = book
            .tasks
            .iter_mut()
            .find(|t| t.operation_id == id && t.cancel.is_some())
            .and_then(|t| t.cancel.take());
        drop(book);
        if let Some(cancel) = cancel {
            cancel();
            true
        } else {
            false
        }
    }

    fn probe_event(&self, kind: &str, mut data: Value) {
        data["core_instance_id"] = json!(self.core_instance_id());
        data["config_generation"] = json!(self.config_generation());
        self.event_log.push_generated(zero_api::ApiEvent::new(
            format!("probe-{}", next()),
            kind,
            now(),
            data,
        ));
    }
}

pub struct ProbeTask {
    pub id: String,
    pub source: &'static str,
    pub total: usize,
    pub cancel: Option<Box<dyn Fn() + Send + Sync>>,
}

pub enum Outcome {
    Success(u64),
    Failure(&'static str, String),
    Inconclusive(&'static str, String),
}

mod batch;
