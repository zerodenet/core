pub(super) mod candidate;
pub(crate) use candidate::CandidateOpener;
#[cfg(test)]
use candidate::LegacyCandidateOpener;
mod service;
#[cfg(test)]
pub(crate) use service::open_service_candidates;
pub(crate) use service::open_service_candidates_using;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use zero_core::component::NetworkGeneration;
/// Minted only by this candidate scheduler after real selection. It describes
/// this attempt; it cannot grant native I/O or business admission by itself.
pub(crate) struct DirectCandidate {
    peer: SocketAddr,
    generation: NetworkGeneration,
}
impl DirectCandidate {
    pub(crate) fn peer(&self) -> SocketAddr {
        self.peer
    }
    pub(crate) fn generation(&self) -> NetworkGeneration {
        self.generation
    }
}

use futures_util::stream::{FuturesUnordered, StreamExt};
use zero_platform_tokio::{EgressInterfaceControl, EgressSelection, TokioSocket};

const CANDIDATE_DELAY: Duration = Duration::from_millis(250);
#[cfg(test)]
pub(super) const CANDIDATE_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const MAX_RECORDED_CONNECTION_ATTEMPTS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TcpDialAttempt {
    pub(super) remote: SocketAddr,
    pub(super) local_addr: Option<SocketAddr>,
    pub(super) stage: &'static str,
    pub(super) outcome: &'static str,
    pub(super) interface_bound: bool,
    pub(super) error_kind: Option<&'static str>,
    pub(super) os_error: Option<i32>,
    pub(super) error: Option<String>,
    candidate_index: usize,
}

impl From<&TcpDialAttempt> for zero_engine::FlowConnectionAttemptObservation {
    fn from(attempt: &TcpDialAttempt) -> Self {
        let endpoint = |address: SocketAddr| zero_engine::FlowRemoteEndpoint {
            host: address.ip().to_string(),
            port: address.port(),
        };
        Self {
            remote_address: endpoint(attempt.remote),
            local_address: attempt.local_addr.map(endpoint),
            stage: attempt.stage.to_owned(),
            outcome: attempt.outcome.to_owned(),
            interface_bound: attempt.interface_bound,
            error_kind: attempt.error_kind.map(ToOwned::to_owned),
            os_error: attempt.os_error,
            error: attempt.error.clone(),
        }
    }
}

#[derive(Debug)]
pub(super) struct TcpDialSuccess<S = TokioSocket> {
    pub(super) socket: S,
    pub(super) remote: SocketAddr,
    pub(super) resolved_candidates: Vec<SocketAddr>,
    pub(super) selection: EgressSelection,
    pub(super) attempts: Vec<TcpDialAttempt>,
    candidate_index: usize,
    pub(super) local_addr: Option<SocketAddr>,
}

#[derive(Debug)]
pub(super) struct TcpDialFailure {
    pub(super) remote: SocketAddr,
    pub(super) resolved_candidates: Vec<SocketAddr>,
    pub(super) selection: EgressSelection,
    pub(super) stage: &'static str,
    pub(super) interface_bound: bool,
    pub(super) local_addr: Option<SocketAddr>,
    pub(super) error: io::Error,
    os_error: Option<i32>,
    pub(super) attempts: Vec<TcpDialAttempt>,
    candidate_index: usize,
}

#[cfg(test)]
pub(super) async fn dial_tcp_candidates(
    candidates: Vec<SocketAddr>,
    egress: &EgressInterfaceControl,
) -> Result<TcpDialSuccess, Box<TcpDialFailure>> {
    dial_tcp_candidates_with_policy(candidates, egress, &zero_traits::DialPolicy::default()).await
}

#[cfg(test)]
pub(super) async fn dial_tcp_candidates_with_policy(
    candidates: Vec<SocketAddr>,
    egress: &EgressInterfaceControl,
    policy: &zero_traits::DialPolicy,
) -> Result<TcpDialSuccess, Box<TcpDialFailure>> {
    dial_tcp_candidates_using(candidates, egress, policy, &LegacyCandidateOpener).await
}

pub(super) async fn dial_tcp_candidates_using<D: CandidateOpener>(
    candidates: Vec<SocketAddr>,
    egress: &EgressInterfaceControl,
    policy: &zero_traits::DialPolicy,
    opener: &D,
) -> Result<TcpDialSuccess<D::Socket>, Box<TcpDialFailure>> {
    dial_tcp_candidates_with_delay(candidates, egress, policy, Some(CANDIDATE_DELAY), opener).await
}

pub(super) async fn dial_tcp_candidates_with_delay<D: CandidateOpener>(
    candidates: Vec<SocketAddr>,
    egress: &EgressInterfaceControl,
    policy: &zero_traits::DialPolicy,
    candidate_delay: Option<Duration>,
    opener: &D,
) -> Result<TcpDialSuccess<D::Socket>, Box<TcpDialFailure>> {
    let resolved_candidates = interleave_address_families(candidates);
    dial_tcp_candidates_with_history(
        resolved_candidates.clone(),
        egress,
        policy,
        candidate_delay,
        CandidateHistory {
            offset: 0,
            resolved_candidates,
            attempts: Vec::new(),
        },
        opener,
    )
    .await
}

/// Continue one failed dial with newly discovered candidates without retrying
/// any endpoint that already completed. The returned observation remains one
/// deterministic candidate/attempt timeline across both phases.
#[cfg(test)]
pub(super) async fn dial_tcp_fallback_candidates(
    previous: Box<TcpDialFailure>,
    candidates: Vec<SocketAddr>,
    egress: &EgressInterfaceControl,
    policy: &zero_traits::DialPolicy,
) -> Result<TcpDialSuccess, Box<TcpDialFailure>> {
    dial_tcp_fallback_using(previous, candidates, egress, policy, &LegacyCandidateOpener).await
}

#[cfg(test)]
pub(super) async fn dial_tcp_fallback_using<D: CandidateOpener>(
    previous: Box<TcpDialFailure>,
    candidates: Vec<SocketAddr>,
    egress: &EgressInterfaceControl,
    policy: &zero_traits::DialPolicy,
    opener: &D,
) -> Result<TcpDialSuccess<D::Socket>, Box<TcpDialFailure>> {
    dial_tcp_fallback_with_delay(
        previous,
        candidates,
        egress,
        policy,
        Some(CANDIDATE_DELAY),
        opener,
    )
    .await
}

pub(super) async fn dial_tcp_fallback_with_delay<D: CandidateOpener>(
    previous: Box<TcpDialFailure>,
    candidates: Vec<SocketAddr>,
    egress: &EgressInterfaceControl,
    policy: &zero_traits::DialPolicy,
    candidate_delay: Option<Duration>,
    opener: &D,
) -> Result<TcpDialSuccess<D::Socket>, Box<TcpDialFailure>> {
    let mut resolved_candidates = previous.resolved_candidates.clone();
    let fallback_candidates = interleave_address_families(candidates)
        .into_iter()
        .filter(|candidate| !resolved_candidates.contains(candidate))
        .collect::<Vec<_>>();
    if fallback_candidates.is_empty() {
        return Err(previous);
    }

    let candidate_index_offset = resolved_candidates.len();
    resolved_candidates.extend(fallback_candidates.iter().copied());
    dial_tcp_candidates_with_history(
        fallback_candidates,
        egress,
        policy,
        candidate_delay,
        CandidateHistory {
            offset: candidate_index_offset,
            resolved_candidates,
            attempts: previous.attempts,
        },
        opener,
    )
    .await
}

struct CandidateHistory {
    offset: usize,
    resolved_candidates: Vec<SocketAddr>,
    attempts: Vec<TcpDialAttempt>,
}
async fn dial_tcp_candidates_with_history<D: CandidateOpener>(
    candidates: Vec<SocketAddr>,
    egress: &EgressInterfaceControl,
    policy: &zero_traits::DialPolicy,
    candidate_delay: Option<Duration>,
    history: CandidateHistory,
    opener: &D,
) -> Result<TcpDialSuccess<D::Socket>, Box<TcpDialFailure>> {
    let CandidateHistory {
        offset: candidate_index_offset,
        resolved_candidates,
        attempts: mut completed_attempts,
    } = history;
    let mut next_candidate = candidates
        .iter()
        .copied()
        .enumerate()
        .map(|(index, candidate)| (candidate_index_offset + index, candidate));
    let (first_index, first) = next_candidate
        .next()
        .expect("dial candidates are non-empty");
    let mut attempts = FuturesUnordered::new();
    attempts.push(dial_tcp_candidate(
        first_index,
        first,
        egress.clone(),
        policy.clone(),
        opener,
    ));
    let mut last_failure = None;

    loop {
        if let Some((candidate_index, candidate)) = next_candidate.next() {
            if let Some(delay) = candidate_delay {
                tokio::select! {
                    result = attempts.next() => {
                        match result.expect("at least one dial attempt is active") {
                            Ok(success) => {
                                return Ok(complete_success(
                                    success,
                                    resolved_candidates,
                                    completed_attempts,
                                ));
                            }
                            Err(failure) => {
                                completed_attempts.push(failure.observation());
                                last_failure = Some(failure);
                                attempts.push(dial_tcp_candidate(
                                    candidate_index,
                                    candidate,
                                    egress.clone(),
                                    policy.clone(),
                                    opener,
                                ));
                            }
                        }
                    }
                    _ = tokio::time::sleep(delay) => {
                        attempts.push(dial_tcp_candidate(
                            candidate_index,
                            candidate,
                            egress.clone(),
                            policy.clone(),
                            opener,
                        ));
                    }
                }
            } else {
                match attempts
                    .next()
                    .await
                    .expect("at least one dial attempt is active")
                {
                    Ok(success) => {
                        return Ok(complete_success(
                            success,
                            resolved_candidates,
                            completed_attempts,
                        ));
                    }
                    Err(failure) => {
                        completed_attempts.push(failure.observation());
                        last_failure = Some(failure);
                        attempts.push(dial_tcp_candidate(
                            candidate_index,
                            candidate,
                            egress.clone(),
                            policy.clone(),
                            opener,
                        ));
                    }
                }
            }
            continue;
        }

        match attempts.next().await {
            Some(Ok(success)) => {
                return Ok(complete_success(
                    success,
                    resolved_candidates,
                    completed_attempts,
                ));
            }
            Some(Err(failure)) => {
                completed_attempts.push(failure.observation());
                last_failure = Some(failure);
            }
            None => {
                let mut failure = last_failure.expect("at least one dial candidate was attempted");
                failure.resolved_candidates = resolved_candidates;
                failure.attempts = bounded_attempts(completed_attempts, failure.candidate_index);
                return Err(failure);
            }
        }
    }
}

async fn dial_tcp_candidate<D: CandidateOpener>(
    candidate_index: usize,
    remote: SocketAddr,
    egress: EgressInterfaceControl,
    policy: zero_traits::DialPolicy,
    opener: &D,
) -> Result<TcpDialSuccess<D::Socket>, Box<TcpDialFailure>> {
    let (selection, selection_error) = match egress.select_for_peer_with_policy(remote, &policy) {
        Ok(selection) => (selection, None),
        Err(error) => (egress.select_for_peer(remote), Some(error)),
    };
    if let Some(error) = selection_error.or_else(|| selection.ensure_connectable().err()) {
        return Err(Box::new(TcpDialFailure {
            remote,
            resolved_candidates: Vec::new(),
            selection,
            stage: if policy == zero_traits::DialPolicy::default() {
                "select_egress"
            } else {
                "select_dial_policy"
            },
            interface_bound: false,
            local_addr: None,
            os_error: error.raw_os_error(),
            error,
            attempts: Vec::new(),
            candidate_index,
        }));
    }

    match opener
        .open(
            DirectCandidate {
                peer: remote,
                generation: NetworkGeneration(selection.generation()),
            },
            &egress,
            &selection,
            &policy,
        )
        .await
    {
        Ok(opened) => Ok(TcpDialSuccess {
            socket: opened.io,
            remote: opened.remote,
            resolved_candidates: Vec::new(),
            selection,
            attempts: Vec::new(),
            candidate_index,
            local_addr: Some(opened.local),
        }),
        Err(failure) => Err(Box::new(TcpDialFailure {
            remote,
            resolved_candidates: Vec::new(),
            selection,
            stage: failure.operation,
            interface_bound: failure.interface_bound,
            local_addr: failure.local,
            os_error: failure.os_error,
            error: failure.source,
            attempts: Vec::new(),
            candidate_index,
        })),
    }
}

impl<S> TcpDialSuccess<S> {
    fn observation(&self) -> TcpDialAttempt {
        TcpDialAttempt {
            remote: self.remote,
            local_addr: self.local_addr,
            stage: "connected",
            outcome: "connected",
            interface_bound: self.selection.interface().is_some(),
            error_kind: None,
            os_error: None,
            error: None,
            candidate_index: self.candidate_index,
        }
    }
}

impl TcpDialFailure {
    fn observation(&self) -> TcpDialAttempt {
        TcpDialAttempt {
            remote: self.remote,
            local_addr: self.local_addr,
            stage: self.stage,
            outcome: "failed",
            interface_bound: self.interface_bound,
            error_kind: Some(io_error_kind_name(self.error.kind())),
            os_error: self.os_error,
            error: Some(self.error.to_string()),
            candidate_index: self.candidate_index,
        }
    }
}

fn complete_success<S>(
    mut success: TcpDialSuccess<S>,
    resolved_candidates: Vec<SocketAddr>,
    mut completed_attempts: Vec<TcpDialAttempt>,
) -> TcpDialSuccess<S> {
    completed_attempts.push(success.observation());
    success.resolved_candidates = resolved_candidates;
    success.attempts = bounded_attempts(completed_attempts, success.candidate_index);
    success
}

fn bounded_attempts(
    mut attempts: Vec<TcpDialAttempt>,
    terminal_candidate_index: usize,
) -> Vec<TcpDialAttempt> {
    attempts.sort_by_key(|attempt| attempt.candidate_index);
    if attempts.len() <= MAX_RECORDED_CONNECTION_ATTEMPTS {
        return attempts;
    }

    let terminal = attempts
        .iter()
        .find(|attempt| attempt.candidate_index == terminal_candidate_index)
        .cloned();
    attempts.truncate(MAX_RECORDED_CONNECTION_ATTEMPTS);
    if let Some(terminal) = terminal.filter(|terminal| {
        !attempts
            .iter()
            .any(|attempt| attempt.candidate_index == terminal.candidate_index)
    }) {
        attempts.pop();
        attempts.push(terminal);
        attempts.sort_by_key(|attempt| attempt.candidate_index);
    }
    attempts
}

fn io_error_kind_name(kind: io::ErrorKind) -> &'static str {
    match kind {
        io::ErrorKind::NotFound => "not_found",
        io::ErrorKind::PermissionDenied => "permission_denied",
        io::ErrorKind::ConnectionRefused => "connection_refused",
        io::ErrorKind::ConnectionReset => "connection_reset",
        io::ErrorKind::HostUnreachable => "host_unreachable",
        io::ErrorKind::NetworkUnreachable => "network_unreachable",
        io::ErrorKind::ConnectionAborted => "connection_aborted",
        io::ErrorKind::NotConnected => "not_connected",
        io::ErrorKind::AddrInUse => "address_in_use",
        io::ErrorKind::AddrNotAvailable => "address_not_available",
        io::ErrorKind::NetworkDown => "network_down",
        io::ErrorKind::BrokenPipe => "broken_pipe",
        io::ErrorKind::WouldBlock => "would_block",
        io::ErrorKind::InvalidInput => "invalid_input",
        io::ErrorKind::InvalidData => "invalid_data",
        io::ErrorKind::TimedOut => "timed_out",
        io::ErrorKind::WriteZero => "write_zero",
        io::ErrorKind::Interrupted => "interrupted",
        io::ErrorKind::Unsupported => "unsupported",
        io::ErrorKind::UnexpectedEof => "unexpected_eof",
        io::ErrorKind::OutOfMemory => "out_of_memory",
        io::ErrorKind::Other => "other",
        _ => "other",
    }
}

/// Preserve resolver order within each family while making the other family
/// eligible after one connection-attempt delay. Duplicate answers are removed
/// so a DNS response cannot waste the bounded dial window on repeated peers.
pub(super) fn interleave_address_families(candidates: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let Some(first) = candidates.first() else {
        return candidates;
    };
    let first_is_ipv6 = first.is_ipv6();
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for candidate in candidates {
        let family = if candidate.is_ipv6() {
            &mut ipv6
        } else {
            &mut ipv4
        };
        if !family.contains(&candidate) {
            family.push(candidate);
        }
    }
    let (preferred, alternate) = if first_is_ipv6 {
        (ipv6, ipv4)
    } else {
        (ipv4, ipv6)
    };

    let mut ordered = Vec::with_capacity(preferred.len() + alternate.len());
    let mut preferred = preferred.into_iter();
    let mut alternate = alternate.into_iter();
    loop {
        match (preferred.next(), alternate.next()) {
            (None, None) => break,
            (preferred, alternate) => {
                ordered.extend(preferred);
                ordered.extend(alternate);
            }
        }
    }
    ordered
}
