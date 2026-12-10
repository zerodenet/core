//! RFC 8305 (Happy Eyeballs v2) dual-stack candidate ordering and staggered TCP racing.
use crate::contract::CancellationToken;
use std::{
    future::{poll_fn, Future},
    io,
    net::SocketAddr,
    pin::Pin,
    task::Poll,
    time::Duration,
};
use tokio::time::{Instant, Sleep};

/// RFC 8305 §5 default Connection Attempt Delay (250 ms).
pub const DEFAULT_CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Deduplicate candidates preserving per-family resolver order and strictly
/// interleave the preferred and alternate address families (`[P0, A0, P1, A1, ...]`).
pub fn sort_candidates_rfc8305(candidates: Vec<SocketAddr>, prefer_ipv6: bool) -> Vec<SocketAddr> {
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
    let (preferred, alternate) = if prefer_ipv6 {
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

struct ActiveTokens(Vec<(usize, CancellationToken)>);

impl ActiveTokens {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn insert(&mut self, id: usize, token: CancellationToken) {
        self.0.push((id, token));
    }

    fn remove(&mut self, id: usize) -> Option<CancellationToken> {
        let pos = self.0.iter().position(|(entry_id, _)| *entry_id == id)?;
        Some(self.0.swap_remove(pos).1)
    }

    fn cancel_all(&mut self) {
        for (_, token) in self.0.drain(..) {
            token.cancel();
        }
    }
}

impl Drop for ActiveTokens {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

struct AttemptSet<Fut> {
    pending: Vec<(usize, Pin<Box<Fut>>)>,
}

impl<Fut, T> AttemptSet<Fut>
where
    Fut: Future<Output = T>,
{
    fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    fn push(&mut self, id: usize, fut: Fut) {
        self.pending.push((id, Box::pin(fut)));
    }

    fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    async fn next(&mut self) -> Option<(usize, T)> {
        if self.pending.is_empty() {
            return None;
        }
        poll_fn(|cx| {
            let mut idx = 0;
            while idx < self.pending.len() {
                if let Poll::Ready(output) = self.pending[idx].1.as_mut().poll(cx) {
                    let (id, _) = self.pending.swap_remove(idx);
                    return Poll::Ready(Some((id, output)));
                }
                idx += 1;
            }
            Poll::Pending
        })
        .await
    }
}

/// Race TCP candidates using RFC 8305 staggered connection attempts.
///
/// Launches candidates separated by `delay` (when `Some(d)` and `!d.is_zero()`)
/// and immediately launches the next candidate when an attempt fails. On the
/// first `Ok(winner)`, every losing attempt's child [`CancellationToken`] is
/// cancelled before its future is dropped so losing connects release native
/// resources cleanly without cancelling the winning connection's token.
pub async fn race_tcp_candidates<F, Fut, S, E>(
    candidates: Vec<SocketAddr>,
    delay: Option<Duration>,
    deadline: Option<Instant>,
    cancel: &CancellationToken,
    mut open: F,
) -> Result<S, E>
where
    F: FnMut(SocketAddr, CancellationToken) -> Fut,
    Fut: Future<Output = Result<S, E>>,
    E: From<io::Error>,
{
    if cancel.is_cancelled() {
        return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "TCP dial cancelled").into());
    }
    if candidates.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no TCP dial candidates").into());
    }
    if deadline.is_some_and(|end| Instant::now() >= end) {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "TCP dial deadline elapsed").into());
    }

    let stagger = delay.filter(|d| !d.is_zero());
    let mut remaining = candidates.into_iter();
    let mut next_id: usize = 0;
    // Declare `attempts` before `tokens` so on early drop/cancel `tokens`
    // cancels every active child token before losing futures are dropped.
    let mut attempts = AttemptSet::new();
    let mut tokens = ActiveTokens::new();

    let mut launch_next = |attempts: &mut AttemptSet<Fut>,
                           tokens: &mut ActiveTokens,
                           remaining: &mut std::vec::IntoIter<SocketAddr>,
                           next_id: &mut usize|
     -> bool {
        let Some(peer) = remaining.next() else {
            return false;
        };
        let id = *next_id;
        *next_id += 1;
        let attempt_cancel = cancel.child_token();
        tokens.insert(id, attempt_cancel.clone());
        attempts.push(id, open(peer, attempt_cancel));
        true
    };

    launch_next(&mut attempts, &mut tokens, &mut remaining, &mut next_id);

    let mut deadline_sleep: Option<Pin<Box<Sleep>>> =
        deadline.map(|end| Box::pin(tokio::time::sleep_until(end)));
    let mut stagger_sleep: Option<Pin<Box<Sleep>>> = stagger
        .filter(|_| remaining.len() > 0)
        .map(|d| Box::pin(tokio::time::sleep(d)));
    let mut last_error: Option<E> = None;

    loop {
        if attempts.is_empty() {
            if launch_next(&mut attempts, &mut tokens, &mut remaining, &mut next_id) {
                stagger_sleep = stagger
                    .filter(|_| remaining.len() > 0)
                    .map(|d| Box::pin(tokio::time::sleep(d)));
                continue;
            }
            return Err(last_error.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "no TCP dial candidates").into()
            }));
        }

        let wait_deadline = async {
            match deadline_sleep.as_mut() {
                Some(sleep) => sleep.as_mut().await,
                None => std::future::pending().await,
            }
        };
        let wait_stagger = async {
            match stagger_sleep.as_mut() {
                Some(sleep) => sleep.as_mut().await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                tokens.cancel_all();
                drop(attempts);
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "TCP dial cancelled").into());
            }
            _ = wait_deadline => {
                tokens.cancel_all();
                drop(attempts);
                return Err(io::Error::new(io::ErrorKind::TimedOut, "TCP dial deadline elapsed").into());
            }
            completed = attempts.next() => {
                let Some((id, result)) = completed else {
                    continue;
                };
                match result {
                    Ok(winner) => {
                        let _winner_token = tokens.remove(id);
                        tokens.cancel_all();
                        drop(attempts);
                        return Ok(winner);
                    }
                    Err(err) => {
                        if let Some(token) = tokens.remove(id) {
                            token.cancel();
                        }
                        last_error = Some(err);
                        if launch_next(&mut attempts, &mut tokens, &mut remaining, &mut next_id) {
                            stagger_sleep = stagger
                                .filter(|_| remaining.len() > 0)
                                .map(|d| Box::pin(tokio::time::sleep(d)));
                        } else {
                            stagger_sleep = None;
                        }
                    }
                }
            }
            _ = wait_stagger => {
                if launch_next(&mut attempts, &mut tokens, &mut remaining, &mut next_id) {
                    stagger_sleep = stagger
                        .filter(|_| remaining.len() > 0)
                        .map(|d| Box::pin(tokio::time::sleep(d)));
                } else {
                    stagger_sleep = None;
                }
            }
        }
    }
}
