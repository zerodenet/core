//! Run with a high FD limit and --release --ignored --nocapture --test-threads=1.
use super::{loopback::*, *};
use std::{future::Future, time::Instant as Clock};
use zero_platform_tokio::controlled_carrier::measurement;

#[derive(Default)]
struct Samples {
    ns: Vec<u64>,
    transfer: usize,
    grant: usize,
    root: usize,
    locks: u64,
    cleanup: u64,
    allocations: usize,
    bytes: usize,
}
impl Samples {
    async fn dial(&mut self, f: &Loopback) -> Result<StreamLoan, ChannelError> {
        let future = f.role.connect_carrier(f.request(), f.service());
        tokio::pin!(future);
        measurement::start();
        let begin = Clock::now();
        let result = std::future::poll_fn(|cx| {
            let (state, counts) = crate::allocation::measure(0, || future.as_mut().poll(cx));
            self.allocations += counts.allocations;
            self.bytes += counts.large_bytes;
            state
        })
        .await;
        let ns = begin.elapsed().as_nanos() as u64;
        let sample = measurement::take();
        assert_eq!(
            (sample.transfer_rows, sample.grant_rows, sample.root_rows),
            (0, 0, 0)
        );
        assert_eq!(sample.cleanup_ns, 0);
        self.ns.push(ns);
        self.transfer += sample.transfer_rows;
        self.grant += sample.grant_rows;
        self.root += sample.root_rows;
        self.locks += sample.lock_ns;
        self.cleanup += sample.cleanup_ns;
        result.map(|c| c.io)
    }
    fn emit(mut self, n: usize, mode: &str, run: usize) {
        self.ns.sort_unstable();
        let count = self.ns.len();
        let q = |p: usize| self.ns[(count * p).div_ceil(100) - 1];
        let rate = (count as u64 * 1_000_000_000) / self.ns.iter().sum::<u64>();
        println!(
            "admission,{n},{mode},{run},{count},{rate},{},{},{},{},{},{},{},{},{},{}",
            q(50),
            q(95),
            q(99),
            self.transfer / count,
            self.grant / count,
            self.root / count,
            self.locks / count as u64,
            self.cleanup / count as u64,
            self.allocations / count,
            self.bytes / count
        );
    }
}

#[tokio::test]
#[ignore = "opens 4097 simultaneous loopback pairs; requires high FD limit"]
async fn admission_loopback_scale() {
    println!("kind,live,mode,run,count,ops_s,p50_ns,p95_ns,p99_ns,transfer_rows,grant_rows,root_rows,lock_ns,cleanup_ns,allocs,bytes");
    for n in [256, 1024, 4096] {
        let f = Loopback::new(n + 1, 1).await;
        let mut live = Vec::new();
        for _ in 0..n {
            live.push(f.open().await);
        }
        for _ in 0..16 {
            let (loan, peer) = f.open().await;
            close(loan, peer).await;
        }
        for run in 1..=3 {
            let mut success = Samples::default();
            for _ in 0..128 {
                let mut loan = success.dial(&f).await.unwrap();
                let (mut peer, _) = f.listener.accept().await.unwrap();
                loan.io.write_all(b"x").await.unwrap();
                let mut buf = [0];
                peer.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, *b"x");
                close(loan, peer).await;
            }
            success.emit(n, "success", run);
            let (held, peer) = f.open().await;
            let mut full = Samples::default();
            for _ in 0..128 {
                assert_eq!(full.dial(&f).await.err().unwrap().reason, Reason::Capacity);
            }
            full.emit(n + 1, "full", run);
            assert_eq!(f.owner.retained(), n + 1);
            assert_eq!(f.totals.snapshot().charged, n + 1);
            close(held, peer).await;
        }
        for (loan, peer) in live {
            close(loan, peer).await;
        }
        f.shutdown().await;
    }
}
