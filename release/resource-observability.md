# Resource diagnostics v1

Query `diagnostics` on the existing Proxy control surface. Discover
`diagnostic_resource_usage_v1` in capabilities. Both owned and prepaid views
add `diagnostics.resource_usage`; the [DTO](../crates/api/src/resource_usage.rs)
does not change the envelope. An Engine without its Host, or an older kernel,
omits this capability and field. Missing is not zero. The query is passive:
it cannot reap jobs, reconcile native originals or return credit.

## Reading a snapshot

- `version: 1`. `sampled_at_unix_ms` is UTC Unix milliseconds at the end of the
  read. Each row is coherent under its own lock, not a transaction across
  resources. Durations use a monotonic clock.
- Compare counters only within the same Host lifetime, engine start time,
  kind, instance and owner ID. Owner IDs are Host-local budget ordinals,
  never connection IDs. `instance` gives numeric component and generation;
  shared books have null instance and identify the latest refusing caller in
  `last_rejected_by` when known. Do not treat this as a per-caller total.
- `limit`, `current`, `peak` are slots, **not** sockets or bytes. `rejected`
  counts admission attempts, not failed requests. `capacity` is a full book,
  `local_grant` a racing local grant refusal, `stopped` a stopped transfer
  book and `wait_timeout` an expired driver slot wait. Do not infer a
  rejection just because a gauge reached its limit. Generic IO errors,
  stale requests, cancellations and failed handshakes are not saturation.
- Peak, saturating counters and histograms start fresh on owner replacement.
  A retained owner survives configuration changes. Replacing the Host limit
  after drain starts a new Host series. The last eight retired owner samples
  can remain visible with `retired: true`. Retirement of the writer is not
  a close receipt and does not force a zero. At most 64 rows are returned,
  prioritizing the Host and latest live refusing owner, then live rows, then
  recent retirements. `truncated: true` means missing owners are unknown.
- `bucket_upper_us` contains inclusive upper bounds in microseconds. Values
  are disjoint counts; the final bucket is overflow. `admission_wait_us`
  measures successful synchronous gate acquisition, not end-to-end dial
  time. The Stream interval starts before capacity checks and ends on row
  insertion. Other gates time their own reservation, not network setup.
  Absent means no observations or not instrumented. Stream
  `native_close_us` measures observed close start to native receipt;
  `caller_ack_us` measures native-closed to final release for a tracked
  caller that entered the ACK phase. Skipped phases contribute no synthetic
  zero samples. A pending operation has no completed latency yet.

| Kind | Accounting boundary |
| --- | --- |
| `stream` | Same-slot stateless transfer book, including users sharing its limit. Opening + active_published + closing_native + awaiting_caller_ack = current. |
| `host_carrier` | All actual Host originals: carrier, metadata, bound and source, including borrowed custody. |
| `dns_query`, `dns_blocking`, `doh_driver_task` | Independent shared semaphore lanes through actual permit return, including required native and Host ACK receipts. |
| `dns_query_scope`, `dns_blocking_scope`, `doh_driver_scope` | Per-component records through the original join or failed registration. Registration scope is not the shared permit. |
| `doh_driver` | Canonical Host-bound endpoint pool. Native entries stay until the original driver and logical leases drain. A failed task reservation is not an endpoint capacity rejection. |

One operation can charge several gates. Never add these rows. For example,
when only the Host capacity counter advances and Stream is at 1/2, the Host
is the refusing layer even if a Stream request surfaced the error.

## Adding an owner

Use the existing Host `ResourceAccess::resource_recorder()` and register once
per finite book with `Kind::Inbound`, `Kind::Task` or `Kind::Control`, the
owning component instance (or None for shared budgets) and validated limit.
Keep the meter with the book. Under its serialization call `meter.set` on
commit/rollback/confirmed return and `meter.reject` only at the rejecting
branch. Never reconstruct ownership from requests, expose caller labels,
or count errors propagated from another layer. An unconnected recorder is
a no-op. These three extension kinds do not imply coverage of those budgets.

## Reproduction

Use the same release executable for both sides. No external network, project
configuration or control daemon is needed. Check disk space before building.

```sh
export RUST_MIN_STACK=16777216
ulimit -n 4096
cargo test --release -p zero-proxy --lib --no-run
# Set TEST_BIN to the executable path printed by Cargo.
"$TEST_BIN" resource_usage_attributes_only --nocapture --test-threads=1
python3 scripts/measure-resource-usage.py "$TEST_BIN"
```

The first test prints two machine-readable `resource_example=` records.
The script runs three fresh processes per mode, alternating order, with
256 live TCP pairs, 32 warmups and 1,024 measured Service/RawRole connects
per process. Every measured connection must deliver one byte and close with
a receipt and peer EOF. P99 ends at loan delivery. CPU (user + system), wall
and peak RSS cover the entire child process, including setup and shutdown;
100% CPU means one core. Off uses unobserved Stream and Host meters; the
legacy JSON size is serialized from the same diagnostic envelope minus the
optional field. This is not an IPC transport or cross-product benchmark.
