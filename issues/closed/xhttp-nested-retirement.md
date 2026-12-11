# Nested XHTTP retirement: fenced final H2 control flush

Status: resolved by the mobile integration. The controlled closing-Flush
failure is reproduced against the old code, not suppressed by a blanket
shutdown-error exception.

## Failure mechanism and evidence boundary

The returning H2 connection can accept its final NO_ERROR GOAWAY into the
packet-up donor, then suspend in the donor's real `poll_flush`. The donor needs
a new POST, but its admission is already fenced and returns typed
Prepare/StalePlan/NotSubmitted. H2 later exposes this as a Receive/Io failure.
The old Shutdown-only observer therefore misses this Flush rejection. The
deterministic regression reproduces this controlled schedule against the old
implementation. This mechanism is consistent with the observed loaded failure,
but its original diagnostic frame logs were lost; the persistent evidence does
not independently establish the exact schedule of that historical execution.

## Fix and safety boundary

`split_http/xmux/owned/tcp/return_io.rs` observes the same original codec I/O
before TLS and H2 erase frame boundaries or typed causes. An epoch starts only
after a successful real lower flush. Fixed-size state recognizes a complete
NO_ERROR GOAWAY started after this connection's own return, with no logical
work, plus optional CANCEL RST_STREAM frames. Partial frames, DATA, HEADERS,
unknown frames, nonzero GOAWAY reasons and duplicate GOAWAY fail closed.

Only that control-only Flush, or Shutdown with no bytes since a successful
flush, can qualify. Read, Write and WriteVectored errors never qualify. Vectored
writes retain the original transport capability and track only accepted bytes.
The bounded typed-cause walk examines the entire suffix, rejects conflicting
typed causes and cleanup receipts, and rejects composite request causes whose
second direction is hidden by `Error::source`. A diagnostic text source beneath
the real typed admission rejection is permitted; text alone is never proof.

The terminal result must still be an H2 I/O failure during this connection's
own return with no logical work. Actual delegates drain, and original native,
Scope and Host close acknowledgements remain required. No vendor, fixture
timeout, ownership or close-receipt exception was introduced. Temporary
diagnostic logging is not shipped.

## Reproduction and verification

The deterministic pending-GOAWAY-Flush regression fails against the previous
production implementation with the same tests: Receive/Io instead of successful
return. Its negative cases still pass. The final implementation passes the
complete all-feature `zero-transport` suite: 426 passed, two existing ignored.

The native fixture is
`vless_xhttp_relay::xhttp_intermediate_hop_keeps_nested_downloads_and_udp_inside_the_chain`
in the `zero-proxy` integration target `proxy_vless`. Thirty serial executions
under six CPU-load workers passed with `RUST_MIN_STACK=16777216` and the actual
physical-interface `ZERO_TEST_HOST_IPV4`. Each execution recorded 30 physical
and protocol retirement completions and 30 original close-report completions,
with zero unfinished resources: 900 of each in total and no orchestration
cleanup error. All three `vless_xhttp_relay::` cases also passed serially.

Fresh raw logs, commands, exit files, binary and source hashes are retained on
the validation host, not distributed with the repository, at
`~/.local/state/zero-validation/20261211-xhttp-recovery/`. Earlier temporary
evidence was lost and is not presented as an available artifact. The source
manifest is `final-sources.sha256`; the regression, suite and stress evidence is
in `before.log`, `transport.log`, `stress/`, `receipt-counts.json` and `relay.log`.
Workspace and Android results are recorded in the linked
[integration verification](../../release/mobile-upstream-modernization.md).
This is correctness and retirement evidence, not a throughput benchmark or an
Android-device qualification.
