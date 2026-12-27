#!/usr/bin/env python3
"""Run ONLY a disposable local Zero (Python 3.11+, Darwin/Linux, no desktop).

Each phase has its own process, config, UDS and real loopback peers. E.g.:
  python3 scripts/ipc-overload.py target/debug/zero idle
  python3 scripts/ipc-overload.py target/debug/zero ss slow budget reload mixed --check
One JSON record per phase; quantiles are P50/P95/P99 in ms. 10 Hz open-loop;
no retry, even on lost command responses. Set RUST_LOG=error,zero_ipc=debug to collect the server timeline.
"""
import argparse
import asyncio
import collections
import itertools
import json
import math
import os
import platform
import secrets
import signal
import socket
import tempfile
import time
from pathlib import Path

from p0_observe.process import cpu_percent, sample_process
from p0_observe.ipc import MAX_FRAME_BYTES, project_health, project_stats

HOST = "127.0.0.1"
PHASES = ("idle", "ss", "slow", "budget", "reload", "mixed")


async def peer(reader, writer):
    try:
        first = await reader.readexactly(1)
        if first == b"H":  # held HTTP HEAD for diagnostics
            await reader.readuntil(b"\r\n\r\n")
            await asyncio.sleep(.2)
            writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        else:
            while first:
                writer.write(first)
                await writer.drain()
                first = await reader.read(4096)
    except (OSError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


def fixture(ports):
    ss = dict(type="shadowsocks", cipher="chacha20-ietf-poly1305",
              password=secrets.token_hex(16))
    return dict(
        inbounds=[dict(tag=tag, listen=dict(address=HOST, port=port), protocol=proto)
                  for tag, port, proto in zip(("client", "server"), ports,
                                              (dict(type="mixed"), ss))],
        outbounds=[dict(tag="ss", protocol=dict(ss, server=HOST, port=ports[1])),
                   dict(tag="target", protocol=dict(type="direct"))],
        route=dict(rules=[dict(condition=dict(type="inbound", values=["client"]),
                               action=dict(type="route", outbound="ss"))],
                   final=dict(type="direct")),
        runtime=dict(control_max_pending_commands=4, control_ipc_max_pending_commands=4,
                     control_max_subscriptions=2, control_ipc_max_event_frames=4,
                     event_subscriber_max_pending_events=8))


class Probe:
    def __init__(self, phase, path, port):
        self.phase, self.path, self.port = phase, path, port
        self.ids = itertools.count(1)
        self.samples = collections.defaultdict(list)
        self.errors = collections.defaultdict(collections.Counter)
        self.health = {}
        self.degraded = collections.Counter()
        self.not_ready = 0
        self.snapshots = []
        self.first = {}
        self.outcomes = collections.Counter()
        self.events = collections.Counter()

    async def call(self, name, method=None, params=None):
        request_id = next(self.ids)
        frame = (dict(type="command", method=method, params=params) if method else
                 dict(type="query", request={name: {}}))
        frame["id"] = request_id
        started = time.monotonic_ns()
        try:
            async with asyncio.timeout(1):
                reader, writer = await asyncio.open_unix_connection(self.path, limit=MAX_FRAME_BYTES)
                connected = time.monotonic_ns()
                try:
                    writer.write(json.dumps(frame).encode() + b"\n")
                    await writer.drain()
                    sent = time.monotonic_ns()
                    reply = await reader.readline()
                    received = time.monotonic_ns()
                    response = json.loads(reply)
                    decoded = time.monotonic_ns()
                finally:
                    writer.close()
                if response.get("id") != request_id:
                    raise ValueError("correlation")
                if not response["ok"]:
                    self.errors[name][response["error"]["code"]] += 1
                    return
                if method and response["result"].get("accepted") is not True:
                    raise ValueError("unaccepted command")
                if name == "health":
                    # Wire stages describe complete replies only. The health
                    # denominator below includes *all* attempts, even timeouts.
                    self.samples["uds_connect"].append((connected - started) / 1e6)
                    self.samples["request_send"].append((sent - connected) / 1e6)
                    self.samples["await_reply"].append((received - sent) / 1e6)
                    self.samples["reply_decode"].append((decoded - received) / 1e6)
                    raw = response["result"]["health"]
                    health = project_health(raw)
                    identity = ("engine_build_id", "core_instance_id", "started_at_unix_ms")
                    if not health["core_instance_id"] or (self.health and any(
                            health[k] != self.health[k] for k in identity)):
                        raise ValueError("instance changed")
                    # A truthful degraded answer is not a transport failure.
                    # Keep the state, its cause and real echo outcomes separate.
                    if health["healthy"] is False:
                        self.degraded.update(raw.get("degraded_reasons") or ["unspecified"])
                    if raw.get("forwarding_ready") is False:
                        self.not_ready += 1
                    self.health = health
                self.outcomes[name] += 1
                return response["result"]
        except (OSError, ValueError, KeyError) as exc:
            self.errors[name][type(exc).__name__] += 1
        finally:
            elapsed = (time.monotonic_ns() - started) / 1e6
            self.samples[name].append(elapsed)
            if name not in self.first:
                self.first[name] = dict(id=request_id, start_ns=started, elapsed_ms=elapsed)

    async def traffic(self, socks, until=0):
        writer = None
        started = time.monotonic()
        kind = "persistent" if until else "burst"
        try:
            async with asyncio.timeout(2):
                reader, writer = await asyncio.open_connection(HOST, socks)
                writer.write(b"\x05\x01\x00")
                if await reader.readexactly(2) != b"\x05\x00":
                    raise ValueError("socks auth")
                writer.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + self.port.to_bytes(2, "big"))
                reply = await reader.readexactly(4)
                if reply[:2] != b"\x05\x00":
                    raise ValueError("socks connect")
                await reader.readexactly({1: 4, 4: 16}[reply[3]] + 2)
            while True:
                started = time.monotonic()
                payload = b"x" * 1024
                writer.write(payload)
                async with asyncio.timeout(1):
                    if await reader.readexactly(len(payload)) != payload:
                        raise ValueError("echo")
                self.samples[kind].append((time.monotonic() - started) * 1000)
                if time.monotonic() >= until:
                    break
                await asyncio.sleep(.1)
        except (OSError, ValueError, KeyError, asyncio.IncompleteReadError) as exc:
            self.errors[kind][type(exc).__name__] += 1
            self.samples[kind].append((time.monotonic() - started) * 1000)
        finally:
            if writer:
                writer.close()

    async def subscribers(self, until):
        recovering = False
        while time.monotonic() < until:
            clients = []
            try:
                for _ in range(3):
                    reader, writer = await asyncio.open_unix_connection(self.path, limit=MAX_FRAME_BYTES)
                    writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                    clients.append((reader, writer))
                    writer.write(b'{"type":"subscribe","id":"slow"}\n')
                    async with asyncio.timeout(1):
                        response = json.loads(await reader.readline())
                    self.samples["subscriptions"].append(int(response["ok"]))
                    if response["ok"]:
                        writer.transport.pause_reading()
                    if not response["ok"]:
                        self.errors["subscriptions"][response["error"]["code"]] += 1
                # First client reads one event per second; second never drains.
                if not self.samples["subscriptions"][-3]:
                    await asyncio.sleep(.25)
                    continue
                for index in range(6):
                    if time.monotonic() >= until:
                        break
                    await asyncio.sleep(1)
                    slow = clients[0][1].transport
                    slow.resume_reading()
                    async with asyncio.timeout(1):
                        line = await clients[0][0].readline()
                    slow.pause_reading()
                    # readline returns an unterminated fragment ONLY at EOF.
                    # Never parse it as a complete frame or resume that cursor.
                    if not line.endswith(b"\n") and clients[0][0].at_eof():
                        self.events["truncated_eof" if line else "clean_eof"] += 1
                        self.events["discarded_bytes"] += len(line)
                        recovering = True
                        break
                    event = json.loads(line)
                    if event["core_instance_id"] != self.health["core_instance_id"]:
                        raise ValueError("stale event instance")
                    if event["event_type"] == "ipc.gap":
                        if event.get("sequence") is not None or not event["payload"]["snapshot_required"]:
                            raise ValueError("invalid gap")
                        self.events["gap"] += 1
                        recovering = True
                        break
                    if index == 0:
                        if event["event_type"] != "flow.snapshot":
                            raise ValueError("delta before snapshot")
                        self.events["snapshots"] += 1
                        if recovering:
                            self.events["recovered"] += 1
                            recovering = False
                    self.events["complete"] += 1
            except (OSError, ValueError, KeyError) as exc:
                self.errors["subscriber_read"][type(exc).__name__] += 1
            finally:
                for _, writer in clients:
                    writer.close()

    async def observe(self, pid, until):
        while True:
            self.snapshots.append(await asyncio.to_thread(sample_process, pid))
            if time.monotonic() >= until:
                return
            await asyncio.sleep(min(10, max(0, until - time.monotonic())))

    async def exercise(self, config, seconds, pid):
        socks = config["inbounds"][0]["listen"]["port"]
        start = time.monotonic()
        until = start + seconds
        async with asyncio.TaskGroup() as group:
            group.create_task(self.observe(pid, until))
            if self.phase != "idle":
                group.create_task(self.traffic(socks, until))
            if self.phase in ("slow", "mixed"):
                group.create_task(self.subscribers(until))
            for i in range(seconds * 10):
                await asyncio.sleep(max(0, start + i / 10 - time.monotonic()))
                self.samples["schedule_lag"].append((time.monotonic() - start - i / 10) * 1000)
                group.create_task(self.call("health"))
                # 166 new SOCKS -> SS connections in a 2 s window, then drain.
                if self.phase in ("ss", "mixed") and i % 100 in (0, 5, 10, 15):
                    for _ in range(42 if i % 10 == 0 else 41):
                        group.create_task(self.traffic(socks))
                if self.phase in ("budget", "mixed"):
                    if i % 5 == 0:
                        for _ in range(6):
                            group.create_task(self.call("probe", "diagnostics.probe_outbound",
                                dict(target_tag="target", url=f"http://{HOST}:{self.port}/held")))
                        group.create_task(self.call("runtime"))
                    if i % 5 == 1:
                        group.create_task(self.call("control", "mode.set", dict(mode="rule")))
                if self.phase in ("reload", "mixed") and i % 10 == 3:
                    runtime = dict(config["runtime"], control_ipc_max_frame_bytes=(8 + i // 10 % 2) * 1048576)
                    group.create_task(self.call("reload", "config.apply_runtime",
                                                dict(config=dict(config, runtime=runtime))))
            await asyncio.sleep(max(0, until - time.monotonic()))

    def report(self):
        for name, values in self.samples.items():
            values.sort()
            failures = self.errors[name]
            if name == "subscriptions":
                yield name, dict(n=len(values), accepted=sum(values), failures=failures)
                continue
            yield name, dict(n=len(values), failures=failures,
                failure_rate=sum(failures.values()) / len(values),
                quantiles=[round(values[math.ceil(len(values)*p/100)-1], 3) for p in (50, 95, 99)])

    def check(self, seconds):
        metrics = dict(self.report())
        health = metrics["health"]
        if health["n"] != seconds * 10 or health["quantiles"][2] > (50 if self.phase == "idle" else 200):
            raise RuntimeError("missing samples or health P99 above target")
        if self.not_ready:
            raise RuntimeError(f"forwarding not ready: {self.not_ready}")
        if self.phase in ("budget", "mixed"):
            if not (self.outcomes["probe"] and set(self.errors["probe"]) == {"conflict"}
                    and self.outcomes["control"] and self.outcomes["runtime"]):
                raise RuntimeError("expected probe saturation with independent control and snapshot")
        if self.phase in ("slow", "mixed"):
            if not metrics.get("subscriptions", {}).get("accepted") or not self.events["snapshots"]:
                raise RuntimeError("no slow subscriber with an initial snapshot")
            if self.errors["subscriptions"].keys() - {"resource_exhausted"}:
                raise RuntimeError(f"unexpected subscription refusal: {self.errors['subscriptions']}")
        for name in ("control", "runtime", "reload", "stats", "subscriber_read"):
            if self.errors[name]:
                raise RuntimeError(f"{name} failure: {self.errors[name]}")


async def run(binary, phase, seconds, check):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="ipc-") as work:
        path = Path(work) / "control.sock"
        async with await asyncio.start_server(peer, HOST, 0) as server:
            probe = Probe(phase, path, server.sockets[0].getsockname()[1])
            with socket.socket() as a, socket.socket() as b:
                a.bind((HOST, 0))
                b.bind((HOST, 0))
                config = fixture([a.getsockname()[1], b.getsockname()[1]])
                source = Path(work) / "config.json"
                source.write_text(json.dumps(config))
            process = await asyncio.create_subprocess_exec(binary, "run", str(source),
                "--control-socket", str(path), cwd=work, env=dict(os.environ,
                RUST_LOG=os.getenv("RUST_LOG", "error")))
            try:
                async with asyncio.timeout(60):
                    while not path.exists():
                        if process.returncode is not None:
                            raise RuntimeError("kernel startup failed")
                        await asyncio.sleep(.05)
                await asyncio.sleep(.2)
                await probe.exercise(config, seconds, process.pid)
                stats = await probe.call("stats")
            finally:
                alive = process.returncode is None
                if alive:
                    process.send_signal(signal.SIGINT)
                try:
                    await asyncio.wait_for(process.wait(), 20)
                except TimeoutError:
                    process.kill()
                    await process.wait()
                    raise
            print(json.dumps(dict(phase=phase, platform=platform.platform(), pid=process.pid,
                duration_s=seconds, health=probe.health, first=probe.first, exit=process.returncode,
                degraded=probe.degraded, not_ready=probe.not_ready, events=probe.events,
                stats=project_stats(stats["stats"]) if stats else None,
                cpu_pct=cpu_percent(probe.snapshots[0], probe.snapshots[-1]),
                rss_peak_bytes=max(sample["rss_bytes"] for sample in probe.snapshots),
                metrics=dict(probe.report()), successes=probe.outcomes, errors=probe.errors)), flush=True)
            if (not alive or process.returncode or probe.errors["health"] or not probe.health
                    or probe.errors["persistent"] or probe.errors["burst"]):
                raise RuntimeError("kernel, probe or forwarding failure")
            if check:
                probe.check(seconds)


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("phases", choices=PHASES, nargs="+")
    parser.add_argument("--seconds", type=int, choices=range(1, 3601), metavar="1..3600", default=300)
    parser.add_argument("--check", action="store_true", help="enforce control and latency targets")
    args = parser.parse_args()
    for phase in args.phases:
        await run(str(args.binary.resolve()), phase, args.seconds, args.check)


if __name__ == "__main__":
    asyncio.run(main())
