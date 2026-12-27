#!/usr/bin/env python3
"""python3 scripts/tests/test-ipc-recovery.py /path/to/zero (Darwin/Linux)."""
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager, ExitStack
from pathlib import Path

# Force a real refusal even for the last matching event. Initial snapshot
# storage is independent of the bounded live subscriber statistics book.
CONFIG = {"route": {"final": {"type": "direct"}},
          "runtime": {"event_subscriber_stats_max_bytes": 1}}


@contextmanager
def kernel(binary, work, path):
    source = work / "config.json"
    source.write_text(json.dumps(CONFIG))
    with subprocess.Popen([binary, "run", source, "--control-socket", path],
                          env=dict(os.environ, RUST_LOG="error"), cwd=work) as process:
        try:
            deadline = time.monotonic() + 60
            while not path.exists():
                if process.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("kernel failed to start")
                time.sleep(.05)
            yield process.pid
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            try:
                code = process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
            if code or path.exists():
                raise RuntimeError(f"unclean shutdown: exit={code}, socket={path.exists()}")


@contextmanager
def client(path):
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(2)
        connection.connect(str(path))
        with connection.makefile("rwb", buffering=0) as stream:
            yield stream


def send(stream, **frame):
    wire = json.dumps(frame).encode() + b"\n"
    if stream.write(wire) != len(wire):
        raise RuntimeError("short write")


def read(stream):
    return json.loads(stream.readline(1024 * 1024))


def health(path):
    with client(path) as stream:
        send(stream, type="query", request={"health": {}}, id="health")
        return read(stream)["result"]["health"]


def check(value, message):
    if not value:
        raise RuntimeError(message)


def exercise(binary, work):
    path = work / "control.sock"
    with client_after_start(binary, work, path) as (pid, events):
        send(events, type="subscribe", id=1, events=["stats.reset"])
        check(read(events)["ok"], "subscribe failed")
        before = health(path)
        identity = before["core_instance_id"]
        with client(path) as reset:
            scope = {"kind": "global"}
            send(reset, type="query", id=4, request={"traffic_stat": {"scope": scope}})
            epoch = read(reset)["result"]["traffic_stat"]["stats_epoch"]
            send(reset, type="command", method="stats.reset", id=5, params={
                "expected_core_instance_id": identity, "operation_id": "test-reset",
                "targets": [{"scope": scope, "expected_stats_epoch": epoch}]})
            check(read(reset)["ok"], "reset failed")
        gap = read(events)
        check(gap["event_type"] == "ipc.gap" and gap["payload"]["snapshot_required"]
              and gap["core_instance_id"] == identity, "missing gap or stale identity")
        check(events.read(1) == b"", "old cursor must end")
        with client(path) as stream:
            send(stream, type="subscribe", id=2, events=["flow.snapshot"])
            check(read(stream)["ok"], "resubscribe failed")
            check(read(stream)["event_type"] == "flow.snapshot", "no recovery snapshot")
        with client(path) as command:
            send(command, type="command", id="lost-ack", method="config.apply_runtime",
                 params={"config": dict(CONFIG, runtime={"control_ipc_max_event_frames": 8})})
            # Discard the wire result once the first byte arrives, exactly
            # like a reply lost before parsing. Do not replay the operation.
            check(command.read(1) == b"{", "no response started")
        after = health(path)
        check(after["core_instance_id"] == identity and
              after["config_generation"] == before["config_generation"] + 1,
              "unknown command outcome: inspect state, never replay")
        print(json.dumps(dict(pid=pid, instance=identity, gap=gap["payload"],
                              generation=[before["config_generation"], after["config_generation"]])))
    with kernel(binary, work, path) as new_pid:
        next_identity = health(path)["core_instance_id"]
        check(next_identity and next_identity != identity, "instance reused across process exit")
        print(json.dumps(dict(pid=new_pid, instance=next_identity, restarted=True)))


@contextmanager
def client_after_start(binary, work, path):
    # Hold a separate live connection across real process shutdown.
    with ExitStack() as connections:
        with kernel(binary, work, path) as pid:
            held = connections.enter_context(client(path))
            send(held, type="ping", id=0)
            check(read(held)["result"] == "pong", "liveness")
            with client(path) as events:
                yield pid, events
            send(held, type="ping", id=3)
            check(read(held)["result"] == "pong", "unrelated connection failed")
        check(held.read(1) == b"", "old transport survived shutdown")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="ipc-") as directory:
        exercise(str(Path(sys.argv[1]).resolve()), Path(directory))
