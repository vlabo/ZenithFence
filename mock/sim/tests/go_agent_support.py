"""Support for test_go_agent.py: the Go test agent (kext_tester) attached to a `Sim`, in its
test modes (kext_tester/scripted.go), and an independent decoder / encoder of the wire format.

kext_tester's test modes are switched on by the environment:

- `ZF_EVENT_LOG=<file>`: one JSON object per line. `{"rec": "event", "seq", "kind", "fields",
  "frame", "info_type"}` for every Info Go parsed (every field as Go decoded it, and the exact
  bytes RecvInfo consumed for it), `{"rec": "command", "seq", "bytes", "spec", "source"}` for
  every Write of a command, `{"rec": "recv_error"}` / `{"rec": "exit"}` when the read loop ends.
- `ZF_POLICY=<file>`: a scripted policy (see `Policy` in scripted.go) instead of the production
  one.
- `ZF_READ_BUFFER=<n>`: the size of the read buffer handed to OpenSimConn (production: 1024).

Three views of every event are compared: what Go parsed (the log), what the driver sent (the
`Sim` tee: `Event.raw` and the tee's own decode), and `decode_frame` below, written from
protocol/src/info.rs alone so it shares no code with either.
"""
from __future__ import annotations

import ipaddress
import json
import os
import struct
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Callable

from support import endpoint_name

from zfsim import Event, Flow, Sim
from zfsim.agents import kext_tester_path

# protocol/src/info.rs InfoType
INFO_TYPES = {
    0: "LogLine",
    1: "ConnectionV4",
    2: "ConnectionV6",
    3: "ConnectionEndV4",
    4: "ConnectionEndV6",
    5: "ConnectionUpdateV4",
    6: "ConnectionUpdateV6",
    7: "ConnectionUpdateEnd",
}
# The tee's Event.kind per info type.
TEE_KINDS = {
    0: "log",
    1: "connection",
    2: "connection",
    3: "connection_end",
    4: "connection_end",
    5: "connection_update",
    6: "connection_update",
    7: "update_end",
}
DIRECTIONS = {0: "outbound", 1: "inbound"}

# protocol/src/command.rs CommandType
COMMAND_TYPES = {
    "shutdown": 0,
    "verdict": 1,
    "update_v4": 2,
    "update_v6": 3,
    "clear_cache": 4,
    "get_connections_update": 5,
    "get_logs": 6,
    "print_memory_stats": 7,
    "clean_ended_connections": 8,
}

INFO_ONLY_ID = 2**64 - 1
TRANSPORT, NETWORK = 4, 3

requires_kext_tester = unittest.skipUnless(kext_tester_path(), "kext_tester not built (just sim-build-agent)")


# ---- The wire format, from protocol/src/info.rs and command.rs alone -------------------------


def decode_frame(frame: bytes) -> dict[str, Any]:
    """Decodes one whole event frame `[InfoType u8][size u32 LE][data]`, field by field as
    info.rs writes them. Raises on any inconsistency (size, payload length, trailing bytes)."""
    info_type = frame[0]
    (size,) = struct.unpack_from("<I", frame, 1)
    data = frame[5:]
    if size != len(data):
        raise ValueError(f"frame size field {size} != data length {len(data)}")
    out: dict[str, Any] = {"info_type": info_type}
    offset = 0

    def take(fmt: str) -> tuple:
        nonlocal offset
        values = struct.unpack_from("<" + fmt, data, offset)
        offset += struct.calcsize("<" + fmt)
        return values

    def tuple_fields(ip_len: int) -> None:
        out["protocol"], local, remote, out["local_port"], out["remote_port"] = take(f"B{ip_len}s{ip_len}sHH")
        out["local_ip"], out["remote_ip"] = local.hex(), remote.hex()

    def counters() -> None:
        out["rx_bytes"], out["rx_packets"], out["tx_bytes"], out["tx_packets"] = take("QQQQ")

    if info_type == 0:
        (out["severity"],) = take("B")
        out["line_hex"] = data[offset:].hex()
        offset = len(data)
    elif info_type in (1, 2):
        ip_len = 4 if info_type == 1 else 16
        out["id"], out["process_id"], out["direction"] = take("QQB")
        tuple_fields(ip_len)
        out["interface_index"], out["payload_layer"], payload_len = take("IBI")
        payload = data[offset : offset + payload_len]
        if len(payload) != payload_len:
            raise ValueError(f"payload_len {payload_len} but {len(payload)} bytes left")
        offset += payload_len
        out["payload_len"] = payload_len
        out["payload"] = payload.hex()
    elif info_type in (3, 4):
        ip_len = 4 if info_type == 3 else 16
        out["process_id"], out["direction"] = take("QB")
        tuple_fields(ip_len)
        counters()
    elif info_type in (5, 6):
        tuple_fields(4 if info_type == 5 else 16)
        counters()
    elif info_type == 7:
        (out["timestamp"],) = take("Q")
    else:
        raise ValueError(f"unknown info type {info_type}")
    if offset != len(data):
        raise ValueError(f"{len(data) - offset} trailing bytes after the fields")
    return out


def frame_of(event: Event) -> bytes:
    """The whole frame the driver wrote for a tee'd event."""
    raw = bytes(event.raw)
    return bytes([event.info_type]) + struct.pack("<I", len(raw)) + raw


def packed(address: str) -> bytes:
    return ipaddress.ip_address(address).packed


def encode_command(spec: dict[str, Any]) -> bytes:
    """The bytes command.rs expects for a kext_tester command spec (packed, little-endian; the
    addresses in network order)."""
    name = spec["cmd"]
    command = COMMAND_TYPES[name]
    if name == "verdict":
        return struct.pack("<BQB", command, spec["id"], spec["verdict"])
    if name in ("update_v4", "update_v6"):
        local, remote = packed(spec["local_ip"]), packed(spec["remote_ip"])
        return struct.pack(
            f"<BB{len(local)}sH{len(remote)}sHB",
            command,
            spec["protocol"],
            local,
            spec["local_port"],
            remote,
            spec["remote_port"],
            spec["verdict"],
        )
    if name == "get_connections_update":
        return struct.pack("<BQ", command, spec["cursor_sent"])
    return bytes([command])


def flow_fields(flow: Flow) -> dict[str, Any]:
    """The tuple fields of an event for `flow`, in the event log's form."""
    return {
        "protocol": flow.protocol,
        "local_ip": packed(flow.local).hex(),
        "remote_ip": packed(flow.remote).hex(),
        "local_port": flow.local_port,
        "remote_port": flow.remote_port,
    }


def tee_fields(event: Event) -> dict[str, Any]:
    """The tee's own decode of an event, in the event log's form (only the fields it has)."""
    out: dict[str, Any] = {}
    if event.flow is not None:
        out.update(flow_fields(event.flow))
    if event.id is not None:
        out["id"] = event.id
    if event.pid is not None:
        out["process_id"] = event.pid
    if event.direction is not None:
        out["direction"] = {"outbound": 0, "inbound": 1}.get(event.direction, event.direction)
    if event.interface_index is not None:
        out["interface_index"] = event.interface_index
    if event.payload_layer is not None:
        out["payload_layer"] = event.payload_layer
    if event.payload is not None:
        out["payload"] = bytes(event.payload).hex()
    for counter in ("rx_bytes", "rx_packets", "tx_bytes", "tx_packets"):
        if getattr(event, counter) is not None:
            out[counter] = getattr(event, counter)
    if event.severity is not None:
        out["severity"] = event.severity
    if event.message is not None:
        out["line_hex"] = event.message.encode().hex()
    if event.timestamp is not None:
        out["timestamp"] = event.timestamp
    return out


# ---- The agent ---------------------------------------------------------------------------


class GoAgent:
    """kext_tester attached to a fresh `Sim` in its test modes. Use as a context manager; on exit
    the sim is closed (the agent sees the endpoint go away) and the process waited for (killed if
    it hangs, which fails the test)."""

    def __init__(
        self,
        policy: dict[str, Any] | None = None,
        read_buffer: int | None = None,
        log_events: bool = True,
    ) -> None:
        self.policy = policy
        self.read_buffer = read_buffer
        self.log_events = log_events
        self.tmp = tempfile.TemporaryDirectory(prefix="zf-go-agent-")
        self.dir = Path(self.tmp.name)
        self.log_path = self.dir / "events.jsonl"
        self.output_path = self.dir / "agent.log"
        self.sim: Sim | None = None
        self.process: subprocess.Popen | None = None
        self.exit_code: int | None = None
        # Everything the tee showed, in order (Sim.next_event / next_command consume).
        self.tee_events: list[Event] = []
        self.tee_commands: list[Any] = []
        self._stdin_count = 0
        self._records: list[dict[str, Any]] = []
        self._offset = 0
        self._output_text: str | None = None

    # -- lifecycle --

    def __enter__(self) -> GoAgent:
        env: dict[str, str] = {}
        if self.log_events:
            env["ZF_EVENT_LOG"] = str(self.log_path)
        if self.policy is not None:
            policy_path = self.dir / "policy.json"
            policy_path.write_text(json.dumps(self.policy))
            env["ZF_POLICY"] = str(policy_path)
        if self.read_buffer is not None:
            env["ZF_READ_BUFFER"] = str(self.read_buffer)
        self.sim = Sim()
        self.sim.__enter__()
        try:
            name = endpoint_name()
            self.sim.serve(name)
            self._output = open(self.output_path, "wb")
            # As start_kext_tester does, plus the test modes' variables. The pipe path is set
            # from Python, so no MSYS shell gets to strip its leading backslash.
            self.process = subprocess.Popen(
                [str(kext_tester_path())],
                stdin=subprocess.PIPE,
                stdout=self._output,
                stderr=subprocess.STDOUT,
                env=dict(os.environ, ZF_SIM_PIPE=name, **env),
            )
            if not self.sim.wait_agent(timeout=10):
                raise TimeoutError(f"kext_tester did not attach; output:\n{self.output()}")
            if self.log_events:
                self.wait_record(lambda r: r["rec"] == "attached", what="the attached record")
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *exc: object) -> None:
        try:
            self.close()
        finally:
            # Keep what the agent logged for the assertions after the block, then clean up.
            self.records()
            self._output_text = self.output()
            self.tmp.cleanup()

    def close(self, timeout: float = 10) -> int | None:
        """Closes the sim and waits for the agent to exit; returns its exit code."""
        if self.sim is not None:
            self._collect_tee()
            self.sim.close()
            self._collect_tee()
        if self.process is not None and self.exit_code is None:
            try:
                self.exit_code = self.process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
                self.exit_code = None
                raise AssertionError(f"kext_tester did not exit within {timeout}s of the sim closing")
            finally:
                if self.process.stdin:
                    try:
                        self.process.stdin.close()
                    except OSError:
                        pass
                self._output.close()
        return self.exit_code

    def output(self) -> str:
        """kext_tester's stdout / stderr so far."""
        if self._output_text is not None:
            return self._output_text
        try:
            return self.output_path.read_text(errors="replace")
        except OSError:
            return ""

    # -- the event log --

    def records(self) -> list[dict[str, Any]]:
        """Every complete line of the event log so far (read incrementally)."""
        try:
            with open(self.log_path, "rb") as log:
                log.seek(self._offset)
                data = log.read()
        except FileNotFoundError:
            return self._records
        end = data.rfind(b"\n")
        if end >= 0:
            for line in data[: end + 1].splitlines():
                self._records.append(json.loads(line))
            self._offset += end + 1
        return self._records

    def events(self) -> list[dict[str, Any]]:
        return [r for r in self.records() if r["rec"] == "event"]

    def commands(self) -> list[dict[str, Any]]:
        return [r for r in self.records() if r["rec"] == "command"]

    def wait_record(
        self, predicate: Callable[[dict[str, Any]], bool], timeout: float = 10, what: str = "record"
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            for record in self.records():
                if predicate(record):
                    return record
            if time.monotonic() >= deadline:
                raise AssertionError(f"kext_tester never logged {what}; output:\n{self.output()[-3000:]}")
            if self.process is not None and self.process.poll() is not None:
                # One last look: it may have written the record and exited.
                for record in self.records():
                    if predicate(record):
                        return record
                raise AssertionError(
                    f"kext_tester exited ({self.process.returncode}) before logging {what}; output:\n"
                    f"{self.output()[-3000:]}"
                )
            time.sleep(0.01)

    def wait_events(self, count: int, timeout: float = 10) -> list[dict[str, Any]]:
        """Waits until Go logged at least `count` events; returns all of them."""
        self.wait_record(
            lambda r: r["rec"] == "event" and r["seq"] >= count - 1, timeout, f"{count} events"
        )
        return self.events()

    # -- the tee --

    def _collect_tee(self) -> None:
        assert self.sim is not None
        while (event := self.sim.next_event(timeout=0)) is not None:
            self.tee_events.append(event)
        while (command := self.sim.next_command(timeout=0)) is not None:
            self.tee_commands.append(command)

    def tee(self, events: int = 0, commands: int = 0, timeout: float = 10) -> None:
        """Waits until the tee showed at least `events` events and `commands` commands."""
        assert self.sim is not None
        deadline = time.monotonic() + timeout
        while len(self.tee_events) < events:
            event = self.sim.next_event(timeout=max(0.0, deadline - time.monotonic()))
            if event is None:
                raise AssertionError(f"the tee showed {len(self.tee_events)} events, waited for {events}")
            self.tee_events.append(event)
        while len(self.tee_commands) < commands:
            command = self.sim.next_command(timeout=max(0.0, deadline - time.monotonic()))
            if command is None:
                raise AssertionError(f"the tee showed {len(self.tee_commands)} commands, waited for {commands}")
            self.tee_commands.append(command)
        self._collect_tee()

    # -- stdin commands --

    def send(self, spec: dict[str, Any], timeout: float = 10, wait: bool = True) -> None:
        """Has kext_tester encode and write one command (policy "stdin": true), and waits until it
        did (unless `wait` is false)."""
        assert self.process is not None and self.process.stdin is not None
        self.process.stdin.write((json.dumps(spec) + "\n").encode())
        self.process.stdin.flush()
        self._stdin_count += 1
        count = self._stdin_count
        if not wait:
            return
        self.wait_record(lambda r: r["rec"] == "stdin_done" and r["count"] == count, timeout, f"stdin command {spec}")

    def settle(self, quiet: float = 0.3, timeout: float = 30) -> None:
        """Waits until the driver has been quiet for `quiet` seconds and Go has logged every
        event the tee showed."""
        assert self.sim is not None
        while (event := self.sim.next_event(timeout=quiet)) is not None:
            self.tee_events.append(event)
        self._collect_tee()
        if self.log_events and self.tee_events:
            self.wait_events(len(self.tee_events), timeout)


# ---- Comparing the views ------------------------------------------------------------------


def tee_view(event: Event) -> dict[str, Any]:
    """What the driver sent for one event, serializable (for a scenario run in a subprocess):
    the whole frame and the tee's own decode."""
    return {"info_type": event.info_type, "kind": event.kind, "frame": frame_of(event).hex(), "tee": tee_fields(event)}


class GoAgentAssertions(unittest.TestCase):
    """Field-by-field comparisons between what Go parsed / wrote and what the driver sent /
    received. Every message names the field and both values."""

    def assert_event(self, go: dict[str, Any], sent: dict[str, Any], where: str = "") -> None:
        """`go` is an event record of kext_tester's log, `sent` a `tee_view` of the same event."""
        at = f"event seq={go.get('seq')}{' ' + where if where else ''}"
        frame = bytes.fromhex(sent["frame"])
        self.assertEqual(
            go.get("info_type"),
            sent["info_type"],
            f"{at}: info_type: Go read {go.get('info_type')}, the driver sent {sent['info_type']}",
        )
        self.assertEqual(
            go["kind"],
            INFO_TYPES.get(sent["info_type"]),
            f"{at}: Go parsed a {go['kind']} from a frame of info type {sent['info_type']}",
        )
        if go["frame"] != sent["frame"]:
            got = bytes.fromhex(go["frame"])
            first = next((i for i, (a, b) in enumerate(zip(got, frame)) if a != b), min(len(got), len(frame)))
            self.fail(
                f"{at}: frame bytes: Go consumed {len(got)} bytes, the driver sent {len(frame)}; first "
                f"difference at byte {first}: Go {got[first:first + 16].hex()} vs driver "
                f"{frame[first:first + 16].hex()}"
            )
        fields = go["fields"]
        reference = decode_frame(frame)
        for key, want in reference.items():
            if key == "info_type":
                continue
            self.assertIn(key, fields, f"{at}: Go's {go['kind']} has no field {key}")
            self.assertEqual(
                fields[key], want, f"{at}: field {key}: Go parsed {fields[key]!r}, info.rs layout gives {want!r}"
            )
        for key, want in sent["tee"].items():
            self.assertEqual(
                fields.get(key), want, f"{at}: field {key}: Go parsed {fields.get(key)!r}, the tee decoded {want!r}"
            )
        if go["kind"] in ("ConnectionV4", "ConnectionV6"):
            self.assertEqual(
                fields["info_only"],
                fields["id"] == INFO_ONLY_ID,
                f"{at}: IsInfoOnly() is {fields['info_only']} for id {fields['id']}",
            )
            self.assertEqual(
                fields["payload_len"] * 2,
                len(fields["payload"]),
                f"{at}: len(Payload) {fields['payload_len']} vs payload bytes {len(fields['payload']) // 2}",
            )
        if go["kind"] == "LogLine":
            sent_line = bytes.fromhex(reference["line_hex"])
            self.assertEqual(
                fields["line"].encode(), sent_line, f"{at}: Line: Go has {fields['line']!r}, driver sent {sent_line!r}"
            )

    def assert_events(self, go_events: list[dict[str, Any]], sent: list[dict[str, Any]]) -> None:
        """Go parsed exactly the events the driver sent, in order, every field equal."""
        for index, (go, event) in enumerate(zip(go_events, sent)):
            self.assertEqual(go["seq"], index, f"Go's event log skips: record {index} has seq {go['seq']}")
            self.assert_event(go, event)
        self.assertEqual(
            len(go_events),
            len(sent),
            f"event count: Go parsed {len(go_events)}, the driver sent {len(sent)} (Go kinds tail "
            f"{[g['kind'] for g in go_events[-3:]]}, sent kinds tail {[s['kind'] for s in sent[-3:]]})",
        )

    def assert_commands(self, go_commands: list[dict[str, Any]], received: list[bytes]) -> None:
        """Each command Go wrote arrived at the driver as one message, byte for byte, in order; a
        scripted command's bytes are what command.rs expects for its spec."""
        for index, (go, raw) in enumerate(zip(go_commands, received)):
            at = f"command {index} ({go.get('spec') or go.get('source')})"
            self.assertNotIn("error", go, f"{at}: Go's write failed: {go.get('error')}")
            self.assertEqual(go["bytes"], raw.hex(), f"{at}: bytes: Go wrote {go['bytes']}, the driver got {raw.hex()}")
            self.assertEqual(go["written"], len(raw), f"{at}: Write returned {go['written']} for {len(raw)} bytes")
            spec = go.get("spec")
            if spec and spec.get("cmd") in COMMAND_TYPES:
                want = encode_command(spec).hex()
                self.assertEqual(
                    go["bytes"], want, f"{at}: encoding: Go wrote {go['bytes']}, command.rs layout gives {want}"
                )
        self.assertEqual(
            len(go_commands),
            len(received),
            f"command count: Go wrote {len(go_commands)}, the driver got {len(received)}",
        )

    def assert_agent_consistent(self, agent: GoAgent) -> None:
        """Everything Go logged matches the tee, both ways."""
        self.assert_events(agent.events(), [tee_view(e) for e in agent.tee_events])
        self.assert_commands(agent.commands(), [bytes(c.raw) for c in agent.tee_commands])
