"""Type stubs for `zfsim._native`, the Rust extension (mock/sim/src/lib.rs).

The extension carries no type information of its own; IDEs and type checkers
read this file instead. Keep it in sync with the `#[pymethods]` in lib.rs.
"""
from typing import Literal, TypedDict, final

from .verdict import Verdict

__all__ = [
    "FWP_ACTION_BLOCK",
    "FWP_ACTION_PERMIT",
    "CalloutOutcome",
    "Command",
    "Event",
    "EventStream",
    "Flow",
    "Injected",
    "Sim",
    "last_unload_problems",
    "last_unload_report",
    "set_leak_report",
    "verdict_command",
    # ---- Fault injection ----
    "clear_faults",
    "engine_drop_report",
    "fail",
    "fault_ops",
    "fault_stats",
    "fault_statuses",
    "take_driver_log",
    "wfp_registered",
]

_Protocol = int | Literal["tcp", "udp", "icmp", "igmp", "icmpv6", "icmp6"]
"""An IP protocol number, or one of the names (case-insensitive)."""

_Direction = Literal["outbound", "out", "inbound", "in", 0, 1]
"""Packet direction: `"outbound"` / `"out"` / `0`, or `"inbound"` / `"in"` / `1`."""

_EventKind = Literal["connection", "connection_end", "connection_update", "update_end", "log", "unknown"]

_CommandName = Literal[
    "shutdown",
    "verdict",
    "update_v4",
    "update_v6",
    "clear_cache",
    "get_connections_update",
    "get_logs",
    "print_memory_stats",
    "clean_ended_connections",
    "unknown",
]

# ---- Fault injection ----

_FaultOp = Literal[
    "create_device",
    "ioqueue_new",
    "filter_engine_open",
    "commit",
    "register_callout",
    "worker_start",
    "alloc_large",
    "pend_operation",
    "clone_net_buffer",
    "retreat",
    "inject_network",
    "inject_transport",
    "ioqueue_push",
    "reset_all_filters",
    "unregister_filters",
    "unregister_callouts",
    "sleep",
]
"""The mock kernel operations a fault can be armed on (mock/wdk/src/fault.rs):

- `create_device`: IoCreateDevice in `driver_entry` (default STATUS_OBJECT_NAME_COLLISION).
- `ioqueue_new`: the event queue's allocation in `Device::new`.
- `filter_engine_open`: FwpmEngineOpen0 in `Device::new`.
- `commit`: the registration transaction at load; STATUS_FWP_TXN_IN_PROGRESS is retried (10 ms,
  up to 20 attempts, one call each) like the real `begin_write_retrying`.
- `register_callout`: FwpsCalloutRegister for one callout during that commit; the callouts
  registered before it stay registered (not transactional) for the engine's drop to remove.
- `worker_start`: PsCreateSystemThread for the maintenance thread.
- `alloc_large`: any allocation of 1 MiB or more returns null (at load: first the packet cache,
  then the four connection-cache port arrays).
- `pend_operation`: FwpsPendOperation0 at ALE (default STATUS_FWP_CANNOT_PEND).
- `clone_net_buffer`: copying a packet (packet-layer capture, redirect, ALE capture).
- `retreat`: NdisRetreatNetBufferDataStart over the headers of an inbound packet.
- `inject_network`: FwpsInjectNetworkSend/ReceiveAsync0 (packet-layer copies, redirects).
- `inject_transport`: FwpsInjectTransportSend/ReceiveAsync (released ALE packets).
- `ioqueue_push`: the event queue refuses an event, as when full (counted as dropped).
- `reset_all_filters`: the filter reset's transaction (default STATUS_FWP_TXN_IN_PROGRESS, which
  the driver retries; any other status is a hard failure).
- `unregister_filters`: the teardown's filter removal (TXN_IN_PROGRESS retried like `commit`).
- `unregister_callouts`: FwpsCalloutUnregisterById0, one call per callout (default
  STATUS_DEVICE_BUSY).
- `sleep`: KeDelayExecutionThread refused (as above APC_LEVEL).
"""

class _FaultStat(TypedDict):
    calls: int
    """Times the operation ran since the last `clear_faults()`."""
    failures: int
    """Of those, the ones a fault failed."""
    armed: bool

class _EngineDrop(TypedDict):
    filters_left: int
    callouts_left: int

def fail(
    op: _FaultOp,
    *,
    count: int | None = None,
    every: int | None = None,
    probability: float | None = None,
    seed: int = 0,
    skip: int = 0,
    status: int | str | None = None,
) -> None:
    """Arm a fault on `op`, process-wide (it can be armed before a `Sim` exists, for the load).

    With none of `count`, `every`, `probability`, the next call fails once. `count`: disarm after
    that many failures. `every`: fail every k-th call. `probability`: fail each eligible call with
    that probability, drawn from `seed`. `skip`: the first calls succeed. Counting starts when
    armed; re-arming restarts it. `status`: an NTSTATUS value or name (`fault_statuses()`),
    default the operation's usual one. Raises `ValueError` on an unknown op or status.

    A `Sim` disarms every fault when it closes or its load fails."""
def clear_faults() -> None:
    """Disarm every fault and zero the counters."""
def fault_stats() -> dict[_FaultOp, _FaultStat]:
    """Per operation: calls, failures and whether a fault is armed."""
def fault_ops() -> list[_FaultOp]:
    """The operations a fault can be armed on."""
def fault_statuses() -> dict[str, int]:
    """The NTSTATUS names `fail(status=...)` accepts, with their values."""
def take_driver_log() -> list[tuple[int, str]]:
    """Every line the driver logged since the last GetLogs, read directly as `(severity, text)`
    (and consumed, like GetLogs). For the teardown, where the run-down event queue no longer
    carries GetLogs replies to the agent."""
def wfp_registered() -> tuple[int, int] | None:
    """`(filters, callouts)` the loaded driver has registered with WFP right now; `None` if no
    driver is loaded."""
def engine_drop_report() -> _EngineDrop | None:
    """What the last dropped filter engine (an unload, or a failed load) left registered after its
    failsafe ran; callouts left are stranded. `None` if none was dropped yet in this process."""

# ---- end fault injection ----

class _FilterEngine(TypedDict):
    """`Sim.filter_engine()`: the WFP registration the driver made."""

    committed: bool
    callouts: list[tuple[str, str, int]]
    """(name, layer, filter_id) per callout."""

FWP_ACTION_PERMIT: int
"""WFP action: the packet is permitted."""
FWP_ACTION_BLOCK: int
"""WFP action: the packet is blocked (also set while a packet is pended)."""

@final
class Flow:
    """An IPv4 or IPv6 5-tuple. Immutable, hashable and comparable, so it can
    be a dict key or a set member.

    `protocol` is an IP protocol number or `"tcp"`, `"udp"`, `"icmp"`, `"igmp"`,
    `"icmpv6"`. Both addresses must be the same family.

        Flow("tcp", "10.0.0.5", 50000, "93.184.216.34", 443)
        Flow("udp", "2001:db8::1", 53000, "2606:4700::1111", 53)
    """

    def __new__(cls, protocol: _Protocol, local: str, local_port: int, remote: str, remote_port: int) -> Flow:
        """Raises `ValueError` on a bad address, unknown protocol or mixed families."""
    @property
    def protocol(self) -> int:
        """IP protocol number (6 = TCP, 17 = UDP, 1 = ICMP, ...)."""
    @property
    def local(self) -> str:
        """Local address, as text."""
    @property
    def local_port(self) -> int: ...
    @property
    def remote(self) -> str:
        """Remote address, as text."""
    @property
    def remote_port(self) -> int: ...
    @property
    def is_v6(self) -> bool: ...
    def __eq__(self, other: object, /) -> bool: ...
    def __hash__(self) -> int: ...

@final
class Event:
    """One event the driver sent towards the agent.

    `kind` says which attributes are set; the others are `None`:

    - `"connection"`: a pended packet awaiting a verdict. `id`, `pid`,
      `direction`, `flow`, `interface_index`, `payload`, `payload_layer`. The
      agent answers with a `Verdict` command for `id`.
    - `"connection_end"`: `pid`, `direction`, `flow`, byte/packet counters.
    - `"connection_update"`: `flow`, byte/packet counters.
    - `"update_end"`: end of a connections-update batch. `timestamp`.
    - `"log"`: `severity`, `message`.
    - `"unknown"`: a frame that didn't decode (kept so a driver bug is
      visible); see `raw`.
    """

    @property
    def kind(self) -> _EventKind: ...
    @property
    def info_type(self) -> int:
        """The frame's raw type byte."""
    @property
    def id(self) -> int | None:
        """Packet id a `Verdict` command refers to (`"connection"` events)."""
    @property
    def pid(self) -> int | None:
        """Process id (`"connection"`, `"connection_end"`)."""
    @property
    def direction(self) -> Literal["outbound", "inbound", "unknown"] | None: ...
    @property
    def flow(self) -> Flow | None: ...
    @property
    def interface_index(self) -> int | None:
        """The interface the packet goes out of / came in on, as the classify
        reported it (`"connection"` events)."""
    @property
    def payload_layer(self) -> int | None: ...
    @property
    def payload(self) -> bytes | None:
        """The pended packet, from its IP header on (`"connection"` events)."""
    @property
    def rx_bytes(self) -> int | None: ...
    @property
    def rx_packets(self) -> int | None: ...
    @property
    def tx_bytes(self) -> int | None: ...
    @property
    def tx_packets(self) -> int | None: ...
    @property
    def severity(self) -> int | None:
        """Log severity (`"log"` events)."""
    @property
    def message(self) -> str | None:
        """Log line (`"log"` events)."""
    @property
    def timestamp(self) -> int | None:
        """The driver's cursor (`"update_end"` events): send it unchanged with
        the next `GetConnectionsUpdate` to get the connections active since."""
    @property
    def raw(self) -> bytes:
        """The frame's payload bytes as the driver wrote them."""

@final
class EventStream:
    """Splits the driver's event byte stream into `Event`s, for a script that
    reads the pipe itself (a hand-written agent). A frame may span several
    reads."""

    def __init__(self) -> None: ...
    def feed(self, data: bytes) -> list[Event]:
        """Add bytes read from the pipe; return every event completed so far."""

@final
class Command:
    """One command the agent wrote towards the driver."""

    @property
    def name(self) -> _CommandName: ...
    @property
    def id(self) -> int | None:
        """Packet id (`"verdict"` commands)."""
    @property
    def verdict(self) -> int | None:
        """The verdict byte as the agent sent it (`"verdict"` commands). Kept
        raw, so a bad value from a buggy agent is visible: `Verdict(cmd.verdict)`
        names a valid one."""
    @property
    def raw(self) -> bytes:
        """The command bytes, `[CommandType, ...]`."""

@final
class CalloutOutcome:
    """What a callout decided for one packet."""

    @property
    def action(self) -> int:
        """`FWP_ACTION_PERMIT`, `FWP_ACTION_BLOCK`, or 0 if the callout set none."""
    @property
    def absorb(self) -> bool:
        """The driver took ownership of the packet: pended awaiting a verdict,
        or dropped."""
    @property
    def permit(self) -> bool:
        """Let through: permitted and not absorbed."""
    @property
    def block(self) -> bool:
        """Action is `FWP_ACTION_BLOCK` (absorbed or not)."""

@final
class Injected:
    """A packet the driver re-injected (the mock records it instead)."""

    @property
    def inbound(self) -> bool: ...
    @property
    def ipv6(self) -> bool: ...
    @property
    def transport(self) -> bool:
        """Transport-layer inject (a released ALE connect / accept); inbound ones
        carry no IP header."""
    @property
    def loopback(self) -> bool: ...
    @property
    def interface_index(self) -> int:
        """The interface the driver asked to inject on."""
    @property
    def data(self) -> bytes:
        """What the driver handed to the inject call."""

@final
class Sim:
    """The real driver, loaded in-process over the mock WDK.

    Use as a context manager; only one `Sim` can be open per process (the
    driver is a global). The agent is a real one: `serve()` opens the agent's
    named pipe / Unix socket and `wait_agent()` waits for it to connect.

        with Sim() as sim:
            sim.serve("ZenithFence")
            assert sim.wait_agent(timeout=60)
            flow = Flow("tcp", "10.0.0.5", 50000, "93.184.216.34", 443)
            assert sim.ale_connect(flow, pid=1234).absorb
            verdict = wait_verdict(sim, flow)
    """

    def __init__(self) -> None:
        """Load the driver (`driver_entry`) and check it registered the
        production callout set. Raises `RuntimeError` if a `Sim` is already
        open or the load fails."""
    def __enter__(self) -> Sim: ...
    def __exit__(self, *args: object) -> bool: ...
    def close(self) -> None:
        """Run down the driver, stop the pumps (the agent sees the endpoint
        close) and unload the driver. Idempotent. Pending packets are resolved by
        the driver's shutdown."""

    # ---- Commands ------------------------------------------------------------

    def send(self, command: bytes) -> None:
        """Write a raw command message (`[CommandType, ...]`) to the driver, like
        the agent would (e.g. `ClearCache`). Replies go to the agent; the tee
        shows them in `next_event()`."""

    # ---- The agent -----------------------------------------------------------

    def serve(self, path: str) -> str:
        """Expose the driver on an agent endpoint, a full path used verbatim,
        the same one as the agent's `ZF_SIM_PIPE`. Returns it at once; the
        agent may connect later (see `wait_agent`). One agent per `serve()`.

        Windows: the path must begin with `\\\\.\\pipe\\` (e.g.
        `\\\\.\\pipe\\ZenithFence`); named pipes only exist under that prefix,
        and a path without it is not a pipe and fails to be created.

        Unix: a socket file path, anywhere you can create a file. It must fit
        in `sun_path` (about 104-108 bytes)."""
    def wait_agent(self, timeout: float | None = None) -> bool:
        """Wait until an agent connects to the `serve()` endpoint. Returns
        whether it did within `timeout` seconds (`None`: wait forever)."""
    @property
    def agent_connected(self) -> bool:
        """Whether the `serve()` agent is connected right now (false before it
        connects and once it hung up)."""
    @property
    def endpoint(self) -> str | None:
        """The OS endpoint opened by `serve()`, if any."""

    # ---- Observing -----------------------------------------------------------

    def next_event(self, timeout: float | None = None) -> Event | None:
        """Next event the driver sent the agent (the `serve()` tee), waiting up
        to `timeout` seconds (`None`: forever). `None` on timeout or after
        `close()`."""
    def next_command(self, timeout: float | None = None) -> Command | None:
        """Next command the `serve()` agent sent, see `next_event`."""
    @property
    def pending_events(self) -> int:
        """Number of queued, not yet consumed events."""

    # ---- Injecting traffic (the "OS" side) -----------------------------------

    def ale_connect(
        self,
        flow: Flow,
        *,
        pid: int = 0,
        reauth: bool = False,
        payload: bytes | None = None,
        interface: int | None = 0,
        local_interface: int | None = None,
    ) -> CalloutOutcome:
        """ALE outbound-connect classify: the first packet of a new outbound
        flow. A new flow pends (`absorb`) until the agent decides. `payload`
        rides the pended packet to the agent. `interface` is the interface
        that carries the packet (the classify's next-hop interface; None: empty),
        `local_interface` the one that owns the local address (by default the
        same)."""
    def ale_accept(
        self,
        flow: Flow,
        *,
        pid: int = 0,
        reauth: bool = False,
        payload: bytes | None = None,
        interface: int | None = 0,
        local_interface: int | None = None,
    ) -> CalloutOutcome:
        """ALE inbound-accept classify. `interface` is the interface the packet
        came in on (the classify's arrival interface; None: empty),
        `local_interface` the one that owns the local address (by default the
        same)."""
    def packet(
        self, flow: Flow, direction: _Direction, payload: bytes | None = None, *, interface: int = 0
    ) -> CalloutOutcome:
        """IP-packet-layer classify for a packet built around `payload` (IP and
        TCP/UDP headers are generated). `interface` is the interface index the
        classify reports."""
    def packet_bytes(
        self, data: bytes, direction: _Direction, *, injected_by_self: bool = False
    ) -> CalloutOutcome:
        """IP-packet-layer classify for raw IP bytes (from the IP header),
        verbatim, malformed ones included. The family comes from the version
        nibble. `injected_by_self` marks it as a packet the driver injected."""
    def endpoint_close(self, flow: Flow, *, pid: int = 0) -> None:
        """ALE endpoint-closure for `flow`: the connection ended."""
    def resource_release(self, protocol: _Protocol, port: int, *, v6: bool = False) -> None:
        """ALE resource-release: local `port` was released."""

    # ---- Packet shapes ----
    def packet_list(
        self,
        nbls: list[list[tuple[bytes, int]]],
        direction: _Direction,
        *,
        ip_header_size: int = 0,
        v6: bool | None = None,
        rx_checksum: int = 0,
    ) -> tuple[CalloutOutcome, list[list[int]]]:
        """IP-packet-layer classify over a chain of net buffer lists, each a list
        of `(bytes, data_offset)` net buffers; the bytes before the offset are
        headroom (inbound: the IP header the callout retreats over). Sets the
        WFP IP-header-size metadata to `ip_header_size` (0: absent), and every
        list's receive checksum-offload flags (NDIS) to `rx_checksum`. The family
        is `v6`, or the version nibble of the first buffer's first byte. Returns
        the outcome and every net buffer's data offset after the callout."""

    # ---- Inspecting the driver -----------------------------------------------

    def verdict_for(self, flow: Flow) -> Verdict | None:
        """The verdict the connection cache holds for `flow`, or `None`."""
    def drain_injected(self) -> list[Injected]:
        """Take every packet the driver injected since the last call."""
    @property
    def packet_cache_len(self) -> int:
        """Packets currently pended, awaiting a verdict."""
    @property
    def active_conn_count(self) -> int:
        """Active (not yet ended) connections in the connection cache."""
    def live_ids(self) -> list[int]:
        """Ids of the packets currently pended."""
    def reset(self) -> None:
        """Drop every tracked connection and pended packet and discard recorded
        injects, keeping the driver loaded."""
    def advance_clock(self, ms: int) -> None:
        """Move the driver's clock forward by `ms`, as if that much time had
        passed. It keeps running from there and stays ahead for the rest of the
        process (run such a test in a process of its own)."""
    def filter_engine(self) -> _FilterEngine:
        """Filter-engine registration: `{"committed": bool, "callouts":
        [(name, layer, filter_id), ...]}`."""

    # ---- Fault injection -----------------------------------------------------

    def fail(
        self,
        op: _FaultOp,
        *,
        count: int | None = None,
        every: int | None = None,
        probability: float | None = None,
        seed: int = 0,
        skip: int = 0,
        status: int | str | None = None,
    ) -> None:
        """Arm a fault; the same as the module-level `fail`."""
    def clear_faults(self) -> None:
        """Disarm every fault and zero the counters."""
    def fault_stats(self) -> dict[_FaultOp, _FaultStat]:
        """Per operation: calls, failures and whether a fault is armed."""
    # ---- Resource accounting ---------------------------------------------------

    def resources(self) -> _Resources:
        """The mock kernel's books for the loaded driver, right now: every
        kernel resource the driver acquired and has not released, by kind
        (`live`) and by acquisition site (`leaks`), every bad release
        (`errors`), and the driver heap (`heap`). The books start empty at each
        load. While loaded, the per-driver resources (device object, callouts,
        filters, ...) and a pended read IRP of an attached agent are expected
        to be live; see `last_unload_report` for the state after the unload."""

# ---- Resource accounting -------------------------------------------------------

_ResourceKind = Literal[
    "net_buffer_list",
    "classify_pend",
    "filter_held_connection",
    "irp",
    "event_queue_entry",
    "io_queue",
    "device_object",
    "symbolic_link",
    "filter_engine_session",
    "sublayer",
    "callout",
    "filter",
    "injection_handle",
    "nbl_pool",
    "system_thread",
]
"""What the mock kernel keeps books on. Tracked per object (with the driver
line that acquired it): `net_buffer_list` (a packet copy the driver owns: the
NBL, its net buffer, MDL and data, from `clone_as_nbl` / `from_ale_callout`;
released when freed or injected), `classify_pend` (`FwpsPendOperation0`,
released by `FwpsCompleteOperation0`), `filter_held_connection` (a connection
blocked without a completion handle, released by a filter reset or removal),
`irp` (dispatched to the driver, not completed yet). Counted: the event queue
entries and the per-driver objects (`io_queue`, `device_object`,
`symbolic_link`, `filter_engine_session`, `sublayer`, `callout`, `filter`,
`injection_handle` x3, `nbl_pool`, `system_thread`)."""

class _ResourceLeak(TypedDict):
    """Live resources of one kind acquired at one site, in one context."""

    kind: _ResourceKind
    count: int
    site: str
    """Driver source line that acquired them (`driver/src/...:N`), the last
    one for a counted kind; `(drop)` when unknown."""
    context: str
    """What was running: `driver_entry`, `irp:write`, `callout:ale_connect`,
    `worker:maintenance`, ..."""

class _ResourceError(TypedDict):
    """A bad release or teardown mistake."""

    error: Literal[
        "double_free",
        "unknown_free",
        "pend_dropped_unresolved",
        "callout_unregistered_with_pended_operation",
        "irp_not_completed",
        "unbalanced_retreat",
    ]
    kind: str
    id: int
    site: str
    context: str
    acquired_at: str
    detail: str

class _HeapContext(TypedDict):
    live_allocs: int
    live_bytes: int
    allocs_since_load: int
    double_frees: int

class _Heap(TypedDict):
    """The driver heap: blocks allocated while driver code ran (the kernel
    build's `ExAllocatePool2`), tracked by the extension's global allocator."""

    tracking: bool
    live_allocs: int
    live_bytes: int
    live_allocs_at_load: int
    """Driver blocks already live when this load began (left over by an
    earlier load: its leaks)."""
    live_bytes_at_load: int
    double_frees: int
    unknown_frees: int
    by_context: dict[str, _HeapContext]

class _Resources(TypedDict):
    generation: int
    """Counts the loads in this process."""
    live: dict[_ResourceKind, int]
    """Every kind, with its live count (0 included)."""
    acquired: dict[str, int]
    released: dict[str, int]
    live_bytes: dict[str, int]
    """Bytes of live packet copies (`net_buffer_list`)."""
    leaks: list[_ResourceLeak]
    """Live resources grouped by acquisition site, most numerous first."""
    errors: list[_ResourceError]
    errors_dropped: int
    """Errors past the first 1000, not kept."""
    heap: _Heap

def last_unload_report() -> _Resources | None:
    """The books as they were right after the last `Sim` closed (the driver
    unloaded, which on real hardware is when Driver Verifier checks), or `None`
    if none closed yet in this process. A clean unload has every `live` count
    at 0, no `leaks`, no `errors`, and no driver heap left
    (`heap["live_allocs"] == heap["live_allocs_at_load"]`)."""

def last_unload_problems() -> list[str]:
    """The problems of the last unload, one line each: what was printed when it
    happened. Empty after a clean unload, or when no `Sim` was closed yet."""

def set_leak_report(mode: Literal["off", "print", "fail"] | None) -> Literal["off", "print", "fail"]:
    """What an unclean unload does: `"print"` (the default) writes the problems
    to the process's stderr; `"fail"` prints them and makes `Sim.close()` (and
    so the end of a `with Sim()` block) raise `RuntimeError`; `"off"` reports
    nothing (`last_unload_report()` still has the books). `None` follows the
    `ZF_LEAK_REPORT` environment variable again (same values; default
    `print`). Returns the mode that was in effect."""

def verdict_command(packet_id: int, verdict: int) -> bytes:
    """The wire form of a `Verdict` command, for a script writing to the pipe
    itself."""
