# zfsim: the mock driver, driven from Python

`zfsim` loads the **real** driver, compiled over the mock WDK (`mock/`), into a
Python process and serves it to a real agent on the agent's named pipe (a Unix
socket on Linux/macOS). The Rust side (`src/`) is only an interface: it exposes
the driver's callouts, its user-space channel and its state. Scenarios,
traffic, seeds and assertions all live in Python scripts.

```
python script ── import zfsim ──▶ _native (PyO3, src/lib.rs) ─▶ mock/harness ─▶ real driver over mock WDK
                                        │
                                pipe / Unix socket ◀──▶ agent (nexufend, kext_tester, PipeAgent)
```

## Install

Every GitHub release carries a wheel per platform (Windows, Linux and macOS,
each for x86_64 and arm64), for any CPython 3.9+. Install the one for your
OS and CPU:

```bash
pip install https://github.com/vlabo/ZenithFence/releases/download/v2.0.3/zfsim-2.0.3-cp39-abi3-win_amd64.whl
```

The file names are `zfsim-<version>-cp39-abi3-<platform>.whl` with platform
`win_amd64`, `win_arm64`, `manylinux_2_17_x86_64.manylinux2014_x86_64`,
`manylinux_2_17_aarch64.manylinux2014_aarch64`, `macosx_10_12_x86_64` or
`macosx_11_0_arm64` (Apple silicon). Nothing else is needed: the driver, the
mock kernel and the harness are compiled into the wheel.

To try a pull request before it is released: download the `zfsim-wheels`
artifact from the PR's "zfsim wheels" CI run (version `<driver>.dev<run>`),
unzip it and `pip install` the wheel for your OS.

## Build and test

```bash
just sim-build      # dev build: cargo build + copy to python/zfsim/_native.pyd (.so)
just sim-test       # builds the extension and kext_tester, runs tests/
just sim-wheels     # all three release wheels into mock/sim/dist/, built in Docker
```

For development there is no install step: put `mock/sim/python` on `PYTHONPATH`.
`just sim-wheels` needs only Docker (mock/sim/docker/wheels.Dockerfile cross-builds
every platform on Linux with maturin, zig and cargo-xwin) and takes an optional
version, defaulting to the driver's (`kext_interface/version.txt`). CI runs the
same build on each published release (`.github/workflows/zfsim-wheels.yml`),
tests the Windows and Linux wheels from a clean install, and attaches all three
to the release.

## A scenario

```python
import os
from zfsim import Flow, Sim, wait_verdict

with Sim() as sim:                      # loads the driver; one Sim per process
    sim.serve(r"\\.\pipe\ZenithFence")  # full path of the agent's pipe (Unix: a socket path)
    assert sim.wait_agent(timeout=60)   # now start the agent
    flow = Flow("tcp", "10.0.0.5", 50000, "1.1.1.1", 443)
    assert sim.ale_connect(flow, pid=os.getpid()).absorb  # the OS starts a connection; it pends
    verdict = wait_verdict(sim, flow, timeout=10)         # the agent decides
    assert verdict is not None, "agent did not answer"
    outcome = sim.packet(flow, "outbound", b"data")       # the driver enforces it
```

A callout that pends returns at once, so a single-threaded script works.

## What a `Sim` offers

| | |
|---|---|
| Traffic (the OS) | `ale_connect`, `ale_accept`, `packet`, `packet_bytes`, `endpoint_close`, `resource_release` → `CalloutOutcome(action, absorb, permit, block)` |
| Agent | `serve(name)` → endpoint, `wait_agent(timeout)`, `agent_connected`, `next_event` / `next_command` (the tee), `send(raw_command)` |
| Driver state | `verdict_for(flow)` → `Verdict`, `packet_cache_len`, `active_conn_count`, `live_ids()`, `drain_injected()`, `reset()`, `filter_engine()` |

Options after the flow are keyword-only (`ale_connect(flow, pid=1234)`, not
`ale_connect(flow, 1234)`). Types and docs for the extension are in
`python/zfsim/_native.pyi`; keep it in sync with `src/lib.rs` and check with
`python -m mypy.stubtest zfsim._native`. Lint config is in `pyproject.toml`.

Helpers in Python:

- `zfsim.traffic`: `FlowPlan` and `run_flow` (authorize, wait for the verdict,
  data packets checked against the verdict, close, release), `replay_injected`
  (re-presents injected packets the way the OS would), and `random_flows(seed)`.
- `zfsim.payloads`: DNS query / response, TLS ClientHello, HTTP bytes.
- `zfsim.agents`: `PipeAgent` (a small agent in Python over the real pipe, what
  the tests in `tests/` attach; its policy answers each event with a verdict, raw
  command bytes or a list of them, to play a misbehaving agent too) and
  `start_kext_tester(name)` (the Go test agent).

## Fault injection

Every call the mock kernel answers succeeds unless a test arms a fault on it, which
is how the driver's error paths are reached (`tests/test_faults.py`):

```python
from zfsim import Sim, faults

faults.fail("create_device")            # the next IoCreateDevice fails...
try:
    Sim()                               # ...so driver_entry fails and Sim raises
except RuntimeError:
    pass

with Sim() as sim:
    sim.fail("reset_all_filters", count=3)        # STATUS_FWP_TXN_IN_PROGRESS three times
    sim.fail("clone_net_buffer", every=2)         # every 2nd packet copy fails
    sim.fail("inject_transport", probability=0.2, seed=7, status="STATUS_FWP_INJECT_HANDLE_CLOSING")
    ...
    sim.fault_stats()["reset_all_filters"]        # {"calls": 4, "failures": 3, "armed": False}
```

The operations (`faults.OPS`, documented in `_native.pyi`): `create_device`,
`ioqueue_new`, `filter_engine_open`, `commit`, `register_callout`, `worker_start`, `alloc_large` (any
allocation of 1 MiB or more), `pend_operation`, `clone_net_buffer`, `retreat`,
`inject_network`, `inject_transport`, `ioqueue_push`, `reset_all_filters`,
`unregister_filters`, `unregister_callouts`, `sleep`. Each fails the way its real
counterpart does, with the NTSTATUS given (an int or a name from `faults.STATUS`) or
its usual one. Faults are process-wide and can be armed before a `Sim` exists (for
the load); a `Sim` disarms them all when it closes or its load fails, and
`clear_faults()` also zeroes the counters. For the teardown, where GetLogs no longer
reaches the agent, `faults.take_driver_log()` reads the driver's log directly;
`faults.wfp_registered()` and `faults.engine_drop_report()` show what is registered
with WFP now and what the last unload left behind.
## Resource accounting (leaks and double frees)

<!-- ---- Resource accounting ---- -->
On real hardware Driver Verifier bugchecks when the driver unloads with
something still outstanding, or frees something twice. The mock kernel keeps the
same books (`mock/wdk/src/accounting.rs`): each mock call that hands the driver a
resource records it, the call that gives it back releases it, and a bad release
is recorded instead of crashing.

| | |
|---|---|
| `sim.resources()` | the books right now: `live` count per kind, `leaks` (live resources by the driver line that acquired them and the context it ran in), `errors` (double / unknown frees, a pended classify dropped unresolved, callouts unregistered with a classify pended, an IRP not completed, a callout leaving the NBL offset moved), and `heap` (the driver's pool allocations) |
| `zfsim.last_unload_report()` | the same, right after the last `Sim` closed: everything still live is a leak |

Kinds: `net_buffer_list` (a packet copy: NBL, net buffer, MDL and data),
`classify_pend`, `filter_held_connection`, `irp`, `event_queue_entry`, and the
per-driver `io_queue`, `device_object`, `symbolic_link`, `filter_engine_session`,
`sublayer`, `callout`, `filter`, `injection_handle`, `nbl_pool`, `system_thread`.
The driver heap is counted by the extension's global allocator: a block
allocated while driver code ran (a callout, an IRP, the maintenance routine,
`driver_entry`, the unload) is the driver's, wherever it is freed. The books
start empty at each load. `tests/test_leaks.py` asserts a clean unload for each
kind of scenario, and steady state under churn.

Every unload is checked, whoever runs the sim: a test, `just mock-serve` with a
real agent, or your own script. An unload that is not clean prints its problems
to the process's stderr when the `Sim` closes, for example:

```
zfsim: the driver (load #84) unloaded with 1 problem(s):
  8 driver heap block(s), 716 bytes, still allocated (irp:write: 8 block(s), 716 bytes)
(details: zfsim.last_unload_report(); ZF_LEAK_REPORT=off|print|fail)
```

`ZF_LEAK_REPORT` (or `zfsim.set_leak_report()`) chooses what happens: `print`
(the default), `fail` (printed, and `Sim.close()` / the end of the `with Sim()`
block raises `RuntimeError`), or `off`. `zfsim.last_unload_problems()` returns
the same lines. Blocks an earlier load leaked are not counted against a later
one, even when the later one frees them (the driver's statics outlive an unload
in this process).
<!-- ---- end resource accounting ---- -->

## A real agent

```bash
just mock-serve     # scripts/serve.py: one DNS lookup + HTTPS connection per second
just sim-attach     # kext_tester, or nexufend built with `just agent build-mock-kext`
```

`serve.py` takes no arguments. Every second it looks up the next site in
`SITES` for real: the query rides the pended ALE connect to the agent, and once
allowed it goes to the machine's resolver; the real response is then presented
inbound. Next comes a faked HTTPS connection to the address in the answer, with
a ClientHello naming the site. All of it carries the script's own PID, so the
agent attributes it to a real process. Each step, and every event and verdict
between driver and agent, is logged. The driver is reloaded for each agent
session.

For your own scenarios against the real agent, write a script around
`sim.serve()` the same way; `serve.py` is the example.

## Notes

- One `Sim` at a time per process (the driver is a global). Opening a second
  one raises.
- A driver panic takes the Python process down with it.
- An event's `payload` is the pended packet from its IP header on.
