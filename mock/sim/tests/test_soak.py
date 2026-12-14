"""Seeded long runs: random operations against the driver, checked step by step against a model.

`soak_model.py` holds the reference model (what the driver should do with each operation, rule by
rule, with the driver code each rule encodes), the operation generator and the runner. This file
runs seeds, each in a process of its own: the driver is a process-wide global, a run moves the
clock (which stays moved for the process), and a driver panic takes the process down, so the parent
reports the seed and the trace of the last steps instead of dying with it.

Every step is checked: the callout's outcome, the events the agent got (kind, id, pid, direction,
flow, payload, counters), the packets injected (count, direction, layer, bytes), the pended ids, the
active connection count, the verdicts of the flows the step touched, and on GetLogs /
PrintMemoryStats the driver's log lines and a full dump of its connection cache. Every pended
packet must be released exactly once (by its verdict, the 30 s timeout of a pended ALE operation, or
Shutdown), and nothing is pended after Shutdown.

Runs:

    just sim-build && just sim-build-agent
    PYTHONPATH=./mock/sim/python python -m unittest mock/sim/tests/test_soak.py   # default seeds
    ZF_SOAK=1 ... python -m unittest mock/sim/tests/test_soak.py                     # long runs

One seed, in this process, printing each step (for reproducing a failure):

    PYTHONPATH=./mock/sim/python python mock/sim/tests/test_soak.py --seed 1234 --steps 800 -v

Environment: `ZF_SOAK=1` long runs; `ZF_SOAK_SEEDS` (count, default 40) and `ZF_SOAK_STEPS`
(default 3000) size them; `ZF_SOAK_JOBS` runs seeds in parallel (default 1);
`ZF_SOAK_STRICT=1` turns off the model's allowances for known driver issues
(`soak_model.KNOWN_ISSUES`), so seeds fail where they hit one.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

DEFAULT_SEEDS = [1, 2, 3, 4, 5]
DEFAULT_STEPS = 400
SEED_TIMEOUT = 600


def run_seed_subprocess(
    seed: int, steps: int, strict: bool = False, script: str | None = None
) -> tuple[bool, str, float]:
    """Runs one seed (or one regression `script`) in a fresh interpreter. Returns (passed,
    report, seconds)."""
    fd, trace = tempfile.mkstemp(prefix=f"zf-soak-{script or seed}-", suffix=".log")
    os.close(fd)
    command = [sys.executable, str(Path(__file__).resolve()), "--seed", str(seed), "--steps", str(steps)]
    command += ["--trace", trace]
    if script:
        command += ["--script", script]
    if strict:
        command.append("--strict")
    env = dict(os.environ)
    paths = [str(HERE.parent / "python"), str(HERE), env.get("PYTHONPATH")]
    env["PYTHONPATH"] = os.pathsep.join(filter(None, paths))
    started = time.monotonic()
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=SEED_TIMEOUT, env=env)
        code, out = result.returncode, result.stdout + result.stderr
    except subprocess.TimeoutExpired as err:
        code = "timeout"
        out = f"seed {seed} timed out after {SEED_TIMEOUT} s\n{err.stdout or ''}{err.stderr or ''}"
    elapsed = time.monotonic() - started
    if code == 0:
        os.unlink(trace)
        return True, out, elapsed
    try:
        tail = Path(trace).read_text().splitlines()[-40:]
    except OSError:
        tail = []
    what = f"script {script}" if script else f"seed {seed} ({steps} steps)"
    again = f"--script {script}" if script else f"--seed {seed} --steps {steps}"
    report = (
        f"{what} failed, exit code {code}, after {elapsed:.1f} s\n{out}\n"
        f"trace {trace}, last steps:\n" + "\n".join(f"  {line}" for line in tail)
        + f"\nreproduce: PYTHONPATH=./mock/sim/python python mock/sim/tests/test_soak.py {again}"
    )
    return False, report, elapsed


# ---- Regression scripts -------------------------------------------------------------------------
#
# Minimal operation sequences, shrunk by hand from failing seeds or written for a rule a random run
# reaches rarely. They go through the same runner and model as the seeds (every step checked), in a
# process of their own. A script for a driver bug runs with the model strict (no allowance for
# known issues, `soak_model.KNOWN_ISSUES`) and is an expected failure until the driver is fixed. A
# script for questionable behaviour pins what the driver does now: the model encodes it, and the
# rule it names is where to change the model once the behaviour is decided.


def _scripts():
    from soak_model import LONG_JUMP_QUANTA, TCP, UDP, Op, make_key

    web = make_key(TCP, "10.0.0.1", 40000, "93.184.215.14", 443)
    dns = make_key(UDP, "10.0.0.1", 40001, "93.184.215.14", 4000)

    def connect(key, plan, pid=7, payload=b"", reauth=False):
        return Op("connect", {"key": key, "pid": pid, "reauth": reauth, "payload": payload, "plan": plan})

    def packet(key, direction, plan=None, payload=b"data"):
        return Op("packet", {"key": key, "direction": direction, "payload": payload, "plan": plan})

    many = [make_key(TCP, "10.0.0.1", 41000 + i, "93.184.215.14", 443) for i in range(150)]

    return {
        # Driver bug. A connection that saw no traffic for over its stale window (TCP: 2 h 4 min)
        # ends (its port is released: connection_end #1), and the agent's next
        # CleanEndedConnections, within the minute an ended connection is kept, evicts it as stale
        # and reports it again (connection_end #2 for the same connection, connection_cache.rs:245
        # has no `!has_ended()`). The model (strict) expects the ended connection to be left alone.
        "stale_eviction_reports_ended_again": [
            connect(web, plan=3),
            Op("clock_jump", {"quanta": LONG_JUMP_QUANTA}),  # 7470 s: stale
            Op("resource_release", {"proto": TCP, "port": 40000, "v6": False}),  # end, reported
            Op("clean_ended"),  # reported again
        ],
        # Questionable. get_verdict finds ENDED connections (connection_cache.rs:353), so a new
        # connection with the same 5-tuple, within the minute the ended one is kept, gets the old
        # verdict at ALE without the agent hearing of it (Model.ale_connect), and its traffic is
        # counted on the ended connection, which GetConnectionsUpdate no longer reports.
        "reused_tuple_gets_the_ended_verdict": [
            connect(dns, plan=5, payload=b"query"),
            Op("endpoint_close", {"key": dns, "pid": 7}),
            connect(dns, plan=3, pid=99, payload=b"again"),  # blocked at once, no event
            packet(dns, "outbound"),  # blocked, counted on the ended connection
            Op("get_connections_update", {"cursor": None}),  # not reported (ended)
            Op("memory_stats"),
        ],
        # Questionable. Verdict 0 (Undecided) is in range, so the driver takes it (device.rs:333):
        # the pended connect is released blocked, but the connection stays undecided, so the OS's
        # re-classification of the released connect is permitted (info-only event) and its packets
        # go to the agent one by one (Model.verdict, Model.ale_connect).
        "agent_answers_undecided": [
            connect(dns, plan=0, payload=b"query"),
            connect(dns, plan=None, reauth=True),  # the OS re-authorizes it: permitted
            packet(dns, "outbound", plan=3),  # asked again, packet by packet
            Op("memory_stats"),
        ],
        # Questionable. A per-packet verdict sets the connection's verdict (device.rs:343), so an
        # answer to a packet held under a temporary verdict, arriving after an UpdateV4 changed
        # the connection's rule, undoes the update (Model.verdict).
        "late_packet_verdict_overrides_update": [
            connect(web, plan=2),  # temporary accept: each packet goes to the agent
            packet(web, "outbound", plan=None),  # held (id 2)
            Op("update", {"key": web, "verdict": 5}),  # the rule changed: permanent block
            Op("late_verdict", {"id": 2, "verdict": 2}),  # the old answer lands: Accept again
            packet(web, "outbound", plan=None),  # not blocked: to the agent again
        ],
        # A flow the cache forgot (packet_callouts.rs:290, Model.packet). An idle TCP connection is
        # evicted as stale after 2 h 4 min while its socket stays open. Its inbound packets then
        # pass unexamined (no entry: on to ALE), until its next outbound packet, which is cached
        # undecided with pid 0 and sent to the agent; the agent's verdict then holds both ways.
        # Same after a ClearCache.
        "outbound_packet_without_entry": [
            connect(web, plan=3),
            Op("clock_jump", {"quanta": LONG_JUMP_QUANTA}),  # 7470 s: stale
            Op("clean_ended"),  # evicted as stale, reported ended
            packet(web, "inbound", plan=3),  # permitted, nothing cached
            packet(web, "outbound", plan=5),  # cached undecided, to the agent: PermanentBlock
            packet(web, "inbound", plan=3),  # blocked
            connect(dns, plan=3, payload=b"q"),
            Op("clear_cache"),
            packet(dns, "outbound", plan=3),  # cached undecided, to the agent: PermanentAccept
            Op("memory_stats"),
        ],
        # A connect the agent does not answer in time (device.rs:197 resolve_unanswered, 30 s).
        # The outbound one is released and stays undecided, so its packets go to the agent, and
        # the copies held at the packet layer do not expire: a late verdict still lets them out.
        # The inbound one is released FAILED. MemStats counts only the two connects as expired.
        "unanswered_connect_goes_on": [
            connect(dns, plan=None, payload=b"query"),  # held (id 1)
            packet(dns, "outbound", plan=None),  # undecided: held at the packet layer (id 2)
            Op("accept", {"key": web, "pid": 9, "reauth": False, "payload": b"hello", "plan": None}),
            Op("clock_jump", {"quanta": 1}),  # ids 1 and 3 expire, id 2 stays
            packet(dns, "outbound", plan=None),  # still undecided: held (id 4)
            Op("accept", {"key": web, "pid": 9, "reauth": True, "payload": b"again", "plan": None}),
            Op("memory_stats"),
            Op("late_verdict", {"id": 2, "verdict": 2}),  # the copy goes out
            Op("late_verdict", {"id": 4, "verdict": 3}),
            Op("get_logs"),
        ],
        # A rule random runs rarely reach: at most 100 stale evictions per IP version per
        # CleanEndedConnections (connection_cache.rs:18), the rest on the next call.
        "stale_eviction_cap": [connect(key, plan=3) for key in many]
        + [
            Op("clock_jump", {"quanta": LONG_JUMP_QUANTA}),  # 7470 s: all 150 stale
            Op("clean_ended"),
            Op("clean_ended"),
            Op("memory_stats"),
        ],
    }


SCRIPT_NAMES = [
    "stale_eviction_reports_ended_again",
    "reused_tuple_gets_the_ended_verdict",
    "agent_answers_undecided",
    "late_packet_verdict_overrides_update",
    "outbound_packet_without_entry",
    "unanswered_connect_goes_on",
    "stale_eviction_cap",
]


class RegressionTests(unittest.TestCase):
    def run_script(self, name: str, strict: bool = False) -> None:
        passed, report, _ = run_seed_subprocess(1, 0, strict=strict, script=name)
        if not passed:
            self.fail(report)

    # ZF-07 (docs/sim-findings.md)
    @unittest.expectedFailure  # driver bug: connection_cache.rs:245 evicts ended connections as stale
    def test_stale_eviction_reports_ended_again(self):
        self.run_script("stale_eviction_reports_ended_again", strict=True)

    def test_stale_eviction_reports_ended_again_as_today(self):
        # The same script with the model's allowance: shows the second report is the only
        # difference.
        self.run_script("stale_eviction_reports_ended_again")

    # ZF-04 (docs/sim-findings.md)
    def test_reused_tuple_gets_the_ended_verdict(self):
        self.run_script("reused_tuple_gets_the_ended_verdict")

    # ZF-23 (docs/sim-findings.md)
    def test_agent_answers_undecided(self):
        self.run_script("agent_answers_undecided")

    # ZF-18 (docs/sim-findings.md)
    def test_late_packet_verdict_overrides_update(self):
        self.run_script("late_packet_verdict_overrides_update")

    # ZF-05 (docs/sim-findings.md)
    def test_outbound_packet_without_entry(self):
        self.run_script("outbound_packet_without_entry")

    def test_unanswered_connect_goes_on(self):
        self.run_script("unanswered_connect_goes_on")

    def test_stale_eviction_cap(self):
        self.run_script("stale_eviction_cap")


class SoakTests(unittest.TestCase):
    def run_seeds(self, seeds: list[int], steps: int, jobs: int = 1) -> None:
        strict = os.environ.get("ZF_SOAK_STRICT") == "1"
        failures = []
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            for seed, (passed, report, seconds) in zip(
                seeds, pool.map(lambda s: run_seed_subprocess(s, steps, strict), seeds)
            ):
                if not passed:
                    failures.append(report)
        if failures:
            self.fail(f"{len(failures)} of {len(seeds)} seeds failed\n\n" + "\n\n".join(failures))

    def test_default_seeds(self):
        self.run_seeds(DEFAULT_SEEDS, DEFAULT_STEPS)

    @unittest.skipUnless(os.environ.get("ZF_SOAK") == "1", "long runs: set ZF_SOAK=1")
    def test_long_runs(self):
        count = int(os.environ.get("ZF_SOAK_SEEDS", "40"))
        steps = int(os.environ.get("ZF_SOAK_STEPS", "3000"))
        jobs = int(os.environ.get("ZF_SOAK_JOBS", "1"))
        first = int(os.environ.get("ZF_SOAK_FIRST_SEED", "1000"))
        self.run_seeds(list(range(first, first + count)), steps, jobs)

    def test_same_seed_same_operations(self):
        # The operations come from the seed and the model alone: replaying the model without a
        # driver gives the same sequence twice.
        from soak_model import Generator, Model

        def ops(seed):
            model = Model()
            gen = Generator(seed, model)
            return [gen.next().describe() for _ in range(300)]

        self.assertEqual(ops(77), ops(77))
        self.assertNotEqual(ops(77), ops(78))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Run one soak seed in this process.")
    parser.add_argument("--seed", type=int, default=1, help="the seed (a script: only after Shutdown)")
    parser.add_argument("--steps", type=int, default=DEFAULT_STEPS)
    parser.add_argument("--trace", help="append each step to this file (survives a crash)")
    parser.add_argument("--strict", action="store_true", help="no allowances for known driver issues")
    parser.add_argument("--script", choices=SCRIPT_NAMES, help="play a regression script instead")
    parser.add_argument("-v", "--verbose", action="store_true", help="print each step")
    args = parser.parse_args(argv)

    from soak_model import Runner, SoakMismatch, TimingAssumptionError

    ops = _scripts()[args.script] if args.script else None

    trace_file = open(args.trace, "a", buffering=1) if args.trace else None

    def trace(line: str) -> None:
        if trace_file:
            trace_file.write(line + "\n")
        if args.verbose:
            print(line, flush=True)

    strict = args.strict or os.environ.get("ZF_SOAK_STRICT") == "1"
    runner = Runner(args.seed, args.steps, trace=trace, strict=strict, ops=ops, name=args.script)
    started = time.monotonic()
    try:
        stats = runner.run()
    except SoakMismatch as err:
        print(err, flush=True)
        return 1
    except TimingAssumptionError as err:
        print(f"TIMING: {err}", flush=True)
        return 3
    finally:
        if trace_file:
            trace_file.close()
    what = f"script {args.script}" if args.script else f"seed {args.seed}: {args.steps} steps"
    print(f"{what} OK in {time.monotonic() - started:.1f} s; ops {stats}")
    return 0


if __name__ == "__main__":
    if any(arg.split("=")[0] in ("--seed", "--script") for arg in sys.argv[1:]):
        sys.exit(main(sys.argv[1:]))
    unittest.main()
