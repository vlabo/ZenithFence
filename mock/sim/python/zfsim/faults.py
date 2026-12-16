"""Fault injection: make one mock kernel operation fail the way the real one can.

Every inject, clone, pend, filter-engine transaction and allocation in the mock WDK succeeds
unless a fault is armed on it, so this is how a script reaches the driver's error paths:

    from zfsim import Sim, faults

    faults.fail("create_device")                 # the next IoCreateDevice fails ...
    try:
        Sim()                                    # ... so driver_entry fails and Sim raises
    except RuntimeError:
        pass

    with Sim() as sim:
        sim.fail("reset_all_filters", count=3)   # STATUS_FWP_TXN_IN_PROGRESS, three times
        ...
        print(sim.fault_stats()["reset_all_filters"])   # {"calls": 4, "failures": 3, ...}

`fail(op, *, count=None, every=None, probability=None, seed=0, skip=0, status=None)`:

- `op`: one of `OPS` (see `_native.pyi` for what each one models).
- With none of `count` / `every` / `probability`, the next call fails once.
- `count`: disarm after this many failures (without it, `every` / `probability` stay armed).
- `every`: fail only every k-th call; `probability`: fail each eligible call with this seeded
  probability (`seed`); `skip`: let the first calls through. Counting starts when armed.
- `status`: the NTSTATUS (an int, or a name from `STATUS`); defaults to the operation's usual one.

Faults are process-wide (the driver is a global). A `Sim` disarms them all when it closes or its
load fails; `clear_faults()` also zeroes the counters.
"""
from __future__ import annotations

from ._native import (
    clear_faults,
    engine_drop_report,
    fail,
    fault_ops,
    fault_stats,
    fault_statuses,
    take_driver_log,
    wfp_registered,
)

__all__ = [
    "OPS",
    "STATUS",
    "clear_faults",
    "engine_drop_report",
    "fail",
    "fault_stats",
    "take_driver_log",
    "wfp_registered",
]

OPS: list[str] = fault_ops()
"""The operations a fault can be armed on."""

STATUS: dict[str, int] = fault_statuses()
"""NTSTATUS names `fail(status=...)` accepts, with their values."""
