//! Fault injection from Python: arm a failure on one mock kernel operation (mock/wdk `fault`), read
//! the counters, and the observations the error-path tests need (the driver log read directly,
//! the live WFP registration, and what the last unload left registered).
//!
//! The functions are module-level (`zfsim._native.fail`, ...) so a fault can be armed before a
//! `Sim` exists, for the driver's load; `Sim.fail` / `Sim.clear_faults` / `Sim.fault_stats` are the
//! same calls. A `Sim` disarms every fault when it closes or its load fails (the counters stay until
//! `clear_faults`).
//!
//! Also the process's global allocator, which can fail the large allocations (`alloc_large`).


use mock_wdk::fault::{self, Op, Rule};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyDict;

fn parse_op(name: &str) -> PyResult<Op> {
    Op::from_name(name).ok_or_else(|| {
        let known: Vec<&str> = Op::ALL.iter().map(|op| op.name()).collect();
        PyValueError::new_err(format!("unknown fault operation {name:?}; known: {}", known.join(", ")))
    })
}

fn parse_status(status: Option<&Bound<'_, PyAny>>) -> PyResult<Option<i32>> {
    let Some(status) = status else {
        return Ok(None);
    };
    if let Ok(value) = status.extract::<i64>() {
        if value == 0 || value < i64::from(i32::MIN) || value > i64::from(u32::MAX) {
            return Err(PyValueError::new_err(format!("bad NTSTATUS {value:#x}")));
        }
        return Ok(Some(value as u32 as i32));
    }
    let name: String = status.extract()?;
    fault::STATUS_NAMES
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, value)| Some(*value))
        .ok_or_else(|| PyValueError::new_err(format!("unknown NTSTATUS name {name:?}")))
}

/// Arms a fault on `op`. With none of `count`, `every`, `probability` the next call fails once.
#[pyfunction]
#[pyo3(signature = (op, *, count=None, every=None, probability=None, seed=0, skip=0, status=None))]
#[allow(clippy::too_many_arguments)]
pub fn fail(
    op: &str,
    count: Option<u64>,
    every: Option<u64>,
    probability: Option<f64>,
    seed: u64,
    skip: u64,
    status: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    let op = parse_op(op)?;
    if count == Some(0) {
        return Err(PyValueError::new_err("count must be at least 1"));
    }
    if every == Some(0) {
        return Err(PyValueError::new_err("every must be at least 1"));
    }
    if let Some(p) = probability {
        if !(p > 0.0 && p <= 1.0) {
            return Err(PyValueError::new_err(format!("probability must be in (0, 1], not {p}")));
        }
    }
    let count = if count.is_none() && every.is_none() && probability.is_none() {
        Some(1)
    } else {
        count
    };
    fault::arm(
        op,
        Rule {
            status: parse_status(status)?.unwrap_or_else(|| op.default_status()),
            skip,
            every: every.unwrap_or(1),
            probability,
            seed,
            count,
        },
    );
    Ok(())
}

/// Disarms every fault, zeroes the counters and forgets the last engine drop report.
#[pyfunction]
pub fn clear_faults() {
    fault::reset();
}

/// `{op: {"calls": int, "failures": int, "armed": bool}}` for every operation.
#[pyfunction]
pub fn fault_stats(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    let out = PyDict::new(py);
    for (op, calls, failures, armed) in fault::stats() {
        let entry = PyDict::new(py);
        entry.set_item("calls", calls)?;
        entry.set_item("failures", failures)?;
        entry.set_item("armed", armed)?;
        out.set_item(op.name(), entry)?;
    }
    Ok(out)
}

/// The operations a fault can be armed on.
#[pyfunction]
pub fn fault_ops() -> Vec<&'static str> {
    Op::ALL.iter().map(|op| op.name()).collect()
}

/// The NTSTATUS names `fail(status=...)` accepts, with their values.
#[pyfunction]
pub fn fault_statuses(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    let out = PyDict::new(py);
    for (name, value) in fault::STATUS_NAMES {
        out.set_item(name, value as u32)?;
    }
    Ok(out)
}

/// Every line the driver logged since the last GetLogs, read directly: `[(severity, text)]`.
#[pyfunction]
pub fn take_driver_log() -> Vec<(u8, String)> {
    driver_harness::faults::take_driver_log()
}

/// `(filters, callouts)` the loaded driver has registered with WFP right now, or `None`.
#[pyfunction]
pub fn wfp_registered() -> Option<(usize, usize)> {
    driver_harness::faults::wfp_registered()
}

/// What the last unloaded (or failed to load) driver left registered once its filter engine was
/// dropped: `{"filters_left": int, "callouts_left": int}`, or `None` if none was dropped yet.
#[pyfunction]
pub fn engine_drop_report(py: Python<'_>) -> PyResult<Option<Bound<'_, PyDict>>> {
    let Some(report) = fault::last_engine_drop() else {
        return Ok(None);
    };
    let out = PyDict::new(py);
    out.set_item("filters_left", report.filters_left)?;
    out.set_item("callouts_left", report.callouts_left)?;
    Ok(Some(out))
}

/// Registers the module-level functions.
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(fail, m)?)?;
    m.add_function(wrap_pyfunction!(clear_faults, m)?)?;
    m.add_function(wrap_pyfunction!(fault_stats, m)?)?;
    m.add_function(wrap_pyfunction!(fault_ops, m)?)?;
    m.add_function(wrap_pyfunction!(fault_statuses, m)?)?;
    m.add_function(wrap_pyfunction!(take_driver_log, m)?)?;
    m.add_function(wrap_pyfunction!(wfp_registered, m)?)?;
    m.add_function(wrap_pyfunction!(engine_drop_report, m)?)?;
    Ok(())
}

/// Disarms every fault, keeping the counters (a `Sim` closing, or its load failing).
pub fn disarm_all() {
    fault::disarm_all();
}

// ---- Large allocations ---------------------------------------------------

/// Allocations at least this large are `alloc_large` calls. Nothing the sim or the driver does per
/// packet comes near it; at load the connection cache's port arrays and the packet cache's
/// preallocation do.
const LARGE: usize = 1 << 20;

/// Whether an armed `alloc_large` fault fails an allocation of `size` bytes, as a failed
/// ExAllocatePool2 would. Asked by the extension's one global allocator (`accounting.rs`) before
/// it allocates. Small allocations never consult the registry, so the registry's own (small,
/// rare) allocations cannot recurse into it.
pub fn fail_large(size: usize) -> bool {
    size >= LARGE && fault::check(Op::AllocLarge).is_some()
}
