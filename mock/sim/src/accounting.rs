//! Resource accounting exposed to Python: `Sim.resources()` and
//! `zfsim.last_unload_report()`.
//!
//! Two sources:
//!
//! * the mock kernel's books (`mock_wdk::accounting`): every kernel resource the
//!   driver acquired and has not released (packet copies, pended classifies,
//!   IRPs, callouts, filters, the device object, ...), and every bad release;
//! * the **driver heap**: a tracking global allocator for this extension. The
//!   driver's `alloc` (Box, Vec, ...) goes through the host's global allocator
//!   in the mock build, where the kernel build routes it to
//!   `ExAllocatePool2`/`ExFreePoolWithTag` (wdk's `WindowsAllocator`). Every
//!   block gets a small header recording the driver context that was running
//!   when it was allocated (the thread-local tag `mock_wdk::accounting` keeps:
//!   which callout, IRP, worker routine, driver_entry or unload). A block
//!   allocated in driver context is the driver's pool allocation, wherever it is
//!   freed later; everything else (pyo3, the harness, the pipe pumps, the
//!   books) is not counted. Trade-offs: attribution is by context, not by call
//!   stack, so a block the mock kernel allocates on the driver's behalf inside a
//!   callout counts as the driver's (that is how the kernel would see it too,
//!   except for host bookkeeping, which the mock suspends explicitly); a block
//!   the driver allocates while the harness calls into it outside any context
//!   (only `Sim.reset()` does) is missed. The header costs 16 bytes per
//!   allocation of the whole extension. A second free of a block is detected by
//!   its header (and the block is then not freed again, so the process
//!   survives), but only while the freed memory was not reused.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;

use mock_wdk::accounting::{self as books, Snapshot, CONTEXT_NAMES};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

// ---------------------------------------------------------------------------
// Tracking allocator
// ---------------------------------------------------------------------------

const MAGIC_LIVE: u32 = 0x5A46_A110;
const MAGIC_FREED: u32 = 0x5A46_DEAD;
/// Header size; the header sits right before the returned pointer.
const HEADER: usize = 16;
const CONTEXTS: usize = 16;

#[repr(C)]
struct Header {
    size: usize,
    magic: u32,
    context: u16,
    _pad: u16,
}

const _: () = assert!(core::mem::size_of::<Header>() == HEADER);
const _: () = assert!(CONTEXT_NAMES.len() <= CONTEXTS);

static LIVE_ALLOCS: [AtomicI64; CONTEXTS] = [const { AtomicI64::new(0) }; CONTEXTS];
static LIVE_BYTES: [AtomicI64; CONTEXTS] = [const { AtomicI64::new(0) }; CONTEXTS];
static TOTAL_ALLOCS: [AtomicU64; CONTEXTS] = [const { AtomicU64::new(0) }; CONTEXTS];
static DOUBLE_FREES: [AtomicU64; CONTEXTS] = [const { AtomicU64::new(0) }; CONTEXTS];
static UNKNOWN_FREES: AtomicU64 = AtomicU64::new(0);

struct TrackingAllocator;

#[global_allocator]
static GLOBAL: TrackingAllocator = TrackingAllocator;

/// The layout of the whole block (header room + the caller's), and the offset
/// of the caller's pointer in it. The offset is a multiple of the alignment, so
/// the caller's pointer stays aligned.
fn outer(layout: Layout) -> Option<(Layout, usize)> {
    let offset = layout.align().max(HEADER);
    let size = layout.size().checked_add(offset)?;
    let outer = Layout::from_size_align(size, layout.align().max(HEADER)).ok()?;
    Some((outer, offset))
}

fn context_slot() -> usize {
    (books::current_context() as usize).min(CONTEXTS - 1)
}

fn count(context: usize, allocs: i64, bytes: i64) {
    LIVE_ALLOCS[context].fetch_add(allocs, Ordering::Relaxed);
    LIVE_BYTES[context].fetch_add(bytes, Ordering::Relaxed);
}

impl TrackingAllocator {
    unsafe fn allocate(&self, layout: Layout, zeroed: bool) -> *mut u8 {
        // ---- Fault injection ---- (an armed `alloc_large` fails a large allocation)
        if crate::faults::fail_large(layout.size()) {
            return core::ptr::null_mut();
        }
        let Some((outer, offset)) = outer(layout) else {
            return core::ptr::null_mut();
        };
        let base = if zeroed { System.alloc_zeroed(outer) } else { System.alloc(outer) };
        if base.is_null() {
            return base;
        }
        let ptr = base.add(offset);
        let context = context_slot();
        (ptr.sub(HEADER) as *mut Header).write(Header {
            size: layout.size(),
            magic: MAGIC_LIVE,
            context: context as u16,
            _pad: 0,
        });
        count(context, 1, layout.size() as i64);
        TOTAL_ALLOCS[context].fetch_add(1, Ordering::Relaxed);
        ptr
    }
}

unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.allocate(layout, false)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.allocate(layout, true)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let Some((outer, offset)) = outer(layout) else {
            UNKNOWN_FREES.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let header = ptr.sub(HEADER) as *mut Header;
        match (*header).magic {
            MAGIC_LIVE => {
                let context = ((*header).context as usize).min(CONTEXTS - 1);
                count(context, -1, -((*header).size as i64));
                (*header).magic = MAGIC_FREED;
                System.dealloc(ptr.sub(offset), outer);
            }
            // Freed before: record it and leave the memory alone.
            MAGIC_FREED => {
                let context = ((*header).context as usize).min(CONTEXTS - 1);
                DOUBLE_FREES[context].fetch_add(1, Ordering::Relaxed);
            }
            // Not ours, or its header was overwritten: leak it rather than
            // hand the system allocator a bad pointer.
            _ => {
                UNKNOWN_FREES.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let header = ptr.sub(HEADER) as *mut Header;
        let (Some((outer, offset)), MAGIC_LIVE) = (outer(layout), (*header).magic) else {
            // Bad block: hand out a fresh one with the old bytes, keep the old.
            if (*header).magic == MAGIC_FREED {
                let context = ((*header).context as usize).min(CONTEXTS - 1);
                DOUBLE_FREES[context].fetch_add(1, Ordering::Relaxed);
            } else {
                UNKNOWN_FREES.fetch_add(1, Ordering::Relaxed);
            }
            let new = self.alloc(Layout::from_size_align_unchecked(new_size, layout.align()));
            if !new.is_null() {
                core::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
            }
            return new;
        };
        // ---- Fault injection ---- (growing into a large allocation can fail too)
        if new_size > layout.size() && crate::faults::fail_large(new_size) {
            return core::ptr::null_mut();
        }
        let Some(new_outer_size) = new_size.checked_add(offset) else {
            return core::ptr::null_mut();
        };
        let base = System.realloc(ptr.sub(offset), outer, new_outer_size);
        if base.is_null() {
            return base;
        }
        let new = base.add(offset);
        let header = new.sub(HEADER) as *mut Header;
        let context = ((*header).context as usize).min(CONTEXTS - 1);
        count(context, 0, new_size as i64 - (*header).size as i64);
        (*header).size = new_size;
        new
    }
}

// ---------------------------------------------------------------------------
// Driver heap statistics
// ---------------------------------------------------------------------------

/// The driver heap (blocks allocated in a driver context), per context.
#[derive(Clone, Default)]
struct Heap {
    allocs: [i64; CONTEXTS],
    bytes: [i64; CONTEXTS],
    total_allocs: [u64; CONTEXTS],
    double_frees: [u64; CONTEXTS],
    unknown_frees: u64,
}

impl Heap {
    fn now() -> Self {
        let mut heap = Heap::default();
        for context in 0..CONTEXTS {
            heap.allocs[context] = LIVE_ALLOCS[context].load(Ordering::Relaxed);
            heap.bytes[context] = LIVE_BYTES[context].load(Ordering::Relaxed);
            heap.total_allocs[context] = TOTAL_ALLOCS[context].load(Ordering::Relaxed);
            heap.double_frees[context] = DOUBLE_FREES[context].load(Ordering::Relaxed);
        }
        heap.unknown_frees = UNKNOWN_FREES.load(Ordering::Relaxed);
        heap
    }
}

/// Book-keeping of the current load: the driver heap when it began.
#[derive(Clone, Default)]
struct Generation {
    heap_at_load: Heap,
}

static GENERATION: Mutex<Option<Generation>> = Mutex::new(None);
static LAST_REPORT: Mutex<Option<(Snapshot, Heap, Heap)>> = Mutex::new(None);

/// Starts the books of a new load. Call before loading the driver.
pub fn begin() {
    books::begin_generation();
    *GENERATION.lock().unwrap_or_else(|p| p.into_inner()) = Some(Generation {
        heap_at_load: Heap::now(),
    });
}

fn heap_at_load() -> Heap {
    GENERATION
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .map(|generation| generation.heap_at_load.clone())
        .unwrap_or_default()
}

/// Keeps the state of the books right after the driver unloaded, for
/// `last_unload_report()`, and reports an unclean unload as the leak report
/// mode says (see [`LeakMode`]). Returns the report text when the unload was
/// unclean and the mode is `fail`, for `Sim.close()` to raise.
pub fn capture_unload_report() -> Option<String> {
    let (snapshot, heap, at_load) = (books::snapshot(), Heap::now(), heap_at_load());
    let problems = describe(&snapshot, &heap, &at_load);
    let generation = snapshot.generation;
    *LAST_REPORT.lock().unwrap_or_else(|p| p.into_inner()) = Some((snapshot, heap, at_load));
    if problems.is_empty() {
        return None;
    }
    let mode = leak_mode();
    if mode == LeakMode::Off {
        return None;
    }
    let text = format!(
        "zfsim: the driver (load #{generation}) unloaded with {} problem(s):\n  {}\n\
         (details: zfsim.last_unload_report(); ZF_LEAK_REPORT=off|print|fail)",
        problems.len(),
        problems.join("\n  ")
    );
    // Straight to the process's stderr, not Python's: visible whoever runs the
    // sim (a test, `just mock-serve` with a real agent, a script) and whatever
    // Python does with sys.stderr.
    eprintln!("{text}");
    (mode == LeakMode::Fail).then_some(text)
}

// ---------------------------------------------------------------------------
// The leak report
// ---------------------------------------------------------------------------

/// What an unclean unload does. Set by `ZF_LEAK_REPORT` (`off`, `print` or
/// `fail`; default `print`) or `zfsim.set_leak_report()`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LeakMode {
    /// Nothing is reported; `last_unload_report()` still has the books.
    Off,
    /// The report is printed to stderr.
    Print,
    /// Printed, and `Sim.close()` (or the `with` block) raises `RuntimeError`.
    Fail,
}

impl LeakMode {
    fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "off" | "0" | "none" => Some(LeakMode::Off),
            "print" | "1" | "" => Some(LeakMode::Print),
            "fail" | "raise" | "error" => Some(LeakMode::Fail),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            LeakMode::Off => "off",
            LeakMode::Print => "print",
            LeakMode::Fail => "fail",
        }
    }
}

/// The mode set by `set_leak_report`, or `None` to follow `ZF_LEAK_REPORT`.
static LEAK_MODE: Mutex<Option<LeakMode>> = Mutex::new(None);

fn leak_mode() -> LeakMode {
    if let Some(mode) = *LEAK_MODE.lock().unwrap_or_else(|p| p.into_inner()) {
        return mode;
    }
    match std::env::var("ZF_LEAK_REPORT") {
        Ok(value) => LeakMode::parse(&value).unwrap_or_else(|| {
            eprintln!("zfsim: ZF_LEAK_REPORT={value:?} is not off, print or fail; using print");
            LeakMode::Print
        }),
        Err(_) => LeakMode::Print,
    }
}

/// One line per problem in an unload report: an accounting error, a kind of
/// kernel resource still live (with where it was acquired), driver heap blocks
/// still allocated, freed twice or freed without being allocated. Empty for a
/// clean unload.
fn describe(snapshot: &Snapshot, heap: &Heap, at_load: &Heap) -> Vec<String> {
    let mut problems: Vec<String> = snapshot
        .errors
        .iter()
        .map(|error| {
            let acquired = if error.acquired_at.is_empty() { "?" } else { error.acquired_at.as_str() };
            format!(
                "{}: {} #{} at {} in {} (acquired at {}): {}",
                error.error, error.kind, error.id, error.site, error.context, acquired, error.detail
            )
        })
        .collect();
    if snapshot.errors_dropped > 0 {
        problems.push(format!("{} more accounting error(s) not kept", snapshot.errors_dropped));
    }
    for (kind, count) in &snapshot.live {
        if *count == 0 {
            continue;
        }
        let sites: Vec<String> = snapshot
            .live_groups
            .iter()
            .filter(|group| group.kind == *kind)
            .map(|group| format!("{} acquired at {} in {}", group.count, group.site, group.context))
            .collect();
        problems.push(format!("{count} {kind} still live ({})", sites.join("; ")));
    }
    // Context 0 is the host (pyo3, harness, pumps), not the driver. Fewer
    // blocks than at load is not this load's problem: the driver's statics
    // outlive an unload in this process, so a block an earlier load leaked
    // (into the log ring, say) can be freed during a later one.
    let blocks: i64 = (1..CONTEXTS).map(|c| heap.allocs[c] - at_load.allocs[c]).sum();
    let bytes: i64 = (1..CONTEXTS).map(|c| heap.bytes[c] - at_load.bytes[c]).sum();
    if blocks > 0 {
        let contexts: Vec<String> = (1..CONTEXTS)
            .filter(|&c| heap.allocs[c] != 0)
            .map(|c| {
                let name = CONTEXT_NAMES.get(c).copied().unwrap_or("unknown");
                format!("{name}: {} block(s), {} bytes", heap.allocs[c], heap.bytes[c])
            })
            .collect();
        problems.push(format!(
            "{blocks} driver heap block(s), {bytes} bytes, still allocated ({})",
            contexts.join("; ")
        ));
    }
    let double_frees: u64 = (1..CONTEXTS).map(|c| heap.double_frees[c] - at_load.double_frees[c]).sum();
    if double_frees > 0 {
        problems.push(format!("{double_frees} driver heap block(s) freed twice"));
    }
    let unknown = heap.unknown_frees - at_load.unknown_frees;
    if unknown > 0 {
        problems.push(format!("{unknown} free(s) of a heap block not allocated by the allocator"));
    }
    problems
}

/// Sets what an unclean unload does: `"off"`, `"print"` or `"fail"`, or `None`
/// to follow `ZF_LEAK_REPORT` again. Returns the mode that was in effect.
#[pyfunction]
#[pyo3(signature = (mode))]
pub fn set_leak_report(mode: Option<&str>) -> PyResult<&'static str> {
    let new = match mode {
        None => None,
        Some(text) => Some(LeakMode::parse(text).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "leak report mode {text:?} is not off, print or fail"
            ))
        })?),
    };
    let previous = leak_mode();
    *LEAK_MODE.lock().unwrap_or_else(|p| p.into_inner()) = new;
    Ok(previous.name())
}

/// The problems of the last unload, one line each (what is printed); empty
/// after a clean unload or when no `Sim` was closed yet.
#[pyfunction]
pub fn last_unload_problems() -> Vec<String> {
    LAST_REPORT
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .map(|(snapshot, heap, at_load)| describe(snapshot, heap, at_load))
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Python
// ---------------------------------------------------------------------------

fn pairs<'py, V: IntoPyObject<'py> + Copy>(
    py: Python<'py>,
    items: &[(&'static str, V)],
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for (key, value) in items {
        dict.set_item(*key, *value)?;
    }
    Ok(dict)
}

fn heap_dict<'py>(py: Python<'py>, now: &Heap, at_load: &Heap) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    let by_context = PyDict::new(py);
    let (mut allocs, mut bytes, mut double_frees) = (0i64, 0i64, 0u64);
    // Context 0 is the host (pyo3, harness, pumps), not the driver.
    for context in 1..CONTEXTS {
        let name = CONTEXT_NAMES.get(context).copied().unwrap_or("unknown");
        allocs += now.allocs[context];
        bytes += now.bytes[context];
        let frees_twice = now.double_frees[context] - at_load.double_frees[context];
        double_frees += frees_twice;
        let made = now.total_allocs[context] - at_load.total_allocs[context];
        if now.allocs[context] != 0 || made != 0 {
            let entry = PyDict::new(py);
            entry.set_item("live_allocs", now.allocs[context])?;
            entry.set_item("live_bytes", now.bytes[context])?;
            entry.set_item("allocs_since_load", made)?;
            entry.set_item("double_frees", frees_twice)?;
            by_context.set_item(name, entry)?;
        }
    }
    let (base_allocs, base_bytes) = (1..CONTEXTS).fold((0i64, 0i64), |(a, b), context| {
        (a + at_load.allocs[context], b + at_load.bytes[context])
    });
    dict.set_item("tracking", true)?;
    dict.set_item("live_allocs", allocs)?;
    dict.set_item("live_bytes", bytes)?;
    dict.set_item("live_allocs_at_load", base_allocs)?;
    dict.set_item("live_bytes_at_load", base_bytes)?;
    dict.set_item("double_frees", double_frees)?;
    dict.set_item("unknown_frees", now.unknown_frees - at_load.unknown_frees)?;
    dict.set_item("by_context", by_context)?;
    Ok(dict)
}

fn report_dict<'py>(
    py: Python<'py>,
    snapshot: &Snapshot,
    heap: &Heap,
    at_load: &Heap,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("generation", snapshot.generation)?;
    dict.set_item("live", pairs(py, &snapshot.live)?)?;
    dict.set_item("acquired", pairs(py, &snapshot.acquired)?)?;
    dict.set_item("released", pairs(py, &snapshot.released)?)?;
    dict.set_item("live_bytes", pairs(py, &snapshot.live_bytes)?)?;
    let leaks = PyList::empty(py);
    for group in &snapshot.live_groups {
        let entry = PyDict::new(py);
        entry.set_item("kind", group.kind)?;
        entry.set_item("count", group.count)?;
        entry.set_item("site", &group.site)?;
        entry.set_item("context", group.context)?;
        leaks.append(entry)?;
    }
    dict.set_item("leaks", leaks)?;
    let errors = PyList::empty(py);
    for error in &snapshot.errors {
        let entry = PyDict::new(py);
        entry.set_item("error", error.error)?;
        entry.set_item("kind", error.kind)?;
        entry.set_item("id", error.id)?;
        entry.set_item("site", &error.site)?;
        entry.set_item("context", error.context)?;
        entry.set_item("acquired_at", &error.acquired_at)?;
        entry.set_item("detail", &error.detail)?;
        errors.append(entry)?;
    }
    dict.set_item("errors", errors)?;
    dict.set_item("errors_dropped", snapshot.errors_dropped)?;
    dict.set_item("heap", heap_dict(py, heap, at_load)?)?;
    Ok(dict)
}

/// The books of the loaded driver right now (see `Sim.resources` in _native.pyi).
pub fn resources(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    let snapshot = py.detach(books::snapshot);
    report_dict(py, &snapshot, &Heap::now(), &heap_at_load())
}

/// The books as they were right after the last `Sim` unloaded the driver, or
/// `None` if no `Sim` was closed yet in this process. Everything still live in
/// it is a leak; see `_native.pyi`.
#[pyfunction]
pub fn last_unload_report(py: Python<'_>) -> PyResult<Option<Bound<'_, PyDict>>> {
    let report = LAST_REPORT.lock().unwrap_or_else(|p| p.into_inner()).clone();
    report
        .map(|(snapshot, heap, at_load)| report_dict(py, &snapshot, &heap, &at_load))
        .transpose()
}
