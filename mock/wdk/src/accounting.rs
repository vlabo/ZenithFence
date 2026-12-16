//! Resource accounting for the mock kernel: leak and double-free detection.
//!
//! On real hardware Driver Verifier bugchecks when a driver unloads with pool
//! allocations, NBLs, pended classifies or callouts still outstanding, or frees
//! something twice. The host mock frees everything with Rust ownership, so those
//! mistakes would pass silently. This module keeps the books instead: every mock
//! kernel function that hands the driver a resource records it here (`acquire`),
//! and the function that gives it back to the kernel releases it (`release`). A
//! release of something that is not live is recorded as an error rather than
//! crashing, so a test can assert on it.
//!
//! Two flavours of record:
//! * **tracked** resources get a serial id (never reused), carried by the mock
//!   object, and remember where they were acquired: the driver source line
//!   (`#[track_caller]` on the mock entry point) and the driver context (which
//!   callout / IRP / thread was running). Per-packet resources are tracked.
//! * **counted** resources only keep a live count (with the site of the last
//!   acquire): the per-driver singletons (device object, filter engine session,
//!   callouts, filters, ...) and the event queue entries.
//!
//! The books are scoped to a load: [`begin_generation`] clears them (a harness
//! calls it before loading the driver). A release of a serial issued before the
//! current generation is ignored.
//!
//! The *driver context* (a thread-local tag set by the harness around every call
//! into the driver, and by the mock worker thread around its routine) is also
//! what the host's tracking allocator (mock/sim) attributes pool allocations to.
//! Everything in here runs with the context suspended, so the books' own
//! allocations are never counted as the driver's.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::panic::Location;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use crate::filter_engine::layer::Layer;

// ---------------------------------------------------------------------------
// Driver context
// ---------------------------------------------------------------------------

/// Not inside the driver (the harness, the sim, or the books themselves).
pub const CTX_NONE: u16 = 0;
pub const CTX_DRIVER_ENTRY: u16 = 1;
pub const CTX_DRIVER_UNLOAD: u16 = 2;
pub const CTX_IRP_READ: u16 = 3;
pub const CTX_IRP_WRITE: u16 = 4;
pub const CTX_IRP_IOCTL: u16 = 5;
pub const CTX_WORKER: u16 = 6;
/// The harness asking the device to shut down (the sim's `close()`).
pub const CTX_HARNESS_SHUTDOWN: u16 = 7;
pub const CTX_CALLOUT_ALE_CONNECT: u16 = 8;
pub const CTX_CALLOUT_ALE_ACCEPT: u16 = 9;
pub const CTX_CALLOUT_PACKET_OUTBOUND: u16 = 10;
pub const CTX_CALLOUT_PACKET_INBOUND: u16 = 11;
pub const CTX_CALLOUT_ENDPOINT_CLOSE: u16 = 12;
pub const CTX_CALLOUT_RESOURCE: u16 = 13;
pub const CTX_CALLOUT_OTHER: u16 = 14;

/// Names of the contexts above, indexed by their value.
pub const CONTEXT_NAMES: [&str; 15] = [
    "harness",
    "driver_entry",
    "driver_unload",
    "irp:read",
    "irp:write",
    "irp:ioctl",
    "worker:maintenance",
    "harness:shutdown",
    "callout:ale_connect",
    "callout:ale_accept",
    "callout:packet_outbound",
    "callout:packet_inbound",
    "callout:endpoint_close",
    "callout:resource_release",
    "callout:other",
];

pub fn context_name(ctx: u16) -> &'static str {
    CONTEXT_NAMES.get(ctx as usize).copied().unwrap_or("unknown")
}

/// The context a callout on `layer` runs in.
pub fn context_for_layer(layer: Layer) -> u16 {
    match layer {
        Layer::AleAuthConnectV4 | Layer::AleAuthConnectV6 => CTX_CALLOUT_ALE_CONNECT,
        Layer::AleAuthRecvAcceptV4 | Layer::AleAuthRecvAcceptV6 => CTX_CALLOUT_ALE_ACCEPT,
        Layer::OutboundIppacketV4 | Layer::OutboundIppacketV6 => CTX_CALLOUT_PACKET_OUTBOUND,
        Layer::InboundIppacketV4 | Layer::InboundIppacketV6 => CTX_CALLOUT_PACKET_INBOUND,
        Layer::AleEndpointClosureV4 | Layer::AleEndpointClosureV6 => CTX_CALLOUT_ENDPOINT_CLOSE,
        Layer::AleResourceReleaseV4
        | Layer::AleResourceReleaseV6
        | Layer::AleResourceAssignmentV4Discard
        | Layer::AleResourceAssignmentV6Discard => CTX_CALLOUT_RESOURCE,
        _ => CTX_CALLOUT_OTHER,
    }
}

thread_local! {
    // Const-initialized and without a destructor, so it is usable from inside a
    // global allocator and during thread teardown.
    static CONTEXT: Cell<u16> = const { Cell::new(CTX_NONE) };
}

/// The driver context of the calling thread (`CTX_NONE` outside the driver).
#[inline]
pub fn current_context() -> u16 {
    CONTEXT.try_with(Cell::get).unwrap_or(CTX_NONE)
}

/// Restores the previous context when dropped.
pub struct ContextGuard {
    prev: u16,
}

impl Drop for ContextGuard {
    fn drop(&mut self) {
        let _ = CONTEXT.try_with(|c| c.set(self.prev));
    }
}

/// Marks the calling thread as running driver code in `ctx` until the guard drops.
pub fn enter(ctx: u16) -> ContextGuard {
    ContextGuard {
        prev: CONTEXT.try_with(|c| c.replace(ctx)).unwrap_or(CTX_NONE),
    }
}

/// Marks the calling thread as not in the driver until the guard drops: for
/// host-side bookkeeping a mock function does on the driver's thread (the
/// injector's record of injected packets, these books).
pub fn suspend() -> ContextGuard {
    enter(CTX_NONE)
}

// ---------------------------------------------------------------------------
// Resource kinds
// ---------------------------------------------------------------------------

/// Tracked: a packet copy the driver owns — the NET_BUFFER_LIST, its one
/// NET_BUFFER, the MDL and the pool buffer holding the bytes, which the real
/// `wrap_packet_in_nbl` / `free_net_buffer` always allocate and free together
/// (`NetBuffer::clone_as_nbl`, `NetBufferList::clone`, `Injector::from_ale_callout`).
/// Released when the copy is freed: dropped, or injected (the mock injection
/// completes at once).
pub const NET_BUFFER_LIST: &str = "net_buffer_list";
/// Tracked: a pended classify (`FwpsPendOperation0`), released by
/// `FwpsCompleteOperation0` (`ClassifyDefer::resolve`).
pub const CLASSIFY_PEND: &str = "classify_pend";
/// Tracked: a connection blocked without a completion handle
/// (`pend_filter_rest`), held by the filter until the filters are reset or removed.
pub const FILTER_HELD: &str = "filter_held_connection";
/// Tracked: an IRP dispatched to the driver and not completed yet (a pended
/// read waiting for an event counts).
pub const IRP: &str = "irp";
/// Counted: an event waiting in the driver's event queue.
pub const EVENT_QUEUE_ENTRY: &str = "event_queue_entry";
/// Counted: the event queue itself (its KEVENT and preallocated entries).
pub const IO_QUEUE: &str = "io_queue";
/// Counted: `IoCreateDeviceSecure`.
pub const DEVICE_OBJECT: &str = "device_object";
/// Counted: `IoCreateSymbolicLink`.
pub const SYMBOLIC_LINK: &str = "symbolic_link";
/// Counted: `FwpmEngineOpen0`.
pub const FILTER_ENGINE_SESSION: &str = "filter_engine_session";
/// Counted: `FwpmSubLayerAdd0`.
pub const SUBLAYER: &str = "sublayer";
/// Counted: `FwpsCalloutRegister`.
pub const CALLOUT: &str = "callout";
/// Counted: `FwpmFilterAdd0`.
pub const FILTER: &str = "filter";
/// Counted: `FwpsInjectionHandleCreate0` (transport, network v4, network v6).
pub const INJECTION_HANDLE: &str = "injection_handle";
/// Counted: `NdisAllocateNetBufferListPool`.
pub const NBL_POOL: &str = "nbl_pool";
/// Counted: `PsCreateSystemThread` (+ the thread object reference).
pub const SYSTEM_THREAD: &str = "system_thread";

/// Every kind, in report order.
pub const ALL_KINDS: [&str; 15] = [
    NET_BUFFER_LIST,
    CLASSIFY_PEND,
    FILTER_HELD,
    IRP,
    EVENT_QUEUE_ENTRY,
    IO_QUEUE,
    DEVICE_OBJECT,
    SYMBOLIC_LINK,
    FILTER_ENGINE_SESSION,
    SUBLAYER,
    CALLOUT,
    FILTER,
    INJECTION_HANDLE,
    NBL_POOL,
    SYSTEM_THREAD,
];

// Error kinds.
/// A release of a tracked resource that is no longer live, or a counted one
/// whose count would go below zero.
pub const ERR_DOUBLE_FREE: &str = "double_free";
/// A release of an id never handed out (or of the wrong kind).
pub const ERR_UNKNOWN_FREE: &str = "unknown_free";
/// A pended classify dropped without `resolve` (the real `ClassifyDefer`'s
/// drop completes it as a safety net and logs an error).
pub const ERR_PEND_DROPPED: &str = "pend_dropped_unresolved";
/// Callouts unregistered while a classify was still pended on them (the real
/// `FwpsCalloutUnregisterById0` fails with STATUS_DEVICE_BUSY).
pub const ERR_UNREGISTER_WITH_PEND: &str = "callout_unregistered_with_pended_operation";
/// A dispatch routine returned without completing its IRP.
pub const ERR_IRP_NOT_COMPLETED: &str = "irp_not_completed";
/// A callout returned with the data offset of the NBL it was handed moved (a
/// retreat without its advance, or the reverse).
pub const ERR_UNBALANCED_RETREAT: &str = "unbalanced_retreat";

// ---------------------------------------------------------------------------
// The books
// ---------------------------------------------------------------------------

/// Where something happened: a driver (or mock) source line, if known.
pub type Site = Option<&'static Location<'static>>;

struct LiveRecord {
    kind: &'static str,
    site: Site,
    context: u16,
}

#[derive(Default)]
struct Counted {
    live: i64,
    last_site: Site,
    last_context: u16,
}

/// One recorded accounting error.
#[derive(Clone, Debug)]
pub struct ErrorRecord {
    pub error: &'static str,
    pub kind: &'static str,
    /// The resource's serial id (0 for counted kinds).
    pub id: u64,
    /// Where the bad release happened.
    pub site: String,
    pub context: &'static str,
    /// Where the resource was acquired, when known.
    pub acquired_at: String,
    pub detail: String,
}

#[derive(Default)]
struct State {
    generation: u64,
    first_serial: u64,
    live: HashMap<u64, LiveRecord>,
    /// Serials released in this generation, with where: to tell a double free
    /// from an unknown one and say where the first free was.
    released_at: HashMap<u64, (&'static str, Site, Site)>,
    counted: BTreeMap<&'static str, Counted>,
    acquired: BTreeMap<&'static str, u64>,
    released: BTreeMap<&'static str, u64>,
    live_bytes: BTreeMap<&'static str, i64>,
    irps: HashMap<usize, u64>,
    errors: Vec<ErrorRecord>,
    errors_dropped: u64,
}

const MAX_ERRORS: usize = 1000;
/// How many released serials keep their release site (for the double-free
/// message). Past it the oldest are forgotten; a double free is still detected.
const MAX_RELEASED_KEPT: usize = 200_000;

// Serials are never reused; 0 means "not tracked".
static SERIAL: AtomicU64 = AtomicU64::new(1);
static BOOKS: Mutex<Option<State>> = Mutex::new(None);

/// The books, with the driver context suspended for as long as they are held.
struct Books {
    guard: MutexGuard<'static, Option<State>>,
    _ctx: ContextGuard,
}

impl Books {
    fn state(&mut self) -> &mut State {
        self.guard.get_or_insert_with(State::default)
    }
}

fn books() -> Books {
    let ctx = suspend();
    Books {
        guard: BOOKS.lock().unwrap_or_else(|p| p.into_inner()),
        _ctx: ctx,
    }
}

/// `file:line` of `site`, with the path made relative to the repository
/// (`driver/src/...`, `mock/wdk/src/...`) and forward slashes.
pub fn site_string(site: Site) -> String {
    let Some(location) = site else {
        return "(drop)".to_string();
    };
    let file = location.file().replace('\\', "/");
    let file = ["driver/src/", "mock/wdk/src/", "mock/harness/src/", "mock/sim/src/"]
        .iter()
        .find_map(|root| file.find(root).map(|at| file[at..].to_string()))
        .unwrap_or(file);
    format!("{}:{}", file, location.line())
}

impl State {
    fn push_error(&mut self, error: ErrorRecord) {
        if self.errors.len() < MAX_ERRORS {
            self.errors.push(error);
        } else {
            self.errors_dropped += 1;
        }
    }
}

/// Starts a new generation: forgets every record and error. Call before loading
/// the driver.
pub fn begin_generation() {
    let mut books = books();
    let generation = books.state().generation + 1;
    *books.state() = State {
        generation,
        first_serial: SERIAL.load(Ordering::SeqCst),
        ..State::default()
    };
}

/// Records a tracked resource of `kind` acquired at `site`; returns its id.
pub fn acquire(kind: &'static str, site: Site) -> u64 {
    let id = SERIAL.fetch_add(1, Ordering::SeqCst);
    let context = current_context();
    let mut books = books();
    let state = books.state();
    state.live.insert(id, LiveRecord { kind, site, context });
    *state.acquired.entry(kind).or_default() += 1;
    id
}

/// Releases the tracked resource `id` of `kind`. A release of something that
/// is not live is recorded as an error; id 0 (not tracked) is ignored.
pub fn release(kind: &'static str, id: u64, site: Site) {
    if id == 0 {
        return;
    }
    let context = context_name(current_context());
    let mut books = books();
    let state = books.state();
    if id < state.first_serial {
        // Acquired before this generation: its books are gone.
        return;
    }
    match state.live.get(&id) {
        Some(record) if record.kind == kind => {
            let acquired_at = record.site;
            state.live.remove(&id);
            if state.released_at.len() >= MAX_RELEASED_KEPT {
                state.released_at.clear();
            }
            state.released_at.insert(id, (kind, acquired_at, site));
            *state.released.entry(kind).or_default() += 1;
        }
        Some(record) => {
            let detail = format!("released as {} but acquired as {}", kind, record.kind);
            let acquired_at = site_string(record.site);
            state.push_error(ErrorRecord {
                error: ERR_UNKNOWN_FREE,
                kind,
                id,
                site: site_string(site),
                context,
                acquired_at,
                detail,
            });
        }
        None => {
            let (error, acquired_at, detail) = match state.released_at.get(&id) {
                Some((first_kind, acquired, first_release)) => (
                    ERR_DOUBLE_FREE,
                    site_string(*acquired),
                    format!(
                        "{} already released at {}",
                        first_kind,
                        site_string(*first_release)
                    ),
                ),
                // Issued in this generation and no longer live: released before
                // (its first release fell out of `released_at`).
                None if id < SERIAL.load(Ordering::SeqCst) => (
                    ERR_DOUBLE_FREE,
                    String::new(),
                    "already released".to_string(),
                ),
                None => (ERR_UNKNOWN_FREE, String::new(), "never acquired".to_string()),
            };
            state.push_error(ErrorRecord {
                error,
                kind,
                id,
                site: site_string(site),
                context,
                acquired_at,
                detail,
            });
        }
    }
}

/// Records `n` more live resources of the counted `kind`.
pub fn acquire_n(kind: &'static str, n: u64, site: Site) {
    if n == 0 {
        return;
    }
    let context = current_context();
    let mut books = books();
    let state = books.state();
    let counted = state.counted.entry(kind).or_default();
    counted.live += n as i64;
    counted.last_site = site;
    counted.last_context = context;
    *state.acquired.entry(kind).or_default() += n;
}

/// Releases `n` resources of the counted `kind`. Going below zero is recorded
/// as a double free (and the count stays at zero).
pub fn release_n(kind: &'static str, n: u64, site: Site) {
    if n == 0 {
        return;
    }
    let context = context_name(current_context());
    let mut books = books();
    let state = books.state();
    let counted = state.counted.entry(kind).or_default();
    let live = counted.live;
    if (n as i64) > live {
        counted.live = 0;
        let acquired_at = site_string(counted.last_site);
        *state.released.entry(kind).or_default() += live.max(0) as u64;
        state.push_error(ErrorRecord {
            error: ERR_DOUBLE_FREE,
            kind,
            id: 0,
            site: site_string(site),
            context,
            acquired_at,
            detail: format!("released {} with {} live", n, live),
        });
    } else {
        counted.live -= n as i64;
        *state.released.entry(kind).or_default() += n;
    }
}

/// Releases every live tracked resource of `kind` (the filter reset releasing
/// all the connections the filters held).
pub fn release_all(kind: &'static str, site: Site) {
    let mut books = books();
    let state = books.state();
    let ids: Vec<u64> = state
        .live
        .iter()
        .filter(|(_, record)| record.kind == kind)
        .map(|(id, _)| *id)
        .collect();
    let mut count = 0;
    for id in ids {
        if let Some(record) = state.live.remove(&id) {
            state.released_at.insert(id, (kind, record.site, site));
            count += 1;
        }
    }
    *state.released.entry(kind).or_default() += count;
}

/// Adds `delta` to the live byte count kept for `kind` (packet copy bytes).
pub fn add_bytes(kind: &'static str, delta: i64) {
    let mut books = books();
    *books.state().live_bytes.entry(kind).or_default() += delta;
}

/// Records an accounting error that is not a bad release.
pub fn error(error: &'static str, kind: &'static str, id: u64, site: Site, detail: String) {
    let context = context_name(current_context());
    let mut books = books();
    let state = books.state();
    let acquired_at = state
        .live
        .get(&id)
        .map(|record| site_string(record.site))
        .unwrap_or_default();
    state.push_error(ErrorRecord {
        error,
        kind,
        id,
        site: site_string(site),
        context,
        acquired_at,
        detail,
    });
}

/// Live count of `kind` (tracked or counted).
pub fn live_count(kind: &'static str) -> i64 {
    let mut books = books();
    let state = books.state();
    let tracked = state.live.values().filter(|record| record.kind == kind).count() as i64;
    tracked + state.counted.get(kind).map_or(0, |counted| counted.live)
}

// ---- IRPs ------------------------------------------------------------------

/// The I/O manager hands the IRP at `address` to a dispatch routine.
#[track_caller]
pub fn irp_dispatched(address: usize) {
    let id = acquire(IRP, Some(Location::caller()));
    books().state().irps.insert(address, id);
}

/// The driver completes the IRP at `address` (IoCompleteRequest).
pub fn irp_completed(address: usize, site: Site) {
    let id = books().state().irps.remove(&address);
    match id {
        Some(id) => release(IRP, id, site),
        None => error(
            ERR_DOUBLE_FREE,
            IRP,
            0,
            site,
            format!("IRP {:#x} completed but not dispatched (completed twice?)", address),
        ),
    }
}

/// After the dispatch routine returned: an IRP it did not complete is recorded
/// (`irp_not_completed`) and dropped from the books.
#[track_caller]
pub fn irp_returned(address: usize) {
    let id = books().state().irps.remove(&address);
    if let Some(id) = id {
        let site = Some(Location::caller());
        error(
            ERR_IRP_NOT_COMPLETED,
            IRP,
            id,
            site,
            "the dispatch routine returned without completing the IRP".to_string(),
        );
        release(IRP, id, site);
    }
}

// ---------------------------------------------------------------------------
// Snapshot
// ---------------------------------------------------------------------------

/// Live resources grouped by kind, acquisition site and context.
#[derive(Clone, Debug)]
pub struct LiveGroup {
    pub kind: &'static str,
    pub site: String,
    pub context: &'static str,
    pub count: u64,
}

/// A copy of the books.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub generation: u64,
    /// `(kind, live)` for every kind in [`ALL_KINDS`] (and any other recorded).
    pub live: Vec<(&'static str, i64)>,
    pub acquired: Vec<(&'static str, u64)>,
    pub released: Vec<(&'static str, u64)>,
    pub live_bytes: Vec<(&'static str, i64)>,
    /// Live resources by acquisition site, most numerous first.
    pub live_groups: Vec<LiveGroup>,
    pub errors: Vec<ErrorRecord>,
    pub errors_dropped: u64,
}

pub fn snapshot() -> Snapshot {
    let mut books = books();
    let state = books.state();

    let mut live: BTreeMap<&'static str, i64> = ALL_KINDS.iter().map(|kind| (*kind, 0)).collect();
    let mut groups: HashMap<(&'static str, String, u16), u64> = HashMap::new();
    for record in state.live.values() {
        *live.entry(record.kind).or_default() += 1;
        *groups
            .entry((record.kind, site_string(record.site), record.context))
            .or_default() += 1;
    }
    for (kind, counted) in &state.counted {
        *live.entry(kind).or_default() += counted.live;
        if counted.live != 0 {
            groups.insert(
                (kind, site_string(counted.last_site), counted.last_context),
                counted.live as u64,
            );
        }
    }
    let order = |kind: &str| ALL_KINDS.iter().position(|k| *k == kind).unwrap_or(usize::MAX);
    let mut live: Vec<(&'static str, i64)> = live.into_iter().collect();
    live.sort_by_key(|(kind, _)| order(kind));
    let mut live_groups: Vec<LiveGroup> = groups
        .into_iter()
        .map(|((kind, site, context), count)| LiveGroup {
            kind,
            site,
            context: context_name(context),
            count,
        })
        .collect();
    live_groups.sort_by(|a, b| b.count.cmp(&a.count).then(a.site.cmp(&b.site)));

    Snapshot {
        generation: state.generation,
        live,
        acquired: state.acquired.iter().map(|(k, v)| (*k, *v)).collect(),
        released: state.released.iter().map(|(k, v)| (*k, *v)).collect(),
        live_bytes: state.live_bytes.iter().map(|(k, v)| (*k, *v)).collect(),
        live_groups,
        errors: state.errors.clone(),
        errors_dropped: state.errors_dropped,
    }
}
