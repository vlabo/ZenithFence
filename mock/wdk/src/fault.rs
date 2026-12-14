//! Fault injection for the mock kernel API.
//!
//! Against the real kernel every allocation, clone, inject, pend and filter-engine transaction can
//! fail, and the driver has an `Err(..) => err!(..)` branch for most of them. The rest of the mock
//! always succeeds, so without this module none of those branches ever runs. A test arms a fault on
//! one operation ([`Op`]): the hooked mock function then fails the way its real counterpart does,
//! with the NTSTATUS the test chose (or the operation's typical one, [`Op::default_status`]).
//!
//! Nothing is armed by default, and an unarmed hook only counts the call, so with no fault armed
//! the mock behaves exactly as before. The registry is process-wide, like the driver: the Python
//! `Sim` disarms everything when it closes (and when its load fails), so a fault never leaks into
//! the next driver instance.
//!
//! Modes (combinable, see [`Rule`]): fail the next `count` calls, every `every`-th call, or each call
//! with a seeded `probability`; `skip` lets the first calls through. Per operation the registry keeps
//! how many times it was called and how many of those calls were failed.
//!
//! The registry never allocates on its hot path, so the sim's global allocator can consult it for
//! [`Op::AllocLarge`].

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

/// The operations a fault can be armed on: one per kernel call the driver makes that can fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Op {
    /// `interface::init_driver_object`: IoCreateDevice / IoCreateSymbolicLink in `driver_entry`.
    CreateDevice,
    /// `IOQueue::new`: the event queue's preallocation in `Device::new`.
    IoQueueNew,
    /// `FilterEngine::new`: FwpmEngineOpen0 in `Device::new`.
    FilterEngineOpen,
    /// `FilterEngine::commit`: the registration transaction (FwpmTransactionBegin0, retried while
    /// `STATUS_FWP_TXN_IN_PROGRESS` like the real `begin_write_retrying`). One call per attempt.
    Commit,
    /// FwpsCalloutRegister for one callout inside `FilterEngine::commit`. The callouts registered
    /// before the failing one stay registered (callout registration is not transactional); the
    /// engine's drop has to unregister them.
    RegisterCallout,
    /// `PeriodicWorker::start`: PsCreateSystemThread for the maintenance thread.
    WorkerStart,
    /// Any heap allocation of 1 MiB or more (the sim's global allocator): the connection cache's
    /// port arrays and the packet cache's preallocation, at load.
    AllocLarge,
    /// `CalloutData::pend_operation`: FwpsPendOperation0 at the ALE auth layers.
    PendOperation,
    /// `NetBuffer::clone_as_nbl`: copying a packet (packet-layer capture, redirect, and the
    /// ALE capture in `Injector::from_ale_callout`).
    CloneNetBuffer,
    /// `NetBuffer::retreat`: NdisRetreatNetBufferDataStart back over the headers (inbound).
    Retreat,
    /// `Injector::inject_net_buffer_list`: FwpsInjectNetworkSendAsync0 / ReceiveAsync0.
    InjectNetwork,
    /// `Injector::inject_packet_list_transport`: FwpsInjectTransportSendAsync / ReceiveAsync0.
    InjectTransport,
    /// `IOQueue::push`: the event queue refuses the event (as when full).
    IoQueuePush,
    /// `FilterEngine::reset_all_filters`: its write transaction. `STATUS_FWP_TXN_IN_PROGRESS`
    /// becomes `ResetError::TransactionInProgress`, anything else `ResetError::Failed`.
    ResetAllFilters,
    /// `FilterEngine::unregister_filters`: its write transaction (retried while
    /// `STATUS_FWP_TXN_IN_PROGRESS`, like the real one). One call per attempt.
    UnregisterFilters,
    /// `FilterEngine::unregister_callouts`: FwpsCalloutUnregisterById0, one call per callout.
    UnregisterCallouts,
    /// `utils::sleep_ms`: KeDelayExecutionThread refused (the real one fails above APC_LEVEL).
    Sleep,
}

/// Number of [`Op`]s.
pub const OP_COUNT: usize = 17;

impl Op {
    pub const ALL: [Op; OP_COUNT] = [
        Op::CreateDevice,
        Op::IoQueueNew,
        Op::FilterEngineOpen,
        Op::Commit,
        Op::RegisterCallout,
        Op::WorkerStart,
        Op::AllocLarge,
        Op::PendOperation,
        Op::CloneNetBuffer,
        Op::Retreat,
        Op::InjectNetwork,
        Op::InjectTransport,
        Op::IoQueuePush,
        Op::ResetAllFilters,
        Op::UnregisterFilters,
        Op::UnregisterCallouts,
        Op::Sleep,
    ];

    /// The name a script arms it by.
    pub fn name(self) -> &'static str {
        match self {
            Op::CreateDevice => "create_device",
            Op::IoQueueNew => "ioqueue_new",
            Op::FilterEngineOpen => "filter_engine_open",
            Op::Commit => "commit",
            Op::RegisterCallout => "register_callout",
            Op::WorkerStart => "worker_start",
            Op::AllocLarge => "alloc_large",
            Op::PendOperation => "pend_operation",
            Op::CloneNetBuffer => "clone_net_buffer",
            Op::Retreat => "retreat",
            Op::InjectNetwork => "inject_network",
            Op::InjectTransport => "inject_transport",
            Op::IoQueuePush => "ioqueue_push",
            Op::ResetAllFilters => "reset_all_filters",
            Op::UnregisterFilters => "unregister_filters",
            Op::UnregisterCallouts => "unregister_callouts",
            Op::Sleep => "sleep",
        }
    }

    pub fn from_name(name: &str) -> Option<Op> {
        Op::ALL.into_iter().find(|op| op.name() == name)
    }

    /// The status the real call typically fails with, used when the test names none.
    pub fn default_status(self) -> i32 {
        match self {
            Op::CreateDevice => STATUS_OBJECT_NAME_COLLISION,
            Op::PendOperation => STATUS_FWP_CANNOT_PEND,
            Op::ResetAllFilters => STATUS_FWP_TXN_IN_PROGRESS,
            Op::UnregisterCallouts => STATUS_DEVICE_BUSY,
            Op::FilterEngineOpen
            | Op::Commit
            | Op::RegisterCallout
            | Op::UnregisterFilters
            | Op::Sleep => {
                STATUS_UNSUCCESSFUL
            }
            Op::IoQueueNew
            | Op::WorkerStart
            | Op::AllocLarge
            | Op::CloneNetBuffer
            | Op::Retreat
            | Op::InjectNetwork
            | Op::InjectTransport
            | Op::IoQueuePush => STATUS_INSUFFICIENT_RESOURCES,
        }
    }
}

// NTSTATUS values a test can name (ntstatus.h / fwpmk.h).
pub const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;
pub const STATUS_NO_MEMORY: i32 = 0xC000_0017u32 as i32;
pub const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035u32 as i32;
pub const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009Au32 as i32;
pub const STATUS_INVALID_DEVICE_STATE: i32 = 0xC000_0184u32 as i32;
pub const STATUS_DEVICE_BUSY: i32 = 0x8000_0011u32 as i32;
pub const STATUS_FWP_ALREADY_EXISTS: i32 = 0xC022_0009u32 as i32;
pub const STATUS_FWP_TXN_IN_PROGRESS: i32 = 0xC022_000Eu32 as i32;
pub const STATUS_FWP_TIMEOUT: i32 = 0xC022_0012u32 as i32;
pub const STATUS_FWP_TCPIP_NOT_READY: i32 = 0xC022_0100u32 as i32;
pub const STATUS_FWP_INJECT_HANDLE_CLOSING: i32 = 0xC022_0101u32 as i32;
pub const STATUS_FWP_INJECT_HANDLE_STALE: i32 = 0xC022_0102u32 as i32;
pub const STATUS_FWP_CANNOT_PEND: i32 = 0xC022_0103u32 as i32;

/// The statuses known by name.
pub const STATUS_NAMES: [(&str, i32); 13] = [
    ("STATUS_UNSUCCESSFUL", STATUS_UNSUCCESSFUL),
    ("STATUS_NO_MEMORY", STATUS_NO_MEMORY),
    ("STATUS_OBJECT_NAME_COLLISION", STATUS_OBJECT_NAME_COLLISION),
    ("STATUS_INSUFFICIENT_RESOURCES", STATUS_INSUFFICIENT_RESOURCES),
    ("STATUS_INVALID_DEVICE_STATE", STATUS_INVALID_DEVICE_STATE),
    ("STATUS_DEVICE_BUSY", STATUS_DEVICE_BUSY),
    ("STATUS_FWP_ALREADY_EXISTS", STATUS_FWP_ALREADY_EXISTS),
    ("STATUS_FWP_TXN_IN_PROGRESS", STATUS_FWP_TXN_IN_PROGRESS),
    ("STATUS_FWP_TIMEOUT", STATUS_FWP_TIMEOUT),
    ("STATUS_FWP_TCPIP_NOT_READY", STATUS_FWP_TCPIP_NOT_READY),
    ("STATUS_FWP_INJECT_HANDLE_CLOSING", STATUS_FWP_INJECT_HANDLE_CLOSING),
    ("STATUS_FWP_INJECT_HANDLE_STALE", STATUS_FWP_INJECT_HANDLE_STALE),
    ("STATUS_FWP_CANNOT_PEND", STATUS_FWP_CANNOT_PEND),
];

/// The symbolic name of `status` (like the real `utils::ntstatus_name`), or its hex value.
pub fn status_name(status: i32) -> String {
    match STATUS_NAMES.iter().find(|(_, value)| *value == status) {
        Some((name, _)) => (*name).to_string(),
        None => format!("NTSTATUS {:#010x}", status as u32),
    }
}

/// How an armed fault picks the calls it fails. Counting starts at arming.
#[derive(Clone, Copy, Debug)]
pub struct Rule {
    /// The status the call fails with.
    pub status: i32,
    /// The first `skip` calls succeed.
    pub skip: u64,
    /// Fail only every `every`-th call after the skipped ones (1: every call).
    pub every: u64,
    /// Fail each eligible call with this probability (`None`: always).
    pub probability: Option<f64>,
    /// Seed for `probability`.
    pub seed: u64,
    /// Disarm after this many failures (`None`: stay armed until cleared).
    pub count: Option<u64>,
}

struct Armed {
    rule: Rule,
    /// Calls since arming.
    seen: u64,
    /// Failures since arming.
    failed: u64,
    rng: u64,
}

impl Armed {
    /// Decides one call: `Some(status)` to fail it. Also reports whether the rule is used up.
    fn decide(&mut self) -> (Option<i32>, bool) {
        self.seen += 1;
        if self.seen <= self.rule.skip {
            return (None, false);
        }
        let n = self.seen - self.rule.skip;
        if self.rule.every > 1 && n % self.rule.every != 0 {
            return (None, false);
        }
        if let Some(p) = self.rule.probability {
            if next_unit(&mut self.rng) >= p {
                return (None, false);
            }
        }
        self.failed += 1;
        let used_up = self.rule.count.is_some_and(|count| self.failed >= count);
        (Some(self.rule.status), used_up)
    }
}

/// splitmix64, as a uniform float in [0, 1).
fn next_unit(state: &mut u64) -> f64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z >> 11) as f64 / (1u64 << 53) as f64
}

// Fast path: an unarmed hook only bumps its call counter.
static ARMED: [AtomicBool; OP_COUNT] = [const { AtomicBool::new(false) }; OP_COUNT];
static CALLS: [AtomicU64; OP_COUNT] = [const { AtomicU64::new(0) }; OP_COUNT];
static FAILURES: [AtomicU64; OP_COUNT] = [const { AtomicU64::new(0) }; OP_COUNT];
static RULES: Mutex<[Option<Armed>; OP_COUNT]> = Mutex::new([const { None }; OP_COUNT]);

fn rules() -> std::sync::MutexGuard<'static, [Option<Armed>; OP_COUNT]> {
    RULES.lock().unwrap_or_else(|p| p.into_inner())
}

/// Arms (or re-arms, restarting its counting) a fault on `op`.
pub fn arm(op: Op, rule: Rule) {
    let mut rules = rules();
    rules[op as usize] = Some(Armed {
        rule,
        seen: 0,
        failed: 0,
        rng: rule.seed,
    });
    ARMED[op as usize].store(true, Ordering::SeqCst);
}

pub fn disarm(op: Op) {
    let mut rules = rules();
    rules[op as usize] = None;
    ARMED[op as usize].store(false, Ordering::SeqCst);
}

/// Disarms every fault, keeping the counters.
pub fn disarm_all() {
    let mut rules = rules();
    for op in Op::ALL {
        rules[op as usize] = None;
        ARMED[op as usize].store(false, Ordering::SeqCst);
    }
}

/// Disarms every fault, zeroes the counters and forgets the last engine drop.
pub fn reset() {
    disarm_all();
    *LAST_ENGINE_DROP.lock().unwrap_or_else(|p| p.into_inner()) = None;
    for op in Op::ALL {
        CALLS[op as usize].store(0, Ordering::SeqCst);
        FAILURES[op as usize].store(0, Ordering::SeqCst);
    }
}

/// Called by each hooked mock function: counts the call and returns the status to fail it with,
/// if a fault armed on `op` picks this call.
pub fn check(op: Op) -> Option<i32> {
    CALLS[op as usize].fetch_add(1, Ordering::SeqCst);
    if !ARMED[op as usize].load(Ordering::SeqCst) {
        return None;
    }
    let mut rules = rules();
    let armed = rules[op as usize].as_mut()?;
    let (status, used_up) = armed.decide();
    if used_up {
        rules[op as usize] = None;
        ARMED[op as usize].store(false, Ordering::SeqCst);
    }
    if status.is_some() {
        FAILURES[op as usize].fetch_add(1, Ordering::SeqCst);
    }
    status
}

/// Per operation, in [`Op::ALL`] order: `(op, calls, failures, armed)`.
pub fn stats() -> Vec<(Op, u64, u64, bool)> {
    Op::ALL
        .into_iter()
        .map(|op| {
            (
                op,
                CALLS[op as usize].load(Ordering::SeqCst),
                FAILURES[op as usize].load(Ordering::SeqCst),
                ARMED[op as usize].load(Ordering::SeqCst),
            )
        })
        .collect()
}

/// Begins a write transaction the way the real `Transaction::begin_write_retrying` does: an attempt
/// failing with `STATUS_FWP_TXN_IN_PROGRESS` is retried after 10 ms, up to 20 attempts; any other
/// failure ends it at once. Each attempt is one call of `op`.
pub fn begin_write_retrying(op: Op) -> Result<(), String> {
    const MAX_ATTEMPTS: u32 = 20;
    for _ in 0..MAX_ATTEMPTS {
        match check(op) {
            None => return Ok(()),
            Some(STATUS_FWP_TXN_IN_PROGRESS) => {
                if let Err(err) = crate::utils::sleep_ms(10) {
                    return Err(format!(
                        "filter-engine: cannot wait for the transaction in progress: {}",
                        err
                    ));
                }
            }
            Some(status) => {
                return Err(format!(
                    "filter-engine: failed to begin transaction: {}",
                    status_name(status)
                ))
            }
        }
    }
    Err(format!(
        "filter-engine: failed to begin transaction: {} after {} attempts",
        status_name(STATUS_FWP_TXN_IN_PROGRESS),
        MAX_ATTEMPTS
    ))
}

/// What the last dropped `FilterEngine` left registered, after its own failsafe ran (the real one
/// unregisters the filters and the callouts on drop). Callouts still registered then are stranded:
/// the real driver unloads over them.
#[derive(Clone, Copy, Debug)]
pub struct EngineDrop {
    pub filters_left: usize,
    pub callouts_left: usize,
}

static LAST_ENGINE_DROP: Mutex<Option<EngineDrop>> = Mutex::new(None);

pub fn record_engine_drop(report: EngineDrop) {
    *LAST_ENGINE_DROP.lock().unwrap_or_else(|p| p.into_inner()) = Some(report);
}

/// The report of the last dropped `FilterEngine` (`None` if none was dropped yet).
pub fn last_engine_drop() -> Option<EngineDrop> {
    *LAST_ENGINE_DROP.lock().unwrap_or_else(|p| p.into_inner())
}
