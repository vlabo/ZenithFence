use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
use protocol::info::{LogLine, Severity};

pub const LOG_LEVEL: u8 = Severity::Error as u8;

pub const MAX_LOG_LINE_SIZE: usize = 150;
const SIZE_OF_LOG_LINE_BUFFER: usize = 1024;
/// The ring of undelivered lines. A slot owns its line while its pointer is non-null; whoever swaps
/// the pointer out (`flush`, or an `add_line` that wraps onto the slot) frees or delivers it.
static LOG_LINES: [AtomicPtr<LogLine>; SIZE_OF_LOG_LINE_BUFFER] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; SIZE_OF_LOG_LINE_BUFFER];
/// The oldest slot that may hold a line no flush has taken yet.
static START_INDEX: AtomicUsize = AtomicUsize::new(0);
/// The next slot to reserve (mod `SIZE_OF_LOG_LINE_BUFFER`).
static END_INDEX: AtomicUsize = AtomicUsize::new(0);
/// Set while a flush runs. One at a time, so an empty slot a flush finds can only be one still
/// being stored, not one another flush just took.
static FLUSHING: AtomicBool = AtomicBool::new(false);

pub fn add_line(log_line: LogLine) {
    // Allocated before the slot is reserved, so it is stored right after.
    let line = Box::into_raw(Box::new(log_line));
    let index = END_INDEX.fetch_add(1, Ordering::SeqCst) % SIZE_OF_LOG_LINE_BUFFER;
    let old = LOG_LINES[index].swap(line, Ordering::SeqCst);
    if !old.is_null() {
        // `old` was produced by `Box::into_raw` in a previous `add_line`.
        unsafe { _ = Box::from_raw(old) };
    }
}

/// Takes the lines added since the last flush, oldest first. Empty if another flush is running:
/// the lines go out with that one.
pub fn flush() -> Vec<LogLine> {
    let mut vec = Vec::new();
    if FLUSHING.swap(true, Ordering::SeqCst) {
        return vec;
    }
    let end_index = END_INDEX.load(Ordering::SeqCst);
    // Slots reserved more than a ring ago were reused: their lines were freed by `add_line`.
    let start_index = START_INDEX
        .load(Ordering::SeqCst)
        .max(end_index.saturating_sub(SIZE_OF_LOG_LINE_BUFFER));
    let mut next_start = end_index;
    for i in start_index..end_index {
        let ptr =
            LOG_LINES[i % SIZE_OF_LOG_LINE_BUFFER].swap(core::ptr::null_mut(), Ordering::SeqCst);
        if ptr.is_null() {
            // Reserved but not stored yet: the next flush looks at it again, so a line stored late
            // is not skipped.
            next_start = next_start.min(i);
            continue;
        }
        // `ptr` was produced by `Box::into_raw` in `add_line`.
        vec.push(*unsafe { Box::from_raw(ptr) });
    }
    START_INDEX.store(next_start, Ordering::SeqCst);
    FLUSHING.store(false, Ordering::SeqCst);
    vec
}

#[macro_export]
macro_rules! log_internal {
    ($log_line:expr, $($arg:tt)*) => ({
        use core::fmt::Write;
        _ = write!($log_line, "{}:{} ", file!(), line!());
        _ = write!($log_line, $($arg)*);
        $crate::logger::add_line($log_line);
    });
}

#[macro_export]
macro_rules! crit {
    ($($arg:tt)*) => ({
        if protocol::info::Severity::Critical as u8 >= $crate::logger::LOG_LEVEL {
            let mut log_line = protocol::info::LogLine::new(protocol::info::Severity::Critical, $crate::logger::MAX_LOG_LINE_SIZE);
            $crate::log_internal!(log_line, $($arg)*);
        }
    });
}

#[macro_export]
macro_rules! err {
    ($($arg:tt)*) => ({
        if protocol::info::Severity::Error as u8 >= $crate::logger::LOG_LEVEL {
            let mut log_line = protocol::info::LogLine::new(protocol::info::Severity::Error, $crate::logger::MAX_LOG_LINE_SIZE);
            $crate::log_internal!(log_line, $($arg)*);
        }
    });
}

#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => ({
        if protocol::info::Severity::Warning as u8 >= $crate::logger::LOG_LEVEL {
            let mut log_line = protocol::info::LogLine::new(protocol::info::Severity::Warning, $crate::logger::MAX_LOG_LINE_SIZE);
            $crate::log_internal!(log_line, $($arg)*);
        }
    });
}

#[macro_export]
macro_rules! dbg {
    ($($arg:tt)*) => ({
        if protocol::info::Severity::Debug as u8 >= $crate::logger::LOG_LEVEL {
            let mut log_line = protocol::info::LogLine::new(protocol::info::Severity::Debug, $crate::logger::MAX_LOG_LINE_SIZE);
            $crate::log_internal!(log_line, $($arg)*);
        }
    });
}

#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => ({
        if protocol::info::Severity::Info as u8 >= $crate::logger::LOG_LEVEL {
            let mut log_line = protocol::info::LogLine::new(protocol::info::Severity::Info, $crate::logger::MAX_LOG_LINE_SIZE);
            $crate::log_internal!(log_line, $($arg)*);
        }
    });
}
