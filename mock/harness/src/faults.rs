//! Observations the fault-injection tests need beyond the agent's view (mock/wdk `fault`).
//!
//! The driver reports its errors through its log, which reaches the agent only through the
//! GetLogs command. During the teardown that is no longer possible: the Shutdown command runs the
//! event queue down first, so a GetLogs sent afterwards loses its lines. [`take_driver_log`] reads
//! the same log directly, the way a kernel debugger would see the DbgPrint copy.

/// Takes every line the driver logged since the last GetLogs (or the last call), as
/// `(severity, text)`. The lines are consumed, as GetLogs consumes them.
pub fn take_driver_log() -> Vec<(u8, String)> {
    driver::logger::flush()
        .into_iter()
        .filter_map(|info| {
            // [InfoType: u8, size: u32, severity: u8, text...]
            let bytes = info.as_bytes();
            let severity = *bytes.get(5)?;
            Some((severity, String::from_utf8_lossy(&bytes[6..]).into_owned()))
        })
        .collect()
}

/// How many filters and callouts the loaded driver has registered right now: `(filters,
/// callouts)`. `None` if no driver is loaded.
pub fn wfp_registered() -> Option<(usize, usize)> {
    let device = driver::entry::get_device()?;
    Some(device.filter_engine.with(|filter_engine| {
        let registrations = filter_engine.registrations();
        (
            registrations.iter().filter(|reg| reg.filter_id != 0).count(),
            registrations.iter().filter(|reg| reg.callout_registered).count(),
        )
    }))
}
