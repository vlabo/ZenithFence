//! ---- Packet shapes ----
//!
//! `Sim.packet_list`: a packet-layer classify over a chain of net buffer lists,
//! each with one or more net buffers at their own data offset, plus the WFP
//! IP-header-size metadata (see `driver_harness::shapes`). The method itself is
//! declared in lib.rs (one `#[pymethods]` block); its body lives here.

use driver_harness::api::Direction;
use driver_harness::shapes::{self, NetBufferSpec};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::CalloutOutcome;

pub(crate) fn packet_list(
    py: Python<'_>,
    nbls: Vec<Vec<(Bound<'_, PyBytes>, usize)>>,
    direction: Direction,
    ip_header_size: u32,
    v6: Option<bool>,
    rx_checksum: u32,
) -> PyResult<(CalloutOutcome, Vec<Vec<usize>>)> {
    if nbls.is_empty() || nbls.iter().any(|nbl| nbl.is_empty()) {
        return Err(PyValueError::new_err("every net buffer list needs a net buffer"));
    }
    let mut ipv6 = None;
    let mut specs = Vec::with_capacity(nbls.len());
    for nbl in &nbls {
        let mut list = Vec::with_capacity(nbl.len());
        for (data, offset) in nbl {
            let data = data.as_bytes().to_vec();
            if *offset > data.len() {
                return Err(PyValueError::new_err("data offset past the end of the net buffer"));
            }
            // Unless given, the family of the classify (the layer) is the
            // version nibble of the first net buffer's first byte.
            if ipv6.is_none() {
                ipv6 = Some(v6.unwrap_or_else(|| data.first().is_some_and(|b| b >> 4 == 6)));
            }
            list.push(NetBufferSpec { data, data_offset: *offset });
        }
        specs.push(list);
    }
    let ipv6 = ipv6.unwrap_or(false);
    let (result, offsets) = py.detach(|| shapes::packet_list(specs, direction, ipv6, ip_header_size, rx_checksum));
    Ok((result.into(), offsets))
}
