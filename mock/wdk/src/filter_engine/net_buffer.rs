use core::ffi::c_void;

/// Host stand-in for the kernel `NET_BUFFER_LIST`. Owns the packet bytes plus a
/// `data_offset` cursor that models where the current data view starts (the
/// kernel moves this with retreat/advance). `next` chains buffers so the driver
/// can iterate, exactly like the real NBL chain.
#[allow(non_camel_case_types)]
pub struct NET_BUFFER_LIST {
    pub data: Vec<u8>,
    pub data_offset: usize,
    pub next: *mut NET_BUFFER_LIST,
    /// Mock of the FWPS per-NBL injection state: `Some(ipv6)` marks the packet
    /// as injected by the driver through the network handle of that family.
    /// The kernel tracks this per injection handle; the family here models the
    /// v4-vs-v6 handle split (see `Injector::was_network_packet_injected_by_self`).
    pub injected_by_self: Option<bool>,
    // ---- Packet shapes ----
    /// The next net buffer of the same list (the real `NET_BUFFER::Next`): a
    /// node whose own `next` is unused. Null for a list of one net buffer.
    pub next_nb: *mut NET_BUFFER_LIST,
    /// The receive checksum-offload flags (`NetBufferListInfo[TcpIpChecksumNetBufferListInfo]`),
    /// see [`rx_checksum`]. Set on the head node of a list.
    pub rx_checksum: u32,
}

impl NET_BUFFER_LIST {
    /// Allocate a single NBL node on the heap. The caller owns the `Box` and is
    /// responsible for keeping it alive while any `NetBufferList` view of it
    /// exists. For inbound packets, set `data_offset` to the size of the headers
    /// the kernel has already advanced past (so `retreat` brings it back).
    pub fn new_box(data: Vec<u8>, data_offset: usize) -> Box<NET_BUFFER_LIST> {
        Box::new(NET_BUFFER_LIST {
            data,
            data_offset,
            next: core::ptr::null_mut(),
            injected_by_self: None,
            next_nb: core::ptr::null_mut(),
            rx_checksum: 0,
        })
    }

    /// Like [`new_box`](Self::new_box), but carrying the injected-by-self mark
    /// for the given family — a packet re-entering the stack after the driver
    /// injected it through the v4 (`ipv6 = false`) or v6 network handle.
    pub fn new_box_injected(data: Vec<u8>, data_offset: usize, ipv6: bool) -> Box<NET_BUFFER_LIST> {
        let mut nbl = Self::new_box(data, data_offset);
        nbl.injected_by_self = Some(ipv6);
        nbl
    }
}

/// Host mock of `wdk::filter_engine::net_buffer::NetBuffer`.
///
/// The real list carries a chain of NET_BUFFERs; the mock models each net
/// buffer as a `NET_BUFFER_LIST` node (further ones of a list hang off the head
/// by `next_nb`), so a `NetBuffer` views the node's bytes and its
/// `data_offset` cursor directly (retreat and advance move that cursor, like
/// `NdisRetreat/AdvanceNetBufferDataStart`).
/// [`NetBuffer::owned_from_bytes`] builds a standalone one for tests.
pub struct NetBuffer {
    nb: *mut NET_BUFFER_LIST,
    data: Option<Vec<u8>>,
    advance_on_drop: Option<u32>,
}

impl NetBuffer {
    pub fn new(nb: *mut NET_BUFFER_LIST) -> NetBuffer {
        NetBuffer {
            nb,
            data: None,
            advance_on_drop: None,
        }
    }

    /// Test helper: a net buffer over `bytes`, not backed by any list.
    pub fn owned_from_bytes(bytes: Vec<u8>) -> NetBuffer {
        NetBuffer {
            nb: core::ptr::null_mut(),
            data: Some(bytes),
            advance_on_drop: None,
        }
    }

    fn view(&self) -> &[u8] {
        if let Some(d) = &self.data {
            return d;
        }
        unsafe {
            match self.nb.as_ref() {
                Some(nb) => &nb.data[core::cmp::min(nb.data_offset, nb.data.len())..],
                None => &[],
            }
        }
    }

    pub fn get_data_length(&self) -> u32 {
        self.view().len() as u32
    }

    /// Reads `buffer.len()` bytes from the current data start. Fails if the net
    /// buffer is empty or holds fewer bytes than requested.
    pub fn read_bytes(&self, buffer: &mut [u8]) -> Result<(), ()> {
        let view = self.view();
        if view.is_empty() || buffer.len() > view.len() {
            return Err(());
        }
        buffer.copy_from_slice(&view[..buffer.len()]);
        Ok(())
    }

    /// Copies this net buffer into a new, owned single-buffer list.
    // ---- Resource accounting ---- (track_caller: the copy is recorded at the driver's call site)
    #[track_caller]
    pub fn clone_as_nbl(&self, _net_allocator: &NetworkAllocator) -> Result<NetBufferList, String> {
        if self.data.is_none() && self.nb.is_null() {
            return Err("net buffer is null".to_string());
        }
        let view = self.view();
        if view.is_empty() {
            return Err("can't clone empty packet".to_string());
        }
        // ---- Fault injection ---- (the NBL / buffer allocation failed)
        if let Some(status) = crate::fault::check(crate::fault::Op::CloneNetBuffer) {
            return Err(format!("failed to allocate net buffer list: {}", crate::fault::status_name(status)));
        }
        // ---- end fault injection ----
        // ---- Resource accounting ----
        Ok(NetBufferList::tracked(view.to_vec(), core::panic::Location::caller()))
    }

    /// Retreats the data start by `size`. Like the real call (which passes no
    /// allocation routine), it fails when there are not `size` bytes in front
    /// of the current offset, leaving the offset unchanged.
    pub fn retreat(&mut self, size: u32, auto_advance: bool) -> Result<(), String> {
        unsafe {
            let Some(nb) = self.nb.as_mut() else {
                return Err("net buffer is null".to_string());
            };
            if size as usize > nb.data_offset {
                return Err("NDIS_STATUS_RESOURCES".to_string());
            }
            // ---- Fault injection ---- (the offset is left unchanged, like a failed retreat)
            if let Some(status) = crate::fault::check(crate::fault::Op::Retreat) {
                return Err(crate::fault::status_name(status));
            }
            // ---- end fault injection ----
            nb.data_offset -= size as usize;
        }
        if auto_advance {
            self.advance_on_drop = Some(size);
        }
        Ok(())
    }

    /// Advances the data start by `size`, undoing a retreat.
    pub fn advance(&self, size: u32) {
        unsafe {
            if let Some(nb) = self.nb.as_mut() {
                nb.data_offset = core::cmp::min(nb.data_offset + size as usize, nb.data.len());
            }
        }
    }
}

impl Drop for NetBuffer {
    fn drop(&mut self) {
        if let Some(advance_amount) = self.advance_on_drop {
            self.advance(advance_amount);
        }
    }
}

/// Host mock of `NetBufferIter`. Yields the net buffers of a mock list (`next_nb` chain).
pub struct NetBufferIter(*mut NET_BUFFER_LIST);

impl NetBufferIter {
    pub fn new(nb: *mut NET_BUFFER_LIST) -> Self {
        Self(nb)
    }
}

impl Iterator for NetBufferIter {
    type Item = NetBuffer;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_null() {
            return None;
        }
        let current = self.0;
        // ---- Packet shapes ----: the list's further net buffers, if any.
        self.0 = unsafe { (*current).next_nb };
        Some(NetBuffer::new(current))
    }
}

/// Host mock of `wdk::filter_engine::net_buffer::NetBufferList`.
///
/// Two modes, mirroring the real type:
/// * *borrowed* -- `nbl` points at an externally owned `NET_BUFFER_LIST`
///   (from a callout's layer data or the iterator). `get_data*` return `None`.
/// * *owned*    -- produced by `clone()`; `data` holds a copy and `get_data*`
///   return `Some`. This is the only mode `packet_util::redirect` mutates.
pub struct NetBufferList {
    pub(crate) nbl: *mut NET_BUFFER_LIST,
    data: Option<Vec<u8>>,
    // ---- Resource accounting ----
    /// Accounting id of an owned copy (`accounting::NET_BUFFER_LIST`); 0 when
    /// not tracked (a borrowed list).
    acct: u64,
}

/// The receive bits of `NDIS_TCP_IP_CHECKSUM_NET_BUFFER_LIST_INFO`
/// (km/ndis/nblchecksum.h), as `NetBufferList::receive_checksum_flags` returns them: what the
/// miniport checked of a received packet's checksums.
pub mod rx_checksum {
    pub const TCP_FAILED: u32 = 1 << 0;
    pub const UDP_FAILED: u32 = 1 << 1;
    pub const IP_FAILED: u32 = 1 << 2;
    pub const TCP_SUCCEEDED: u32 = 1 << 3;
    pub const UDP_SUCCEEDED: u32 = 1 << 4;
    pub const IP_SUCCEEDED: u32 = 1 << 5;
    pub const LOOPBACK: u32 = 1 << 6;
}

impl NetBufferList {
    pub fn new(nbl: *mut NET_BUFFER_LIST) -> NetBufferList {
        NetBufferList {
            nbl,
            data: None,
            acct: 0,
        }
    }

    /// The receive checksum-offload flags of the list ([`rx_checksum`]), 0 if none.
    pub fn receive_checksum_flags(&self) -> u32 {
        unsafe { self.nbl.as_ref().map_or(0, |nbl| nbl.rx_checksum) }
    }

    /// Test helper: build an *owned* NBL directly from bytes (so `get_data` /
    /// `get_data_mut` return `Some`). Useful for exercising redirect/checksum.
    #[track_caller]
    pub fn owned_from_bytes(bytes: Vec<u8>) -> NetBufferList {
        // ---- Resource accounting ----
        Self::tracked(bytes, core::panic::Location::caller())
    }

    // ---- Resource accounting ----
    /// An owned copy, recorded as acquired at `site` (`wrap_packet_in_nbl`:
    /// the list, its net buffer, the MDL and the packet buffer).
    fn tracked(bytes: Vec<u8>, site: &'static core::panic::Location<'static>) -> NetBufferList {
        use crate::accounting;
        let acct = accounting::acquire(accounting::NET_BUFFER_LIST, Some(site));
        accounting::add_bytes(accounting::NET_BUFFER_LIST, bytes.len() as i64);
        NetBufferList {
            nbl: core::ptr::null_mut(),
            data: Some(bytes),
            acct,
        }
    }
    // ---- end resource accounting ----

    pub fn iter(&self) -> NetBufferListIter {
        NetBufferListIter(self.nbl)
    }

    /// Iterates over every net buffer in this list (the `next_nb` chain).
    pub fn iter_net_buffers(&self) -> NetBufferIter {
        NetBufferIter(self.nbl)
    }

    fn view_len(&self) -> usize {
        if let Some(d) = &self.data {
            return d.len();
        }
        unsafe {
            if let Some(nbl) = self.nbl.as_ref() {
                return nbl.data.len().saturating_sub(nbl.data_offset);
            }
        }
        0
    }

    pub fn read_bytes(&self, buffer: &mut [u8]) -> Result<(), ()> {
        let len = self.view_len();
        if len == 0 {
            return Err(());
        }
        if buffer.len() > len {
            return Err(());
        }
        if let Some(d) = &self.data {
            buffer.copy_from_slice(&d[..buffer.len()]);
            return Ok(());
        }
        unsafe {
            let Some(nbl) = self.nbl.as_ref() else {
                return Err(());
            };
            let start = nbl.data_offset;
            buffer.copy_from_slice(&nbl.data[start..start + buffer.len()]);
        }
        Ok(())
    }

    #[track_caller]
    pub fn clone(&self, _net_allocator: &NetworkAllocator) -> Result<NetBufferList, String> {
        let copy = if let Some(d) = &self.data {
            d.clone()
        } else {
            unsafe {
                let Some(nbl) = self.nbl.as_ref() else {
                    return Err("net buffer list is null".to_string());
                };
                let start = nbl.data_offset;
                if nbl.data.len().saturating_sub(start) == 0 {
                    return Err("can't clone empty packet".to_string());
                }
                nbl.data[start..].to_vec()
            }
        };
        // ---- Resource accounting ----
        Ok(NetBufferList::tracked(copy, core::panic::Location::caller()))
    }

    pub fn get_data_mut(&mut self) -> Option<&mut [u8]> {
        self.data.as_deref_mut()
    }

    pub fn get_data(&self) -> Option<&[u8]> {
        self.data.as_deref()
    }

    pub fn get_data_length(&self) -> u64 {
        if let Some(d) = &self.data {
            return d.len() as u64;
        }
        let mut total: u64 = 0;
        let mut nb = self.nbl;
        unsafe {
            while let Some(n) = nb.as_ref() {
                total += n.data.len().saturating_sub(n.data_offset) as u64;
                nb = n.next;
            }
        }
        total
    }
}

// ---- Resource accounting ----
/// Like the real one, dropping an owned copy frees it (`free_net_buffer`). An
/// injected copy is dropped by the mock injector right away: the mock injection
/// completes at once.
impl Drop for NetBufferList {
    fn drop(&mut self) {
        use crate::accounting;
        if self.acct != 0 {
            let len = self.data.as_ref().map_or(0, Vec::len) as i64;
            accounting::add_bytes(accounting::NET_BUFFER_LIST, -len);
            accounting::release(accounting::NET_BUFFER_LIST, self.acct, None);
        }
    }
}
// ---- end resource accounting ----

pub struct NetBufferListIter(*mut NET_BUFFER_LIST);

impl NetBufferListIter {
    pub fn new(nbl: *mut NET_BUFFER_LIST) -> Self {
        Self(nbl)
    }
}

impl Iterator for NetBufferListIter {
    type Item = NetBufferList;

    fn next(&mut self) -> Option<Self::Item> {
        unsafe {
            if let Some(nbl) = self.0.as_mut() {
                let current = self.0;
                self.0 = nbl.next;
                return Some(NetBufferList {
                    nbl: current,
                    data: None,
                    acct: 0,
                });
            }
            None
        }
    }
}

/// Host mock of `NetworkAllocator`. No pool to manage; all methods are no-ops.
pub struct NetworkAllocator;

impl NetworkAllocator {
    #[track_caller]
    pub fn new() -> Self {
        // ---- Resource accounting ---- (NdisAllocateNetBufferListPool)
        crate::accounting::acquire_n(
            crate::accounting::NBL_POOL,
            1,
            Some(core::panic::Location::caller()),
        );
        NetworkAllocator
    }

    pub fn free_net_buffer(_nbl: *mut NET_BUFFER_LIST) {}
}

// ---- Resource accounting ---- (NdisFreeNetBufferListPool)
impl Drop for NetworkAllocator {
    fn drop(&mut self) {
        crate::accounting::release_n(crate::accounting::NBL_POOL, 1, None);
    }
}

impl Default for NetworkAllocator {
    fn default() -> Self {
        Self::new()
    }
}

// Keep the c_void import meaningful: a couple of driver call sites cast the
// layer-data pointer through `*mut c_void`. Provide a tiny helper used by tests
// so the import is not dead.
pub fn as_layer_data(nbl: *mut NET_BUFFER_LIST) -> *mut c_void {
    nbl as *mut c_void
}
