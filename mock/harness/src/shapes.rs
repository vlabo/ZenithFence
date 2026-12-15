//! ---- Packet shapes ----
//!
//! IP-packet-layer classifies over a caller-built chain of net buffer lists,
//! each carrying one or more net buffers with their own data offset, plus the
//! WFP IP-header-size metadata. `api::packet_bytes_*` hands the driver a single
//! net buffer whose inbound offset is fixed at the 20/40-byte base header and
//! reports no header size; real tcpip.sys indicates inbound packets at the
//! transport header (past IPv4 options or IPv6 extension headers) with the real
//! size in the metadata, and may chain several packets in one classify.

use wdk::filter_engine::callout_data::{CalloutData, Value};
use wdk::filter_engine::classify::ClassifyOut;
use wdk::filter_engine::layer::{self, Layer};
use wdk::filter_engine::net_buffer::NET_BUFFER_LIST;

use crate::api::{CalloutResult, Direction};

/// One net buffer: its bytes and where its data currently starts (the bytes in
/// front are headroom the callout may retreat into).
pub struct NetBufferSpec {
    pub data: Vec<u8>,
    pub data_offset: usize,
}

/// Runs the packet-layer callout of `direction` / family over `nbls` (a chain of
/// lists, each a chain of net buffers; none may be empty). `ip_header_size` is
/// the WFP metadata (0: absent). Returns the outcome and every net buffer's
/// data offset after the callout returned, to check it restored them.
pub fn packet_list(
    nbls: Vec<Vec<NetBufferSpec>>,
    direction: Direction,
    ipv6: bool,
    ip_header_size: u32,
    rx_checksum: u32,
) -> (CalloutResult, Vec<Vec<usize>>) {
    // Every node is boxed, so its address stays put while the Vecs move.
    let mut lists: Vec<Vec<Box<NET_BUFFER_LIST>>> = nbls
        .into_iter()
        .map(|nbs| {
            nbs.into_iter()
                .map(|nb| NET_BUFFER_LIST::new_box(nb.data, nb.data_offset))
                .collect()
        })
        .collect();
    assert!(lists.iter().all(|l| !l.is_empty()) && !lists.is_empty());
    // Link the net buffers of each list, then the lists.
    for list in lists.iter_mut() {
        list[0].rx_checksum = rx_checksum;
        for i in (1..list.len()).rev() {
            let next: *mut NET_BUFFER_LIST = list[i].as_mut();
            list[i - 1].next_nb = next;
        }
    }
    for i in (1..lists.len()).rev() {
        let next: *mut NET_BUFFER_LIST = lists[i][0].as_mut();
        lists[i - 1][0].next = next;
    }
    let head: *mut NET_BUFFER_LIST = lists[0][0].as_mut();

    let (layer, max, callout): (Layer, usize, fn(CalloutData)) = match (direction, ipv6) {
        (Direction::Outbound, false) => (
            Layer::OutboundIppacketV4,
            layer::FieldsOutboundIppacketV4::Max as usize,
            driver::packet_callouts::ip_packet_layer_outbound_v4,
        ),
        (Direction::Inbound, false) => (
            Layer::InboundIppacketV4,
            layer::FieldsInboundIppacketV4::Max as usize,
            driver::packet_callouts::ip_packet_layer_inbound_v4,
        ),
        (Direction::Outbound, true) => (
            Layer::OutboundIppacketV6,
            layer::FieldsOutboundIppacketV6::Max as usize,
            driver::packet_callouts::ip_packet_layer_outbound_v6,
        ),
        (Direction::Inbound, true) => (
            Layer::InboundIppacketV6,
            layer::FieldsInboundIppacketV6::Max as usize,
            driver::packet_callouts::ip_packet_layer_inbound_v6,
        ),
    };

    let mut classify_out = ClassifyOut::new();
    {
        let data = CalloutData::mock(
            layer,
            vec![Value::U32(0); max],
            None,
            &mut classify_out as *mut _,
            head,
            ip_header_size,
            0,
        );
        callout(data);
    }
    let offsets = lists
        .iter()
        .map(|list| list.iter().map(|nb| nb.data_offset).collect())
        .collect();
    (
        CalloutResult {
            action: classify_out.action(),
            absorb: classify_out.is_absorb(),
        },
        offsets,
    )
}
