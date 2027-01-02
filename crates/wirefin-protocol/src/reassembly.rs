//! Per-direction TCP stream reassembly with wrapping sequence arithmetic, out-of-order buffering,
//! retransmission deduplication, and bounded gap recovery.

use std::collections::BTreeMap;

use wirefin_core::{
    ByteRange, ByteSource, DecodedPacket, Direction, FlowChain, LayerLevel, PacketId,
};

use crate::payload::{ReassembledStream, StreamSegment};

/// Hard cap on a single directional reassembled TCP stream buffer (16 MiB).
pub const MAX_REASSEMBLED_STREAM_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of buffered out-of-order segments before forcing a gap skip.
const MAX_PENDING_SEGMENTS: usize = 256;

/// Maximum signed sequence window (16 MiB) used when selecting the initial stream anchor.
const MAX_INITIAL_WINDOW: i32 = 16 * 1024 * 1024;

/// Reassembled bidirectional byte streams for a single TCP flow.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcpFlowStreams {
    pub outbound: ReassembledStream,
    pub inbound: ReassembledStream,
}

/// Borrowed input describing one captured TCP segment for directional reassembly.
#[derive(Debug, Clone, Copy)]
pub struct TcpSegmentInput<'a> {
    pub packet_id: PacketId,
    pub frame_no: u64,
    pub timestamp_ns: u64,
    pub direction: Direction,
    pub seq: u32,
    pub frame_offset: usize,
    pub payload: &'a [u8],
}

/// Extracts the TCP sequence number and exact TCP payload [`ByteRange`] inside `pkt.raw_bytes`.
///
/// Uses L3 length metadata (`Total Length` for IPv4, `Payload Length` for IPv6) when present
/// to avoid folding Ethernet minimum-frame trailing padding into the reassembled stream.
pub fn extract_tcp_segment_info(pkt: &DecodedPacket) -> Option<(u32, ByteRange)> {
    let l4 = pkt
        .layers
        .iter()
        .find(|layer| layer.level == LayerLevel::L4 && layer.title.starts_with("TCP"))?;

    let seq = l4
        .fields
        .iter()
        .find(|f| f.name == "Sequence" || f.name == "Seq")
        .and_then(|f| f.value.trim().parse::<u32>().ok())?;

    let raw_len = pkt.raw_bytes.len();
    let payload_start = l4.byte_range.end.min(raw_len);
    let l3_end = extract_l3_end(pkt).unwrap_or(raw_len);
    let payload_end = l3_end.min(raw_len).max(payload_start);

    Some((seq, ByteRange::new(payload_start, payload_end)))
}

fn extract_l3_end(pkt: &DecodedPacket) -> Option<usize> {
    let l3 = pkt
        .layers
        .iter()
        .find(|layer| layer.level == LayerLevel::L3 && layer.source == ByteSource::Frame)?;

    if l3.title.starts_with("IPv4") {
        let total_len = l3
            .fields
            .iter()
            .find(|f| f.name == "Total Length")
            .and_then(|f| f.value.trim().parse::<usize>().ok())?;
        // TSO/GSO offloaded IPv4 frames may report Total Length = 0 (or < header length).
        if total_len < l3.byte_range.len() {
            return None;
        }
        return Some(l3.byte_range.start.saturating_add(total_len));
    }

    if l3.title.starts_with("IPv6") {
        let payload_len = l3
            .fields
            .iter()
            .find(|f| f.name == "Payload Length")
            .and_then(|f| f.value.trim().parse::<usize>().ok())?;
        // TSO/GSO offloaded IPv6 frames may report Payload Length = 0.
        if payload_len == 0 {
            return None;
        }
        return Some(l3.byte_range.end.saturating_add(payload_len));
    }

    None
}

fn extract_tcp_source_port(pkt: &DecodedPacket) -> Option<u16> {
    let l4 = pkt
        .layers
        .iter()
        .find(|layer| layer.level == LayerLevel::L4 && layer.title.starts_with("TCP"))?;

    l4.fields
        .iter()
        .find(|f| f.name == "Source Port")
        .and_then(|f| f.value.trim().parse::<u16>().ok())
}

/// Reassembles a single directional sequence of TCP segments into a contiguous byte stream.
///
/// - Handles 32-bit wrapping TCP sequence arithmetic (`seq.wrapping_sub(anchor) as i32`).
/// - Buffers out-of-order segments and flushes them once intervening bytes arrive.
/// - Deduplicates overlapping prefixes and full retransmissions while recording counts.
/// - Skips missing gaps cleanly when the pending buffer overflows or the capture ends mid-stream.
/// - Caps the output stream at [`MAX_REASSEMBLED_STREAM_BYTES`] (16 MiB).
pub fn reassemble_directional_tcp(
    direction: Direction,
    segments: &[TcpSegmentInput<'_>],
) -> ReassembledStream {
    let mut stream = ReassembledStream {
        direction: Some(direction),
        ..ReassembledStream::default()
    };

    let non_empty: Vec<&TcpSegmentInput<'_>> =
        segments.iter().filter(|s| !s.payload.is_empty()).collect();
    if non_empty.is_empty() {
        return stream;
    }

    // Choose the lowest sequence number within a sane signed window around the first segment
    // so an out-of-order first captured packet doesn't cause earlier bytes to be discarded.
    let first_seq = non_empty[0].seq;
    let mut anchor_seq = first_seq;
    let mut min_delta: i32 = 0;
    for seg in &non_empty[1..] {
        let delta = seg.seq.wrapping_sub(first_seq) as i32;
        if delta < min_delta && delta >= -MAX_INITIAL_WINDOW {
            min_delta = delta;
            anchor_seq = seg.seq;
        }
    }

    let mut next_rel: i64 = 0;
    let mut pending: BTreeMap<i64, PendingSegment<'_>> = BTreeMap::new();

    for seg in non_empty {
        if stream.bytes.len() >= MAX_REASSEMBLED_STREAM_BYTES {
            break;
        }
        let rel = i64::from(seg.seq.wrapping_sub(anchor_seq) as i32);
        let seg_end = rel + seg.payload.len() as i64;

        if seg_end <= next_rel {
            stream.retransmit_count += 1;
            continue;
        }

        if rel <= next_rel {
            let trim = (next_rel - rel) as usize;
            if trim > 0 {
                stream.retransmit_count += 1;
            }
            append_capped(&mut stream, seg, trim);
            next_rel += (seg.payload.len() - trim) as i64;
            flush_contiguous(&mut stream, &mut pending, &mut next_rel);
        } else {
            stream.out_of_order_count += 1;
            insert_pending(&mut pending, rel, seg, &mut stream.retransmit_count);
            if pending.len() >= MAX_PENDING_SEGMENTS {
                advance_across_gap(&mut stream, &mut pending, &mut next_rel);
                flush_contiguous(&mut stream, &mut pending, &mut next_rel);
            }
        }
    }

    while !pending.is_empty() && stream.bytes.len() < MAX_REASSEMBLED_STREAM_BYTES {
        advance_across_gap(&mut stream, &mut pending, &mut next_rel);
        flush_contiguous(&mut stream, &mut pending, &mut next_rel);
    }

    stream
}

struct PendingSegment<'a> {
    input: &'a TcpSegmentInput<'a>,
}

fn insert_pending<'a>(
    pending: &mut BTreeMap<i64, PendingSegment<'a>>,
    rel: i64,
    seg: &'a TcpSegmentInput<'a>,
    retransmit_count: &mut usize,
) {
    if let Some(existing) = pending.get(&rel) {
        if existing.input.payload.len() >= seg.payload.len() {
            *retransmit_count += 1;
            return;
        }
        *retransmit_count += 1;
    }
    pending.insert(rel, PendingSegment { input: seg });
}

fn flush_contiguous<'a>(
    stream: &mut ReassembledStream,
    pending: &mut BTreeMap<i64, PendingSegment<'a>>,
    next_rel: &mut i64,
) {
    while stream.bytes.len() < MAX_REASSEMBLED_STREAM_BYTES {
        let Some((&start, _)) = pending.first_key_value() else {
            break;
        };
        if start > *next_rel {
            break;
        }
        let Some((_, entry)) = pending.pop_first() else {
            break;
        };
        let seg = entry.input;
        let seg_end = start + seg.payload.len() as i64;
        if seg_end <= *next_rel {
            stream.retransmit_count += 1;
            continue;
        }
        let trim = (*next_rel - start) as usize;
        if trim > 0 {
            stream.retransmit_count += 1;
        }
        append_capped(stream, seg, trim);
        *next_rel += (seg.payload.len() - trim) as i64;
    }
}

fn advance_across_gap<'a>(
    stream: &mut ReassembledStream,
    pending: &mut BTreeMap<i64, PendingSegment<'a>>,
    next_rel: &mut i64,
) {
    if let Some((&gap_target, _)) = pending.first_key_value()
        && gap_target > *next_rel
    {
        stream.gap_count += 1;
        let offset = stream.bytes.len();
        if stream.gap_offsets.last().copied() != Some(offset) {
            stream.gap_offsets.push(offset);
        }
        *next_rel = gap_target;
    }
}

fn append_capped(stream: &mut ReassembledStream, seg: &TcpSegmentInput<'_>, trim: usize) {
    let remaining = MAX_REASSEMBLED_STREAM_BYTES.saturating_sub(stream.bytes.len());
    if remaining == 0 {
        return;
    }
    let slice = &seg.payload[trim..];
    let take = slice.len().min(remaining);
    if take == 0 {
        return;
    }
    let stream_start = stream.bytes.len();
    stream.bytes.extend_from_slice(&slice[..take]);
    let stream_end = stream.bytes.len();
    stream.segments.push(StreamSegment {
        packet_id: seg.packet_id,
        frame_no: seg.frame_no,
        timestamp_ns: seg.timestamp_ns,
        stream_start,
        stream_end,
        frame_offset: seg.frame_offset + trim,
    });
}

/// Reassembles both client-to-server (`outbound`) and server-to-client (`inbound`) TCP streams
/// from a reconstructed [`FlowChain`].
pub fn reassemble_tcp_flow(flow: &FlowChain) -> TcpFlowStreams {
    let mut outbound_inputs: Vec<TcpSegmentInput<'_>> = Vec::new();
    let mut inbound_inputs: Vec<TcpSegmentInput<'_>> = Vec::new();

    for stage in &flow.stages {
        for pkt in &stage.packets {
            let Some((seq, range)) = extract_tcp_segment_info(pkt) else {
                continue;
            };
            if range.is_empty() {
                continue;
            }
            let payload = &pkt.raw_bytes[range.start..range.end];
            let direction = match pkt.direction {
                Direction::Outbound => Direction::Outbound,
                Direction::Inbound => Direction::Inbound,
                Direction::Retransmission | Direction::Error => {
                    match extract_tcp_source_port(pkt) {
                        Some(sport) if sport == flow.key.client.port => Direction::Outbound,
                        Some(sport) if sport == flow.key.server.port => Direction::Inbound,
                        _ => Direction::Outbound,
                    }
                }
            };
            let input = TcpSegmentInput {
                packet_id: pkt.id,
                frame_no: pkt.frame_no,
                timestamp_ns: pkt.timestamp_ns,
                direction,
                seq,
                frame_offset: range.start,
                payload,
            };
            match direction {
                Direction::Outbound => outbound_inputs.push(input),
                Direction::Inbound => inbound_inputs.push(input),
                Direction::Retransmission | Direction::Error => {}
            }
        }
    }

    TcpFlowStreams {
        outbound: reassemble_directional_tcp(Direction::Outbound, &outbound_inputs),
        inbound: reassemble_directional_tcp(Direction::Inbound, &inbound_inputs),
    }
}

/// Extracts the exact UDP payload [`ByteRange`] inside `pkt.raw_bytes`.
///
/// Uses the UDP header `Length` field (when `>= 8`) and L3 length metadata when present
/// so trailing Ethernet padding is excluded from the datagram slice.
pub fn extract_udp_payload_range(pkt: &DecodedPacket) -> Option<ByteRange> {
    let l4 = pkt
        .layers
        .iter()
        .find(|layer| layer.level == LayerLevel::L4 && layer.title.starts_with("UDP"))?;

    let raw_len = pkt.raw_bytes.len();
    let payload_start = l4.byte_range.end.min(raw_len);
    let l3_end = extract_l3_end(pkt).unwrap_or(raw_len).min(raw_len);

    let udp_end = l4
        .fields
        .iter()
        .find(|f| f.name == "Length")
        .and_then(|f| f.value.trim().parse::<usize>().ok())
        .filter(|&len| len >= 8)
        .map(|len| l4.byte_range.start.saturating_add(len))
        .unwrap_or(l3_end);

    let payload_end = udp_end.min(l3_end).min(raw_len).max(payload_start);
    Some(ByteRange::new(payload_start, payload_end))
}

fn extract_l4_source_port(pkt: &DecodedPacket) -> Option<u16> {
    let l4 = pkt
        .layers
        .iter()
        .find(|layer| layer.level == LayerLevel::L4)?;
    l4.fields
        .iter()
        .find(|f| f.name == "Source Port")
        .and_then(|f| f.value.trim().parse::<u16>().ok())
}

fn extract_l3_source_ip(pkt: &DecodedPacket) -> Option<std::net::IpAddr> {
    let l3 = pkt
        .layers
        .iter()
        .find(|layer| layer.level == LayerLevel::L3 && layer.source == ByteSource::Frame)?;
    l3.fields
        .iter()
        .find(|f| f.name == "Source IP")
        .and_then(|f| f.value.trim().parse::<std::net::IpAddr>().ok())
}

/// Collects UDP datagrams from a [`FlowChain`] into directional datagram streams.
///
/// Each non-empty UDP datagram is appended as its own [`StreamSegment`] with
/// `is_datagram = true` so datagram-aware dissectors (like SIP over UDP) frame each
/// datagram independently without stream-offset drift.
pub fn reassemble_udp_flow(flow: &FlowChain) -> TcpFlowStreams {
    let mut outbound = ReassembledStream {
        direction: Some(Direction::Outbound),
        is_datagram: true,
        ..ReassembledStream::default()
    };
    let mut inbound = ReassembledStream {
        direction: Some(Direction::Inbound),
        is_datagram: true,
        ..ReassembledStream::default()
    };

    for stage in &flow.stages {
        for pkt in &stage.packets {
            let Some(range) = extract_udp_payload_range(pkt) else {
                continue;
            };
            if range.is_empty() {
                continue;
            }
            let payload = &pkt.raw_bytes[range.start..range.end];
            let direction = match pkt.direction {
                Direction::Outbound => Direction::Outbound,
                Direction::Inbound => Direction::Inbound,
                Direction::Retransmission | Direction::Error => {
                    let src_ip = extract_l3_source_ip(pkt);
                    let src_port = extract_l4_source_port(pkt);
                    if let (Some(ip), Some(port)) = (src_ip, src_port) {
                        if ip == flow.key.client.ip && port == flow.key.client.port {
                            Direction::Outbound
                        } else if ip == flow.key.server.ip && port == flow.key.server.port {
                            Direction::Inbound
                        } else if port == flow.key.client.port {
                            Direction::Outbound
                        } else if port == flow.key.server.port {
                            Direction::Inbound
                        } else {
                            Direction::Outbound
                        }
                    } else if let Some(port) = src_port {
                        if port == flow.key.client.port {
                            Direction::Outbound
                        } else if port == flow.key.server.port {
                            Direction::Inbound
                        } else {
                            Direction::Outbound
                        }
                    } else {
                        Direction::Outbound
                    }
                }
            };

            let target = match direction {
                Direction::Inbound => &mut inbound,
                Direction::Outbound | Direction::Retransmission | Direction::Error => &mut outbound,
            };

            if pkt.direction == Direction::Retransmission {
                target.retransmit_count += 1;
            }

            let remaining = MAX_REASSEMBLED_STREAM_BYTES.saturating_sub(target.bytes.len());
            if remaining == 0 {
                continue;
            }
            let take = payload.len().min(remaining);
            if take == 0 {
                continue;
            }
            let stream_start = target.bytes.len();
            target.bytes.extend_from_slice(&payload[..take]);
            let stream_end = target.bytes.len();
            target.segments.push(StreamSegment {
                packet_id: pkt.id,
                frame_no: pkt.frame_no,
                timestamp_ns: pkt.timestamp_ns,
                stream_start,
                stream_end,
                frame_offset: range.start,
            });
        }
    }

    TcpFlowStreams { outbound, inbound }
}

/// Reassembles bidirectional streams for either UDP (datagram-framed) or TCP flows.
pub fn reassemble_flow_streams(flow: &FlowChain) -> TcpFlowStreams {
    if flow.key.proto == wirefin_core::TransportProto::Udp {
        reassemble_udp_flow(flow)
    } else {
        reassemble_tcp_flow(flow)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use wirefin_core::{
        AppProto, FieldSpan, FlowId, FlowKey, FlowStage, LayerNode, Severity, StageId, StageKind,
        TransportProto,
    };

    use super::*;

    fn seg<'a>(id: u64, seq: u32, payload: &'a [u8]) -> TcpSegmentInput<'a> {
        TcpSegmentInput {
            packet_id: PacketId(id),
            frame_no: id,
            timestamp_ns: id * 1_000_000,
            direction: Direction::Outbound,
            seq,
            frame_offset: 54,
            payload,
        }
    }

    #[test]
    fn reassembles_out_of_order_and_deduplicates_retransmissions() {
        let inputs = vec![
            seg(1, 100, b"GET /"),
            seg(2, 110, b" HTTP/1.1\r\n"),
            seg(3, 100, b"GET /"), // full retransmit
            seg(4, 103, b" /api"), // overlapping prefix + new bytes -> wait length=5 ends at 108
            seg(5, 105, b"api/v"), // fills 105..110
            seg(6, 121, b"\r\n"),
        ];
        let stream = reassemble_directional_tcp(Direction::Outbound, &inputs);
        assert_eq!(stream.bytes, b"GET /api/v HTTP/1.1\r\n\r\n");
        assert_eq!(stream.out_of_order_count, 1); // seg 2 buffered until seg 5 arrives
        assert_eq!(stream.retransmit_count, 3); // seg 3 full + seg 4/5 partial overlaps
        assert_eq!(stream.gap_count, 0);
        assert_eq!(stream.packet_ids_for_range(0, stream.bytes.len()).len(), 5);
    }

    #[test]
    fn handles_32bit_sequence_wraparound() {
        let start = u32::MAX - 3; // 0xFFFF_FFFC
        let inputs = vec![
            seg(1, start, b"hello"), // wraps across 0: covers FFFC..0001
            seg(2, start.wrapping_add(5), b" world"),
        ];
        let stream = reassemble_directional_tcp(Direction::Outbound, &inputs);
        assert_eq!(stream.bytes, b"hello world");
        assert_eq!(stream.gap_count, 0);
        assert_eq!(stream.out_of_order_count, 0);
    }

    #[test]
    fn skips_missing_gap_instead_of_stalling() {
        let inputs = vec![seg(1, 1000, b"HEAD"), seg(2, 1010, b"TAIL")];
        let stream = reassemble_directional_tcp(Direction::Inbound, &inputs);
        assert_eq!(stream.bytes, b"HEADTAIL");
        assert_eq!(stream.gap_count, 1);
        assert_eq!(stream.out_of_order_count, 1);
    }

    #[test]
    fn extracts_tcp_info_without_ethernet_padding() {
        // 14B Ethernet + 20B IPv4 (total_len=45) + 20B TCP + 5B payload + 6B Ethernet pad
        let mut frame = vec![0u8; 60];
        frame[14] = 0x45;
        let total_len: u16 = 45;
        frame[16..18].copy_from_slice(&total_len.to_be_bytes());
        let pkt = DecodedPacket {
            id: PacketId(7),
            frame_no: 7,
            timestamp_ns: 700,
            link_type: wirefin_core::LinkType::Ethernet,
            rel_ns: 0,
            delta_prev_ns: 0,
            wire_len: 60,
            direction: Direction::Outbound,
            summary: "TCP".to_string(),
            pair_id: None,
            layers: vec![
                LayerNode {
                    level: LayerLevel::L4,
                    title: "TCP (50000 -> 80) [PSH, ACK]".to_string(),
                    byte_range: ByteRange::new(34, 54),
                    source: ByteSource::Frame,
                    fields: vec![
                        FieldSpan {
                            name: "Source Port".to_string(),
                            value: "50000".to_string(),
                            byte_range: ByteRange::new(34, 36),
                            source: ByteSource::Frame,
                        },
                        FieldSpan {
                            name: "Sequence".to_string(),
                            value: "42".to_string(),
                            byte_range: ByteRange::new(38, 42),
                            source: ByteSource::Frame,
                        },
                    ],
                },
                LayerNode {
                    level: LayerLevel::L3,
                    title: "IPv4 (10.0.0.1 -> 10.0.0.2)".to_string(),
                    byte_range: ByteRange::new(14, 34),
                    source: ByteSource::Frame,
                    fields: vec![FieldSpan {
                        name: "Total Length".to_string(),
                        value: "45".to_string(),
                        byte_range: ByteRange::new(16, 18),
                        source: ByteSource::Frame,
                    }],
                },
            ],
            payload_preview: None,
            curl: None,
            raw_bytes: Arc::from(frame),
            capture_node: None,
        };

        let (seq, range) = extract_tcp_segment_info(&pkt).expect("tcp info");
        assert_eq!(seq, 42);
        assert_eq!(range, ByteRange::new(54, 59));
    }

    #[test]
    fn reassemble_flow_classifies_retransmission_by_source_port() {
        let make_pkt = |id: u64, sport: u16, dport: u16, seq: u32, dir: Direction, data: &[u8]| {
            let mut raw = vec![0u8; 54 + data.len()];
            raw[54..].copy_from_slice(data);
            DecodedPacket {
                id: PacketId(id),
                frame_no: id,
                timestamp_ns: id * 1000,
                link_type: wirefin_core::LinkType::Ethernet,
                rel_ns: 0,
                delta_prev_ns: 0,
                wire_len: raw.len() as u32,
                direction: dir,
                summary: "TCP".to_string(),
                pair_id: None,
                layers: vec![LayerNode {
                    level: LayerLevel::L4,
                    title: format!("TCP ({sport} -> {dport}) [PSH, ACK]"),
                    byte_range: ByteRange::new(34, 54),
                    source: ByteSource::Frame,
                    fields: vec![
                        FieldSpan {
                            name: "Source Port".to_string(),
                            value: sport.to_string(),
                            byte_range: ByteRange::new(34, 36),
                            source: ByteSource::Frame,
                        },
                        FieldSpan {
                            name: "Sequence".to_string(),
                            value: seq.to_string(),
                            byte_range: ByteRange::new(38, 42),
                            source: ByteSource::Frame,
                        },
                    ],
                }],
                payload_preview: None,
                curl: None,
                raw_bytes: Arc::from(raw),
                capture_node: None,
            }
        };

        let flow = FlowChain {
            iface: None,
            id: FlowId(1),
            key: FlowKey {
                proto: TransportProto::Tcp,
                client: wirefin_core::Endpoint {
                    ip: "127.0.0.1".parse().unwrap(),
                    port: 54321,
                },
                server: wirefin_core::Endpoint {
                    ip: "127.0.0.1".parse().unwrap(),
                    port: 8080,
                },
            },
            app_proto: AppProto::Http1,
            service_name: "127.0.0.1".to_string(),
            title: "test".to_string(),
            process: None,
            severity: Severity::Ok,
            flag_text: None,
            start_ns: 0,
            end_ns: 3000,
            stages: vec![FlowStage {
                id: StageId(1),
                kind: StageKind::DataTransfer,
                title: "Data".to_string(),
                start_ns: 0,
                end_ns: 3000,
                packets: vec![
                    make_pkt(1, 54321, 8080, 1, Direction::Outbound, b"PING"),
                    make_pkt(2, 8080, 54321, 10, Direction::Inbound, b"PONG"),
                    make_pkt(3, 8080, 54321, 10, Direction::Retransmission, b"PONG"),
                ],
                break_event: None,
            }],
            ai_summary: String::new(),
            traces: Vec::new(),
            capture_node: None,
        };

        let streams = reassemble_tcp_flow(&flow);
        assert_eq!(streams.outbound.bytes, b"PING");
        assert_eq!(streams.inbound.bytes, b"PONG");
        assert_eq!(streams.inbound.retransmit_count, 1);
    }

    #[test]
    fn extract_tcp_segment_info_handles_ipv4_and_ipv6_tso_zero_lengths() {
        // IPv4 TSO: Total Length = 0
        let raw_v4 = vec![0u8; 64];
        let pkt_v4 = DecodedPacket {
            id: PacketId(1),
            frame_no: 1,
            timestamp_ns: 0,
            link_type: wirefin_core::LinkType::Ethernet,
            rel_ns: 0,
            delta_prev_ns: 0,
            wire_len: 64,
            direction: Direction::Outbound,
            summary: "TCP".to_string(),
            pair_id: None,
            layers: vec![
                LayerNode {
                    level: LayerLevel::L4,
                    title: "TCP (1 -> 2)".to_string(),
                    byte_range: ByteRange::new(34, 54),
                    source: ByteSource::Frame,
                    fields: vec![FieldSpan {
                        name: "Sequence".to_string(),
                        value: "100".to_string(),
                        byte_range: ByteRange::new(38, 42),
                        source: ByteSource::Frame,
                    }],
                },
                LayerNode {
                    level: LayerLevel::L3,
                    title: "IPv4 (10.0.0.1 -> 10.0.0.2)".to_string(),
                    byte_range: ByteRange::new(14, 34),
                    source: ByteSource::Frame,
                    fields: vec![FieldSpan {
                        name: "Total Length".to_string(),
                        value: "0".to_string(),
                        byte_range: ByteRange::new(16, 18),
                        source: ByteSource::Frame,
                    }],
                },
            ],
            payload_preview: None,
            curl: None,
            raw_bytes: Arc::from(raw_v4),
            capture_node: None,
        };
        assert_eq!(
            extract_tcp_segment_info(&pkt_v4),
            Some((100, ByteRange::new(54, 64)))
        );

        // IPv6 TSO: Payload Length = 0
        let raw_v6 = vec![0u8; 84];
        let pkt_v6 = DecodedPacket {
            id: PacketId(2),
            frame_no: 2,
            timestamp_ns: 0,
            link_type: wirefin_core::LinkType::Ethernet,
            rel_ns: 0,
            delta_prev_ns: 0,
            wire_len: 84,
            direction: Direction::Outbound,
            summary: "TCP".to_string(),
            pair_id: None,
            layers: vec![
                LayerNode {
                    level: LayerLevel::L4,
                    title: "TCP (1 -> 2)".to_string(),
                    byte_range: ByteRange::new(54, 74),
                    source: ByteSource::Frame,
                    fields: vec![FieldSpan {
                        name: "Sequence".to_string(),
                        value: "200".to_string(),
                        byte_range: ByteRange::new(58, 62),
                        source: ByteSource::Frame,
                    }],
                },
                LayerNode {
                    level: LayerLevel::L3,
                    title: "IPv6 (::1 -> ::1)".to_string(),
                    byte_range: ByteRange::new(14, 54),
                    source: ByteSource::Frame,
                    fields: vec![FieldSpan {
                        name: "Payload Length".to_string(),
                        value: "0".to_string(),
                        byte_range: ByteRange::new(18, 20),
                        source: ByteSource::Frame,
                    }],
                },
            ],
            payload_preview: None,
            curl: None,
            raw_bytes: Arc::from(raw_v6),
            capture_node: None,
        };
        assert_eq!(
            extract_tcp_segment_info(&pkt_v6),
            Some((200, ByteRange::new(74, 84)))
        );
    }
}
