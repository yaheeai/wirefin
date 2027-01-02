//! Host-side `WFP1` duplex client helpers and `ProbeFlowDelta -> FlowChain` hydration adapter.

use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

use wirefin_core::{
    AppProto, ByteRange, ByteSource, CoreError, DecodedPacket, Direction, Endpoint, FieldSpan,
    FlowChain, FlowId, FlowKey, FlowStage, LayerLevel, LayerNode, LinkType, PacketId, ProcessInfo,
    Severity, StageId, StageKind, TraceContext, TraceFormat, TransportProto,
};

use crate::protocol::{
    FRAME_BATCH_GZ, FRAME_BYE, FRAME_CMD_FETCH_FLOW, FRAME_CMD_FLUSH, FRAME_CMD_STOP, FRAME_ERROR,
    FRAME_FLOW_RAW_GZ, FRAME_HELLO, FRAME_STATS, FetchFlowCmd, FlowRawFrame, MAX_FRAME_BYTES,
    PROBE_MAGIC, ProbeBye, ProbeError, ProbeEventBatch, ProbeFlowDelta, ProbeHello, ProbeStats,
    ProbeTraceDto, decode_flow_raw_frame, gunzip_bytes, read_frame, write_frame,
};

/// Sentinel `layer.title` marking a lightweight synthetic summary stage emitted by `wirefin-probe`
/// before raw packets are fetched on demand via `FRAME_CMD_FETCH_FLOW`.
pub const PROBE_SUMMARY_LAYER_TITLE: &str = "Edge Probe Summary";

/// Event emitted by the background `WFP1` reader thread.
#[derive(Debug, Clone)]
pub enum ProbeClientEvent {
    Hello(ProbeHello),
    Batch(ProbeEventBatch),
    Stats(ProbeStats),
    FlowRaw(FlowRawFrame),
    Bye(ProbeBye),
    Error(String),
    Closed,
}

/// Thread-safe handle for sending `WFP1` control commands (`fetch_flow`, `flush`, `stop`) over an
/// active SSH duplex stream.
#[derive(Clone)]
pub struct ProbeCommandSender {
    writer: Arc<Mutex<Option<Box<dyn Write + Send>>>>,
    next_req_id: Arc<AtomicU64>,
}

impl ProbeCommandSender {
    fn new(writer: Box<dyn Write + Send>) -> Self {
        Self {
            writer: Arc::new(Mutex::new(Some(writer))),
            next_req_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Requests raw `.pcapng` bytes for `probe_flow_id` from the remote ring buffer.
    ///
    /// Returns the assigned `req_id` to correlate with [`ProbeClientEvent::FlowRaw`].
    pub fn fetch_flow(&self, probe_flow_id: u64) -> Result<u64, CoreError> {
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let payload = serde_json::to_vec(&FetchFlowCmd {
            req_id,
            flow_id: probe_flow_id,
        })
        .map_err(|e| CoreError::Capture(format!("encode fetch_flow cmd: {e}")))?;
        self.send_raw(FRAME_CMD_FETCH_FLOW, &payload)?;
        Ok(req_id)
    }

    /// Asks the remote probe to flush pending flow deltas immediately.
    pub fn flush(&self) -> Result<(), CoreError> {
        self.send_raw(FRAME_CMD_FLUSH, &[])
    }

    /// Sends a graceful `Stop` frame and closes the writer half.
    pub fn stop(&self) {
        let _ = self.send_raw(FRAME_CMD_STOP, &[]);
        if let Ok(mut guard) = self.writer.lock() {
            guard.take();
        }
    }

    fn send_raw(&self, frame_type: u8, payload: &[u8]) -> Result<(), CoreError> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| CoreError::Capture("probe writer lock poisoned".to_string()))?;
        let writer = guard
            .as_mut()
            .ok_or_else(|| CoreError::Capture("probe control channel closed".to_string()))?;
        write_frame(writer, frame_type, payload)
            .map_err(|e| CoreError::Capture(format!("write probe cmd failed: {e}")))?;
        writer
            .flush()
            .map_err(|e| CoreError::Capture(format!("flush probe cmd failed: {e}")))?;
        Ok(())
    }
}

/// Starts a background reader thread consuming the `WFP1` magic banner and framed events from
/// `reader`, paired with a cloneable [`ProbeCommandSender`].
pub fn spawn_probe_client(
    writer: Box<dyn Write + Send>,
    mut reader: Box<dyn Read + Send>,
) -> (ProbeCommandSender, mpsc::Receiver<ProbeClientEvent>) {
    let sender = ProbeCommandSender::new(writer);
    let (tx, rx) = mpsc::sync_channel(256);

    thread::spawn(move || {
        let mut magic = [0u8; 4];
        if let Err(err) = reader.read_exact(&mut magic) {
            let _ = tx.send(ProbeClientEvent::Error(format!(
                "failed reading WFP1 magic banner: {err}"
            )));
            let _ = tx.send(ProbeClientEvent::Closed);
            return;
        }
        if &magic != PROBE_MAGIC {
            let _ = tx.send(ProbeClientEvent::Error(format!(
                "unexpected probe magic {:?} (expected WFP1)",
                String::from_utf8_lossy(&magic)
            )));
            let _ = tx.send(ProbeClientEvent::Closed);
            return;
        }

        loop {
            match read_frame(&mut reader) {
                Ok(None) => break,
                Ok(Some((frame_type, payload))) => {
                    let event = match frame_type {
                        FRAME_HELLO => serde_json::from_slice::<ProbeHello>(&payload)
                            .map(ProbeClientEvent::Hello)
                            .unwrap_or_else(|e| {
                                ProbeClientEvent::Error(format!("decode Hello failed: {e}"))
                            }),
                        FRAME_BATCH_GZ => gunzip_bytes(&payload, MAX_FRAME_BYTES)
                            .map_err(|e| format!("gunzip BatchGz failed: {e}"))
                            .and_then(|raw| {
                                serde_json::from_slice::<ProbeEventBatch>(&raw)
                                    .map_err(|e| format!("decode BatchGz failed: {e}"))
                            })
                            .map(ProbeClientEvent::Batch)
                            .unwrap_or_else(ProbeClientEvent::Error),
                        FRAME_FLOW_RAW_GZ => decode_flow_raw_frame(&payload)
                            .map(ProbeClientEvent::FlowRaw)
                            .unwrap_or_else(|e| {
                                ProbeClientEvent::Error(format!("decode FlowRaw failed: {e}"))
                            }),
                        FRAME_STATS => serde_json::from_slice::<ProbeStats>(&payload)
                            .map(ProbeClientEvent::Stats)
                            .unwrap_or_else(|e| {
                                ProbeClientEvent::Error(format!("decode Stats failed: {e}"))
                            }),
                        FRAME_BYE => serde_json::from_slice::<ProbeBye>(&payload)
                            .map(ProbeClientEvent::Bye)
                            .unwrap_or_else(|e| {
                                ProbeClientEvent::Error(format!("decode Bye failed: {e}"))
                            }),
                        FRAME_ERROR => serde_json::from_slice::<ProbeError>(&payload)
                            .map(|e| ProbeClientEvent::Error(e.message))
                            .unwrap_or_else(|e| {
                                ProbeClientEvent::Error(format!("decode Error failed: {e}"))
                            }),
                        other => ProbeClientEvent::Error(format!(
                            "unknown WFP1 frame type 0x{other:02x}"
                        )),
                    };
                    if tx.send(event).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.send(ProbeClientEvent::Error(format!("read WFP1 frame: {err}")));
                    break;
                }
            }
        }
        let _ = tx.send(ProbeClientEvent::Closed);
    });

    (sender, rx)
}

/// Returns `true` when `flow` is a lightweight `wirefin-probe` summary awaiting optional raw pull.
pub fn is_probe_summary_flow(flow: &FlowChain) -> bool {
    flow.stages.iter().any(|st| {
        st.packets.iter().any(|pkt| {
            pkt.layers
                .iter()
                .any(|l| l.title == PROBE_SUMMARY_LAYER_TITLE)
        })
    })
}

/// Converts an incremental [`ProbeFlowDelta`] into a lightweight [`FlowChain`] compatible with
/// the desktop Flows list, Service/Host/Hybrid Topology, Trace Waterfalls, and AI Assistant.
pub fn probe_delta_to_flow_chain(
    delta: &ProbeFlowDelta,
    local_flow_id: FlowId,
    node_label: &str,
) -> FlowChain {
    let client_ip: IpAddr = delta
        .client_ip
        .parse()
        .unwrap_or(IpAddr::from([0, 0, 0, 0]));
    let server_ip: IpAddr = delta
        .server_ip
        .parse()
        .unwrap_or(IpAddr::from([0, 0, 0, 0]));
    let proto = parse_transport_proto(&delta.proto);
    let app_proto = parse_app_proto(&delta.app_proto);
    let severity = match delta.severity.as_str() {
        "error" => Severity::Error,
        "warn" => Severity::Warn,
        _ => Severity::Ok,
    };

    let mut fields = vec![
        FieldSpan {
            name: "Mode".to_string(),
            value: if delta.has_raw {
                "Edge Summary (raw buffered on remote)".to_string()
            } else {
                "Edge Summary (raw not retained)".to_string()
            },
            byte_range: ByteRange::new(0, 0),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Packets / Bytes".to_string(),
            value: format!("{} pkts / {} B", delta.packet_count, delta.byte_count),
            byte_range: ByteRange::new(0, 0),
            source: ByteSource::Frame,
        },
    ];
    if delta.retrans_count > 0 {
        fields.push(FieldSpan {
            name: "Retransmissions".to_string(),
            value: delta.retrans_count.to_string(),
            byte_range: ByteRange::new(0, 0),
            source: ByteSource::Frame,
        });
    }
    let process = if delta.pid.is_some() || delta.process_name.is_some() {
        let pid = delta.pid.unwrap_or(0);
        let name = delta
            .process_name
            .clone()
            .unwrap_or_else(|| format!("pid-{pid}"));
        Some(ProcessInfo {
            pid,
            name,
            exe_path: delta.container_name.clone(),
        })
    } else {
        None
    };
    if let Some(ref proc_info) = process {
        let val = if proc_info.pid != 0 {
            format!("{} (pid {})", proc_info.name, proc_info.pid)
        } else {
            proc_info.name.clone()
        };
        fields.push(FieldSpan {
            name: "Process".to_string(),
            value: val,
            byte_range: ByteRange::new(0, 0),
            source: ByteSource::Frame,
        });
    }
    if let Some(ref cname) = delta.container_name {
        fields.push(FieldSpan {
            name: "Container".to_string(),
            value: cname.clone(),
            byte_range: ByteRange::new(0, 0),
            source: ByteSource::Frame,
        });
    }
    if let Some(ref nat_peer) = delta.nat_peer_endpoint {
        fields.push(FieldSpan {
            name: "NAT Peer".to_string(),
            value: nat_peer.clone(),
            byte_range: ByteRange::new(0, 0),
            source: ByteSource::Frame,
        });
    }
    for tx in &delta.txs {
        let lat = tx
            .latency_ms
            .map(|ms| format!(" ({ms:.1}ms)"))
            .unwrap_or_default();
        fields.push(FieldSpan {
            name: format!("{} #{}", tx.protocol, tx.index),
            value: format!("{} {} -> {}{}", tx.method, tx.target, tx.status, lat),
            byte_range: ByteRange::new(0, 0),
            source: ByteSource::Frame,
        });
    }
    for f in &delta.findings {
        fields.push(FieldSpan {
            name: format!("Finding [{}]", f.category),
            value: f.message.clone(),
            byte_range: ByteRange::new(0, 0),
            source: ByteSource::Frame,
        });
    }

    let summary_pkt = DecodedPacket {
        id: PacketId(delta.flow_id.saturating_mul(1_000_000)),
        frame_no: 1,
        timestamp_ns: delta.start_ns,
        link_type: LinkType::Ethernet,
        rel_ns: 0,
        delta_prev_ns: delta.end_ns.saturating_sub(delta.start_ns),
        wire_len: delta.byte_count.min(u32::MAX as u64) as u32,
        direction: if severity == Severity::Error {
            Direction::Error
        } else if delta.retrans_count > 0 {
            Direction::Retransmission
        } else {
            Direction::Outbound
        },
        summary: format!(
            "{} · {} pkts · {} B{}",
            delta.title,
            delta.packet_count,
            delta.byte_count,
            if delta.has_raw { " [raw ready]" } else { "" }
        ),
        pair_id: None,
        layers: vec![LayerNode {
            level: LayerLevel::L7,
            title: PROBE_SUMMARY_LAYER_TITLE.to_string(),
            byte_range: ByteRange::new(0, 0),
            source: ByteSource::Frame,
            fields,
        }],
        payload_preview: None,
        curl: None,
        raw_bytes: Arc::from([]),
        capture_node: Some(node_label.to_string()),
    };

    let stage = FlowStage {
        id: StageId(1),
        kind: StageKind::DataTransfer,
        title: format!(
            "Edge Summary ({} pkts · {} B)",
            delta.packet_count, delta.byte_count
        ),
        start_ns: delta.start_ns,
        end_ns: delta.end_ns,
        packets: vec![summary_pkt],
        break_event: None,
    };

    let traces = delta.traces.iter().map(dto_to_trace_context).collect();
    let ai_summary = format!(
        "{} ({} pkts, {} B, {:.1}ms, edge-probe:{})",
        delta.title,
        delta.packet_count,
        delta.byte_count,
        delta.end_ns.saturating_sub(delta.start_ns) as f64 / 1_000_000.0,
        node_label
    );

    let service_name = if let Some(ref cname) = delta.container_name
        && delta.service_name.parse::<IpAddr>().is_ok()
    {
        cname.clone()
    } else {
        delta.service_name.clone()
    };

    FlowChain {
        iface: None,
        id: local_flow_id,
        key: FlowKey {
            proto,
            client: Endpoint {
                ip: client_ip,
                port: delta.client_port,
            },
            server: Endpoint {
                ip: server_ip,
                port: delta.server_port,
            },
        },
        app_proto,
        service_name,
        title: delta.title.clone(),
        process,
        severity,
        flag_text: delta.flag_text.clone(),
        start_ns: delta.start_ns,
        end_ns: delta.end_ns,
        stages: vec![stage],
        ai_summary,
        traces,
        capture_node: Some(node_label.to_string()),
    }
}

fn dto_to_trace_context(dto: &ProbeTraceDto) -> TraceContext {
    let format = match dto.format.as_str() {
        "w3c" => TraceFormat::W3c,
        "b3" => TraceFormat::B3,
        "sw8" => TraceFormat::SkyWalkingSw8,
        "jaeger" => TraceFormat::Jaeger,
        "xray" => TraceFormat::AwsXray,
        "sqlcommenter" => TraceFormat::SqlCommenter,
        "request-id" => TraceFormat::RequestId,
        "sip" => TraceFormat::SipCallId,
        "inferred" => TraceFormat::InferredCausal,
        _ => TraceFormat::W3c,
    };
    TraceContext {
        trace_id: dto.trace_id.clone(),
        span_id: dto.span_id.clone(),
        parent_span_id: dto.parent_span_id.clone(),
        sampled: dto.sampled,
        format,
        trace_state: None,
        parent_service: dto.parent_service.clone(),
        parent_endpoint: dto.parent_endpoint.clone(),
        source_header: dto.format.clone(),
        raw_value: dto.trace_id.clone(),
    }
}

fn parse_transport_proto(raw: &str) -> TransportProto {
    match raw.trim().to_ascii_uppercase().as_str() {
        "TCP" => TransportProto::Tcp,
        "UDP" => TransportProto::Udp,
        "ICMP" => TransportProto::Icmp,
        "ARP" => TransportProto::Arp,
        "IS-IS" | "ISIS" => TransportProto::Isis,
        _ => TransportProto::Tcp,
    }
}

fn parse_app_proto(raw: &str) -> AppProto {
    match raw.trim().to_ascii_uppercase().as_str() {
        "HTTP" | "HTTP/1.1" | "HTTP/2" => AppProto::Http1,
        "HTTPS" => AppProto::Https,
        "TLS" | "TLCP" => AppProto::Tls,
        "DNS" => AppProto::Dns,
        "WS" | "WEBSOCKET" => AppProto::WebSocket,
        "GRPC" => AppProto::Grpc,
        "REDIS" => AppProto::Redis,
        "MYSQL" => AppProto::MySql,
        "PG" | "POSTGRES" | "POSTGRESQL" => AppProto::Postgres,
        "KAFKA" => AppProto::Kafka,
        "ORACLE" => AppProto::Oracle,
        "SIP" => AppProto::Sip,
        "RTP" => AppProto::Rtp,
        "OSPF" => AppProto::Ospf,
        "BGP" => AppProto::Bgp,
        "IS-IS" | "ISIS" => AppProto::Isis,
        "BFD" => AppProto::Bfd,
        "VRRP" => AppProto::Vrrp,
        "EIGRP" => AppProto::Eigrp,
        "GRE" => AppProto::Gre,
        "IPSEC" => AppProto::Ipsec,
        "PIM" => AppProto::Pim,
        "LLDP" => AppProto::Lldp,
        "STP" => AppProto::Stp,
        "ICMP" => AppProto::Icmp,
        "ICMPV6" => AppProto::Icmpv6,
        "IGMP" => AppProto::Igmp,
        "ARP" => AppProto::Arp,
        "UDP" => AppProto::Udp,
        "TCP" => AppProto::Tcp,
        _ => AppProto::Unknown,
    }
}
