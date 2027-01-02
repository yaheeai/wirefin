//! Flow chain, protocol stage, pairing, and break-event models.

use std::fmt;
use std::net::IpAddr;

use crate::model::{DecodedPacket, FlowId, PacketId, ProcessInfo, StageId};
use crate::trace::TraceContext;

/// Transport protocol used by a 5-tuple flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProto {
    Tcp,
    Udp,
    Icmp,
    Arp,
    Isis,
    L2(u16),
    Other(u8),
}

impl fmt::Display for TransportProto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("TCP"),
            Self::Udp => f.write_str("UDP"),
            Self::Icmp => f.write_str("ICMP"),
            Self::Arp => f.write_str("ARP"),
            Self::Isis => f.write_str("IS-IS"),
            Self::L2(0x88CC) => f.write_str("LLDP"),
            Self::L2(0x0042) => f.write_str("STP"),
            Self::L2(other) => write!(f, "L2(0x{other:04x})"),
            Self::Other(n) => write!(f, "IP({n})"),
        }
    }
}

/// Primary application protocol classification for filtering and badges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppProto {
    Http1,
    Https,
    Tls,
    Dns,
    WebSocket,
    Grpc,
    Redis,
    MySql,
    Postgres,
    Kafka,
    Oracle,
    Sip,
    Rtp,
    Ospf,
    Bgp,
    Isis,
    Bfd,
    Vrrp,
    Eigrp,
    Gre,
    Ipsec,
    Pim,
    Lldp,
    Stp,
    Icmp,
    Icmpv6,
    Igmp,
    Arp,
    Tcp,
    Udp,
    Unknown,
}

impl AppProto {
    pub fn label(self) -> &'static str {
        match self {
            Self::Http1 => "HTTP",
            Self::Https => "HTTPS",
            Self::Tls => "TLS",
            Self::Dns => "DNS",
            Self::WebSocket => "WS",
            Self::Grpc => "gRPC",
            Self::Redis => "Redis",
            Self::MySql => "MySQL",
            Self::Postgres => "PG",
            Self::Kafka => "Kafka",
            Self::Oracle => "Oracle",
            Self::Sip => "SIP",
            Self::Rtp => "RTP",
            Self::Ospf => "OSPF",
            Self::Bgp => "BGP",
            Self::Isis => "IS-IS",
            Self::Bfd => "BFD",
            Self::Vrrp => "VRRP",
            Self::Eigrp => "EIGRP",
            Self::Gre => "GRE",
            Self::Ipsec => "IPsec",
            Self::Pim => "PIM",
            Self::Lldp => "LLDP",
            Self::Stp => "STP",
            Self::Icmp => "ICMP",
            Self::Icmpv6 => "ICMPv6",
            Self::Igmp => "IGMP",
            Self::Arp => "ARP",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Unknown => "OTHER",
        }
    }
}

impl fmt::Display for AppProto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Network endpoint `(ip, port)` with IPv6-safe formatting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip {
            IpAddr::V4(ip) => write!(f, "{ip}:{}", self.port),
            IpAddr::V6(ip) => write!(f, "[{ip}]:{}", self.port),
        }
    }
}

/// Canonical 5-tuple identifying a single bidirectional connection or DNS exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: TransportProto,
    pub client: Endpoint,
    pub server: Endpoint,
}

impl FlowKey {
    /// Returns a direction-independent canonical key for deduplicating both sides of a flow.
    pub fn canonical(self) -> Self {
        if self.client <= self.server {
            self
        } else {
            Self {
                proto: self.proto,
                client: self.server,
                server: self.client,
            }
        }
    }
}

/// Overall health indicator shown on the left-hand flow row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Error,
    Warn,
    Ok,
}

/// Logical protocol stage grouping packets in the middle timeline view.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StageKind {
    DnsLookup,
    TcpHandshake,
    TlsHandshake,
    HttpExchange { index: u32 },
    SipExchange { index: u32 },
    DataTransfer,
    ConnectionClose,
}

/// Diagnostic reason attached when a stage terminates abnormally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakKind {
    /// Client sent SYN and received RST/ACK.
    TcpRejected,
    /// RST or unexpected FIN arrived before a response completed.
    ResetDuringTransfer,
    /// Repeated retries exceeded the timeout threshold without a reply.
    Timeout { retries: u32, elapsed_ms: u64 },
    /// TLS Fatal Alert aborted the handshake or session.
    TlsFatalAlert { code: u8, description: String },
    /// SIP 408 / 5xx / 6xx error response.
    SipError { status: u16, reason: String },
}

/// Explicit break marker rendered as a dashed row at the end of a failed stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakEvent {
    pub kind: BreakKind,
    pub summary: String,
    pub timestamp_ns: u64,
    pub rel_ns: u64,
}

/// One collapsible stage inside a flow timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowStage {
    pub id: StageId,
    pub kind: StageKind,
    pub title: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub packets: Vec<DecodedPacket>,
    pub break_event: Option<BreakEvent>,
}

impl FlowStage {
    pub fn duration_ns(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }

    pub fn duration_ms(&self) -> f64 {
        self.duration_ns() as f64 / 1_000_000.0
    }
}

/// Reconstructed bidirectional flow chain combining packets, stages, and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowChain {
    /// Capture interface the flow was observed on (`None` for files without names).
    pub iface: Option<String>,
    pub id: FlowId,
    pub key: FlowKey,
    pub app_proto: AppProto,
    /// Hostname, SNI, or DNS domain used for grouping, filtering, and hide-host rules.
    pub service_name: String,
    pub title: String,
    pub process: Option<ProcessInfo>,
    pub severity: Severity,
    pub flag_text: Option<String>,
    pub start_ns: u64,
    pub end_ns: u64,
    pub stages: Vec<FlowStage>,
    pub ai_summary: String,
    pub traces: Vec<TraceContext>,
    /// Optional capture vantage node label (e.g. `"gw-01"`, `"order-02"`) for multi-node sessions.
    pub capture_node: Option<String>,
}

impl FlowChain {
    pub fn node_label(&self) -> Option<&str> {
        self.capture_node.as_deref()
    }

    pub fn primary_trace(&self) -> Option<&TraceContext> {
        self.traces.first()
    }

    pub fn has_trace(&self) -> bool {
        !self.traces.is_empty()
    }

    pub fn has_trace_id(&self, needle: &str) -> bool {
        let needle_lower = needle.trim().to_ascii_lowercase();
        if needle_lower.is_empty() {
            return false;
        }
        self.traces.iter().any(|t| {
            let tid = t.trace_id.to_ascii_lowercase();
            tid == needle_lower || tid.contains(&needle_lower)
        })
    }

    pub fn group_key(&self) -> &str {
        self.process
            .as_ref()
            .map(|p| p.name.as_str())
            .unwrap_or(self.service_name.as_str())
    }

    pub fn duration_ns(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }

    pub fn duration_ms(&self) -> f64 {
        self.duration_ns() as f64 / 1_000_000.0
    }

    pub fn packet_count(&self) -> usize {
        self.stages.iter().map(|s| s.packets.len()).sum()
    }

    pub fn find_packet(&self, id: PacketId) -> Option<&DecodedPacket> {
        self.stages
            .iter()
            .flat_map(|s| s.packets.iter())
            .find(|p| p.id == id)
    }

    /// Finds the paired request/response or handshake peer for the given packet ID.
    pub fn find_peer(&self, id: PacketId) -> Option<&DecodedPacket> {
        let target = self.find_packet(id)?;
        let pair_id = target.pair_id?;
        self.stages
            .iter()
            .flat_map(|s| s.packets.iter())
            .find(|p| p.pair_id == Some(pair_id) && p.id != id)
    }
}
