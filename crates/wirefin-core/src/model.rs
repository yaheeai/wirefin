//! Core domain types for packets, protocol layers, and byte-offset spans.

use std::fmt;
use std::sync::Arc;

/// Stable identifier of a captured packet within a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PacketId(pub u64);

/// Stable identifier of a reconstructed flow chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowId(pub u64);

/// Stable identifier of a protocol stage inside a flow chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageId(pub u64);

/// Data-link framing type used by a raw capture frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkType {
    /// Standard IEEE 802.3 Ethernet (DLT_EN10MB = 1).
    Ethernet,
    /// BSD/macOS loopback framing (DLT_NULL = 0, 4-byte host-endian AF header).
    NullLoopback,
    /// OpenBSD loopback framing (DLT_LOOP = 108, 4-byte big-endian AF header).
    Loop,
    /// Raw IPv4/IPv6 packet with no L2 header (DLT_RAW = 101, 12, 14, 228, 229).
    RawIp,
    /// Linux cooked capture v1 (DLT_LINUX_SLL = 113, 16-byte header).
    LinuxSll,
    /// Linux cooked capture v2 (DLT_LINUX_SLL2 = 276, 20-byte header).
    LinuxSll2,
    /// Any other pcap/pcapng link type preserved by numeric code.
    Unknown(u32),
}

impl LinkType {
    /// Converts a standard libpcap/pcapng link-layer header type number.
    pub fn from_dlt(dlt: u32) -> Self {
        match dlt {
            0 => Self::NullLoopback,
            1 => Self::Ethernet,
            12 | 14 | 101 | 228 | 229 => Self::RawIp,
            108 => Self::Loop,
            113 => Self::LinuxSll,
            276 => Self::LinuxSll2,
            other => Self::Unknown(other),
        }
    }

    pub fn to_dlt(self) -> u32 {
        match self {
            Self::NullLoopback => 0,
            Self::Ethernet => 1,
            Self::RawIp => 101,
            Self::Loop => 108,
            Self::LinuxSll => 113,
            Self::LinuxSll2 => 276,
            Self::Unknown(code) => code,
        }
    }
}

/// Process attribution attached during live capture or loaded from Wirefin pcapng extensions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
}

/// Metadata describing one capture source node in a multi-node session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureNodeMeta {
    pub id: String,
    pub label: String,
    /// Estimated clock offset in nanoseconds (`calibrated_ns = raw_ns + clock_offset_ns`).
    pub clock_offset_ns: i64,
    pub color_index: usize,
}

/// Zero-copy raw packet container shared across parser, analyzer, UI, and MCP layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPacket {
    pub id: PacketId,
    /// Nanoseconds since Unix epoch (absolute wall-clock anchor).
    pub timestamp_ns: u64,
    pub link_type: LinkType,
    /// Original on-wire length (may exceed `data.len()` if snaplen truncated).
    pub wire_len: u32,
    pub data: Arc<[u8]>,
    pub process: Option<ProcessInfo>,
    pub iface: Option<String>,
    /// Optional capture vantage node label (e.g. `"gw-01"`, `"order-02"`) for multi-node sessions.
    pub capture_node: Option<String>,
}

impl RawPacket {
    pub fn captured_len(&self) -> usize {
        self.data.len()
    }

    pub fn is_truncated(&self) -> bool {
        (self.wire_len as usize) > self.data.len()
    }
}

/// Packet direction / visual marker in the middle timeline view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Local host sending outbound traffic (`→`, Client -> Server).
    Outbound,
    /// Remote peer response received inbound (`←`, Server -> Client).
    Inbound,
    /// TCP retransmission or DNS retry (`↻`).
    Retransmission,
    /// Error signal such as RST, TLS Fatal Alert, or ICMP Unreachable (`✕`).
    Error,
}

impl Direction {
    pub fn glyph(self) -> &'static str {
        match self {
            Self::Outbound => "→",
            Self::Inbound => "←",
            Self::Retransmission => "↻",
            Self::Error => "✕",
        }
    }
}

/// OSI layer badge displayed strictly top-down (`L7 -> L4 -> L3 -> L2 -> L1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LayerLevel {
    L7,
    L4,
    L3,
    L2,
    L1,
}

impl LayerLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::L7 => "L7",
            Self::L4 => "L4",
            Self::L3 => "L3",
            Self::L2 => "L2",
            Self::L1 => "L1",
        }
    }
}

impl fmt::Display for LayerLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Half-open byte offset range `[start, end)` used for bidirectional Hex linkage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteRange {
    pub start: usize,
    pub end: usize,
}

impl ByteRange {
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    pub fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(self) -> bool {
        self.end <= self.start
    }

    pub fn contains(self, offset: usize) -> bool {
        offset >= self.start && offset < self.end
    }
}

/// Identifies whether a byte offset belongs to the single frame, a reassembled TCP stream,
/// or a decrypted TLS/TLCP plaintext stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ByteSource {
    /// Byte offsets directly index `DecodedPacket::raw_bytes`.
    Frame,
    /// Byte offsets index a cross-packet reassembled TCP stream buffer.
    Reassembled { stream_id: u64, offset: usize },
    /// Byte offsets index a decrypted TLS/TLCP plaintext buffer.
    Decrypted { stream_id: u64, offset: usize },
}

/// A single decoded protocol field tied to a byte span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSpan {
    pub name: String,
    pub value: String,
    pub byte_range: ByteRange,
    pub source: ByteSource,
}

/// One layer in a top-down cascading dissection stack (`L7 -> L4 -> L3 -> L2 -> L1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerNode {
    pub level: LayerLevel,
    pub title: String,
    pub byte_range: ByteRange,
    pub source: ByteSource,
    pub fields: Vec<FieldSpan>,
}

/// Result of resolving a single Hex byte offset back to the most specific layer/field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HexHit {
    pub level: LayerLevel,
    pub layer_title: String,
    pub field_name: Option<String>,
    pub field_value: Option<String>,
    pub byte_range: ByteRange,
}

impl HexHit {
    pub fn label(&self) -> String {
        match (&self.field_name, &self.field_value) {
            (Some(name), Some(value)) => format!("{} · {}: {}", self.level, name, value),
            _ => format!("{} · {}", self.level, self.layer_title),
        }
    }
}

/// Fully parsed packet prepared for the timeline UI and MCP responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPacket {
    pub id: PacketId,
    /// 1-based packet sequence number within the capture or flow view.
    pub frame_no: u64,
    pub timestamp_ns: u64,
    pub link_type: LinkType,
    /// Offset in nanoseconds from the first packet in the owning flow.
    pub rel_ns: u64,
    /// Offset in nanoseconds from the immediately preceding packet in the owning flow.
    pub delta_prev_ns: u64,
    pub wire_len: u32,
    pub direction: Direction,
    pub summary: String,
    /// Request/response or handshake pair ID for hover highlight and `↔ #N` jumps.
    pub pair_id: Option<u64>,
    /// Layers ordered strictly top-down: `L7 -> L4 -> L3 -> L2 -> L1`.
    pub layers: Arc<Vec<LayerNode>>,
    pub payload_preview: Option<String>,
    /// Pre-formatted cURL command when this packet carries a complete HTTP request.
    pub curl: Option<String>,
    pub raw_bytes: Arc<[u8]>,
    /// Optional capture vantage node label propagated from [`RawPacket::capture_node`].
    pub capture_node: Option<String>,
}

impl DecodedPacket {
    /// Resolves a byte offset inside the raw frame to the most specific field or layer.
    ///
    /// Unlike the HTML prototype (which skipped the last layer `L1`), this checks every
    /// frame-backed layer from `L7` down through `L1`.
    pub fn resolve_hex_offset(&self, offset: usize) -> Option<HexHit> {
        for layer in self.layers.iter() {
            if layer.source != ByteSource::Frame {
                continue;
            }
            for field in &layer.fields {
                if field.source == ByteSource::Frame && field.byte_range.contains(offset) {
                    return Some(HexHit {
                        level: layer.level,
                        layer_title: layer.title.clone(),
                        field_name: Some(field.name.clone()),
                        field_value: Some(field.value.clone()),
                        byte_range: field.byte_range,
                    });
                }
            }
            if layer.byte_range.contains(offset) {
                return Some(HexHit {
                    level: layer.level,
                    layer_title: layer.title.clone(),
                    field_name: None,
                    field_value: None,
                    byte_range: layer.byte_range,
                });
            }
        }
        None
    }
}
