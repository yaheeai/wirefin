//! L1-L4 dissectors with exact frame byte ranges.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wirefin_core::{
    ByteRange, ByteSource, CoreError, Endpoint, FieldSpan, LayerLevel, LayerNode, LinkType,
    TransportProto,
};

/// Parsed TCP control flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;

    pub fn fin(self) -> bool {
        self.0 & Self::FIN != 0
    }
    pub fn syn(self) -> bool {
        self.0 & Self::SYN != 0
    }
    pub fn rst(self) -> bool {
        self.0 & Self::RST != 0
    }
    pub fn psh(self) -> bool {
        self.0 & Self::PSH != 0
    }
    pub fn ack(self) -> bool {
        self.0 & Self::ACK != 0
    }

    pub fn format_short(self) -> String {
        let mut parts = Vec::new();
        if self.syn() {
            parts.push("SYN");
        }
        if self.ack() {
            parts.push("ACK");
        }
        if self.fin() {
            parts.push("FIN");
        }
        if self.rst() {
            parts.push("RST");
        }
        if self.psh() {
            parts.push("PSH");
        }
        if self.0 & Self::URG != 0 {
            parts.push("URG");
        }
        if parts.is_empty() {
            "NONE".to_string()
        } else {
            parts.join(", ")
        }
    }
}

/// Output of L1-L4 dissection used by L7 dissectors and flow analysis.
#[derive(Debug, Clone)]
pub struct LowerLayers {
    pub src: Option<Endpoint>,
    pub dst: Option<Endpoint>,
    pub transport: Option<TransportProto>,
    pub tcp_flags: Option<TcpFlags>,
    pub tcp_seq: Option<u32>,
    pub tcp_ack: Option<u32>,
    pub l4_payload_range: ByteRange,
    /// Layers collected bottom-up (`L1 -> L2 -> L3 -> L4`).
    pub layers_bottom_up: Vec<LayerNode>,
}

pub fn dissect_lower_layers(
    data: &[u8],
    link_type: LinkType,
    wire_len: u32,
) -> Result<LowerLayers, CoreError> {
    let mut layers = Vec::new();

    // L1: Frame metadata
    layers.push(LayerNode {
        level: LayerLevel::L1,
        title: format!(
            "Frame ({} bytes on wire, {} captured)",
            wire_len,
            data.len()
        ),
        byte_range: ByteRange::new(0, data.len()),
        source: ByteSource::Frame,
        fields: vec![
            FieldSpan {
                name: "Wire Length".to_string(),
                value: format!("{wire_len} B"),
                byte_range: ByteRange::new(0, data.len()),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Captured Length".to_string(),
                value: format!("{} B", data.len()),
                byte_range: ByteRange::new(0, data.len()),
                source: ByteSource::Frame,
            },
        ],
    });

    // L2: Data link
    let (l3_offset, ether_type) = match link_type {
        LinkType::Ethernet => dissect_ethernet(data, &mut layers)?,
        LinkType::NullLoopback => dissect_null_loopback(data, &mut layers)?,
        LinkType::RawIp => {
            if data.is_empty() {
                return Err(CoreError::TruncatedFrame {
                    expected: 1,
                    actual: 0,
                });
            }
            let ver = data[0] >> 4;
            let et = match ver {
                4 => 0x0800,
                6 => 0x86DD,
                _ => {
                    return Err(CoreError::InvalidPacket(format!(
                        "unknown raw IP version {ver}"
                    )));
                }
            };
            (0, et)
        }
        LinkType::Unknown(code) => return Err(CoreError::UnsupportedLinkType(code)),
    };

    // L3: Network
    let (src_ip, dst_ip, proto_num, l4_offset, l3_end) = match ether_type {
        0x0800 => dissect_ipv4(data, l3_offset, &mut layers)?,
        0x86DD => dissect_ipv6(data, l3_offset, &mut layers)?,
        0x0806 => {
            let end = data.len();
            layers.push(LayerNode {
                level: LayerLevel::L3,
                title: "ARP".to_string(),
                byte_range: ByteRange::new(l3_offset, end),
                source: ByteSource::Frame,
                fields: Vec::new(),
            });
            return Ok(LowerLayers {
                src: None,
                dst: None,
                transport: None,
                tcp_flags: None,
                tcp_seq: None,
                tcp_ack: None,
                l4_payload_range: ByteRange::new(end, end),
                layers_bottom_up: layers,
            });
        }
        other => {
            let end = data.len();
            layers.push(LayerNode {
                level: LayerLevel::L3,
                title: format!("Unknown L3 (EtherType 0x{other:04x})"),
                byte_range: ByteRange::new(l3_offset, end),
                source: ByteSource::Frame,
                fields: Vec::new(),
            });
            return Ok(LowerLayers {
                src: None,
                dst: None,
                transport: None,
                tcp_flags: None,
                tcp_seq: None,
                tcp_ack: None,
                l4_payload_range: ByteRange::new(end, end),
                layers_bottom_up: layers,
            });
        }
    };

    let l3_end = l3_end.min(data.len());
    // L4: Transport
    match proto_num {
        6 => dissect_tcp(data, l4_offset, l3_end, src_ip, dst_ip, layers),
        17 => dissect_udp(data, l4_offset, l3_end, src_ip, dst_ip, layers),
        1 | 58 => dissect_icmp(data, l4_offset, l3_end, src_ip, dst_ip, proto_num, layers),
        other => {
            layers.push(LayerNode {
                level: LayerLevel::L4,
                title: format!("IP Proto {other}"),
                byte_range: ByteRange::new(l4_offset, l3_end),
                source: ByteSource::Frame,
                fields: Vec::new(),
            });
            Ok(LowerLayers {
                src: Some(Endpoint {
                    ip: src_ip,
                    port: 0,
                }),
                dst: Some(Endpoint {
                    ip: dst_ip,
                    port: 0,
                }),
                transport: Some(TransportProto::Other(other)),
                tcp_flags: None,
                tcp_seq: None,
                tcp_ack: None,
                l4_payload_range: ByteRange::new(l4_offset, l3_end),
                layers_bottom_up: layers,
            })
        }
    }
}

fn dissect_ethernet(data: &[u8], layers: &mut Vec<LayerNode>) -> Result<(usize, u16), CoreError> {
    if data.len() < 14 {
        return Err(CoreError::TruncatedFrame {
            expected: 14,
            actual: data.len(),
        });
    }
    let dst_mac = format_mac(&data[0..6]);
    let src_mac = format_mac(&data[6..12]);
    let ether_type = u16::from_be_bytes([data[12], data[13]]);

    layers.push(LayerNode {
        level: LayerLevel::L2,
        title: format!("Ethernet II ({src_mac} -> {dst_mac})"),
        byte_range: ByteRange::new(0, 14),
        source: ByteSource::Frame,
        fields: vec![
            FieldSpan {
                name: "Destination".to_string(),
                value: dst_mac,
                byte_range: ByteRange::new(0, 6),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Source".to_string(),
                value: src_mac,
                byte_range: ByteRange::new(6, 12),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "EtherType".to_string(),
                value: format!("0x{ether_type:04x}"),
                byte_range: ByteRange::new(12, 14),
                source: ByteSource::Frame,
            },
        ],
    });
    Ok((14, ether_type))
}

fn dissect_null_loopback(
    data: &[u8],
    layers: &mut Vec<LayerNode>,
) -> Result<(usize, u16), CoreError> {
    if data.len() < 4 {
        return Err(CoreError::TruncatedFrame {
            expected: 4,
            actual: data.len(),
        });
    }
    // macOS/BSD DLT_NULL stores the address family in host byte order (usually LE).
    let af_le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let af_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let (ether_type, label) = if af_le == 2 || af_be == 2 {
        (0x0800, "IPv4 (AF_INET)")
    } else if matches!(af_le, 24 | 28 | 30) || matches!(af_be, 24 | 28 | 30) {
        (0x86DD, "IPv6 (AF_INET6)")
    } else {
        return Err(CoreError::InvalidPacket(format!(
            "unsupported DLT_NULL address family le={af_le} be={af_be}"
        )));
    };

    layers.push(LayerNode {
        level: LayerLevel::L2,
        title: format!("Null/Loopback ({label})"),
        byte_range: ByteRange::new(0, 4),
        source: ByteSource::Frame,
        fields: vec![FieldSpan {
            name: "Family".to_string(),
            value: label.to_string(),
            byte_range: ByteRange::new(0, 4),
            source: ByteSource::Frame,
        }],
    });
    Ok((4, ether_type))
}

fn dissect_ipv4(
    data: &[u8],
    offset: usize,
    layers: &mut Vec<LayerNode>,
) -> Result<(IpAddr, IpAddr, u8, usize, usize), CoreError> {
    if data.len() < offset + 20 {
        return Err(CoreError::TruncatedFrame {
            expected: offset + 20,
            actual: data.len(),
        });
    }
    let ihl = ((data[offset] & 0x0f) as usize) * 4;
    if ihl < 20 || data.len() < offset + ihl {
        return Err(CoreError::InvalidPacket(format!("invalid IPv4 IHL={ihl}")));
    }
    let total_len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
    let ttl = data[offset + 8];
    let proto = data[offset + 9];
    let checksum = u16::from_be_bytes([data[offset + 10], data[offset + 11]]);
    let src = IpAddr::V4(Ipv4Addr::new(
        data[offset + 12],
        data[offset + 13],
        data[offset + 14],
        data[offset + 15],
    ));
    let dst = IpAddr::V4(Ipv4Addr::new(
        data[offset + 16],
        data[offset + 17],
        data[offset + 18],
        data[offset + 19],
    ));

    let l3_end = if total_len >= ihl {
        (offset + total_len).min(data.len())
    } else {
        data.len()
    };

    layers.push(LayerNode {
        level: LayerLevel::L3,
        title: format!("IPv4 ({src} -> {dst})"),
        byte_range: ByteRange::new(offset, offset + ihl),
        source: ByteSource::Frame,
        fields: vec![
            FieldSpan {
                name: "Header Length".to_string(),
                value: format!("{ihl} bytes"),
                byte_range: ByteRange::new(offset, offset + 1),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Total Length".to_string(),
                value: total_len.to_string(),
                byte_range: ByteRange::new(offset + 2, offset + 4),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "TTL".to_string(),
                value: ttl.to_string(),
                byte_range: ByteRange::new(offset + 8, offset + 9),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Protocol".to_string(),
                value: proto.to_string(),
                byte_range: ByteRange::new(offset + 9, offset + 10),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Header Checksum".to_string(),
                value: format!("0x{checksum:04x}"),
                byte_range: ByteRange::new(offset + 10, offset + 12),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Source IP".to_string(),
                value: src.to_string(),
                byte_range: ByteRange::new(offset + 12, offset + 16),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Destination IP".to_string(),
                value: dst.to_string(),
                byte_range: ByteRange::new(offset + 16, offset + 20),
                source: ByteSource::Frame,
            },
        ],
    });
    Ok((src, dst, proto, offset + ihl, l3_end))
}

fn dissect_ipv6(
    data: &[u8],
    offset: usize,
    layers: &mut Vec<LayerNode>,
) -> Result<(IpAddr, IpAddr, u8, usize, usize), CoreError> {
    if data.len() < offset + 40 {
        return Err(CoreError::TruncatedFrame {
            expected: offset + 40,
            actual: data.len(),
        });
    }
    let payload_len = u16::from_be_bytes([data[offset + 4], data[offset + 5]]) as usize;
    let next_header = data[offset + 6];
    let hop_limit = data[offset + 7];
    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&data[offset + 8..offset + 24]);
    dst_bytes.copy_from_slice(&data[offset + 24..offset + 40]);
    let src = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst = IpAddr::V6(Ipv6Addr::from(dst_bytes));
    let l3_end = (offset + 40 + payload_len).min(data.len());

    layers.push(LayerNode {
        level: LayerLevel::L3,
        title: format!("IPv6 ({src} -> {dst})"),
        byte_range: ByteRange::new(offset, offset + 40),
        source: ByteSource::Frame,
        fields: vec![
            FieldSpan {
                name: "Payload Length".to_string(),
                value: payload_len.to_string(),
                byte_range: ByteRange::new(offset + 4, offset + 6),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Next Header".to_string(),
                value: next_header.to_string(),
                byte_range: ByteRange::new(offset + 6, offset + 7),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Hop Limit".to_string(),
                value: hop_limit.to_string(),
                byte_range: ByteRange::new(offset + 7, offset + 8),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Source IP".to_string(),
                value: src.to_string(),
                byte_range: ByteRange::new(offset + 8, offset + 24),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Destination IP".to_string(),
                value: dst.to_string(),
                byte_range: ByteRange::new(offset + 24, offset + 40),
                source: ByteSource::Frame,
            },
        ],
    });
    Ok((src, dst, next_header, offset + 40, l3_end))
}

fn dissect_tcp(
    data: &[u8],
    offset: usize,
    l3_end: usize,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    mut layers: Vec<LayerNode>,
) -> Result<LowerLayers, CoreError> {
    if l3_end < offset + 20 || data.len() < offset + 20 {
        return Err(CoreError::TruncatedFrame {
            expected: offset + 20,
            actual: l3_end.min(data.len()),
        });
    }
    let sport = u16::from_be_bytes([data[offset], data[offset + 1]]);
    let dport = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
    let seq = u32::from_be_bytes([
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ]);
    let ack = u32::from_be_bytes([
        data[offset + 8],
        data[offset + 9],
        data[offset + 10],
        data[offset + 11],
    ]);
    let hdr_len = ((data[offset + 12] >> 4) as usize) * 4;
    if hdr_len < 20 || offset + hdr_len > l3_end {
        return Err(CoreError::InvalidPacket(format!(
            "invalid TCP header length {hdr_len}"
        )));
    }
    let flags = TcpFlags(data[offset + 13]);
    let window = u16::from_be_bytes([data[offset + 14], data[offset + 15]]);
    let checksum = u16::from_be_bytes([data[offset + 16], data[offset + 17]]);
    let payload_range = ByteRange::new(offset + hdr_len, l3_end);

    layers.push(LayerNode {
        level: LayerLevel::L4,
        title: format!("TCP ({sport} -> {dport}) [{}]", flags.format_short()),
        byte_range: ByteRange::new(offset, offset + hdr_len),
        source: ByteSource::Frame,
        fields: vec![
            FieldSpan {
                name: "Source Port".to_string(),
                value: sport.to_string(),
                byte_range: ByteRange::new(offset, offset + 2),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Destination Port".to_string(),
                value: dport.to_string(),
                byte_range: ByteRange::new(offset + 2, offset + 4),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Sequence".to_string(),
                value: seq.to_string(),
                byte_range: ByteRange::new(offset + 4, offset + 8),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Ack".to_string(),
                value: ack.to_string(),
                byte_range: ByteRange::new(offset + 8, offset + 12),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Flags".to_string(),
                value: format!("0x{:02x} ({})", flags.0, flags.format_short()),
                byte_range: ByteRange::new(offset + 13, offset + 14),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Window".to_string(),
                value: window.to_string(),
                byte_range: ByteRange::new(offset + 14, offset + 16),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Checksum".to_string(),
                value: format!("0x{checksum:04x}"),
                byte_range: ByteRange::new(offset + 16, offset + 18),
                source: ByteSource::Frame,
            },
        ],
    });

    Ok(LowerLayers {
        src: Some(Endpoint {
            ip: src_ip,
            port: sport,
        }),
        dst: Some(Endpoint {
            ip: dst_ip,
            port: dport,
        }),
        transport: Some(TransportProto::Tcp),
        tcp_flags: Some(flags),
        tcp_seq: Some(seq),
        tcp_ack: Some(ack),
        l4_payload_range: payload_range,
        layers_bottom_up: layers,
    })
}

fn dissect_udp(
    data: &[u8],
    offset: usize,
    l3_end: usize,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    mut layers: Vec<LayerNode>,
) -> Result<LowerLayers, CoreError> {
    if l3_end < offset + 8 || data.len() < offset + 8 {
        return Err(CoreError::TruncatedFrame {
            expected: offset + 8,
            actual: l3_end.min(data.len()),
        });
    }
    let sport = u16::from_be_bytes([data[offset], data[offset + 1]]);
    let dport = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
    let length = u16::from_be_bytes([data[offset + 4], data[offset + 5]]) as usize;
    let checksum = u16::from_be_bytes([data[offset + 6], data[offset + 7]]);
    let udp_end = (offset + length).min(l3_end);
    let payload_range = ByteRange::new((offset + 8).min(udp_end), udp_end);

    layers.push(LayerNode {
        level: LayerLevel::L4,
        title: format!("UDP ({sport} -> {dport})"),
        byte_range: ByteRange::new(offset, offset + 8),
        source: ByteSource::Frame,
        fields: vec![
            FieldSpan {
                name: "Source Port".to_string(),
                value: sport.to_string(),
                byte_range: ByteRange::new(offset, offset + 2),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Destination Port".to_string(),
                value: dport.to_string(),
                byte_range: ByteRange::new(offset + 2, offset + 4),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Length".to_string(),
                value: length.to_string(),
                byte_range: ByteRange::new(offset + 4, offset + 6),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Checksum".to_string(),
                value: format!("0x{checksum:04x}"),
                byte_range: ByteRange::new(offset + 6, offset + 8),
                source: ByteSource::Frame,
            },
        ],
    });

    Ok(LowerLayers {
        src: Some(Endpoint {
            ip: src_ip,
            port: sport,
        }),
        dst: Some(Endpoint {
            ip: dst_ip,
            port: dport,
        }),
        transport: Some(TransportProto::Udp),
        tcp_flags: None,
        tcp_seq: None,
        tcp_ack: None,
        l4_payload_range: payload_range,
        layers_bottom_up: layers,
    })
}

fn dissect_icmp(
    data: &[u8],
    offset: usize,
    l3_end: usize,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto_num: u8,
    mut layers: Vec<LayerNode>,
) -> Result<LowerLayers, CoreError> {
    let mut fields = Vec::new();
    let end = (offset + 4).min(l3_end);
    let label = if proto_num == 58 { "ICMPv6" } else { "ICMP" };
    if data.len() >= offset + 2 {
        fields.push(FieldSpan {
            name: "Type".to_string(),
            value: data[offset].to_string(),
            byte_range: ByteRange::new(offset, offset + 1),
            source: ByteSource::Frame,
        });
        fields.push(FieldSpan {
            name: "Code".to_string(),
            value: data[offset + 1].to_string(),
            byte_range: ByteRange::new(offset + 1, offset + 2),
            source: ByteSource::Frame,
        });
    }
    layers.push(LayerNode {
        level: LayerLevel::L4,
        title: label.to_string(),
        byte_range: ByteRange::new(offset, end),
        source: ByteSource::Frame,
        fields,
    });

    Ok(LowerLayers {
        src: Some(Endpoint {
            ip: src_ip,
            port: 0,
        }),
        dst: Some(Endpoint {
            ip: dst_ip,
            port: 0,
        }),
        transport: Some(TransportProto::Icmp),
        tcp_flags: None,
        tcp_seq: None,
        tcp_ack: None,
        l4_payload_range: ByteRange::new(end, l3_end),
        layers_bottom_up: layers,
    })
}

fn format_mac(b: &[u8]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}
