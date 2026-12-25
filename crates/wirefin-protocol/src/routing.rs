//! Network-layer routing and control-plane protocol dissectors:
//! OSPF (v2/v3), BGP-4, BFD, IS-IS, VRRP (v2/v3), EIGRP, GRE, IPsec (ESP/AH),
//! PIMv2, LLDP, and STP/RSTP/MSTP.

use std::net::{Ipv4Addr, Ipv6Addr};

use wirefin_core::{
    AppProto, ByteRange, ByteSource, FieldSpan, LayerLevel, LayerNode, TransportProto,
};

use crate::l2_l4::ethertype_name;
use crate::l7::{DissectContext, L7Meta, L7Output, ProtocolDissector};

/// Output returned by L2/L3/L4 routing & control-plane dissectors.
#[derive(Debug, Clone)]
pub struct RoutingLayerOutput {
    pub layer: LayerNode,
    pub extra_layers: Vec<LayerNode>,
    pub service_name: Option<String>,
    pub alert: Option<String>,
}

fn field(name: impl Into<String>, value: impl Into<String>, start: usize, end: usize) -> FieldSpan {
    FieldSpan {
        name: name.into(),
        value: value.into(),
        byte_range: ByteRange::new(start, end),
        source: ByteSource::Frame,
    }
}

fn read_u16_be(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u24_be(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 3)?;
    Some(((s[0] as u32) << 16) | ((s[1] as u32) << 8) | (s[2] as u32))
}

fn read_u32_be(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_ipv4(b: &[u8], off: usize) -> Option<Ipv4Addr> {
    let s = b.get(off..off + 4)?;
    Some(Ipv4Addr::new(s[0], s[1], s[2], s[3]))
}

fn read_ipv6(b: &[u8], off: usize) -> Option<Ipv6Addr> {
    let s = b.get(off..off + 16)?;
    let mut arr = [0u8; 16];
    arr.copy_from_slice(s);
    Some(Ipv6Addr::from(arr))
}

fn format_mac_colon(m: &[u8]) -> String {
    m.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn format_isis_sysid(b: &[u8]) -> String {
    let mut parts = Vec::with_capacity(3);
    let mut i = 0;
    while i + 2 <= b.len() {
        parts.push(format!("{:02x}{:02x}", b[i], b[i + 1]));
        i += 2;
    }
    if i < b.len() {
        parts.push(format!("{:02x}", b[i]));
    }
    parts.join(".")
}

fn format_proto_ethertype(et: u16) -> String {
    match et {
        0x0800 => "0x0800 (IPv4)".to_string(),
        0x86DD => "0x86dd (IPv6)".to_string(),
        0x6558 => "0x6558 (TEB)".to_string(),
        0x8847 => "0x8847 (MPLS)".to_string(),
        0x8848 => "0x8848 (MPLS-MC)".to_string(),
        _ => match ethertype_name(et) {
            Some(n) => format!("0x{et:04x} ({n})"),
            None => format!("0x{et:04x}"),
        },
    }
}

fn format_ip_next_proto(proto: u8) -> String {
    let name = match proto {
        1 => Some("ICMP"),
        2 => Some("IGMP"),
        4 => Some("IP-in-IP"),
        6 => Some("TCP"),
        17 => Some("UDP"),
        41 => Some("IPv6"),
        47 => Some("GRE"),
        50 => Some("ESP"),
        51 => Some("AH"),
        58 => Some("ICMPv6"),
        88 => Some("EIGRP"),
        89 => Some("OSPF"),
        103 => Some("PIM"),
        112 => Some("VRRP"),
        132 => Some("SCTP"),
        _ => None,
    };
    match name {
        Some(n) => format!("{proto} ({n})"),
        None => proto.to_string(),
    }
}

fn afi_name(afi: u16) -> &'static str {
    match afi {
        1 => "IPv4",
        2 => "IPv6",
        25 => "L2VPN",
        _ => "Unknown",
    }
}

fn afi_safi_name(afi: u16, safi: u8) -> String {
    match (afi, safi) {
        (1, 1) => "IPv4 Unicast".to_string(),
        (1, 2) => "IPv4 Multicast".to_string(),
        (1, 4) => "IPv4 MPLS-Label".to_string(),
        (1, 128) => "VPNv4".to_string(),
        (1, 133) => "IPv4 FlowSpec".to_string(),
        (2, 1) => "IPv6 Unicast".to_string(),
        (2, 2) => "IPv6 Multicast".to_string(),
        (2, 4) => "IPv6 MPLS-Label".to_string(),
        (2, 128) => "VPNv6".to_string(),
        (2, 133) => "IPv6 FlowSpec".to_string(),
        (25, 65) => "VPLS".to_string(),
        (25, 70) => "EVPN".to_string(),
        _ => format!("{} / SAFI {safi}", afi_name(afi)),
    }
}

// ============================================================================
// 1. OSPF (OSPFv2 RFC 2328 & OSPFv3 RFC 5340) — IP protocol 89
// ============================================================================

fn ospf_msg_type_name(t: u8) -> &'static str {
    match t {
        1 => "Hello",
        2 => "Database Description",
        3 => "Link State Request",
        4 => "Link State Update",
        5 => "Link State Acknowledgment",
        _ => "Unknown",
    }
}

fn ospf_msg_type_short(t: u8) -> &'static str {
    match t {
        1 => "Hello",
        2 => "DBD",
        3 => "LSR",
        4 => "LSU",
        5 => "LSAck",
        _ => "Unknown",
    }
}

fn ospf_v2_options(opt: u8) -> String {
    let mut flags = Vec::new();
    if opt & 0x02 != 0 {
        flags.push("E");
    }
    if opt & 0x04 != 0 {
        flags.push("MC");
    }
    if opt & 0x08 != 0 {
        flags.push("N/P");
    }
    if opt & 0x20 != 0 {
        flags.push("DC");
    }
    if opt & 0x40 != 0 {
        flags.push("O");
    }
    if opt & 0x10 != 0 {
        flags.push("LLS");
    }
    if flags.is_empty() {
        format!("0x{opt:02x}")
    } else {
        format!("0x{opt:02x} ({})", flags.join(", "))
    }
}

fn ospf_v3_options(opt: u32) -> String {
    let mut flags = Vec::new();
    if opt & 0x01 != 0 {
        flags.push("V6");
    }
    if opt & 0x02 != 0 {
        flags.push("E");
    }
    if opt & 0x08 != 0 {
        flags.push("N");
    }
    if opt & 0x10 != 0 {
        flags.push("R");
    }
    if opt & 0x20 != 0 {
        flags.push("DC");
    }
    if flags.is_empty() {
        format!("0x{opt:06x}")
    } else {
        format!("0x{opt:06x} ({})", flags.join(", "))
    }
}

fn ospf_v2_lsa_type_name(t: u8) -> &'static str {
    match t {
        1 => "Router-LSA",
        2 => "Network-LSA",
        3 => "Summary-LSA",
        4 => "ASBR-Summary-LSA",
        5 => "AS-External-LSA",
        7 => "NSSA-External-LSA",
        9 | 10 | 11 => "Opaque-LSA",
        _ => "Unknown-LSA",
    }
}

fn ospf_v3_lsa_type_name(ls_type: u16) -> &'static str {
    match ls_type & 0x1fff {
        1 => "Router-LSA",
        2 => "Network-LSA",
        3 => "Inter-Area-Prefix-LSA",
        4 => "Inter-Area-Router-LSA",
        5 => "AS-External-LSA",
        7 => "NSSA-LSA",
        8 => "Link-LSA",
        9 => "Intra-Area-Prefix-LSA",
        _ => "Unknown-LSA",
    }
}

fn format_lsa_breakdown(counts: &[(String, usize)]) -> String {
    counts
        .iter()
        .map(|(k, v)| {
            if *v > 1 {
                format!("{v}x {k}")
            } else {
                k.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn push_lsa_count(counts: &mut Vec<(String, usize)>, name: &str) {
    if let Some((_, c)) = counts.iter_mut().find(|(k, _)| k == name) {
        *c += 1;
    } else {
        counts.push((name.to_string(), 1));
    }
}

pub fn dissect_ospf(data: &[u8], offset: usize, l3_end: usize) -> RoutingLayerOutput {
    let end = l3_end.min(data.len());
    let pkt = data.get(offset..end).unwrap_or(&[]);
    let mut fields = Vec::new();

    if pkt.len() < 16 {
        return RoutingLayerOutput {
            layer: LayerNode {
                level: LayerLevel::L4,
                title: format!("OSPF (Truncated, {}B)", pkt.len()),
                byte_range: ByteRange::new(offset, end),
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: Vec::new(),
            service_name: None,
            alert: None,
        };
    }

    let ver = pkt[0];
    let msg_type = pkt[1];
    let pkt_len = read_u16_be(pkt, 2).unwrap_or(0) as usize;
    let router_id = read_ipv4(pkt, 4).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let area_id = read_ipv4(pkt, 8).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let checksum = read_u16_be(pkt, 12).unwrap_or(0);

    let ver_label = match ver {
        2 => "2 (OSPFv2)",
        3 => "3 (OSPFv3)",
        _ => "Unknown",
    };
    let area_label = if area_id.is_unspecified() {
        format!("{area_id} (Backbone)")
    } else {
        area_id.to_string()
    };

    fields.push(field("Version", ver_label, offset, offset + 1));
    fields.push(field(
        "Message Type",
        format!("{msg_type} ({})", ospf_msg_type_name(msg_type)),
        offset + 1,
        offset + 2,
    ));
    fields.push(field(
        "Packet Length",
        format!("{pkt_len} bytes"),
        offset + 2,
        offset + 4,
    ));
    fields.push(field(
        "Router ID",
        router_id.to_string(),
        offset + 4,
        offset + 8,
    ));
    fields.push(field("Area ID", area_label, offset + 8, offset + 12));
    fields.push(field(
        "Checksum",
        format!("0x{checksum:04x}"),
        offset + 12,
        offset + 14,
    ));

    let body_end = if pkt_len >= 16 && pkt_len <= pkt.len() {
        pkt_len
    } else {
        pkt.len()
    };
    let body = &pkt[..body_end];
    let ver_short = if ver == 3 { "OSPFv3" } else { "OSPFv2" };
    let mut title = format!(
        "{ver_short} {} (Router {router_id}, Area {area_id})",
        ospf_msg_type_short(msg_type)
    );

    if ver == 2 && body.len() >= 24 {
        let auth_type = read_u16_be(body, 14).unwrap_or(0);
        let auth_label = match auth_type {
            0 => "0 (Null)",
            1 => "1 (Simple Password)",
            2 => "2 (Cryptographic MD5)",
            _ => "Unknown",
        };
        fields.push(field("Auth Type", auth_label, offset + 14, offset + 16));
        let b_off = 24;
        match msg_type {
            1 if body.len() >= b_off + 20 => {
                let netmask = read_ipv4(body, b_off).unwrap_or(Ipv4Addr::UNSPECIFIED);
                let hello_int = read_u16_be(body, b_off + 4).unwrap_or(0);
                let opts = body[b_off + 6];
                let prio = body[b_off + 7];
                let dead_int = read_u32_be(body, b_off + 8).unwrap_or(0);
                let dr = read_ipv4(body, b_off + 12).unwrap_or(Ipv4Addr::UNSPECIFIED);
                let bdr = read_ipv4(body, b_off + 16).unwrap_or(Ipv4Addr::UNSPECIFIED);
                fields.push(field(
                    "Network Mask",
                    netmask.to_string(),
                    offset + b_off,
                    offset + b_off + 4,
                ));
                fields.push(field(
                    "Hello Interval",
                    format!("{hello_int} s"),
                    offset + b_off + 4,
                    offset + b_off + 6,
                ));
                fields.push(field(
                    "Options",
                    ospf_v2_options(opts),
                    offset + b_off + 6,
                    offset + b_off + 7,
                ));
                fields.push(field(
                    "Router Priority",
                    prio.to_string(),
                    offset + b_off + 7,
                    offset + b_off + 8,
                ));
                fields.push(field(
                    "Dead Interval",
                    format!("{dead_int} s"),
                    offset + b_off + 8,
                    offset + b_off + 12,
                ));
                fields.push(field(
                    "Designated Router",
                    dr.to_string(),
                    offset + b_off + 12,
                    offset + b_off + 16,
                ));
                fields.push(field(
                    "Backup DR",
                    bdr.to_string(),
                    offset + b_off + 16,
                    offset + b_off + 20,
                ));
                let nbr_start = b_off + 20;
                let mut nbrs = Vec::new();
                let mut p = nbr_start;
                while p + 4 <= body.len() {
                    if let Some(ip) = read_ipv4(body, p) {
                        nbrs.push(ip.to_string());
                    }
                    p += 4;
                }
                if !nbrs.is_empty() {
                    let preview = if nbrs.len() > 8 {
                        format!("{} (+{} more)", nbrs[..8].join(", "), nbrs.len() - 8)
                    } else {
                        nbrs.join(", ")
                    };
                    fields.push(field(
                        format!("Active Neighbors ({})", nbrs.len()),
                        preview,
                        offset + nbr_start,
                        offset + p,
                    ));
                }
            }
            2 if body.len() >= b_off + 8 => {
                let mtu = read_u16_be(body, b_off).unwrap_or(0);
                let opts = body[b_off + 2];
                let flags = body[b_off + 3];
                let dd_seq = read_u32_be(body, b_off + 4).unwrap_or(0);
                let mut flag_names = Vec::new();
                if flags & 0x04 != 0 {
                    flag_names.push("Init");
                }
                if flags & 0x02 != 0 {
                    flag_names.push("More");
                }
                if flags & 0x01 != 0 {
                    flag_names.push("Master");
                }
                let flag_str = if flag_names.is_empty() {
                    format!("0x{flags:02x}")
                } else {
                    format!("0x{flags:02x} ({})", flag_names.join(", "))
                };
                fields.push(field(
                    "Interface MTU",
                    format!("{mtu} bytes"),
                    offset + b_off,
                    offset + b_off + 2,
                ));
                fields.push(field(
                    "Options",
                    ospf_v2_options(opts),
                    offset + b_off + 2,
                    offset + b_off + 3,
                ));
                fields.push(field(
                    "DB Flags",
                    flag_str,
                    offset + b_off + 3,
                    offset + b_off + 4,
                ));
                fields.push(field(
                    "DD Sequence",
                    format!("0x{dd_seq:08x}"),
                    offset + b_off + 4,
                    offset + b_off + 8,
                ));
                let lsa_count = (body.len().saturating_sub(b_off + 8)) / 20;
                if lsa_count > 0 {
                    fields.push(field(
                        "LSA Headers",
                        lsa_count.to_string(),
                        offset + b_off + 8,
                        offset + body.len(),
                    ));
                }
                title = format!("OSPFv2 DBD (Seq 0x{dd_seq:x}, {lsa_count} LSAs, Area {area_id})");
            }
            3 if body.len() >= b_off + 12 => {
                let count = (body.len() - b_off) / 12;
                let ls_type = read_u32_be(body, b_off).unwrap_or(0) as u8;
                let ls_id = read_ipv4(body, b_off + 4).unwrap_or(Ipv4Addr::UNSPECIFIED);
                let adv_rtr = read_ipv4(body, b_off + 8).unwrap_or(Ipv4Addr::UNSPECIFIED);
                fields.push(field(
                    "Requested LSAs",
                    count.to_string(),
                    offset + b_off,
                    offset + body.len(),
                ));
                fields.push(field(
                    "First Request",
                    format!(
                        "{} / ID {ls_id} / Adv {adv_rtr}",
                        ospf_v2_lsa_type_name(ls_type)
                    ),
                    offset + b_off,
                    offset + b_off + 12,
                ));
                title = format!("OSPFv2 LSR ({count} requested, Area {area_id})");
            }
            4 if body.len() >= b_off + 4 => {
                let num_lsas = read_u32_be(body, b_off).unwrap_or(0) as usize;
                fields.push(field(
                    "Number of LSAs",
                    num_lsas.to_string(),
                    offset + b_off,
                    offset + b_off + 4,
                ));
                let mut pos = b_off + 4;
                let mut counts = Vec::new();
                for _ in 0..num_lsas.min(64) {
                    if pos + 20 > body.len() {
                        break;
                    }
                    let lsa_type = body[pos + 3];
                    let lsa_len = read_u16_be(body, pos + 18).unwrap_or(20) as usize;
                    push_lsa_count(&mut counts, ospf_v2_lsa_type_name(lsa_type));
                    if lsa_len < 20 || pos + lsa_len > body.len() {
                        break;
                    }
                    pos += lsa_len;
                }
                if !counts.is_empty() {
                    fields.push(field(
                        "LSA Breakdown",
                        format_lsa_breakdown(&counts),
                        offset + b_off + 4,
                        offset + pos.min(body.len()),
                    ));
                }
                title = format!("OSPFv2 LSU ({num_lsas} LSAs, Area {area_id})");
            }
            5 => {
                let ack_count = (body.len().saturating_sub(b_off)) / 20;
                fields.push(field(
                    "Acknowledged LSAs",
                    ack_count.to_string(),
                    offset + b_off,
                    offset + body.len(),
                ));
                title = format!("OSPFv2 LSAck ({ack_count} LSAs, Area {area_id})");
            }
            _ => {}
        }
    } else if ver == 3 && body.len() >= 16 {
        let inst_id = body[14];
        fields.push(field(
            "Instance ID",
            inst_id.to_string(),
            offset + 14,
            offset + 15,
        ));
        let b_off = 16;
        match msg_type {
            1 if body.len() >= b_off + 20 => {
                let if_id = read_u32_be(body, b_off).unwrap_or(0);
                let prio = body[b_off + 4];
                let opts = read_u24_be(body, b_off + 5).unwrap_or(0);
                let hello_int = read_u16_be(body, b_off + 8).unwrap_or(0);
                let dead_int = read_u16_be(body, b_off + 10).unwrap_or(0);
                let dr = read_ipv4(body, b_off + 12).unwrap_or(Ipv4Addr::UNSPECIFIED);
                let bdr = read_ipv4(body, b_off + 16).unwrap_or(Ipv4Addr::UNSPECIFIED);
                fields.push(field(
                    "Interface ID",
                    if_id.to_string(),
                    offset + b_off,
                    offset + b_off + 4,
                ));
                fields.push(field(
                    "Router Priority",
                    prio.to_string(),
                    offset + b_off + 4,
                    offset + b_off + 5,
                ));
                fields.push(field(
                    "Options",
                    ospf_v3_options(opts),
                    offset + b_off + 5,
                    offset + b_off + 8,
                ));
                fields.push(field(
                    "Hello Interval",
                    format!("{hello_int} s"),
                    offset + b_off + 8,
                    offset + b_off + 10,
                ));
                fields.push(field(
                    "Dead Interval",
                    format!("{dead_int} s"),
                    offset + b_off + 10,
                    offset + b_off + 12,
                ));
                fields.push(field(
                    "Designated Router",
                    dr.to_string(),
                    offset + b_off + 12,
                    offset + b_off + 16,
                ));
                fields.push(field(
                    "Backup DR",
                    bdr.to_string(),
                    offset + b_off + 16,
                    offset + b_off + 20,
                ));
                let nbr_start = b_off + 20;
                let mut nbrs = Vec::new();
                let mut p = nbr_start;
                while p + 4 <= body.len() {
                    if let Some(ip) = read_ipv4(body, p) {
                        nbrs.push(ip.to_string());
                    }
                    p += 4;
                }
                if !nbrs.is_empty() {
                    let preview = if nbrs.len() > 8 {
                        format!("{} (+{} more)", nbrs[..8].join(", "), nbrs.len() - 8)
                    } else {
                        nbrs.join(", ")
                    };
                    fields.push(field(
                        format!("Active Neighbors ({})", nbrs.len()),
                        preview,
                        offset + nbr_start,
                        offset + p,
                    ));
                }
            }
            2 if body.len() >= b_off + 12 => {
                let opts = read_u24_be(body, b_off + 1).unwrap_or(0);
                let mtu = read_u16_be(body, b_off + 4).unwrap_or(0);
                let flags = body[b_off + 7];
                let dd_seq = read_u32_be(body, b_off + 8).unwrap_or(0);
                fields.push(field(
                    "Options",
                    ospf_v3_options(opts),
                    offset + b_off + 1,
                    offset + b_off + 4,
                ));
                fields.push(field(
                    "Interface MTU",
                    format!("{mtu} bytes"),
                    offset + b_off + 4,
                    offset + b_off + 6,
                ));
                fields.push(field(
                    "DB Flags",
                    format!("0x{flags:02x}"),
                    offset + b_off + 7,
                    offset + b_off + 8,
                ));
                fields.push(field(
                    "DD Sequence",
                    format!("0x{dd_seq:08x}"),
                    offset + b_off + 8,
                    offset + b_off + 12,
                ));
                let lsa_count = (body.len().saturating_sub(b_off + 12)) / 20;
                fields.push(field(
                    "LSA Headers",
                    lsa_count.to_string(),
                    offset + b_off + 12,
                    offset + body.len(),
                ));
                title = format!("OSPFv3 DBD (Seq 0x{dd_seq:x}, {lsa_count} LSAs, Area {area_id})");
            }
            3 if body.len() >= b_off + 12 => {
                let count = (body.len() - b_off) / 12;
                let ls_type = read_u16_be(body, b_off + 2).unwrap_or(0);
                let ls_id = read_ipv4(body, b_off + 4).unwrap_or(Ipv4Addr::UNSPECIFIED);
                let adv_rtr = read_ipv4(body, b_off + 8).unwrap_or(Ipv4Addr::UNSPECIFIED);
                fields.push(field(
                    "Requested LSAs",
                    count.to_string(),
                    offset + b_off,
                    offset + body.len(),
                ));
                fields.push(field(
                    "First Request",
                    format!(
                        "{} / ID {ls_id} / Adv {adv_rtr}",
                        ospf_v3_lsa_type_name(ls_type)
                    ),
                    offset + b_off,
                    offset + b_off + 12,
                ));
                title = format!("OSPFv3 LSR ({count} requested, Area {area_id})");
            }
            4 if body.len() >= b_off + 4 => {
                let num_lsas = read_u32_be(body, b_off).unwrap_or(0) as usize;
                fields.push(field(
                    "Number of LSAs",
                    num_lsas.to_string(),
                    offset + b_off,
                    offset + b_off + 4,
                ));
                let mut pos = b_off + 4;
                let mut counts = Vec::new();
                for _ in 0..num_lsas.min(64) {
                    if pos + 20 > body.len() {
                        break;
                    }
                    let ls_type = read_u16_be(body, pos + 2).unwrap_or(0);
                    let lsa_len = read_u16_be(body, pos + 18).unwrap_or(20) as usize;
                    push_lsa_count(&mut counts, ospf_v3_lsa_type_name(ls_type));
                    if lsa_len < 20 || pos + lsa_len > body.len() {
                        break;
                    }
                    pos += lsa_len;
                }
                if !counts.is_empty() {
                    fields.push(field(
                        "LSA Breakdown",
                        format_lsa_breakdown(&counts),
                        offset + b_off + 4,
                        offset + pos.min(body.len()),
                    ));
                }
                title = format!("OSPFv3 LSU ({num_lsas} LSAs, Area {area_id})");
            }
            5 => {
                let ack_count = (body.len().saturating_sub(b_off)) / 20;
                fields.push(field(
                    "Acknowledged LSAs",
                    ack_count.to_string(),
                    offset + b_off,
                    offset + body.len(),
                ));
                title = format!("OSPFv3 LSAck ({ack_count} LSAs, Area {area_id})");
            }
            _ => {}
        }
    }

    RoutingLayerOutput {
        layer: LayerNode {
            level: LayerLevel::L4,
            title,
            byte_range: ByteRange::new(offset, end),
            source: ByteSource::Frame,
            fields,
        },
        extra_layers: Vec::new(),
        service_name: Some(format!("OSPF Area {area_id}")),
        alert: None,
    }
}

// ============================================================================
// 2. BGP-4 (RFC 4271 / 4760 / 5492 / 2918 / 6793) — TCP/179 or 16x 0xFF marker
// ============================================================================

pub struct BgpDissector;

const BGP_MARKER: [u8; 16] = [0xff; 16];

fn bgp_msg_type_name(t: u8) -> &'static str {
    match t {
        1 => "OPEN",
        2 => "UPDATE",
        3 => "NOTIFICATION",
        4 => "KEEPALIVE",
        5 => "ROUTE-REFRESH",
        _ => "UNKNOWN",
    }
}

fn bgp_error_code_name(code: u8) -> &'static str {
    match code {
        1 => "Message Header",
        2 => "OPEN Message",
        3 => "UPDATE Message",
        4 => "Hold Timer Expired",
        5 => "Finite State Machine Error",
        6 => "Cease",
        _ => "Unknown",
    }
}

fn bgp_error_subcode_name(code: u8, sub: u8) -> &'static str {
    match (code, sub) {
        (1, 1) => "Connection Not Synchronized",
        (1, 2) => "Bad Message Length",
        (1, 3) => "Bad Message Type",
        (2, 1) => "Unsupported Version Number",
        (2, 2) => "Bad Peer AS",
        (2, 3) => "Bad BGP Identifier",
        (2, 4) => "Unsupported Optional Parameter",
        (2, 6) => "Unacceptable Hold Time",
        (2, 7) => "Unsupported Capability",
        (3, 1) => "Malformed Attribute List",
        (3, 2) => "Unrecognized Well-known Attribute",
        (3, 3) => "Missing Well-known Attribute",
        (3, 4) => "Attribute Flags Error",
        (3, 5) => "Attribute Length Error",
        (3, 6) => "Invalid ORIGIN Attribute",
        (3, 8) => "Invalid NEXT_HOP Attribute",
        (3, 9) => "Optional Attribute Error",
        (3, 10) => "Invalid Network Field",
        (3, 11) => "Malformed AS_PATH",
        (6, 1) => "Maximum Number of Prefixes Reached",
        (6, 2) => "Administrative Shutdown",
        (6, 3) => "Peer De-configured",
        (6, 4) => "Administrative Reset",
        (6, 5) => "Connection Rejected",
        (6, 6) => "Other Configuration Change",
        (6, 7) => "Connection Collision Resolution",
        (6, 8) => "Out of Resources",
        (_, 0) => "Unspecific",
        _ => "Subcode",
    }
}

fn decode_ipv4_prefixes(buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let plen = buf[pos] as usize;
        pos += 1;
        if plen > 32 {
            break;
        }
        let nbytes = plen.div_ceil(8);
        if pos + nbytes > buf.len() {
            break;
        }
        let mut octs = [0u8; 4];
        octs[..nbytes].copy_from_slice(&buf[pos..pos + nbytes]);
        pos += nbytes;
        out.push(format!("{}/{plen}", Ipv4Addr::from(octs)));
    }
    out
}

fn format_prefix_preview(prefixes: &[String], max_show: usize) -> String {
    if prefixes.is_empty() {
        return "0".to_string();
    }
    let shown: Vec<&str> = prefixes.iter().take(max_show).map(String::as_str).collect();
    if prefixes.len() > max_show {
        format!("{} (+{} more)", shown.join(", "), prefixes.len() - max_show)
    } else {
        shown.join(", ")
    }
}

fn decode_as_path(val: &[u8]) -> String {
    let mut segments = Vec::new();
    let mut pos = 0usize;
    // Heuristic: determine if 4-byte ASN fits cleanly across all segments while 2-byte does not.
    let fits_4 = {
        let mut p = 0usize;
        let mut ok = !val.is_empty();
        while p < val.len() {
            if p + 2 > val.len() {
                ok = false;
                break;
            }
            let stype = val[p];
            let slen = val[p + 1] as usize;
            if !matches!(stype, 1 | 2) || p + 2 + slen * 4 > val.len() {
                ok = false;
                break;
            }
            p += 2 + slen * 4;
        }
        ok && p == val.len()
    };
    let fits_2 = {
        let mut p = 0usize;
        let mut ok = !val.is_empty();
        while p < val.len() {
            if p + 2 > val.len() {
                ok = false;
                break;
            }
            let stype = val[p];
            let slen = val[p + 1] as usize;
            if !matches!(stype, 1 | 2) || p + 2 + slen * 2 > val.len() {
                ok = false;
                break;
            }
            p += 2 + slen * 2;
        }
        ok && p == val.len()
    };
    let as_width = if fits_4 && !fits_2 { 4 } else { 2 };

    while pos + 2 <= val.len() {
        let stype = val[pos];
        let count = val[pos + 1] as usize;
        pos += 2;
        let need = count * as_width;
        if pos + need > val.len() {
            break;
        }
        let mut asns = Vec::with_capacity(count);
        for i in 0..count {
            let off = pos + i * as_width;
            let asn = if as_width == 4 {
                read_u32_be(val, off).unwrap_or(0)
            } else {
                read_u16_be(val, off).unwrap_or(0) as u32
            };
            asns.push(asn.to_string());
        }
        if stype == 1 {
            segments.push(format!("{{{}}}", asns.join(", ")));
        } else {
            segments.push(asns.join(" "));
        }
        pos += need;
    }
    if segments.is_empty() {
        "empty".to_string()
    } else {
        segments.join(" ")
    }
}

impl ProtocolDissector for BgpDissector {
    fn name(&self) -> &'static str {
        "bgp"
    }

    fn dissect(&self, ctx: &DissectContext<'_>) -> Option<L7Output> {
        if ctx.transport != TransportProto::Tcp {
            return None;
        }
        let p = ctx.payload();
        if p.len() < 19 {
            return None;
        }
        if p[..16] != BGP_MARKER {
            return None;
        }
        let msg_len = read_u16_be(p, 16)? as usize;
        let msg_type = p[18];
        if !(19..=4096).contains(&msg_len) || !(1..=5).contains(&msg_type) {
            return None;
        }
        let is_bgp_port = ctx.src_port == 179 || ctx.dst_port == 179;
        if !is_bgp_port && msg_len > p.len() {
            return None;
        }

        let base = ctx.payload_range.start;
        let first_end = msg_len.min(p.len());
        let first = &p[..first_end];
        let body = &first[19..];
        let mut fields = vec![
            field("Marker", "16x 0xff (Synchronized)", base, base + 16),
            field("Length", format!("{msg_len} bytes"), base + 16, base + 18),
            field(
                "Type",
                format!("{msg_type} ({})", bgp_msg_type_name(msg_type)),
                base + 18,
                base + 19,
            ),
        ];

        let mut meta = L7Meta::default();
        let mut summary = format!("BGP {}", bgp_msg_type_name(msg_type));

        match msg_type {
            1 if body.len() >= 10 => {
                let ver = body[0];
                let my_as = read_u16_be(body, 1).unwrap_or(0);
                let hold_time = read_u16_be(body, 3).unwrap_or(0);
                let bgp_id = read_ipv4(body, 5).unwrap_or(Ipv4Addr::UNSPECIFIED);
                let opt_len = body[9] as usize;
                let mut asn_4byte: Option<u32> = None;
                let mut caps = Vec::new();

                let opt_start = 10;
                let opt_end = (opt_start + opt_len).min(body.len());
                let mut op = opt_start;
                while op + 2 <= opt_end {
                    let ptype = body[op];
                    let plen = body[op + 1] as usize;
                    op += 2;
                    let pend = (op + plen).min(opt_end);
                    if ptype == 2 {
                        // Capabilities optional parameter
                        let mut cp = op;
                        while cp + 2 <= pend {
                            let ccode = body[cp];
                            let clen = body[cp + 1] as usize;
                            cp += 2;
                            let cend = (cp + clen).min(pend);
                            let cdata = &body[cp..cend];
                            match ccode {
                                1 if cdata.len() >= 4 => {
                                    let afi = read_u16_be(cdata, 0).unwrap_or(0);
                                    let safi = cdata[3];
                                    caps.push(format!("MP-BGP ({})", afi_safi_name(afi, safi)));
                                }
                                2 => caps.push("Route Refresh (2)".to_string()),
                                64 => caps.push("Graceful Restart (64)".to_string()),
                                65 if cdata.len() >= 4 => {
                                    let a4 = read_u32_be(cdata, 0).unwrap_or(0);
                                    asn_4byte = Some(a4);
                                    caps.push(format!("4-Octet ASN (65): {a4}"));
                                }
                                69 => caps.push("ADD-PATH (69)".to_string()),
                                _ => caps.push(format!("Cap {ccode}")),
                            }
                            cp = cend;
                        }
                    }
                    op = pend;
                }

                let as_display = if let Some(a4) = asn_4byte {
                    format!("{a4} (4-byte)")
                } else {
                    my_as.to_string()
                };
                let as_short = asn_4byte.unwrap_or(my_as as u32);
                fields.push(field("Version", ver.to_string(), base + 19, base + 20));
                fields.push(field("My AS", as_display, base + 20, base + 22));
                fields.push(field(
                    "Hold Time",
                    format!("{hold_time} s"),
                    base + 22,
                    base + 24,
                ));
                fields.push(field(
                    "BGP Identifier",
                    bgp_id.to_string(),
                    base + 24,
                    base + 28,
                ));
                fields.push(field(
                    "Optional Params Length",
                    format!("{opt_len} bytes"),
                    base + 28,
                    base + 29,
                ));
                if !caps.is_empty() {
                    fields.push(field(
                        "Capabilities",
                        caps.join(", "),
                        base + 29,
                        base + 19 + opt_end,
                    ));
                }
                summary = format!("BGP OPEN (AS {as_short}, ID {bgp_id})");
            }
            2 if body.len() >= 4 => {
                let wd_len = read_u16_be(body, 0).unwrap_or(0) as usize;
                let wd_start = 2;
                let wd_end = (wd_start + wd_len).min(body.len());
                let withdrawn = decode_ipv4_prefixes(&body[wd_start..wd_end]);
                fields.push(field(
                    "Withdrawn Routes Length",
                    format!("{wd_len} bytes"),
                    base + 19,
                    base + 21,
                ));
                if !withdrawn.is_empty() {
                    fields.push(field(
                        format!("Withdrawn Routes ({})", withdrawn.len()),
                        format_prefix_preview(&withdrawn, 6),
                        base + 19 + wd_start,
                        base + 19 + wd_end,
                    ));
                }

                let mut nlri = Vec::new();
                if wd_end + 2 <= body.len() {
                    let pa_len = read_u16_be(body, wd_end).unwrap_or(0) as usize;
                    let pa_start = wd_end + 2;
                    let pa_end = (pa_start + pa_len).min(body.len());
                    fields.push(field(
                        "Path Attributes Length",
                        format!("{pa_len} bytes"),
                        base + 19 + wd_end,
                        base + 19 + pa_start,
                    ));

                    let mut ap = pa_start;
                    while ap + 2 <= pa_end {
                        let aflags = body[ap];
                        let atype = body[ap + 1];
                        let ext_len = (aflags & 0x10) != 0;
                        let (alen, hdr_len) = if ext_len {
                            if ap + 4 > pa_end {
                                break;
                            }
                            (read_u16_be(body, ap + 2).unwrap_or(0) as usize, 4usize)
                        } else {
                            if ap + 3 > pa_end {
                                break;
                            }
                            (body[ap + 2] as usize, 3usize)
                        };
                        let vstart = ap + hdr_len;
                        let vend = (vstart + alen).min(pa_end);
                        let val = &body[vstart..vend];
                        let fstart = base + 19 + ap;
                        let fend = base + 19 + vend;
                        match atype {
                            1 if !val.is_empty() => {
                                let o = match val[0] {
                                    0 => "IGP",
                                    1 => "EGP",
                                    2 => "INCOMPLETE",
                                    _ => "UNKNOWN",
                                };
                                fields.push(field("Attr ORIGIN", o, fstart, fend));
                            }
                            2 => {
                                fields.push(field(
                                    "Attr AS_PATH",
                                    decode_as_path(val),
                                    fstart,
                                    fend,
                                ));
                            }
                            3 if val.len() >= 4 => {
                                let nh = read_ipv4(val, 0).unwrap_or(Ipv4Addr::UNSPECIFIED);
                                fields.push(field("Attr NEXT_HOP", nh.to_string(), fstart, fend));
                            }
                            4 if val.len() >= 4 => {
                                let med = read_u32_be(val, 0).unwrap_or(0);
                                fields.push(field("Attr MED", med.to_string(), fstart, fend));
                            }
                            5 if val.len() >= 4 => {
                                let lp = read_u32_be(val, 0).unwrap_or(0);
                                fields.push(field("Attr LOCAL_PREF", lp.to_string(), fstart, fend));
                            }
                            6 => fields.push(field("Attr ATOMIC_AGGREGATE", "Set", fstart, fend)),
                            7 if val.len() >= 6 => {
                                let (asn, ip_off) = if val.len() >= 8 {
                                    (read_u32_be(val, 0).unwrap_or(0), 4)
                                } else {
                                    (read_u16_be(val, 0).unwrap_or(0) as u32, 2)
                                };
                                let ip = read_ipv4(val, ip_off).unwrap_or(Ipv4Addr::UNSPECIFIED);
                                fields.push(field(
                                    "Attr AGGREGATOR",
                                    format!("AS {asn} {ip}"),
                                    fstart,
                                    fend,
                                ));
                            }
                            8 if val.len() >= 4 => {
                                let mut comms = Vec::new();
                                let mut cp = 0;
                                while cp + 4 <= val.len() && comms.len() < 8 {
                                    let a = read_u16_be(val, cp).unwrap_or(0);
                                    let v = read_u16_be(val, cp + 2).unwrap_or(0);
                                    comms.push(format!("{a}:{v}"));
                                    cp += 4;
                                }
                                fields.push(field(
                                    "Attr COMMUNITY",
                                    comms.join(", "),
                                    fstart,
                                    fend,
                                ));
                            }
                            14 if val.len() >= 3 => {
                                let afi = read_u16_be(val, 0).unwrap_or(0);
                                let safi = val[2];
                                fields.push(field(
                                    "Attr MP_REACH_NLRI",
                                    afi_safi_name(afi, safi),
                                    fstart,
                                    fend,
                                ));
                            }
                            15 if val.len() >= 3 => {
                                let afi = read_u16_be(val, 0).unwrap_or(0);
                                let safi = val[2];
                                fields.push(field(
                                    "Attr MP_UNREACH_NLRI",
                                    afi_safi_name(afi, safi),
                                    fstart,
                                    fend,
                                ));
                            }
                            _ => {}
                        }
                        if vend <= ap {
                            break;
                        }
                        ap = vend;
                    }

                    if pa_end < body.len() {
                        nlri = decode_ipv4_prefixes(&body[pa_end..]);
                        if !nlri.is_empty() {
                            fields.push(field(
                                format!("NLRI Prefixes ({})", nlri.len()),
                                format_prefix_preview(&nlri, 6),
                                base + 19 + pa_end,
                                base + 19 + body.len(),
                            ));
                        }
                    }
                }
                summary = format!(
                    "BGP UPDATE (+{} / -{} prefixes)",
                    nlri.len(),
                    withdrawn.len()
                );
            }
            3 if body.len() >= 2 => {
                let code = body[0];
                let sub = body[1];
                let cname = bgp_error_code_name(code);
                let sname = bgp_error_subcode_name(code, sub);
                fields.push(field(
                    "Error Code",
                    format!("{code} ({cname})"),
                    base + 19,
                    base + 20,
                ));
                fields.push(field(
                    "Error Subcode",
                    format!("{sub} ({sname})"),
                    base + 20,
                    base + 21,
                ));
                if body.len() > 2 {
                    fields.push(field(
                        "Error Data",
                        format!("{} bytes", body.len() - 2),
                        base + 21,
                        base + 19 + body.len(),
                    ));
                }
                summary = format!("BGP NOTIFICATION ({cname} / {sname})");
                meta.routing_alert = Some(format!("BGP NOTIFICATION: {cname} / {sname}"));
            }
            4 => {
                summary = "BGP KEEPALIVE".to_string();
            }
            5 if body.len() >= 4 => {
                let afi = read_u16_be(body, 0).unwrap_or(0);
                let safi = body[3];
                let afi_str = afi_safi_name(afi, safi);
                fields.push(field("AFI/SAFI", afi_str.clone(), base + 19, base + 23));
                summary = format!("BGP ROUTE-REFRESH ({afi_str})");
            }
            _ => {}
        }

        // Summarize any additional coalesced BGP messages in the same TCP segment.
        let mut extra_msgs = Vec::new();
        let mut next_off = first_end;
        while next_off + 19 <= p.len() && extra_msgs.len() < 8 {
            if p[next_off..next_off + 16] != BGP_MARKER {
                break;
            }
            let nlen = read_u16_be(p, next_off + 16).unwrap_or(0) as usize;
            let ntype = p[next_off + 18];
            if !(19..=4096).contains(&nlen) || !(1..=5).contains(&ntype) {
                break;
            }
            extra_msgs.push(bgp_msg_type_name(ntype));
            if ntype == 3 && next_off + 21 <= p.len() && meta.routing_alert.is_none() {
                let c = p[next_off + 19];
                let s = p[next_off + 20];
                meta.routing_alert = Some(format!(
                    "BGP NOTIFICATION: {} / {}",
                    bgp_error_code_name(c),
                    bgp_error_subcode_name(c, s)
                ));
            }
            next_off += nlen;
        }
        if !extra_msgs.is_empty() {
            fields.push(field(
                format!("Additional Coalesced Messages ({})", extra_msgs.len()),
                extra_msgs.join(", "),
                base + first_end,
                base + p.len(),
            ));
            summary = format!("{summary} (+{})", extra_msgs.join(", "));
        }

        Some(L7Output {
            proto: AppProto::Bgp,
            summary: summary.clone(),
            layer: LayerNode {
                level: LayerLevel::L7,
                title: summary,
                byte_range: ctx.payload_range,
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: Vec::new(),
            payload_preview: None,
            curl: None,
            meta,
        })
    }
}

// ============================================================================
// 3. BFD (RFC 5880) — UDP 3784 / 4784 / 3785
// ============================================================================

pub struct BfdDissector;

fn bfd_diag_name(d: u8) -> &'static str {
    match d {
        0 => "No Diagnostic",
        1 => "Control Detection Time Expired",
        2 => "Echo Function Failed",
        3 => "Neighbor Signaled Session Down",
        4 => "Forwarding Plane Reset",
        5 => "Path Down",
        6 => "Concatenated Path Down",
        7 => "Administratively Down",
        8 => "Reverse Concatenated Path Down",
        _ => "Unknown",
    }
}

fn bfd_state_name(s: u8) -> &'static str {
    match s {
        0 => "AdminDown",
        1 => "Down",
        2 => "Init",
        3 => "Up",
        _ => "Unknown",
    }
}

impl ProtocolDissector for BfdDissector {
    fn name(&self) -> &'static str {
        "bfd"
    }

    fn dissect(&self, ctx: &DissectContext<'_>) -> Option<L7Output> {
        if ctx.transport != TransportProto::Udp {
            return None;
        }
        let is_bfd_port = matches!(ctx.src_port, 3784 | 4784 | 3785)
            || matches!(ctx.dst_port, 3784 | 4784 | 3785);
        if !is_bfd_port {
            return None;
        }
        let p = ctx.payload();
        if p.len() < 24 {
            return None;
        }
        let ver = (p[0] >> 5) & 0x07;
        let diag = p[0] & 0x1f;
        let state = (p[1] >> 6) & 0x03;
        let flags_byte = p[1] & 0x3f;
        let detect_mult = p[2];
        let length = p[3] as usize;
        if ver != 1 || length < 24 || p.len() < length {
            return None;
        }
        let my_disc = read_u32_be(p, 4)?;
        let your_disc = read_u32_be(p, 8)?;
        let desired_tx = read_u32_be(p, 12)?;
        let required_rx = read_u32_be(p, 16)?;
        let echo_rx = read_u32_be(p, 20)?;

        let mut flag_names = Vec::new();
        if flags_byte & 0x20 != 0 {
            flag_names.push("P");
        }
        if flags_byte & 0x10 != 0 {
            flag_names.push("F");
        }
        if flags_byte & 0x08 != 0 {
            flag_names.push("C");
        }
        if flags_byte & 0x04 != 0 {
            flag_names.push("A");
        }
        if flags_byte & 0x02 != 0 {
            flag_names.push("D");
        }
        if flags_byte & 0x01 != 0 {
            flag_names.push("M");
        }
        let flags_str = if flag_names.is_empty() {
            "None".to_string()
        } else {
            flag_names.join(", ")
        };

        let base = ctx.payload_range.start;
        let diag_name = bfd_diag_name(diag);
        let state_name = bfd_state_name(state);
        let fields = vec![
            field("Version", "1", base, base + 1),
            field(
                "Diagnostic",
                format!("{diag} ({diag_name})"),
                base,
                base + 1,
            ),
            field(
                "State",
                format!("{state} ({state_name})"),
                base + 1,
                base + 2,
            ),
            field("Flags", flags_str, base + 1, base + 2),
            field("Detect Mult", detect_mult.to_string(), base + 2, base + 3),
            field("Length", format!("{length} bytes"), base + 3, base + 4),
            field(
                "My Discriminator",
                format!("0x{my_disc:08x}"),
                base + 4,
                base + 8,
            ),
            field(
                "Your Discriminator",
                format!("0x{your_disc:08x}"),
                base + 8,
                base + 12,
            ),
            field(
                "Desired Min TX",
                format!("{desired_tx} us ({:.2} ms)", desired_tx as f64 / 1000.0),
                base + 12,
                base + 16,
            ),
            field(
                "Required Min RX",
                format!("{required_rx} us ({:.2} ms)", required_rx as f64 / 1000.0),
                base + 16,
                base + 20,
            ),
            field(
                "Required Min Echo RX",
                format!("{echo_rx} us ({:.2} ms)", echo_rx as f64 / 1000.0),
                base + 20,
                base + 24,
            ),
        ];

        let mut meta = L7Meta::default();
        let summary = if state == 1 {
            meta.routing_alert = Some(format!("BFD Down ({diag_name})"));
            format!("BFD Down ({diag_name})")
        } else {
            format!("BFD {state_name} (0x{my_disc:04x} -> 0x{your_disc:04x})")
        };

        Some(L7Output {
            proto: AppProto::Bfd,
            summary: summary.clone(),
            layer: LayerNode {
                level: LayerLevel::L7,
                title: summary,
                byte_range: ctx.payload_range,
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: Vec::new(),
            payload_preview: None,
            curl: None,
            meta,
        })
    }
}

// ============================================================================
// 4. IS-IS (ISO/IEC 10589 / RFC 1195 / RFC 5305) — IEEE 802.3 LLC FE:FE:03 + 0x83
// ============================================================================

fn isis_pdu_type_name(t: u8) -> &'static str {
    match t {
        15 => "L1 LAN IIH",
        16 => "L2 LAN IIH",
        17 => "P2P IIH",
        18 => "L1 LSP",
        20 => "L2 LSP",
        24 => "L1 CSNP",
        25 => "L2 CSNP",
        26 => "L1 PSNP",
        27 => "L2 PSNP",
        _ => "Unknown PDU",
    }
}

fn isis_circuit_type_name(c: u8) -> &'static str {
    match c & 0x03 {
        1 => "L1 only",
        2 => "L2 only",
        3 => "L1/L2",
        _ => "Reserved",
    }
}

fn format_lsp_id(b: &[u8]) -> String {
    if b.len() >= 8 {
        format!("{}.{:02x}-{:02x}", format_isis_sysid(&b[..6]), b[6], b[7])
    } else if b.len() >= 7 {
        format!("{}.{:02x}", format_isis_sysid(&b[..6]), b[6])
    } else {
        format_isis_sysid(b)
    }
}

fn format_hex_dotted(b: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if i + 2 <= b.len() {
            parts.push(format!("{:02x}{:02x}", b[i], b[i + 1]));
            i += 2;
        } else {
            parts.push(format!("{:02x}", b[i]));
            i += 1;
        }
    }
    parts.join(".")
}

pub fn dissect_isis(data: &[u8], llc_offset: usize, end: usize) -> RoutingLayerOutput {
    let end = end.min(data.len());
    let llc_layer = LayerNode {
        level: LayerLevel::L2,
        title: "IEEE 802.2 LLC (DSAP 0xfe ISO Network Layer)".to_string(),
        byte_range: ByteRange::new(llc_offset, (llc_offset + 3).min(end)),
        source: ByteSource::Frame,
        fields: vec![
            field(
                "DSAP",
                "0xfe (ISO Network Layer)",
                llc_offset,
                (llc_offset + 1).min(end),
            ),
            field(
                "SSAP",
                "0xfe (ISO Network Layer)",
                (llc_offset + 1).min(end),
                (llc_offset + 2).min(end),
            ),
            field(
                "Control",
                "0x03 (UI)",
                (llc_offset + 2).min(end),
                (llc_offset + 3).min(end),
            ),
        ],
    };

    let offset = llc_offset + 3;
    let pkt = data.get(offset..end).unwrap_or(&[]);
    let mut fields = Vec::new();
    let mut alert: Option<String> = None;
    let mut hostname: Option<String> = None;
    let mut sys_id_str: Option<String> = None;

    if pkt.is_empty() {
        return RoutingLayerOutput {
            layer: LayerNode {
                level: LayerLevel::L3,
                title: "IS-IS (Truncated)".to_string(),
                byte_range: ByteRange::new(offset, end),
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: vec![llc_layer],
            service_name: None,
            alert: None,
        };
    }

    let nlpid = pkt[0];
    if nlpid != 0x83 {
        let label = match nlpid {
            0x81 => "0x81 (CLNP)",
            0x82 => "0x82 (ES-IS)",
            _ => "Unknown NLPID",
        };
        fields.push(field("NLPID", label, offset, offset + 1));
        return RoutingLayerOutput {
            layer: LayerNode {
                level: LayerLevel::L3,
                title: format!("ISO Network Layer ({label})"),
                byte_range: ByteRange::new(offset, end),
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: vec![llc_layer],
            service_name: Some(label.to_string()),
            alert: None,
        };
    }

    if pkt.len() < 8 {
        fields.push(field("NLPID", "0x83 (IS-IS)", offset, offset + 1));
        return RoutingLayerOutput {
            layer: LayerNode {
                level: LayerLevel::L3,
                title: format!("IS-IS (Truncated, {}B)", pkt.len()),
                byte_range: ByteRange::new(offset, end),
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: vec![llc_layer],
            service_name: None,
            alert: None,
        };
    }

    let hdr_len = pkt[1] as usize;
    let version = pkt[3];
    let id_len = if pkt[3] == 0 { 6 } else { pkt[3] as usize };
    let sys_id_len = match pkt[3] {
        0 => 6usize,
        1..=8 => pkt[3] as usize,
        _ => 6usize,
    };
    let pdu_type = pkt[4] & 0x1f;
    let max_area = pkt[7];
    let pdu_name = isis_pdu_type_name(pdu_type);
    let _ = id_len;

    fields.push(field("NLPID", "0x83 (IS-IS)", offset, offset + 1));
    fields.push(field(
        "Header Length",
        format!("{hdr_len} bytes"),
        offset + 1,
        offset + 2,
    ));
    fields.push(field("Version", pkt[2].to_string(), offset + 2, offset + 3));
    fields.push(field(
        "System ID Length",
        format!("{sys_id_len} bytes"),
        offset + 3,
        offset + 4,
    ));
    fields.push(field(
        "PDU Type",
        format!("{pdu_type} ({pdu_name})"),
        offset + 4,
        offset + 5,
    ));
    fields.push(field(
        "Max Area Addresses",
        max_area.to_string(),
        offset + 7,
        offset + 8,
    ));
    let _ = version;

    let mut tlv_start = hdr_len.min(pkt.len()).max(8);
    let mut title = format!("IS-IS {pdu_name}");
    let mut pdu_end = pkt.len();

    match pdu_type {
        15 | 16 if pkt.len() >= 27 => {
            // LAN IIH: circuit(1), source_id(6), hold(2), pdu_len(2), prio(1), lan_id(7)
            let ctype = pkt[8];
            let src_id = format_isis_sysid(&pkt[9..15]);
            let hold = read_u16_be(pkt, 15).unwrap_or(0);
            let pdu_len = read_u16_be(pkt, 17).unwrap_or(0) as usize;
            let prio = pkt[19] & 0x7f;
            let lan_id = format_lsp_id(&pkt[20..27]);
            fields.push(field(
                "Circuit Type",
                isis_circuit_type_name(ctype),
                offset + 8,
                offset + 9,
            ));
            fields.push(field("Source ID", src_id.clone(), offset + 9, offset + 15));
            fields.push(field(
                "Holding Timer",
                format!("{hold} s"),
                offset + 15,
                offset + 17,
            ));
            fields.push(field(
                "PDU Length",
                format!("{pdu_len} bytes"),
                offset + 17,
                offset + 19,
            ));
            fields.push(field(
                "Priority",
                prio.to_string(),
                offset + 19,
                offset + 20,
            ));
            fields.push(field("LAN ID (DIS)", lan_id, offset + 20, offset + 27));
            sys_id_str = Some(src_id.clone());
            tlv_start = hdr_len.max(27).min(pkt.len());
            if pdu_len >= tlv_start && pdu_len <= pkt.len() {
                pdu_end = pdu_len;
            }
            title = format!("IS-IS {pdu_name} (SysID {src_id}, Hold {hold}s)");
        }
        17 if pkt.len() >= 20 => {
            // P2P IIH: circuit(1), source_id(6), hold(2), pdu_len(2), local_circuit_id(1)
            let ctype = pkt[8];
            let src_id = format_isis_sysid(&pkt[9..15]);
            let hold = read_u16_be(pkt, 15).unwrap_or(0);
            let pdu_len = read_u16_be(pkt, 17).unwrap_or(0) as usize;
            let local_cid = pkt[19];
            fields.push(field(
                "Circuit Type",
                isis_circuit_type_name(ctype),
                offset + 8,
                offset + 9,
            ));
            fields.push(field("Source ID", src_id.clone(), offset + 9, offset + 15));
            fields.push(field(
                "Holding Timer",
                format!("{hold} s"),
                offset + 15,
                offset + 17,
            ));
            fields.push(field(
                "PDU Length",
                format!("{pdu_len} bytes"),
                offset + 17,
                offset + 19,
            ));
            fields.push(field(
                "Local Circuit ID",
                local_cid.to_string(),
                offset + 19,
                offset + 20,
            ));
            sys_id_str = Some(src_id.clone());
            tlv_start = hdr_len.max(20).min(pkt.len());
            if pdu_len >= tlv_start && pdu_len <= pkt.len() {
                pdu_end = pdu_len;
            }
            title = format!("IS-IS {pdu_name} (SysID {src_id}, Hold {hold}s)");
        }
        18 | 20 if pkt.len() >= 27 => {
            // LSP: pdu_len(2), rem_life(2), lsp_id(8), seq(4), cksum(2), flags(1)
            let pdu_len = read_u16_be(pkt, 8).unwrap_or(0) as usize;
            let rem_life = read_u16_be(pkt, 10).unwrap_or(0);
            let lsp_id = format_lsp_id(&pkt[12..20]);
            let seq = read_u32_be(pkt, 20).unwrap_or(0);
            let cksum = read_u16_be(pkt, 24).unwrap_or(0);
            let flags = pkt[26];

            let life_label = if rem_life == 0 {
                "0 s (Purge)".to_string()
            } else {
                format!("{rem_life} s")
            };
            let mut flag_parts = Vec::new();
            if flags & 0x80 != 0 {
                flag_parts.push("P");
            }
            if flags & 0x78 != 0 {
                flag_parts.push("ATT");
            }
            if flags & 0x04 != 0 {
                flag_parts.push("OL (Overload)");
                alert = Some(format!("IS-IS Overload set on LSP {lsp_id}"));
            }
            let is_type = flags & 0x03;
            let is_type_name = match is_type {
                1 => "L1 IS",
                3 => "L1/L2 IS",
                _ => "IS",
            };
            flag_parts.push(is_type_name);

            fields.push(field(
                "PDU Length",
                format!("{pdu_len} bytes"),
                offset + 8,
                offset + 10,
            ));
            fields.push(field(
                "Remaining Lifetime",
                life_label,
                offset + 10,
                offset + 12,
            ));
            fields.push(field("LSP ID", lsp_id.clone(), offset + 12, offset + 20));
            fields.push(field(
                "Sequence Number",
                format!("0x{seq:08x}"),
                offset + 20,
                offset + 24,
            ));
            fields.push(field(
                "Checksum",
                format!("0x{cksum:04x}"),
                offset + 24,
                offset + 26,
            ));
            fields.push(field(
                "Flags",
                format!("0x{flags:02x} ({})", flag_parts.join(", ")),
                offset + 26,
                offset + 27,
            ));
            sys_id_str = Some(format_isis_sysid(&pkt[12..18]));
            tlv_start = hdr_len.max(27).min(pkt.len());
            if pdu_len >= tlv_start && pdu_len <= pkt.len() {
                pdu_end = pdu_len;
            }
            title = format!("IS-IS {pdu_name} ({lsp_id}, Seq 0x{seq:08x})");
        }
        24 | 25 if pkt.len() >= 33 => {
            // CSNP: pdu_len(2), src_id(7), start_lsp(8), end_lsp(8)
            let pdu_len = read_u16_be(pkt, 8).unwrap_or(0) as usize;
            let src_id = format_isis_sysid(&pkt[10..16]);
            let start_lsp = format_lsp_id(&pkt[17..25]);
            let end_lsp = format_lsp_id(&pkt[25..33]);
            fields.push(field(
                "PDU Length",
                format!("{pdu_len} bytes"),
                offset + 8,
                offset + 10,
            ));
            fields.push(field("Source ID", src_id.clone(), offset + 10, offset + 17));
            fields.push(field("Start LSP ID", start_lsp, offset + 17, offset + 25));
            fields.push(field("End LSP ID", end_lsp, offset + 25, offset + 33));
            sys_id_str = Some(src_id.clone());
            tlv_start = hdr_len.max(33).min(pkt.len());
            if pdu_len >= tlv_start && pdu_len <= pkt.len() {
                pdu_end = pdu_len;
            }
            title = format!("IS-IS {pdu_name} (SysID {src_id})");
        }
        26 | 27 if pkt.len() >= 17 => {
            // PSNP: pdu_len(2), src_id(7)
            let pdu_len = read_u16_be(pkt, 8).unwrap_or(0) as usize;
            let src_id = format_isis_sysid(&pkt[10..16]);
            fields.push(field(
                "PDU Length",
                format!("{pdu_len} bytes"),
                offset + 8,
                offset + 10,
            ));
            fields.push(field("Source ID", src_id.clone(), offset + 10, offset + 17));
            sys_id_str = Some(src_id.clone());
            tlv_start = hdr_len.max(17).min(pkt.len());
            if pdu_len >= tlv_start && pdu_len <= pkt.len() {
                pdu_end = pdu_len;
            }
            title = format!("IS-IS {pdu_name} (SysID {src_id})");
        }
        _ => {}
    }

    // Bounded TLV parser
    let mut pos = tlv_start;
    let mut guard = 0usize;
    while pos + 2 <= pdu_end && guard < 128 {
        guard += 1;
        let ttype = pkt[pos];
        let tlen = pkt[pos + 1] as usize;
        let vstart = pos + 2;
        let vend = (vstart + tlen).min(pdu_end);
        let val = &pkt[vstart..vend];
        let fstart = offset + pos;
        let fend = offset + vend;

        match ttype {
            1 => {
                let mut areas = Vec::new();
                let mut ap = 0;
                while ap < val.len() {
                    let alen = val[ap] as usize;
                    ap += 1;
                    if alen == 0 || ap + alen > val.len() {
                        break;
                    }
                    areas.push(format_hex_dotted(&val[ap..ap + alen]));
                    ap += alen;
                }
                if !areas.is_empty() {
                    fields.push(field("Area Addresses", areas.join(", "), fstart, fend));
                }
            }
            6 => {
                let mut macs = Vec::new();
                let mut mp = 0;
                while mp + 6 <= val.len() && macs.len() < 8 {
                    macs.push(format_mac_colon(&val[mp..mp + 6]));
                    mp += 6;
                }
                if !macs.is_empty() {
                    fields.push(field("IS Neighbors (MAC)", macs.join(", "), fstart, fend));
                }
            }
            9 => {
                let entry_count = val.len() / 16;
                fields.push(field("LSP Entries", entry_count.to_string(), fstart, fend));
            }
            10 if !val.is_empty() => {
                let auth_type = match val[0] {
                    1 => "Cleartext (redacted)",
                    54 => "HMAC-MD5 (redacted)",
                    3 => "Cryptographic (redacted)",
                    other => {
                        fields.push(field(
                            "Authentication",
                            format!("Type {other} (redacted)"),
                            fstart,
                            fend,
                        ));
                        pos = vend;
                        continue;
                    }
                };
                fields.push(field("Authentication", auth_type, fstart, fend));
            }
            22 => {
                let mut nbrs = Vec::new();
                let mut np = 0;
                while np + 11 <= val.len() && nbrs.len() < 6 {
                    let nid = format_isis_sysid(&val[np..np + 6]);
                    let metric = read_u24_be(val, np + 7).unwrap_or(0);
                    let sub_len = val[np + 10] as usize;
                    nbrs.push(format!("{nid} (metric {metric})"));
                    np += 11 + sub_len;
                }
                if !nbrs.is_empty() {
                    fields.push(field(
                        "Extended IS Reachability",
                        nbrs.join(", "),
                        fstart,
                        fend,
                    ));
                }
            }
            129 => {
                let protos: Vec<String> = val
                    .iter()
                    .map(|b| match *b {
                        0xCC => "IPv4".to_string(),
                        0x8E => "IPv6".to_string(),
                        other => format!("0x{other:02x}"),
                    })
                    .collect();
                if !protos.is_empty() {
                    fields.push(field(
                        "Protocols Supported",
                        protos.join(", "),
                        fstart,
                        fend,
                    ));
                }
            }
            132 if val.len() >= 4 => {
                let mut ips = Vec::new();
                let mut ip = 0;
                while ip + 4 <= val.len() {
                    if let Some(addr) = read_ipv4(val, ip) {
                        ips.push(addr.to_string());
                    }
                    ip += 4;
                }
                fields.push(field(
                    "IPv4 Interface Address",
                    ips.join(", "),
                    fstart,
                    fend,
                ));
            }
            135 => {
                let mut pfxs = Vec::new();
                let mut pp = 0;
                while pp + 5 <= val.len() && pfxs.len() < 6 {
                    let metric = read_u32_be(val, pp).unwrap_or(0);
                    let ctrl = val[pp + 4];
                    let plen = (ctrl & 0x3f) as usize;
                    let has_sub = (ctrl & 0x40) != 0;
                    let nbytes = plen.div_ceil(8);
                    pp += 5;
                    if pp + nbytes > val.len() {
                        break;
                    }
                    let mut octs = [0u8; 4];
                    octs[..nbytes.min(4)].copy_from_slice(&val[pp..pp + nbytes.min(4)]);
                    pp += nbytes;
                    pfxs.push(format!("{}/{plen} (m={metric})", Ipv4Addr::from(octs)));
                    if has_sub && pp < val.len() {
                        let slen = val[pp] as usize;
                        pp += 1 + slen;
                    }
                }
                if !pfxs.is_empty() {
                    fields.push(field(
                        "Extended IPv4 Reachability",
                        pfxs.join(", "),
                        fstart,
                        fend,
                    ));
                }
            }
            137 if !val.is_empty() => {
                let name = String::from_utf8_lossy(val).trim().to_string();
                if !name.is_empty() {
                    fields.push(field("Dynamic Hostname", name.clone(), fstart, fend));
                    hostname = Some(name);
                }
            }
            232 if val.len() >= 16 => {
                if let Some(addr) = read_ipv6(val, 0) {
                    fields.push(field(
                        "IPv6 Interface Address",
                        addr.to_string(),
                        fstart,
                        fend,
                    ));
                }
            }
            236 => {
                let mut pfxs = Vec::new();
                let mut pp = 0;
                while pp + 6 <= val.len() && pfxs.len() < 6 {
                    let metric = read_u32_be(val, pp).unwrap_or(0);
                    let ctrl = val[pp + 4];
                    let has_sub = (ctrl & 0x20) != 0;
                    let plen = val[pp + 5] as usize;
                    let nbytes = plen.div_ceil(8).min(16);
                    pp += 6;
                    if pp + nbytes > val.len() {
                        break;
                    }
                    let mut octs = [0u8; 16];
                    octs[..nbytes].copy_from_slice(&val[pp..pp + nbytes]);
                    pp += nbytes;
                    pfxs.push(format!("{}/{plen} (m={metric})", Ipv6Addr::from(octs)));
                    if has_sub && pp < val.len() {
                        let slen = val[pp] as usize;
                        pp += 1 + slen;
                    }
                }
                if !pfxs.is_empty() {
                    fields.push(field("IPv6 Reachability", pfxs.join(", "), fstart, fend));
                }
            }
            240 if !val.is_empty() => {
                let state = match val[0] {
                    0 => "Up",
                    1 => "Initializing",
                    2 => {
                        if alert.is_none() {
                            alert = Some("IS-IS P2P Adjacency Down".to_string());
                        }
                        "Down"
                    }
                    _ => "Unknown",
                };
                fields.push(field("P2P Three-Way Adjacency", state, fstart, fend));
            }
            _ => {}
        }

        if vend <= pos {
            break;
        }
        pos = vend;
    }

    let service_name = hostname.or_else(|| sys_id_str.map(|s| format!("SysID {s}")));

    RoutingLayerOutput {
        layer: LayerNode {
            level: LayerLevel::L3,
            title,
            byte_range: ByteRange::new(offset, end),
            source: ByteSource::Frame,
            fields,
        },
        extra_layers: vec![llc_layer],
        service_name,
        alert,
    }
}

// ============================================================================
// 5. VRRP (RFC 5798, v2 & v3) — IP protocol 112
// ============================================================================

pub fn dissect_vrrp(data: &[u8], offset: usize, l3_end: usize) -> RoutingLayerOutput {
    let end = l3_end.min(data.len());
    let pkt = data.get(offset..end).unwrap_or(&[]);
    let mut fields = Vec::new();
    let mut alert: Option<String> = None;

    if pkt.len() < 8 {
        return RoutingLayerOutput {
            layer: LayerNode {
                level: LayerLevel::L4,
                title: format!("VRRP (Truncated, {}B)", pkt.len()),
                byte_range: ByteRange::new(offset, end),
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: Vec::new(),
            service_name: None,
            alert: None,
        };
    }

    let ver = (pkt[0] >> 4) & 0x0f;
    let vtype = pkt[0] & 0x0f;
    let vrid = pkt[1];
    let prio = pkt[2];
    let count_ip = pkt[3];
    let prio_label = match prio {
        0 => {
            alert = Some(format!("VRRP VRID {vrid} Priority 0 (Master Step-Down)"));
            "0 (Master Step-Down)".to_string()
        }
        255 => "255 (IP Owner)".to_string(),
        _ => prio.to_string(),
    };

    fields.push(field("Version", ver.to_string(), offset, offset + 1));
    fields.push(field(
        "Type",
        if vtype == 1 {
            "1 (Advertisement)".to_string()
        } else {
            vtype.to_string()
        },
        offset,
        offset + 1,
    ));
    fields.push(field(
        "Virtual Router ID",
        vrid.to_string(),
        offset + 1,
        offset + 2,
    ));
    fields.push(field("Priority", prio_label, offset + 2, offset + 3));
    fields.push(field(
        "Count IP Addrs",
        count_ip.to_string(),
        offset + 3,
        offset + 4,
    ));

    if ver == 2 {
        let auth_type = pkt[4];
        let adver_int = pkt[5];
        let auth_label = match auth_type {
            0 => "0 (None)",
            1 => "1 (Simple Text)",
            2 => "2 (IP Auth Header)",
            _ => "Unknown",
        };
        fields.push(field("Auth Type", auth_label, offset + 4, offset + 5));
        fields.push(field(
            "Max Adver Int",
            format!("{adver_int} s"),
            offset + 5,
            offset + 6,
        ));
    } else {
        let max_adver = read_u16_be(pkt, 4).unwrap_or(0) & 0x0fff;
        fields.push(field(
            "Max Adver Int",
            format!("{:.2} s ({max_adver} cs)", max_adver as f64 / 100.0),
            offset + 4,
            offset + 6,
        ));
    }
    let checksum = read_u16_be(pkt, 6).unwrap_or(0);
    fields.push(field(
        "Checksum",
        format!("0x{checksum:04x}"),
        offset + 6,
        offset + 8,
    ));

    let mut vips = Vec::new();
    let mut p = 8usize;
    if ver == 3 && count_ip > 0 && pkt.len().saturating_sub(8) >= (count_ip as usize) * 16 {
        for _ in 0..count_ip {
            if let Some(ip) = read_ipv6(pkt, p) {
                vips.push(ip.to_string());
            }
            p += 16;
        }
    } else {
        for _ in 0..count_ip {
            if p + 4 > pkt.len() {
                break;
            }
            if let Some(ip) = read_ipv4(pkt, p) {
                vips.push(ip.to_string());
            }
            p += 4;
        }
    }
    if !vips.is_empty() {
        fields.push(field(
            "Virtual IPs",
            vips.join(", "),
            offset + 8,
            offset + p,
        ));
    }

    let vip_note = vips
        .first()
        .map(|v| format!(", VIP {v}"))
        .unwrap_or_default();
    let title = format!("VRRPv{ver} Advert (VRID {vrid}, Prio {prio}{vip_note})");

    RoutingLayerOutput {
        layer: LayerNode {
            level: LayerLevel::L4,
            title,
            byte_range: ByteRange::new(offset, end),
            source: ByteSource::Frame,
            fields,
        },
        extra_layers: Vec::new(),
        service_name: Some(format!("VRRP VRID {vrid}")),
        alert,
    }
}

// ============================================================================
// 6. EIGRP (RFC 7868) — IP protocol 88
// ============================================================================

fn eigrp_opcode_name(op: u8) -> &'static str {
    match op {
        1 => "Update",
        2 => "Request",
        3 => "Query",
        4 => "Reply",
        5 => "Hello",
        6 => "IPX SAP",
        10 => "SIA-Query",
        11 => "SIA-Reply",
        _ => "Unknown",
    }
}

pub fn dissect_eigrp(data: &[u8], offset: usize, l3_end: usize) -> RoutingLayerOutput {
    let end = l3_end.min(data.len());
    let pkt = data.get(offset..end).unwrap_or(&[]);
    let mut fields = Vec::new();

    if pkt.len() < 20 {
        return RoutingLayerOutput {
            layer: LayerNode {
                level: LayerLevel::L4,
                title: format!("EIGRP (Truncated, {}B)", pkt.len()),
                byte_range: ByteRange::new(offset, end),
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: Vec::new(),
            service_name: None,
            alert: None,
        };
    }

    let ver = pkt[0];
    let opcode = pkt[1];
    let checksum = read_u16_be(pkt, 2).unwrap_or(0);
    let flags = read_u32_be(pkt, 4).unwrap_or(0);
    let seq = read_u32_be(pkt, 8).unwrap_or(0);
    let ack = read_u32_be(pkt, 12).unwrap_or(0);
    let vrid = read_u16_be(pkt, 16).unwrap_or(0);
    let asn = read_u16_be(pkt, 18).unwrap_or(0);

    let mut flag_names = Vec::new();
    if flags & 0x01 != 0 {
        flag_names.push("Init");
    }
    if flags & 0x02 != 0 {
        flag_names.push("CR");
    }
    if flags & 0x04 != 0 {
        flag_names.push("RS");
    }
    if flags & 0x08 != 0 {
        flag_names.push("EOT");
    }
    let flags_str = if flag_names.is_empty() {
        format!("0x{flags:08x}")
    } else {
        format!("0x{flags:08x} ({})", flag_names.join(", "))
    };

    let op_label = if opcode == 5 && ack != 0 && pkt.len() == 20 {
        "5 (Hello / Ack)".to_string()
    } else {
        format!("{opcode} ({})", eigrp_opcode_name(opcode))
    };

    fields.push(field("Version", ver.to_string(), offset, offset + 1));
    fields.push(field("Opcode", op_label, offset + 1, offset + 2));
    fields.push(field(
        "Checksum",
        format!("0x{checksum:04x}"),
        offset + 2,
        offset + 4,
    ));
    fields.push(field("Flags", flags_str, offset + 4, offset + 8));
    fields.push(field("Sequence", seq.to_string(), offset + 8, offset + 12));
    fields.push(field("Ack", ack.to_string(), offset + 12, offset + 16));
    fields.push(field(
        "Virtual Router ID",
        vrid.to_string(),
        offset + 16,
        offset + 18,
    ));
    fields.push(field(
        "Autonomous System",
        asn.to_string(),
        offset + 18,
        offset + 20,
    ));

    let mut pos = 20usize;
    let mut guard = 0usize;
    while pos + 4 <= pkt.len() && guard < 64 {
        guard += 1;
        let ttype = read_u16_be(pkt, pos).unwrap_or(0);
        let tlen = read_u16_be(pkt, pos + 2).unwrap_or(0) as usize;
        if tlen < 4 || pos + tlen > pkt.len() {
            break;
        }
        let val = &pkt[pos + 4..pos + tlen];
        match ttype {
            0x0001 if val.len() >= 8 => {
                fields.push(field(
                    "Parameters",
                    format!(
                        "K1={}, K2={}, K3={}, K4={}, K5={}, Hold Time={} s",
                        val[0],
                        val[1],
                        val[2],
                        val[3],
                        val[4],
                        read_u16_be(val, 6).unwrap_or(0)
                    ),
                    offset + pos,
                    offset + pos + tlen,
                ));
            }
            0x0004 if val.len() >= 4 => {
                fields.push(field(
                    "Software Version",
                    format!("IOS {}.{}, TLV {}.{}", val[0], val[1], val[2], val[3]),
                    offset + pos,
                    offset + pos + tlen,
                ));
            }
            _ => {}
        }
        pos += tlen;
    }

    let op_short = if opcode == 5 && ack != 0 && pkt.len() == 20 {
        "Ack"
    } else {
        eigrp_opcode_name(opcode)
    };
    let title = format!("EIGRP {op_short} (AS {asn})");

    RoutingLayerOutput {
        layer: LayerNode {
            level: LayerLevel::L4,
            title,
            byte_range: ByteRange::new(offset, end),
            source: ByteSource::Frame,
            fields,
        },
        extra_layers: Vec::new(),
        service_name: Some(format!("EIGRP AS {asn}")),
        alert: None,
    }
}

// ============================================================================
// 7. GRE (RFC 2784 / 2890) — IP protocol 47
// ============================================================================

pub fn dissect_gre(data: &[u8], offset: usize, l3_end: usize) -> RoutingLayerOutput {
    let end = l3_end.min(data.len());
    let pkt = data.get(offset..end).unwrap_or(&[]);
    let mut fields = Vec::new();

    if pkt.len() < 4 {
        return RoutingLayerOutput {
            layer: LayerNode {
                level: LayerLevel::L4,
                title: format!("GRE (Truncated, {}B)", pkt.len()),
                byte_range: ByteRange::new(offset, end),
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: Vec::new(),
            service_name: None,
            alert: None,
        };
    }

    let flags_byte = pkt[0];
    let has_c = (flags_byte & 0x80) != 0;
    let has_k = (flags_byte & 0x20) != 0;
    let has_s = (flags_byte & 0x10) != 0;
    let ver = pkt[1] & 0x07;
    let proto = read_u16_be(pkt, 2).unwrap_or(0);

    let mut flag_names = Vec::new();
    if has_c {
        flag_names.push("C");
    }
    if has_k {
        flag_names.push("K");
    }
    if has_s {
        flag_names.push("S");
    }
    let flags_str = if flag_names.is_empty() {
        "None".to_string()
    } else {
        flag_names.join(", ")
    };

    fields.push(field("Flags", flags_str, offset, offset + 2));
    fields.push(field("Version", ver.to_string(), offset + 1, offset + 2));
    fields.push(field(
        "Protocol Type",
        format_proto_ethertype(proto),
        offset + 2,
        offset + 4,
    ));

    let mut pos = 4usize;
    if has_c && pos + 4 <= pkt.len() {
        let cksum = read_u16_be(pkt, pos).unwrap_or(0);
        fields.push(field(
            "Checksum",
            format!("0x{cksum:04x}"),
            offset + pos,
            offset + pos + 2,
        ));
        pos += 4;
    }
    let mut key_note = String::new();
    if has_k && pos + 4 <= pkt.len() {
        let key = read_u32_be(pkt, pos).unwrap_or(0);
        fields.push(field(
            "Key",
            format!("0x{key:08x}"),
            offset + pos,
            offset + pos + 4,
        ));
        key_note = format!(", Key 0x{key:x}");
        pos += 4;
    }
    if has_s && pos + 4 <= pkt.len() {
        let seq = read_u32_be(pkt, pos).unwrap_or(0);
        fields.push(field(
            "Sequence Number",
            seq.to_string(),
            offset + pos,
            offset + pos + 4,
        ));
        pos += 4;
    }
    let _ = pos;

    let proto_short = match proto {
        0x0800 => "IPv4",
        0x86DD => "IPv6",
        0x6558 => "TEB",
        0x8847 => "MPLS",
        _ => "Unknown",
    };
    let title = format!("GRE (-> {proto_short}{key_note})");

    RoutingLayerOutput {
        layer: LayerNode {
            level: LayerLevel::L4,
            title,
            byte_range: ByteRange::new(offset, end),
            source: ByteSource::Frame,
            fields,
        },
        extra_layers: Vec::new(),
        service_name: None,
        alert: None,
    }
}

// ============================================================================
// 8. IPsec ESP (50) & AH (51)
// ============================================================================

pub fn dissect_ipsec(
    data: &[u8],
    offset: usize,
    l3_end: usize,
    proto_num: u8,
) -> RoutingLayerOutput {
    let end = l3_end.min(data.len());
    let pkt = data.get(offset..end).unwrap_or(&[]);
    let mut fields = Vec::new();

    if proto_num == 50 {
        if pkt.len() < 8 {
            return RoutingLayerOutput {
                layer: LayerNode {
                    level: LayerLevel::L4,
                    title: format!("IPsec ESP (Truncated, {}B)", pkt.len()),
                    byte_range: ByteRange::new(offset, end),
                    source: ByteSource::Frame,
                    fields,
                },
                extra_layers: Vec::new(),
                service_name: None,
                alert: None,
            };
        }
        let spi = read_u32_be(pkt, 0).unwrap_or(0);
        let seq = read_u32_be(pkt, 4).unwrap_or(0);
        let enc_len = pkt.len().saturating_sub(8);
        fields.push(field("Protocol", "ESP (50)", offset, offset));
        fields.push(field("SPI", format!("0x{spi:08x}"), offset, offset + 4));
        fields.push(field(
            "Sequence Number",
            seq.to_string(),
            offset + 4,
            offset + 8,
        ));
        fields.push(field(
            "Encrypted Payload Length",
            format!("{enc_len} bytes"),
            offset + 8,
            end,
        ));

        RoutingLayerOutput {
            layer: LayerNode {
                level: LayerLevel::L4,
                title: format!("IPsec ESP (SPI 0x{spi:08x}, Seq {seq})"),
                byte_range: ByteRange::new(offset, end),
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: Vec::new(),
            service_name: None,
            alert: None,
        }
    } else {
        if pkt.len() < 12 {
            return RoutingLayerOutput {
                layer: LayerNode {
                    level: LayerLevel::L4,
                    title: format!("IPsec AH (Truncated, {}B)", pkt.len()),
                    byte_range: ByteRange::new(offset, end),
                    source: ByteSource::Frame,
                    fields,
                },
                extra_layers: Vec::new(),
                service_name: None,
                alert: None,
            };
        }
        let next_hdr = pkt[0];
        let payload_len = pkt[1] as usize;
        let total_ah_len = (payload_len + 2) * 4;
        let spi = read_u32_be(pkt, 4).unwrap_or(0);
        let seq = read_u32_be(pkt, 8).unwrap_or(0);
        let icv_len = total_ah_len.min(pkt.len()).saturating_sub(12);

        fields.push(field("Protocol", "AH (51)", offset, offset));
        fields.push(field(
            "Next Header",
            format_ip_next_proto(next_hdr),
            offset,
            offset + 1,
        ));
        fields.push(field(
            "Payload Length",
            format!("{total_ah_len} bytes"),
            offset + 1,
            offset + 2,
        ));
        fields.push(field("SPI", format!("0x{spi:08x}"), offset + 4, offset + 8));
        fields.push(field(
            "Sequence Number",
            seq.to_string(),
            offset + 8,
            offset + 12,
        ));
        fields.push(field(
            "ICV Length",
            format!("{icv_len} bytes"),
            offset + 12,
            (offset + 12 + icv_len).min(end),
        ));

        RoutingLayerOutput {
            layer: LayerNode {
                level: LayerLevel::L4,
                title: format!("IPsec AH (SPI 0x{spi:08x}, Seq {seq})"),
                byte_range: ByteRange::new(offset, end),
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: Vec::new(),
            service_name: None,
            alert: None,
        }
    }
}

// ============================================================================
// 9. PIMv2 (RFC 7761) — IP protocol 103
// ============================================================================

fn pim_type_name(t: u8) -> &'static str {
    match t {
        0 => "Hello",
        1 => "Register",
        2 => "Register-Stop",
        3 => "Join/Prune",
        4 => "Bootstrap",
        5 => "Assert",
        6 => "Graft",
        7 => "Graft-Ack",
        8 => "Candidate-RP",
        _ => "Unknown",
    }
}

pub fn dissect_pim(data: &[u8], offset: usize, l3_end: usize) -> RoutingLayerOutput {
    let end = l3_end.min(data.len());
    let pkt = data.get(offset..end).unwrap_or(&[]);
    let mut fields = Vec::new();

    if pkt.len() < 4 {
        return RoutingLayerOutput {
            layer: LayerNode {
                level: LayerLevel::L4,
                title: format!("PIM (Truncated, {}B)", pkt.len()),
                byte_range: ByteRange::new(offset, end),
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: Vec::new(),
            service_name: None,
            alert: None,
        };
    }

    let ver = (pkt[0] >> 4) & 0x0f;
    let ptype = pkt[0] & 0x0f;
    let checksum = read_u16_be(pkt, 2).unwrap_or(0);
    let type_name = pim_type_name(ptype);

    fields.push(field("Version", ver.to_string(), offset, offset + 1));
    fields.push(field(
        "Type",
        format!("{ptype} ({type_name})"),
        offset,
        offset + 1,
    ));
    fields.push(field(
        "Checksum",
        format!("0x{checksum:04x}"),
        offset + 2,
        offset + 4,
    ));

    let mut hold_note = String::new();
    if ptype == 0 {
        let mut pos = 4usize;
        let mut guard = 0usize;
        while pos + 4 <= pkt.len() && guard < 32 {
            guard += 1;
            let opt_type = read_u16_be(pkt, pos).unwrap_or(0);
            let opt_len = read_u16_be(pkt, pos + 2).unwrap_or(0) as usize;
            let vstart = pos + 4;
            let vend = (vstart + opt_len).min(pkt.len());
            let val = &pkt[vstart..vend];
            match opt_type {
                1 if val.len() >= 2 => {
                    let hold = read_u16_be(val, 0).unwrap_or(0);
                    fields.push(field(
                        "Holdtime",
                        format!("{hold} s"),
                        offset + pos,
                        offset + vend,
                    ));
                    hold_note = format!(" (Holdtime {hold}s)");
                }
                19 if val.len() >= 4 => {
                    let dr = read_u32_be(val, 0).unwrap_or(0);
                    fields.push(field(
                        "DR Priority",
                        dr.to_string(),
                        offset + pos,
                        offset + vend,
                    ));
                }
                20 if val.len() >= 4 => {
                    let gen_id = read_u32_be(val, 0).unwrap_or(0);
                    fields.push(field(
                        "Generation ID",
                        format!("0x{gen_id:08x}"),
                        offset + pos,
                        offset + vend,
                    ));
                }
                _ => {}
            }
            if vend <= pos {
                break;
            }
            pos = vend;
        }
    }

    let title = format!("PIMv{ver} {type_name}{hold_note}");

    RoutingLayerOutput {
        layer: LayerNode {
            level: LayerLevel::L4,
            title,
            byte_range: ByteRange::new(offset, end),
            source: ByteSource::Frame,
            fields,
        },
        extra_layers: Vec::new(),
        service_name: Some("PIM".to_string()),
        alert: None,
    }
}

// ============================================================================
// 10. LLDP (IEEE 802.1AB, EtherType 0x88CC)
// ============================================================================

fn lldp_id_string(val: &[u8]) -> String {
    if val.is_empty() {
        return String::new();
    }
    let subtype = val[0];
    let rest = &val[1..];
    match subtype {
        3 if rest.len() >= 6 => format_mac_colon(&rest[..6]),
        5 | 7 => String::from_utf8_lossy(rest).trim().to_string(),
        _ => {
            if rest.iter().all(|b| b.is_ascii_graphic() || *b == b' ') && !rest.is_empty() {
                String::from_utf8_lossy(rest).trim().to_string()
            } else {
                format_hex_dotted(rest)
            }
        }
    }
}

pub fn dissect_lldp(data: &[u8], offset: usize, end: usize) -> RoutingLayerOutput {
    let end = end.min(data.len());
    let pkt = data.get(offset..end).unwrap_or(&[]);
    let mut fields = Vec::new();
    let mut chassis_id: Option<String> = None;
    let mut port_id: Option<String> = None;
    let mut ttl: Option<u16> = None;
    let mut sys_name: Option<String> = None;

    let mut pos = 0usize;
    let mut guard = 0usize;
    while pos + 2 <= pkt.len() && guard < 64 {
        guard += 1;
        let hdr = read_u16_be(pkt, pos).unwrap_or(0);
        let ttype = (hdr >> 9) as u8;
        let tlen = (hdr & 0x01ff) as usize;
        if ttype == 0 {
            break;
        }
        let vstart = pos + 2;
        let vend = (vstart + tlen).min(pkt.len());
        let val = &pkt[vstart..vend];
        let fstart = offset + pos;
        let fend = offset + vend;

        match ttype {
            1 => {
                let s = lldp_id_string(val);
                fields.push(field("Chassis ID", s.clone(), fstart, fend));
                chassis_id = Some(s);
            }
            2 => {
                let s = lldp_id_string(val);
                fields.push(field("Port ID", s.clone(), fstart, fend));
                port_id = Some(s);
            }
            3 if val.len() >= 2 => {
                let t = read_u16_be(val, 0).unwrap_or(0);
                fields.push(field("TTL", format!("{t} s"), fstart, fend));
                ttl = Some(t);
            }
            4 => {
                let s = String::from_utf8_lossy(val).trim().to_string();
                fields.push(field("Port Description", s, fstart, fend));
            }
            5 => {
                let s = String::from_utf8_lossy(val).trim().to_string();
                fields.push(field("System Name", s.clone(), fstart, fend));
                sys_name = Some(s);
            }
            6 => {
                let s = String::from_utf8_lossy(val).trim().to_string();
                fields.push(field("System Description", s, fstart, fend));
            }
            7 if val.len() >= 4 => {
                let en = read_u16_be(val, 2).unwrap_or(0);
                let mut caps = Vec::new();
                if en & 0x0004 != 0 {
                    caps.push("Bridge");
                }
                if en & 0x0008 != 0 {
                    caps.push("WLAN");
                }
                if en & 0x0010 != 0 {
                    caps.push("Router");
                }
                if en & 0x0080 != 0 {
                    caps.push("Station");
                }
                let cap_str = if caps.is_empty() {
                    format!("0x{en:04x}")
                } else {
                    caps.join(", ")
                };
                fields.push(field("System Capabilities", cap_str, fstart, fend));
            }
            8 if val.len() >= 6 => {
                let addr_len = val[0] as usize;
                let family = val[1];
                if family == 1 && addr_len >= 5 && val.len() >= 6 {
                    if let Some(ip) = read_ipv4(val, 2) {
                        fields.push(field("Management Address", ip.to_string(), fstart, fend));
                    }
                } else if family == 2 && addr_len >= 17 && val.len() >= 18 {
                    if let Some(ip) = read_ipv6(val, 2) {
                        fields.push(field("Management Address", ip.to_string(), fstart, fend));
                    }
                }
            }
            _ => {}
        }

        if vend <= pos {
            break;
        }
        pos = vend;
    }

    let name_part = sys_name
        .clone()
        .or_else(|| chassis_id.clone())
        .unwrap_or_else(|| "Unknown".to_string());
    let mut parts = vec![name_part.clone()];
    if let Some(p) = port_id {
        parts.push(p);
    }
    if let Some(t) = ttl {
        parts.push(format!("TTL {t}s"));
    }
    let title = format!("LLDP ({})", parts.join(", "));

    RoutingLayerOutput {
        layer: LayerNode {
            level: LayerLevel::L3,
            title,
            byte_range: ByteRange::new(offset, end),
            source: ByteSource::Frame,
            fields,
        },
        extra_layers: Vec::new(),
        service_name: Some(name_part),
        alert: None,
    }
}

// ============================================================================
// 11. STP / RSTP / MSTP — IEEE 802.3 LLC 42:42:03
// ============================================================================

fn format_bridge_id(b: &[u8]) -> String {
    if b.len() >= 8 {
        let prio = read_u16_be(b, 0).unwrap_or(0);
        let mac = format_mac_colon(&b[2..8]);
        format!("{prio}/{mac}")
    } else {
        format_hex_dotted(b)
    }
}

pub fn dissect_stp(data: &[u8], llc_offset: usize, end: usize) -> RoutingLayerOutput {
    let end = end.min(data.len());
    let llc_layer = LayerNode {
        level: LayerLevel::L2,
        title: "IEEE 802.2 LLC (DSAP 0x42 Spanning Tree)".to_string(),
        byte_range: ByteRange::new(llc_offset, (llc_offset + 3).min(end)),
        source: ByteSource::Frame,
        fields: vec![
            field(
                "DSAP",
                "0x42 (Spanning Tree)",
                llc_offset,
                (llc_offset + 1).min(end),
            ),
            field(
                "SSAP",
                "0x42 (Spanning Tree)",
                (llc_offset + 1).min(end),
                (llc_offset + 2).min(end),
            ),
            field(
                "Control",
                "0x03 (UI)",
                (llc_offset + 2).min(end),
                (llc_offset + 3).min(end),
            ),
        ],
    };

    let offset = llc_offset + 3;
    let pkt = data.get(offset..end).unwrap_or(&[]);
    let mut fields = Vec::new();

    if pkt.len() < 4 {
        return RoutingLayerOutput {
            layer: LayerNode {
                level: LayerLevel::L3,
                title: format!("STP (Truncated, {}B)", pkt.len()),
                byte_range: ByteRange::new(offset, end),
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: vec![llc_layer],
            service_name: Some("STP".to_string()),
            alert: None,
        };
    }

    let proto_ver = pkt[2];
    let bpdu_type = pkt[3];
    let ver_short = match proto_ver {
        0 => "STP",
        2 => "RSTP",
        3 => "MSTP",
        _ => "STP",
    };
    let ver_label = match proto_ver {
        0 => "STP (0)",
        2 => "RSTP (2)",
        3 => "MSTP (3)",
        _ => "Unknown",
    };
    let type_label = match bpdu_type {
        0x00 => "Config (0x00)",
        0x02 => "RST/MST (0x02)",
        0x80 => "TCN (0x80)",
        _ => "Unknown",
    };

    fields.push(field("Protocol Version", ver_label, offset + 2, offset + 3));
    fields.push(field("BPDU Type", type_label, offset + 3, offset + 4));

    if bpdu_type == 0x80 || pkt.len() < 35 {
        return RoutingLayerOutput {
            layer: LayerNode {
                level: LayerLevel::L3,
                title: format!("{ver_short} {type_label}"),
                byte_range: ByteRange::new(offset, end),
                source: ByteSource::Frame,
                fields,
            },
            extra_layers: vec![llc_layer],
            service_name: Some(ver_short.to_string()),
            alert: None,
        };
    }

    let flags = pkt[4];
    let mut flag_parts = Vec::new();
    if flags & 0x01 != 0 {
        flag_parts.push("TC");
    }
    if flags & 0x02 != 0 {
        flag_parts.push("Proposal");
    }
    let role = (flags >> 2) & 0x03;
    let role_name = match role {
        1 => "Alternate/Backup",
        2 => "Root",
        3 => "Designated",
        _ => "Unknown",
    };
    if proto_ver >= 2 {
        flag_parts.push(role_name);
    }
    if flags & 0x10 != 0 {
        flag_parts.push("Learning");
    }
    if flags & 0x20 != 0 {
        flag_parts.push("Forwarding");
    }
    if flags & 0x40 != 0 {
        flag_parts.push("Agreement");
    }
    if flags & 0x80 != 0 {
        flag_parts.push("TCA");
    }

    let root_id = format_bridge_id(&pkt[5..13]);
    let root_cost = read_u32_be(pkt, 13).unwrap_or(0);
    let bridge_id = format_bridge_id(&pkt[17..25]);
    let port_id = read_u16_be(pkt, 25).unwrap_or(0);
    let msg_age = read_u16_be(pkt, 27).unwrap_or(0) as f64 / 256.0;
    let max_age = read_u16_be(pkt, 29).unwrap_or(0) as f64 / 256.0;
    let hello_time = read_u16_be(pkt, 31).unwrap_or(0) as f64 / 256.0;
    let fwd_delay = read_u16_be(pkt, 33).unwrap_or(0) as f64 / 256.0;

    fields.push(field(
        "Flags",
        format!("0x{flags:02x} ({})", flag_parts.join(", ")),
        offset + 4,
        offset + 5,
    ));
    fields.push(field(
        "Root Bridge ID",
        root_id.clone(),
        offset + 5,
        offset + 13,
    ));
    fields.push(field(
        "Root Path Cost",
        root_cost.to_string(),
        offset + 13,
        offset + 17,
    ));
    fields.push(field(
        "Bridge ID",
        bridge_id.clone(),
        offset + 17,
        offset + 25,
    ));
    fields.push(field(
        "Port ID",
        format!("0x{port_id:04x}"),
        offset + 25,
        offset + 27,
    ));
    fields.push(field(
        "Message Age",
        format!("{msg_age:.2} s"),
        offset + 27,
        offset + 29,
    ));
    fields.push(field(
        "Max Age",
        format!("{max_age:.2} s"),
        offset + 29,
        offset + 31,
    ));
    fields.push(field(
        "Hello Time",
        format!("{hello_time:.2} s"),
        offset + 31,
        offset + 33,
    ));
    fields.push(field(
        "Forward Delay",
        format!("{fwd_delay:.2} s"),
        offset + 33,
        offset + 35,
    ));

    let title = format!("{ver_short} (Root {root_id}, Cost {root_cost})");
    RoutingLayerOutput {
        layer: LayerNode {
            level: LayerLevel::L3,
            title,
            byte_range: ByteRange::new(offset, end),
            source: ByteSource::Frame,
            fields,
        },
        extra_layers: vec![llc_layer],
        service_name: Some(format!("{ver_short} {bridge_id}")),
        alert: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find_field<'a>(layer: &'a LayerNode, name: &str) -> Option<&'a str> {
        layer
            .fields
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.value.as_str())
    }

    #[test]
    fn ospfv2_hello_and_lsu_and_ospfv3_hello() {
        // OSPFv2 Hello (24-byte hdr + 20-byte hello + 1 neighbor)
        let mut h = vec![
            2, 1, 0, 48, // ver=2, type=Hello, len=48
            10, 0, 0, 1, // router id
            0, 0, 0, 0, // area id (backbone)
            0xab, 0xcd, // cksum
            0, 0, // auth null
        ];
        h.extend_from_slice(&[0; 8]); // auth data
        h.extend_from_slice(&[255, 255, 255, 0]); // mask
        h.extend_from_slice(&10u16.to_be_bytes()); // hello int
        h.push(0x02); // E option
        h.push(1); // priority
        h.extend_from_slice(&40u32.to_be_bytes()); // dead int
        h.extend_from_slice(&[10, 0, 0, 1]); // DR
        h.extend_from_slice(&[10, 0, 0, 2]); // BDR
        h.extend_from_slice(&[10, 0, 0, 2]); // neighbor
        let out = dissect_ospf(&h, 0, h.len());
        assert!(out.layer.title.contains("OSPFv2 Hello"));
        assert_eq!(
            find_field(&out.layer, "Area ID"),
            Some("0.0.0.0 (Backbone)")
        );
        assert_eq!(find_field(&out.layer, "Hello Interval"), Some("10 s"));
        assert_eq!(
            find_field(&out.layer, "Active Neighbors (1)"),
            Some("10.0.0.2")
        );

        // OSPFv2 LSU with 2 LSAs (Router-LSA + Network-LSA)
        let mut lsu = vec![2, 4, 0, 68, 10, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0];
        lsu.extend_from_slice(&[0; 8]); // auth
        lsu.extend_from_slice(&2u32.to_be_bytes()); // num_lsas = 2
        // LSA 1: Router-LSA (len 20)
        lsu.extend_from_slice(&[0, 1, 0, 1]);
        lsu.extend_from_slice(&[0; 14]);
        lsu.extend_from_slice(&20u16.to_be_bytes());
        // LSA 2: Network-LSA (len 20)
        lsu.extend_from_slice(&[0, 1, 0, 2]);
        lsu.extend_from_slice(&[0; 14]);
        lsu.extend_from_slice(&20u16.to_be_bytes());
        let lsu_out = dissect_ospf(&lsu, 0, lsu.len());
        assert!(lsu_out.layer.title.contains("OSPFv2 LSU (2 LSAs"));
        assert!(
            find_field(&lsu_out.layer, "LSA Breakdown")
                .unwrap()
                .contains("Router-LSA")
        );

        // OSPFv3 Hello
        let mut v3 = vec![3, 1, 0, 36, 10, 0, 0, 9, 0, 0, 0, 0, 0x11, 0x22, 0, 0];
        v3.extend_from_slice(&1u32.to_be_bytes()); // if_id
        v3.push(1); // prio
        v3.extend_from_slice(&[0, 0, 0x13]); // opts V6, E, R
        v3.extend_from_slice(&10u16.to_be_bytes());
        v3.extend_from_slice(&40u16.to_be_bytes());
        v3.extend_from_slice(&[10, 0, 0, 9]);
        v3.extend_from_slice(&[0, 0, 0, 0]);
        let v3_out = dissect_ospf(&v3, 0, v3.len());
        assert!(v3_out.layer.title.contains("OSPFv3 Hello"));
        assert_eq!(find_field(&v3_out.layer, "Instance ID"), Some("0"));
    }

    #[test]
    fn bgp_open_update_notification_keepalive_and_coalesced() {
        // OPEN with 4-byte ASN (65536) and MP-BGP IPv4 Unicast
        let mut open = vec![0xff; 16];
        let caps = [
            2u8, 12, // Capabilities param, len 12
            1, 4, 0, 1, 0, 1, // MP-BGP IPv4 Unicast
            65, 4, 0, 1, 0, 0, // 4-Octet ASN 65536
        ];
        let total = (19 + 10 + caps.len()) as u16;
        open.extend_from_slice(&total.to_be_bytes());
        open.push(1); // OPEN
        open.push(4); // v4
        open.extend_from_slice(&23456u16.to_be_bytes()); // AS_TRANS
        open.extend_from_slice(&180u16.to_be_bytes()); // hold time
        open.extend_from_slice(&[10, 0, 0, 1]); // BGP ID
        open.push(caps.len() as u8);
        open.extend_from_slice(&caps);
        let ctx = DissectContext {
            frame: &open,
            payload_range: ByteRange::new(0, open.len()),
            transport: TransportProto::Tcp,
            src_port: 179,
            dst_port: 50000,
            timestamp_ns: 0,
        };
        let out = BgpDissector.dissect(&ctx).expect("OPEN");
        assert_eq!(out.proto, AppProto::Bgp);
        assert!(out.summary.contains("AS 65536"));
        assert_eq!(find_field(&out.layer, "My AS"), Some("65536 (4-byte)"));

        // UPDATE with withdrawn + attrs + NLRI
        let mut upd_body = Vec::new();
        upd_body.extend_from_slice(&3u16.to_be_bytes()); // withdrawn len = 3
        upd_body.extend_from_slice(&[16, 10, 1]); // 10.1.0.0/16
        let mut attrs = Vec::new();
        attrs.extend_from_slice(&[0x40, 1, 1, 0]); // ORIGIN IGP
        attrs.extend_from_slice(&[0x40, 2, 6, 2, 2, 0xfe, 0x01, 0xfe, 0x02]); // AS_PATH 65025 65026
        attrs.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 1]); // NEXT_HOP
        attrs.extend_from_slice(&[0xc0, 8, 4, 0xfd, 0xe8, 0, 100]); // COMMUNITY 65000:100
        upd_body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        upd_body.extend_from_slice(&attrs);
        upd_body.extend_from_slice(&[24, 198, 51, 100]); // NLRI 198.51.100.0/24
        let mut upd = vec![0xff; 16];
        upd.extend_from_slice(&((19 + upd_body.len()) as u16).to_be_bytes());
        upd.push(2); // UPDATE
        upd.extend_from_slice(&upd_body);
        let ctx_u = DissectContext {
            frame: &upd,
            payload_range: ByteRange::new(0, upd.len()),
            transport: TransportProto::Tcp,
            src_port: 179,
            dst_port: 50000,
            timestamp_ns: 0,
        };
        let uout = BgpDissector.dissect(&ctx_u).expect("UPDATE");
        assert!(uout.summary.contains("(+1 / -1 prefixes)"));
        assert_eq!(find_field(&uout.layer, "Attr AS_PATH"), Some("65025 65026"));
        assert_eq!(find_field(&uout.layer, "Attr COMMUNITY"), Some("65000:100"));

        // NOTIFICATION Cease / Administrative Shutdown + coalesced KEEPALIVE
        let mut notif = vec![0xff; 16];
        notif.extend_from_slice(&21u16.to_be_bytes());
        notif.push(3);
        notif.push(6); // Cease
        notif.push(2); // Administrative Shutdown
        // Append coalesced KEEPALIVE
        notif.extend_from_slice(&[0xff; 16]);
        notif.extend_from_slice(&19u16.to_be_bytes());
        notif.push(4);
        let ctx_n = DissectContext {
            frame: &notif,
            payload_range: ByteRange::new(0, notif.len()),
            transport: TransportProto::Tcp,
            src_port: 179,
            dst_port: 50000,
            timestamp_ns: 0,
        };
        let nout = BgpDissector.dissect(&ctx_n).expect("NOTIFICATION");
        assert!(
            nout.meta
                .routing_alert
                .as_deref()
                .unwrap()
                .contains("Administrative Shutdown")
        );
        assert!(nout.summary.contains("KEEPALIVE"));
    }

    #[test]
    fn bfd_up_and_down() {
        let mut p = [0u8; 24];
        p[0] = (1 << 5) | 0; // v1, No Diagnostic
        p[1] = 3 << 6; // Up
        p[2] = 3; // detect mult
        p[3] = 24; // len
        p[4..8].copy_from_slice(&0x1234u32.to_be_bytes());
        p[8..12].copy_from_slice(&0x5678u32.to_be_bytes());
        p[12..16].copy_from_slice(&50_000u32.to_be_bytes());
        p[16..20].copy_from_slice(&50_000u32.to_be_bytes());
        let ctx = DissectContext {
            frame: &p,
            payload_range: ByteRange::new(0, p.len()),
            transport: TransportProto::Udp,
            src_port: 49152,
            dst_port: 3784,
            timestamp_ns: 0,
        };
        let out = BfdDissector.dissect(&ctx).expect("BFD Up");
        assert_eq!(out.proto, AppProto::Bfd);
        assert!(out.meta.routing_alert.is_none());

        p[0] = (1 << 5) | 1; // Control Detection Time Expired
        p[1] = 1 << 6; // Down
        let ctx_d = DissectContext {
            frame: &p,
            payload_range: ByteRange::new(0, p.len()),
            transport: TransportProto::Udp,
            src_port: 49152,
            dst_port: 3784,
            timestamp_ns: 0,
        };
        let dout = BfdDissector.dissect(&ctx_d).expect("BFD Down");
        assert!(
            dout.meta
                .routing_alert
                .as_deref()
                .unwrap()
                .contains("Control Detection Time Expired")
        );
    }

    #[test]
    fn isis_lan_iih_and_lsp_with_tlvs() {
        // L2 LSP with Overload bit + Hostname + Area + IPv4 If + Ext IPv4 Reachability
        let mut frame = vec![0xfe, 0xfe, 0x03]; // LLC
        frame.extend_from_slice(&[0x83, 27, 1, 0, 20, 1, 0, 0]); // common hdr
        frame.extend_from_slice(&0u16.to_be_bytes()); // pdu len placeholder
        frame.extend_from_slice(&1200u16.to_be_bytes()); // rem lifetime
        frame.extend_from_slice(&[0x19, 0x21, 0x68, 0x00, 0x10, 0x01, 0x00, 0x00]); // LSP ID
        frame.extend_from_slice(&5u32.to_be_bytes()); // seq
        frame.extend_from_slice(&0xabcdu16.to_be_bytes()); // cksum
        frame.push(0x04 | 0x03); // OL + L1/L2 IS
        // TLV 137 Hostname "core-r1"
        frame.push(137);
        frame.push(7);
        frame.extend_from_slice(b"core-r1");
        // TLV 1 Area 49.0001
        frame.extend_from_slice(&[1, 4, 3, 0x49, 0x00, 0x01]);
        // TLV 132 IPv4 Interface 10.0.0.1
        frame.extend_from_slice(&[132, 4, 10, 0, 0, 1]);
        // TLV 135 Ext IPv4 Reachability 10.20.0.0/16 metric 10
        frame.extend_from_slice(&[135, 7, 0, 0, 0, 10, 16, 10, 20]);
        let pdu_len = (frame.len() - 3) as u16;
        frame[11..13].copy_from_slice(&pdu_len.to_be_bytes());

        let out = dissect_isis(&frame, 0, frame.len());
        assert!(out.layer.title.contains("IS-IS L2 LSP"));
        assert_eq!(out.service_name.as_deref(), Some("core-r1"));
        assert!(out.alert.as_deref().unwrap().contains("Overload"));
        assert_eq!(
            find_field(&out.layer, "IPv4 Interface Address"),
            Some("10.0.0.1")
        );
        assert_eq!(
            find_field(&out.layer, "Extended IPv4 Reachability"),
            Some("10.20.0.0/16 (m=10)")
        );
    }

    #[test]
    fn vrrp_eigrp_gre_ipsec_pim_lldp_stp() {
        // VRRPv2 Priority 0
        let vrrp = [0x21, 10, 0, 1, 0, 1, 0, 0, 192, 168, 1, 254];
        let vout = dissect_vrrp(&vrrp, 0, vrrp.len());
        assert!(vout.layer.title.contains("VRRPv2 Advert (VRID 10"));
        assert!(vout.alert.is_some());

        // EIGRP Hello + Params TLV
        let mut eigrp = vec![2, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100];
        eigrp.extend_from_slice(&[0, 1, 0, 12, 1, 0, 1, 0, 0, 0, 0, 15]);
        let eout = dissect_eigrp(&eigrp, 0, eigrp.len());
        assert!(eout.layer.title.contains("EIGRP Hello (AS 100)"));

        // GRE with Key & Seq -> IPv4
        let mut gre = vec![0x30, 0x00, 0x08, 0x00];
        gre.extend_from_slice(&0x1234u32.to_be_bytes());
        gre.extend_from_slice(&42u32.to_be_bytes());
        let gout = dissect_gre(&gre, 0, gre.len());
        assert!(gout.layer.title.contains("GRE (-> IPv4"));

        // IPsec ESP
        let esp = [0x1a, 0x2b, 0x3c, 0x4d, 0, 0, 0, 42, 0xde, 0xad, 0xbe, 0xef];
        let esp_out = dissect_ipsec(&esp, 0, esp.len(), 50);
        assert!(esp_out.layer.title.contains("SPI 0x1a2b3c4d, Seq 42"));

        // IPsec AH
        let ah = [
            6, 4, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 7, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];
        let ah_out = dissect_ipsec(&ah, 0, ah.len(), 51);
        assert!(ah_out.layer.title.contains("IPsec AH"));

        // PIMv2 Hello with Holdtime 105
        let pim = [0x20, 0, 0, 0, 0, 1, 0, 2, 0, 105];
        let pout = dissect_pim(&pim, 0, pim.len());
        assert!(pout.layer.title.contains("PIMv2 Hello (Holdtime 105s)"));

        // LLDP
        let mut lldp = Vec::new();
        lldp.extend_from_slice(&((1u16 << 9) | 7).to_be_bytes());
        lldp.push(4);
        lldp.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        lldp.extend_from_slice(&((2u16 << 9) | 7).to_be_bytes());
        lldp.push(5);
        lldp.extend_from_slice(b"Eth1/1");
        lldp.extend_from_slice(&((3u16 << 9) | 2).to_be_bytes());
        lldp.extend_from_slice(&120u16.to_be_bytes());
        lldp.extend_from_slice(&((5u16 << 9) | 14).to_be_bytes());
        lldp.extend_from_slice(b"Switch-Core-01");
        lldp.extend_from_slice(&0u16.to_be_bytes());
        let lout = dissect_lldp(&lldp, 0, lldp.len());
        assert!(lout.layer.title.contains("Switch-Core-01"));
        assert_eq!(lout.service_name.as_deref(), Some("Switch-Core-01"));

        // RSTP BPDU
        let mut stp = vec![0x42, 0x42, 0x03, 0, 0, 2, 0x02, 0x3c];
        stp.extend_from_slice(&[0x80, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]); // Root
        stp.extend_from_slice(&20000u32.to_be_bytes()); // Cost
        stp.extend_from_slice(&[0x80, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // Bridge
        stp.extend_from_slice(&0x8001u16.to_be_bytes()); // Port ID
        stp.extend_from_slice(&0u16.to_be_bytes()); // Msg Age
        stp.extend_from_slice(&(20u16 * 256).to_be_bytes()); // Max Age
        stp.extend_from_slice(&(2u16 * 256).to_be_bytes()); // Hello
        stp.extend_from_slice(&(15u16 * 256).to_be_bytes()); // Fwd Delay
        let sout = dissect_stp(&stp, 0, stp.len());
        assert!(
            sout.layer
                .title
                .contains("RSTP (Root 32768/aa:bb:cc:dd:ee:ff, Cost 20000)")
        );
    }
}
