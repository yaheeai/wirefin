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
    pub const ECE: u8 = 0x40;
    pub const CWR: u8 = 0x80;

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
    pub fn urg(self) -> bool {
        self.0 & Self::URG != 0
    }
    pub fn ece(self) -> bool {
        self.0 & Self::ECE != 0
    }
    pub fn cwr(self) -> bool {
        self.0 & Self::CWR != 0
    }

    pub fn format_short(self) -> String {
        let mut parts = Vec::new();
        if self.cwr() {
            parts.push("CWR");
        }
        if self.ece() {
            parts.push("ECE");
        }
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
        if self.urg() {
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
    pub tcp_wscale: Option<u8>,
    pub tcp_mss: Option<u16>,
    pub l4_payload_range: ByteRange,
    pub l2_service_name: Option<String>,
    pub routing_alert: Option<String>,
    /// Layers collected bottom-up (`L1 -> L2 -> L3 -> L4`).
    pub layers_bottom_up: Vec<LayerNode>,
}

fn mac_to_endpoint(mac: [u8; 6]) -> Endpoint {
    let ip = IpAddr::V6(Ipv6Addr::from_segments([
        0,
        0,
        0,
        0,
        0,
        u16::from_be_bytes([mac[0], mac[1]]),
        u16::from_be_bytes([mac[2], mac[3]]),
        u16::from_be_bytes([mac[4], mac[5]]),
    ]));
    Endpoint { ip, port: 0 }
}

fn encapsulation_name(link_type: LinkType) -> &'static str {
    match link_type {
        LinkType::Ethernet => "Ethernet",
        LinkType::NullLoopback => "Null/Loopback",
        LinkType::Loop => "OpenBSD Loop",
        LinkType::RawIp => "Raw IP",
        LinkType::LinuxSll => "Linux SLL",
        LinkType::LinuxSll2 => "Linux SLL2",
        LinkType::Unknown(_) => "Unknown",
    }
}

/// Maps well-known IEEE EtherType values to human-readable protocol names.
pub fn ethertype_name(et: u16) -> Option<&'static str> {
    match et {
        0x0800 => Some("IPv4"),
        0x86DD => Some("IPv6"),
        0x0806 => Some("ARP"),
        0x8100 => Some("802.1Q VLAN"),
        0x88A8 => Some("802.1ad QinQ"),
        0x88CC => Some("LLDP"),
        0x888E => Some("802.1X"),
        0x8864 => Some("PPPoE Session"),
        0x8863 => Some("PPPoE Discovery"),
        _ => None,
    }
}

fn format_ethertype(et: u16) -> String {
    match ethertype_name(et) {
        Some(name) => format!("0x{et:04x} ({name})"),
        None => format!("0x{et:04x}"),
    }
}

fn ip_proto_name(proto: u8) -> Option<&'static str> {
    match proto {
        0 => Some("HOPOPT"),
        1 => Some("ICMP"),
        2 => Some("IGMP"),
        6 => Some("TCP"),
        17 => Some("UDP"),
        41 => Some("IPv6"),
        43 => Some("IPv6-Route"),
        44 => Some("IPv6-Frag"),
        47 => Some("GRE"),
        50 => Some("ESP"),
        51 => Some("AH"),
        58 => Some("ICMPv6"),
        59 => Some("IPv6-NoNxt"),
        60 => Some("IPv6-Opts"),
        88 => Some("EIGRP"),
        89 => Some("OSPF"),
        103 => Some("PIM"),
        112 => Some("VRRP"),
        132 => Some("SCTP"),
        _ => None,
    }
}

fn format_ip_proto(proto: u8) -> String {
    match ip_proto_name(proto) {
        Some(name) => format!("{proto} ({name})"),
        None => proto.to_string(),
    }
}

fn dscp_name(dscp: u8) -> &'static str {
    match dscp {
        0 => "CS0",
        8 => "CS1",
        10 => "AF11",
        12 => "AF12",
        14 => "AF13",
        16 => "CS2",
        18 => "AF21",
        20 => "AF22",
        22 => "AF23",
        24 => "CS3",
        26 => "AF31",
        28 => "AF32",
        30 => "AF33",
        32 => "CS4",
        34 => "AF41",
        36 => "AF42",
        38 => "AF43",
        40 => "CS5",
        46 => "EF",
        48 => "CS6",
        56 => "CS7",
        _ => "DSCP",
    }
}

fn ecn_name(ecn: u8) -> &'static str {
    match ecn {
        0 => "Not-ECT",
        1 => "ECT(1)",
        2 => "ECT(0)",
        3 => "CE",
        _ => "Unknown",
    }
}

fn format_dscp_ecn(tos: u8) -> String {
    let dscp = tos >> 2;
    let ecn = tos & 0x03;
    format!("{} ({dscp}) · {}", dscp_name(dscp), ecn_name(ecn))
}

fn vlan_pcp_label(pcp: u8) -> &'static str {
    match pcp {
        0 => "Best Effort",
        1 => "Background",
        2 => "Excellent Effort",
        3 => "Critical Applications",
        4 => "Video",
        5 => "Voice/Video",
        6 => "Internetwork Control",
        7 => "Network Control",
        _ => "Unknown",
    }
}

/// Compact built-in IEEE OUI vendor lookup for common real-world devices and hypervisors.
pub fn lookup_mac_oui(mac: &[u8; 6]) -> Option<&'static str> {
    if *mac == [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] {
        return Some("Broadcast");
    }
    if mac[0] == 0x01 && mac[1] == 0x00 && mac[2] == 0x5e {
        return Some("IPv4 Multicast");
    }
    if mac[0] == 0x33 && mac[1] == 0x33 {
        return Some("IPv6 Multicast");
    }
    match *mac {
        [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00] => return Some("STP Bridge Group"),
        [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e] => return Some("LLDP Multicast"),
        [0x01, 0x80, 0xc2, 0x00, 0x00, 0x14] => return Some("IS-IS AllL1ISs"),
        [0x01, 0x80, 0xc2, 0x00, 0x00, 0x15] => return Some("IS-IS AllL2ISs"),
        _ => {}
    }
    let oui = [mac[0], mac[1], mac[2]];
    let vendor = match oui {
        // Hypervisors / Containers
        [0x00, 0x05, 0x69] | [0x00, 0x0c, 0x29] | [0x00, 0x1c, 0x14] | [0x00, 0x50, 0x56] => {
            Some("VMware")
        }
        [0x08, 0x00, 0x27] => Some("VirtualBox"),
        [0x52, 0x54, 0x00] => Some("QEMU/KVM"),
        [0x00, 0x15, 0x5d] => Some("Hyper-V"),
        [0x00, 0x16, 0x3e] => Some("Xen"),
        [0x02, 0x42, _] => Some("Docker/Container"),
        // Apple
        [0x00, 0x17, 0xf2]
        | [0x00, 0x1b, 0x63]
        | [0x28, 0xcf, 0xe9]
        | [0x3c, 0x06, 0x30]
        | [0xa4, 0x5e, 0x60]
        | [0xf0, 0x18, 0x98] => Some("Apple"),
        // Security / Video / GB28181 Vendors
        [0x28, 0x6e, 0xd4] | [0x44, 0x19, 0xb6] | [0x54, 0xc4, 0x15] | [0xc0, 0x56, 0xe3] => {
            Some("Hikvision")
        }
        [0x3c, 0xef, 0x8c] | [0x40, 0x2c, 0x76] | [0xa0, 0xbd, 0x1d] => Some("Dahua"),
        [0x00, 0x18, 0xae] | [0x48, 0xea, 0x63] | [0x6c, 0xf1, 0x7e] => Some("Uniview"),
        // Networking
        [0x00, 0x00, 0x0c] | [0x00, 0x1b, 0xd5] | [0x64, 0x16, 0x8d] => Some("Cisco"),
        [0x00, 0x05, 0x85] | [0x2c, 0x6b, 0xf5] => Some("Juniper"),
        [0x00, 0x1c, 0x73] | [0x28, 0x99, 0x3a] => Some("Arista"),
        [0x00, 0x1e, 0x10] | [0x00, 0x46, 0x4b] | [0x28, 0x6e, 0x2a] | [0x70, 0x72, 0x3c] => {
            Some("Huawei")
        }
        [0x50, 0xc7, 0xbf] | [0xb0, 0x95, 0x75] | [0xd8, 0x0d, 0x17] => Some("TP-Link"),
        [0x28, 0x6c, 0x07] | [0x64, 0x09, 0x80] => Some("Xiaomi"),
        // NICs / Silicon / IoT
        [0x00, 0x1b, 0x21] | [0x3c, 0xfd, 0xfe] | [0xa4, 0xbf, 0x01] => Some("Intel"),
        [0x00, 0xe0, 0x4c] | [0x54, 0xe1, 0xad] => Some("Realtek"),
        [0x00, 0x10, 0x18] | [0xb8, 0x27, 0xeb] => Some("Broadcom"),
        [0x00, 0x03, 0x7f] | [0x70, 0x4f, 0x57] => Some("Qualcomm"),
        [0x24, 0x0a, 0xc4] | [0x30, 0xae, 0xa4] => Some("Espressif"),
        // OEMs & Cloud
        [0x00, 0x14, 0x22] | [0xd4, 0xbe, 0xd9] => Some("Dell"),
        [0x00, 0x1e, 0x0b] | [0x3c, 0xd9, 0x2b] => Some("HP"),
        [0x00, 0x21, 0xcc] | [0x50, 0x7b, 0x9d] => Some("Lenovo"),
        [0x00, 0x12, 0x47] | [0x5c, 0x0a, 0x5b] => Some("Samsung"),
        [0x3c, 0x5a, 0xb4] | [0x42, 0x01, 0x0a] => Some("Google"),
        [0x02, 0x00, 0x17] | [0x0a, 0x58, 0x0a] | [0x06, 0x00, _] => Some("Amazon AWS"),
        _ => None,
    };
    if vendor.is_some() {
        return vendor;
    }
    if (mac[0] & 0x02) != 0 {
        return Some("Locally Administered");
    }
    None
}

fn format_mac_with_vendor(b: &[u8]) -> String {
    let base = format_mac(b);
    if b.len() >= 6 {
        let arr = [b[0], b[1], b[2], b[3], b[4], b[5]];
        if let Some(vendor) = lookup_mac_oui(&arr) {
            return format!("{base} ({vendor})");
        }
    }
    base
}

fn ones_complement_checksum(mut sum: u32, data: &[u8]) -> u16 {
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn compute_ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < hdr.len() {
        if i == 10 {
            i += 2;
            continue;
        }
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn compute_udp_checksum(src_ip: IpAddr, dst_ip: IpAddr, udp_slice: &[u8]) -> u16 {
    let mut sum = 0u32;
    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let sb = s.octets();
            let db = d.octets();
            sum += u16::from_be_bytes([sb[0], sb[1]]) as u32;
            sum += u16::from_be_bytes([sb[2], sb[3]]) as u32;
            sum += u16::from_be_bytes([db[0], db[1]]) as u32;
            sum += u16::from_be_bytes([db[2], db[3]]) as u32;
            sum += 17u32;
            sum += udp_slice.len() as u32;
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let sb = s.octets();
            let db = d.octets();
            for chunk in sb.chunks_exact(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            for chunk in db.chunks_exact(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            sum += udp_slice.len() as u32;
            sum += 17u32;
        }
        _ => return 0,
    }
    let mut i = 0usize;
    while i + 1 < udp_slice.len() {
        if i != 6 {
            sum += u16::from_be_bytes([udp_slice[i], udp_slice[i + 1]]) as u32;
        }
        i += 2;
    }
    if i < udp_slice.len() {
        sum += (udp_slice[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 { 0xffff } else { res }
}

pub fn dissect_lower_layers(
    data: &[u8],
    link_type: LinkType,
    wire_len: u32,
) -> Result<LowerLayers, CoreError> {
    let mut layers = Vec::new();

    // L1: Frame metadata
    let mut frame_fields = vec![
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
        FieldSpan {
            name: "Encapsulation".to_string(),
            value: encapsulation_name(link_type).to_string(),
            byte_range: ByteRange::new(0, data.len()),
            source: ByteSource::Frame,
        },
    ];
    if (wire_len as usize) > data.len() {
        let clipped = (wire_len as usize) - data.len();
        frame_fields.push(FieldSpan {
            name: "Truncated".to_string(),
            value: format!("Yes (snaplen clipped {clipped} B)"),
            byte_range: ByteRange::new(0, data.len()),
            source: ByteSource::Frame,
        });
    }
    layers.push(LayerNode {
        level: LayerLevel::L1,
        title: format!(
            "Frame ({} bytes on wire, {} captured)",
            wire_len,
            data.len()
        ),
        byte_range: ByteRange::new(0, data.len()),
        source: ByteSource::Frame,
        fields: frame_fields,
    });

    // L2: Data link
    let (l3_offset, ether_type) = match link_type {
        LinkType::Ethernet => dissect_ethernet(data, &mut layers)?,
        LinkType::NullLoopback => dissect_null_loopback(data, &mut layers)?,
        LinkType::Loop => dissect_loop(data, &mut layers)?,
        LinkType::LinuxSll => dissect_linux_sll(data, &mut layers)?,
        LinkType::LinuxSll2 => dissect_linux_sll2(data, &mut layers)?,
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

    let eth_macs = if link_type == LinkType::Ethernet && data.len() >= 14 {
        let mut dst_m = [0u8; 6];
        let mut src_m = [0u8; 6];
        dst_m.copy_from_slice(&data[0..6]);
        src_m.copy_from_slice(&data[6..12]);
        Some((src_m, dst_m))
    } else {
        None
    };

    // L3: Network
    let (src_ip, dst_ip, proto_num, l4_offset, l3_end) = match ether_type {
        0x0800 => dissect_ipv4(data, l3_offset, &mut layers)?,
        0x86DD => dissect_ipv6(data, l3_offset, &mut layers)?,
        0x0806 => {
            let arp_ips = dissect_arp(data, l3_offset, &mut layers);
            let end = data.len();
            let (src, dst, transport) = match arp_ips {
                Some((sip, tip)) => (
                    Some(Endpoint { ip: sip, port: 0 }),
                    Some(Endpoint { ip: tip, port: 0 }),
                    Some(TransportProto::Arp),
                ),
                None => (None, None, None),
            };
            return Ok(LowerLayers {
                src,
                dst,
                transport,
                tcp_flags: None,
                tcp_seq: None,
                tcp_ack: None,
                tcp_wscale: None,
                tcp_mss: None,
                l4_payload_range: ByteRange::new(end, end),
                l2_service_name: None,
                routing_alert: None,
                layers_bottom_up: layers,
            });
        }
        0x88CC => {
            let end = data.len();
            let out = crate::routing::dissect_lldp(data, l3_offset, end);
            for ex in out.extra_layers {
                layers.push(ex);
            }
            layers.push(out.layer);
            let (src, dst) = eth_macs
                .map(|(s, d)| (Some(mac_to_endpoint(s)), Some(mac_to_endpoint(d))))
                .unwrap_or((None, None));
            return Ok(LowerLayers {
                src,
                dst,
                transport: Some(TransportProto::L2(0x88CC)),
                tcp_flags: None,
                tcp_seq: None,
                tcp_ack: None,
                tcp_wscale: None,
                tcp_mss: None,
                l4_payload_range: ByteRange::new(end, end),
                l2_service_name: out.service_name,
                routing_alert: out.alert,
                layers_bottom_up: layers,
            });
        }
        len if len <= 0x05DC => {
            let end = (l3_offset + len as usize).min(data.len());
            if data.len() >= l3_offset + 3 {
                let llc = &data[l3_offset..l3_offset + 3];
                if llc == [0xfe, 0xfe, 0x03] && data.len() > l3_offset + 3 {
                    let nlpid = data[l3_offset + 3];
                    if matches!(nlpid, 0x81 | 0x82 | 0x83) {
                        let out = crate::routing::dissect_isis(data, l3_offset, end);
                        for ex in out.extra_layers {
                            layers.push(ex);
                        }
                        layers.push(out.layer);
                        let (src, dst) = eth_macs
                            .map(|(s, d)| (Some(mac_to_endpoint(s)), Some(mac_to_endpoint(d))))
                            .unwrap_or((None, None));
                        return Ok(LowerLayers {
                            src,
                            dst,
                            transport: Some(TransportProto::Isis),
                            tcp_flags: None,
                            tcp_seq: None,
                            tcp_ack: None,
                            tcp_wscale: None,
                            tcp_mss: None,
                            l4_payload_range: ByteRange::new(end, end),
                            l2_service_name: out.service_name,
                            routing_alert: out.alert,
                            layers_bottom_up: layers,
                        });
                    }
                } else if llc == [0x42, 0x42, 0x03] {
                    let out = crate::routing::dissect_stp(data, l3_offset, end);
                    for ex in out.extra_layers {
                        layers.push(ex);
                    }
                    layers.push(out.layer);
                    let (src, dst) = eth_macs
                        .map(|(s, d)| (Some(mac_to_endpoint(s)), Some(mac_to_endpoint(d))))
                        .unwrap_or((None, None));
                    return Ok(LowerLayers {
                        src,
                        dst,
                        transport: Some(TransportProto::L2(0x0042)),
                        tcp_flags: None,
                        tcp_seq: None,
                        tcp_ack: None,
                        tcp_wscale: None,
                        tcp_mss: None,
                        l4_payload_range: ByteRange::new(end, end),
                        l2_service_name: out.service_name,
                        routing_alert: out.alert,
                        layers_bottom_up: layers,
                    });
                }
            }
            let end = data.len();
            layers.push(LayerNode {
                level: LayerLevel::L3,
                title: format!("IEEE 802.3 Payload (Length {len})"),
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
                tcp_wscale: None,
                tcp_mss: None,
                l4_payload_range: ByteRange::new(end, end),
                l2_service_name: None,
                routing_alert: None,
                layers_bottom_up: layers,
            });
        }
        other => {
            let end = data.len();
            layers.push(LayerNode {
                level: LayerLevel::L3,
                title: format!("Unknown L3 (EtherType {})", format_ethertype(other)),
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
                tcp_wscale: None,
                tcp_mss: None,
                l4_payload_range: ByteRange::new(end, end),
                l2_service_name: None,
                routing_alert: None,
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
        2 => dissect_igmp(data, l4_offset, l3_end, src_ip, dst_ip, layers),
        47 | 50 | 51 | 88 | 89 | 103 | 112 => {
            let out = match proto_num {
                47 => crate::routing::dissect_gre(data, l4_offset, l3_end),
                50 | 51 => crate::routing::dissect_ipsec(data, l4_offset, l3_end, proto_num),
                88 => crate::routing::dissect_eigrp(data, l4_offset, l3_end),
                89 => crate::routing::dissect_ospf(data, l4_offset, l3_end),
                103 => crate::routing::dissect_pim(data, l4_offset, l3_end),
                112 => crate::routing::dissect_vrrp(data, l4_offset, l3_end),
                _ => unreachable!(),
            };
            layers.push(out.layer);
            Ok(LowerLayers {
                src: Some(Endpoint {
                    ip: src_ip,
                    port: 0,
                }),
                dst: Some(Endpoint {
                    ip: dst_ip,
                    port: 0,
                }),
                transport: Some(TransportProto::Other(proto_num)),
                tcp_flags: None,
                tcp_seq: None,
                tcp_ack: None,
                tcp_wscale: None,
                tcp_mss: None,
                l4_payload_range: ByteRange::new(l4_offset, l3_end),
                l2_service_name: out.service_name,
                routing_alert: out.alert,
                layers_bottom_up: layers,
            })
        }
        other => {
            layers.push(LayerNode {
                level: LayerLevel::L4,
                title: format!("IP Proto {}", format_ip_proto(other)),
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
                tcp_wscale: None,
                tcp_mss: None,
                l4_payload_range: ByteRange::new(l4_offset, l3_end),
                l2_service_name: None,
                routing_alert: None,
                layers_bottom_up: layers,
            })
        }
    }
}

fn dissect_arp(
    data: &[u8],
    offset: usize,
    layers: &mut Vec<LayerNode>,
) -> Option<(IpAddr, IpAddr)> {
    let end = data.len();
    if data.len() < offset + 28 {
        layers.push(LayerNode {
            level: LayerLevel::L3,
            title: "ARP (Truncated)".to_string(),
            byte_range: ByteRange::new(offset, end),
            source: ByteSource::Frame,
            fields: Vec::new(),
        });
        return None;
    }
    let htype = u16::from_be_bytes([data[offset], data[offset + 1]]);
    let ptype = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
    let hlen = data[offset + 4] as usize;
    let plen = data[offset + 5] as usize;
    let opcode = u16::from_be_bytes([data[offset + 6], data[offset + 7]]);
    let op_str = match opcode {
        1 => "1 (Request)".to_string(),
        2 => "2 (Reply)".to_string(),
        3 => "3 (RARP Request)".to_string(),
        4 => "4 (RARP Reply)".to_string(),
        other => other.to_string(),
    };
    let htype_str = match htype {
        1 => "1 (Ethernet)".to_string(),
        other => other.to_string(),
    };
    let ptype_str = format_ethertype(ptype);

    let mut fields = vec![
        FieldSpan {
            name: "Hardware Type".to_string(),
            value: htype_str,
            byte_range: ByteRange::new(offset, offset + 2),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Protocol Type".to_string(),
            value: ptype_str,
            byte_range: ByteRange::new(offset + 2, offset + 4),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Opcode".to_string(),
            value: op_str,
            byte_range: ByteRange::new(offset + 6, offset + 8),
            source: ByteSource::Frame,
        },
    ];

    let mut arp_end = offset + 8;
    let mut arp_ips: Option<(IpAddr, IpAddr)> = None;
    let mut title = format!(
        "ARP ({})",
        match opcode {
            1 => "Request",
            2 => "Reply",
            _ => "Packet",
        }
    );

    if hlen == 6 && plen == 4 && data.len() >= offset + 28 {
        let smac = format_mac_with_vendor(&data[offset + 8..offset + 14]);
        let sip = Ipv4Addr::new(
            data[offset + 14],
            data[offset + 15],
            data[offset + 16],
            data[offset + 17],
        );
        let tmac = format_mac_with_vendor(&data[offset + 18..offset + 24]);
        let tip = Ipv4Addr::new(
            data[offset + 24],
            data[offset + 25],
            data[offset + 26],
            data[offset + 27],
        );
        arp_ips = Some((IpAddr::V4(sip), IpAddr::V4(tip)));
        let is_gratuitous = sip == tip;
        fields.push(FieldSpan {
            name: "Sender MAC".to_string(),
            value: smac.clone(),
            byte_range: ByteRange::new(offset + 8, offset + 14),
            source: ByteSource::Frame,
        });
        fields.push(FieldSpan {
            name: "Sender IP".to_string(),
            value: sip.to_string(),
            byte_range: ByteRange::new(offset + 14, offset + 18),
            source: ByteSource::Frame,
        });
        fields.push(FieldSpan {
            name: "Target MAC".to_string(),
            value: tmac,
            byte_range: ByteRange::new(offset + 18, offset + 24),
            source: ByteSource::Frame,
        });
        fields.push(FieldSpan {
            name: "Target IP".to_string(),
            value: tip.to_string(),
            byte_range: ByteRange::new(offset + 24, offset + 28),
            source: ByteSource::Frame,
        });
        if is_gratuitous {
            fields.push(FieldSpan {
                name: "Gratuitous ARP".to_string(),
                value: format!("Yes (Sender IP == Target IP: {sip})"),
                byte_range: ByteRange::new(offset + 14, offset + 28),
                source: ByteSource::Frame,
            });
            title = format!("ARP (Gratuitous for {sip})");
        } else if opcode == 1 {
            title = format!("ARP (Who has {tip}? Tell {sip})");
        } else if opcode == 2 {
            title = format!(
                "ARP ({sip} is at {})",
                format_mac(&data[offset + 8..offset + 14])
            );
        }
        arp_end = offset + 28;
    }

    layers.push(LayerNode {
        level: LayerLevel::L3,
        title,
        byte_range: ByteRange::new(offset, arp_end.min(end)),
        source: ByteSource::Frame,
        fields,
    });
    arp_ips
}

fn dissect_igmp(
    data: &[u8],
    offset: usize,
    l3_end: usize,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    mut layers: Vec<LayerNode>,
) -> Result<LowerLayers, CoreError> {
    let mut fields = Vec::new();
    let mut title = "IGMP".to_string();
    if l3_end >= offset + 4 && data.len() >= offset + 4 {
        let igmp_type = data[offset];
        let max_resp = data[offset + 1];
        let checksum = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        let type_name = match igmp_type {
            0x11 => "Membership Query",
            0x12 => "v1 Membership Report",
            0x16 => "v2 Membership Report",
            0x17 => "v2 Leave Group",
            0x22 => "v3 Membership Report",
            _ => "Unknown",
        };
        fields.push(FieldSpan {
            name: "Type".to_string(),
            value: format!("0x{igmp_type:02x} ({type_name})"),
            byte_range: ByteRange::new(offset, offset + 1),
            source: ByteSource::Frame,
        });
        if igmp_type != 0x22 {
            fields.push(FieldSpan {
                name: "Max Resp Time".to_string(),
                value: format!("{:.1} s (raw {max_resp})", f64::from(max_resp) / 10.0),
                byte_range: ByteRange::new(offset + 1, offset + 2),
                source: ByteSource::Frame,
            });
        }
        fields.push(FieldSpan {
            name: "Checksum".to_string(),
            value: format!("0x{checksum:04x}"),
            byte_range: ByteRange::new(offset + 2, offset + 4),
            source: ByteSource::Frame,
        });
        if l3_end >= offset + 8 && data.len() >= offset + 8 {
            if igmp_type == 0x22 {
                let num_records = u16::from_be_bytes([data[offset + 6], data[offset + 7]]);
                fields.push(FieldSpan {
                    name: "Group Records".to_string(),
                    value: num_records.to_string(),
                    byte_range: ByteRange::new(offset + 6, offset + 8),
                    source: ByteSource::Frame,
                });
                title = format!("IGMP ({type_name}, {num_records} records)");
            } else {
                let group = Ipv4Addr::new(
                    data[offset + 4],
                    data[offset + 5],
                    data[offset + 6],
                    data[offset + 7],
                );
                fields.push(FieldSpan {
                    name: "Multicast Group".to_string(),
                    value: group.to_string(),
                    byte_range: ByteRange::new(offset + 4, offset + 8),
                    source: ByteSource::Frame,
                });
                title = if group.is_unspecified() {
                    format!("IGMP ({type_name})")
                } else {
                    format!("IGMP ({type_name} {group})")
                };
            }
        } else {
            title = format!("IGMP ({type_name})");
        }
    }

    layers.push(LayerNode {
        level: LayerLevel::L4,
        title,
        byte_range: ByteRange::new(offset, l3_end),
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
        transport: Some(TransportProto::Other(2)),
        tcp_flags: None,
        tcp_seq: None,
        tcp_ack: None,
        tcp_wscale: None,
        tcp_mss: None,
        l4_payload_range: ByteRange::new(l3_end, l3_end),
        l2_service_name: None,
        routing_alert: None,
        layers_bottom_up: layers,
    })
}

fn unwrap_vlan_headers(
    data: &[u8],
    mut offset: usize,
    mut ether_type: u16,
    fields: &mut Vec<FieldSpan>,
) -> Result<(usize, u16), CoreError> {
    let mut depth = 0usize;
    while matches!(ether_type, 0x8100 | 0x88A8) && depth < 4 {
        if data.len() < offset + 4 {
            return Err(CoreError::TruncatedFrame {
                expected: offset + 4,
                actual: data.len(),
            });
        }
        let tci = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let pcp = ((tci >> 13) & 0x07) as u8;
        let dei = ((tci >> 12) & 0x01) as u8;
        let vlan_id = tci & 0x0FFF;
        let inner_type = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        let suffix = if depth == 0 {
            String::new()
        } else {
            format!(" ({})", depth + 1)
        };
        fields.push(FieldSpan {
            name: format!("VLAN PCP{suffix}"),
            value: format!("{pcp} ({})", vlan_pcp_label(pcp)),
            byte_range: ByteRange::new(offset, offset + 1),
            source: ByteSource::Frame,
        });
        fields.push(FieldSpan {
            name: format!("VLAN DEI{suffix}"),
            value: dei.to_string(),
            byte_range: ByteRange::new(offset, offset + 1),
            source: ByteSource::Frame,
        });
        fields.push(FieldSpan {
            name: format!("VLAN ID{suffix}"),
            value: vlan_id.to_string(),
            byte_range: ByteRange::new(offset, offset + 2),
            source: ByteSource::Frame,
        });
        fields.push(FieldSpan {
            name: "Encapsulated EtherType".to_string(),
            value: format_ethertype(inner_type),
            byte_range: ByteRange::new(offset + 2, offset + 4),
            source: ByteSource::Frame,
        });
        offset += 4;
        ether_type = inner_type;
        depth += 1;
    }
    Ok((offset, ether_type))
}

fn dissect_ethernet(data: &[u8], layers: &mut Vec<LayerNode>) -> Result<(usize, u16), CoreError> {
    if data.len() < 14 {
        return Err(CoreError::TruncatedFrame {
            expected: 14,
            actual: data.len(),
        });
    }
    let dst_mac = format_mac_with_vendor(&data[0..6]);
    let src_mac = format_mac_with_vendor(&data[6..12]);
    let dst_raw = format_mac(&data[0..6]);
    let src_raw = format_mac(&data[6..12]);
    let ether_type = u16::from_be_bytes([data[12], data[13]]);

    let mut fields = vec![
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
            value: format_ethertype(ether_type),
            byte_range: ByteRange::new(12, 14),
            source: ByteSource::Frame,
        },
    ];
    let (l3_offset, final_ether_type) = unwrap_vlan_headers(data, 14, ether_type, &mut fields)?;

    layers.push(LayerNode {
        level: LayerLevel::L2,
        title: format!("Ethernet II ({src_raw} -> {dst_raw})"),
        byte_range: ByteRange::new(0, l3_offset),
        source: ByteSource::Frame,
        fields,
    });
    Ok((l3_offset, final_ether_type))
}

fn dissect_linux_sll(data: &[u8], layers: &mut Vec<LayerNode>) -> Result<(usize, u16), CoreError> {
    if data.len() < 16 {
        return Err(CoreError::TruncatedFrame {
            expected: 16,
            actual: data.len(),
        });
    }
    let ether_type = u16::from_be_bytes([data[14], data[15]]);
    let mut fields = vec![FieldSpan {
        name: "Protocol".to_string(),
        value: format_ethertype(ether_type),
        byte_range: ByteRange::new(14, 16),
        source: ByteSource::Frame,
    }];
    let (l3_offset, final_ether_type) = unwrap_vlan_headers(data, 16, ether_type, &mut fields)?;
    layers.push(LayerNode {
        level: LayerLevel::L2,
        title: "Linux cooked capture v1 (SLL)".to_string(),
        byte_range: ByteRange::new(0, l3_offset),
        source: ByteSource::Frame,
        fields,
    });
    Ok((l3_offset, final_ether_type))
}

fn dissect_linux_sll2(data: &[u8], layers: &mut Vec<LayerNode>) -> Result<(usize, u16), CoreError> {
    if data.len() < 20 {
        return Err(CoreError::TruncatedFrame {
            expected: 20,
            actual: data.len(),
        });
    }
    let ether_type = u16::from_be_bytes([data[0], data[1]]);
    let mut fields = vec![FieldSpan {
        name: "Protocol".to_string(),
        value: format_ethertype(ether_type),
        byte_range: ByteRange::new(0, 2),
        source: ByteSource::Frame,
    }];
    let (l3_offset, final_ether_type) = unwrap_vlan_headers(data, 20, ether_type, &mut fields)?;
    layers.push(LayerNode {
        level: LayerLevel::L2,
        title: "Linux cooked capture v2 (SLL2)".to_string(),
        byte_range: ByteRange::new(0, l3_offset),
        source: ByteSource::Frame,
        fields,
    });
    Ok((l3_offset, final_ether_type))
}

fn dissect_loop(data: &[u8], layers: &mut Vec<LayerNode>) -> Result<(usize, u16), CoreError> {
    if data.len() < 4 {
        return Err(CoreError::TruncatedFrame {
            expected: 4,
            actual: data.len(),
        });
    }
    // OpenBSD DLT_LOOP (108) stores the address family in network (big-endian) byte order.
    let af_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let (ether_type, label) = match af_be {
        2 => (0x0800, "IPv4 (AF_INET)"),
        24 | 28 | 30 => (0x86DD, "IPv6 (AF_INET6)"),
        _ => {
            return Err(CoreError::InvalidPacket(format!(
                "unsupported DLT_LOOP address family be={af_be}"
            )));
        }
    };
    layers.push(LayerNode {
        level: LayerLevel::L2,
        title: format!("OpenBSD Loopback ({label})"),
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
    // Include Linux (10) and Windows Npcap (23) AF_INET6 values.
    let af_le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let af_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let (ether_type, label) = if af_le == 2 || af_be == 2 {
        (0x0800, "IPv4 (AF_INET)")
    } else if matches!(af_le, 10 | 23 | 24 | 28 | 30) || matches!(af_be, 10 | 23 | 24 | 28 | 30) {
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
    let version = data[offset] >> 4;
    let ihl = ((data[offset] & 0x0f) as usize) * 4;
    if ihl < 20 || data.len() < offset + ihl {
        return Err(CoreError::InvalidPacket(format!("invalid IPv4 IHL={ihl}")));
    }
    let tos = data[offset + 1];
    let total_len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
    let ident = u16::from_be_bytes([data[offset + 4], data[offset + 5]]);
    let flags_frag = u16::from_be_bytes([data[offset + 6], data[offset + 7]]);
    let ip_flags = (flags_frag >> 13) as u8;
    let df = (ip_flags & 0x02) != 0;
    let mf = (ip_flags & 0x01) != 0;
    let frag_off_bytes = (flags_frag & 0x1fff) * 8;
    let ttl = data[offset + 8];
    let proto = data[offset + 9];
    let checksum = u16::from_be_bytes([data[offset + 10], data[offset + 11]]);
    let computed_cksum = compute_ipv4_header_checksum(&data[offset..offset + ihl]);
    let cksum_str = if checksum == 0 {
        "0x0000 (Offloaded)".to_string()
    } else if checksum == computed_cksum {
        format!("0x{checksum:04x} (Valid)")
    } else {
        format!("0x{checksum:04x} (Incorrect, expected 0x{computed_cksum:04x})")
    };
    let flags_str = match (df, mf) {
        (true, true) => format!("0x{ip_flags:02x} (DF, MF)"),
        (true, false) => format!("0x{ip_flags:02x} (DF)"),
        (false, true) => format!("0x{ip_flags:02x} (MF)"),
        (false, false) => format!("0x{ip_flags:02x} (None)"),
    };
    let frag_str = if mf || frag_off_bytes > 0 {
        format!("{frag_off_bytes} B (Fragmented)")
    } else {
        format!("{frag_off_bytes} B")
    };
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
                name: "Version".to_string(),
                value: version.to_string(),
                byte_range: ByteRange::new(offset, offset + 1),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Header Length".to_string(),
                value: format!("{ihl} bytes"),
                byte_range: ByteRange::new(offset, offset + 1),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "DSCP / ECN".to_string(),
                value: format_dscp_ecn(tos),
                byte_range: ByteRange::new(offset + 1, offset + 2),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Total Length".to_string(),
                value: total_len.to_string(),
                byte_range: ByteRange::new(offset + 2, offset + 4),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Identification".to_string(),
                value: format!("0x{ident:04x}"),
                byte_range: ByteRange::new(offset + 4, offset + 6),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Flags".to_string(),
                value: flags_str,
                byte_range: ByteRange::new(offset + 6, offset + 7),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Fragment Offset".to_string(),
                value: frag_str,
                byte_range: ByteRange::new(offset + 6, offset + 8),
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
                value: format_ip_proto(proto),
                byte_range: ByteRange::new(offset + 9, offset + 10),
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Header Checksum".to_string(),
                value: cksum_str,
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
    let first_word = u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]);
    let version = (first_word >> 28) as u8;
    let tc = ((first_word >> 20) & 0xff) as u8;
    let flow_label = first_word & 0x000f_ffff;
    let payload_len = u16::from_be_bytes([data[offset + 4], data[offset + 5]]) as usize;
    let next_header = data[offset + 6];
    let hop_limit = data[offset + 7];
    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&data[offset + 8..offset + 24]);
    dst_bytes.copy_from_slice(&data[offset + 24..offset + 40]);
    let src = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst = IpAddr::V6(Ipv6Addr::from(dst_bytes));
    let mut l3_end = if payload_len == 0 && data.len() > offset + 40 {
        // IPv6 TSO/GSO offloaded packets report payload_len = 0.
        data.len()
    } else {
        (offset + 40 + payload_len).min(data.len())
    };

    let mut fields = vec![
        FieldSpan {
            name: "Version".to_string(),
            value: version.to_string(),
            byte_range: ByteRange::new(offset, offset + 1),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Traffic Class".to_string(),
            value: format_dscp_ecn(tc),
            byte_range: ByteRange::new(offset, offset + 2),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Flow Label".to_string(),
            value: format!("0x{flow_label:05x}"),
            byte_range: ByteRange::new(offset + 1, offset + 4),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Payload Length".to_string(),
            value: payload_len.to_string(),
            byte_range: ByteRange::new(offset + 4, offset + 6),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Next Header".to_string(),
            value: format_ip_proto(next_header),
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
    ];

    // Walk up to 8 known IPv6 extension headers (Hop-by-Hop=0, Routing=43, Fragment=44, DestOpts=60).
    let mut cur_proto = next_header;
    let mut cur_off = offset + 40;
    let mut ext_count = 0usize;
    while matches!(cur_proto, 0 | 43 | 44 | 60) && ext_count < 8 && cur_off < l3_end {
        if cur_proto == 44 {
            // Fragment header is fixed 8 bytes.
            if cur_off + 8 > l3_end {
                break;
            }
            let next_p = data[cur_off];
            let off_m = u16::from_be_bytes([data[cur_off + 2], data[cur_off + 3]]);
            let frag_offset = (off_m >> 3) * 8;
            let m_flag = off_m & 0x01;
            let frag_id = u32::from_be_bytes([
                data[cur_off + 4],
                data[cur_off + 5],
                data[cur_off + 6],
                data[cur_off + 7],
            ]);
            fields.push(FieldSpan {
                name: format!("Extension Header · Fragment"),
                value: format!(
                    "Fragment ID=0x{frag_id:08x}, Offset={frag_offset} B, M={m_flag}, Next={}",
                    format_ip_proto(next_p)
                ),
                byte_range: ByteRange::new(cur_off, cur_off + 8),
                source: ByteSource::Frame,
            });
            cur_proto = next_p;
            cur_off += 8;
        } else {
            if cur_off + 2 > l3_end {
                break;
            }
            let next_p = data[cur_off];
            let ext_len = (data[cur_off + 1] as usize + 1) * 8;
            if cur_off + ext_len > l3_end {
                break;
            }
            fields.push(FieldSpan {
                name: format!("Extension Header · {}", format_ip_proto(cur_proto)),
                value: format!("{ext_len} B, Next={}", format_ip_proto(next_p)),
                byte_range: ByteRange::new(cur_off, cur_off + ext_len),
                source: ByteSource::Frame,
            });
            cur_proto = next_p;
            cur_off += ext_len;
        }
        ext_count += 1;
    }
    l3_end = l3_end.min(data.len());

    layers.push(LayerNode {
        level: LayerLevel::L3,
        title: format!("IPv6 ({src} -> {dst})"),
        byte_range: ByteRange::new(offset, offset + 40),
        source: ByteSource::Frame,
        fields,
    });
    Ok((src, dst, cur_proto, cur_off, l3_end))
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
    let urgent_ptr = u16::from_be_bytes([data[offset + 18], data[offset + 19]]);
    let payload_range = ByteRange::new(offset + hdr_len, l3_end);

    let mut fields = vec![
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
            name: "Header Length".to_string(),
            value: format!("{hdr_len} bytes"),
            byte_range: ByteRange::new(offset + 12, offset + 13),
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
    ];
    if flags.urg() || urgent_ptr != 0 {
        fields.push(FieldSpan {
            name: "Urgent Pointer".to_string(),
            value: urgent_ptr.to_string(),
            byte_range: ByteRange::new(offset + 18, offset + 20),
            source: ByteSource::Frame,
        });
    }
    fields.push(FieldSpan {
        name: "Payload Length".to_string(),
        value: format!("{} B", payload_range.len()),
        byte_range: payload_range,
        source: ByteSource::Frame,
    });

    // Parse TCP options (bounded loop, never panics on malformed lengths).
    let mut tcp_mss = None;
    let mut tcp_wscale = None;
    let mut opt_pos = offset + 20;
    let opt_end = offset + hdr_len;
    let mut guard = 0usize;
    while opt_pos < opt_end && guard < 40 {
        guard += 1;
        let kind = data[opt_pos];
        match kind {
            0 => break, // EOL
            1 => {
                opt_pos += 1;
                continue;
            }
            _ => {
                if opt_pos + 1 >= opt_end {
                    break;
                }
                let opt_len = data[opt_pos + 1] as usize;
                if opt_len < 2 || opt_pos + opt_len > opt_end {
                    break;
                }
                let opt_range = ByteRange::new(opt_pos, opt_pos + opt_len);
                match (kind, opt_len) {
                    (2, 4) => {
                        let mss = u16::from_be_bytes([data[opt_pos + 2], data[opt_pos + 3]]);
                        tcp_mss = Some(mss);
                        fields.push(FieldSpan {
                            name: "Option · MSS".to_string(),
                            value: format!("{mss} bytes"),
                            byte_range: opt_range,
                            source: ByteSource::Frame,
                        });
                    }
                    (3, 3) => {
                        let shift = data[opt_pos + 2];
                        tcp_wscale = Some(shift);
                        let mult = 1u64.checked_shl(shift as u32).unwrap_or(0);
                        fields.push(FieldSpan {
                            name: "Option · Window Scale".to_string(),
                            value: format!("shift={shift} (×{mult})"),
                            byte_range: opt_range,
                            source: ByteSource::Frame,
                        });
                    }
                    (4, 2) => {
                        fields.push(FieldSpan {
                            name: "Option · SACK Permitted".to_string(),
                            value: "true".to_string(),
                            byte_range: opt_range,
                            source: ByteSource::Frame,
                        });
                    }
                    (5, len) if len >= 10 && (len - 2).is_multiple_of(8) => {
                        let mut blocks = Vec::new();
                        let mut bp = opt_pos + 2;
                        while bp + 8 <= opt_pos + len {
                            let sle = u32::from_be_bytes([
                                data[bp],
                                data[bp + 1],
                                data[bp + 2],
                                data[bp + 3],
                            ]);
                            let sre = u32::from_be_bytes([
                                data[bp + 4],
                                data[bp + 5],
                                data[bp + 6],
                                data[bp + 7],
                            ]);
                            blocks.push(format!("[{sle}..{sre}]"));
                            bp += 8;
                        }
                        fields.push(FieldSpan {
                            name: "Option · SACK Blocks".to_string(),
                            value: blocks.join(", "),
                            byte_range: opt_range,
                            source: ByteSource::Frame,
                        });
                    }
                    (8, 10) => {
                        let tsval = u32::from_be_bytes([
                            data[opt_pos + 2],
                            data[opt_pos + 3],
                            data[opt_pos + 4],
                            data[opt_pos + 5],
                        ]);
                        let tsecr = u32::from_be_bytes([
                            data[opt_pos + 6],
                            data[opt_pos + 7],
                            data[opt_pos + 8],
                            data[opt_pos + 9],
                        ]);
                        fields.push(FieldSpan {
                            name: "Option · Timestamps".to_string(),
                            value: format!("TSval={tsval}, TSecr={tsecr}"),
                            byte_range: opt_range,
                            source: ByteSource::Frame,
                        });
                    }
                    _ => {}
                }
                opt_pos += opt_len;
            }
        }
    }

    layers.push(LayerNode {
        level: LayerLevel::L4,
        title: format!("TCP ({sport} -> {dport}) [{}]", flags.format_short()),
        byte_range: ByteRange::new(offset, offset + hdr_len),
        source: ByteSource::Frame,
        fields,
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
        tcp_wscale,
        tcp_mss,
        l4_payload_range: payload_range,
        l2_service_name: None,
        routing_alert: None,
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

    let cksum_str = if checksum == 0 {
        "0x0000 (Disabled/Offloaded)".to_string()
    } else if udp_end == offset + length && data.len() >= udp_end {
        let computed = compute_udp_checksum(src_ip, dst_ip, &data[offset..udp_end]);
        if computed == checksum {
            format!("0x{checksum:04x} (Valid)")
        } else {
            format!("0x{checksum:04x} (Unverified/Offload)")
        }
    } else {
        format!("0x{checksum:04x} (Unverified/Offload)")
    };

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
                name: "Payload Length".to_string(),
                value: format!("{} B", payload_range.len()),
                byte_range: payload_range,
                source: ByteSource::Frame,
            },
            FieldSpan {
                name: "Checksum".to_string(),
                value: cksum_str,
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
        tcp_wscale: None,
        tcp_mss: None,
        l4_payload_range: payload_range,
        l2_service_name: None,
        routing_alert: None,
        layers_bottom_up: layers,
    })
}

fn icmpv4_type_name(t: u8) -> &'static str {
    match t {
        0 => "Echo Reply",
        3 => "Destination Unreachable",
        4 => "Source Quench",
        5 => "Redirect",
        8 => "Echo Request",
        9 => "Router Advertisement",
        10 => "Router Solicitation",
        11 => "Time Exceeded",
        12 => "Parameter Problem",
        13 => "Timestamp Request",
        14 => "Timestamp Reply",
        _ => "ICMP",
    }
}

fn icmpv4_code_name(t: u8, c: u8) -> Option<&'static str> {
    match (t, c) {
        (3, 0) => Some("Network Unreachable"),
        (3, 1) => Some("Host Unreachable"),
        (3, 2) => Some("Protocol Unreachable"),
        (3, 3) => Some("Port Unreachable"),
        (3, 4) => Some("Fragmentation Needed"),
        (3, 5) => Some("Source Route Failed"),
        (3, 6) => Some("Destination Network Unknown"),
        (3, 7) => Some("Destination Host Unknown"),
        (3, 9) => Some("Network Administratively Prohibited"),
        (3, 10) => Some("Host Administratively Prohibited"),
        (3, 11) => Some("Network Unreachable for TOS"),
        (3, 12) => Some("Host Unreachable for TOS"),
        (3, 13) => Some("Communication Administratively Prohibited"),
        (3, 14) => Some("Host Precedence Violation"),
        (3, 15) => Some("Precedence Cutoff in Effect"),
        (5, 0) => Some("Redirect Network"),
        (5, 1) => Some("Redirect Host"),
        (11, 0) => Some("TTL Expired in Transit"),
        (11, 1) => Some("Fragment Reassembly Time Exceeded"),
        _ => None,
    }
}

fn icmpv6_type_name(t: u8) -> &'static str {
    match t {
        1 => "Destination Unreachable",
        2 => "Packet Too Big",
        3 => "Time Exceeded",
        4 => "Parameter Problem",
        128 => "Echo Request",
        129 => "Echo Reply",
        133 => "Router Solicitation",
        134 => "Router Advertisement",
        135 => "Neighbor Solicitation",
        136 => "Neighbor Advertisement",
        137 => "Redirect",
        _ => "ICMPv6",
    }
}

fn decode_embedded_packet(slice: &[u8]) -> Option<String> {
    if slice.is_empty() {
        return None;
    }
    let ver = slice[0] >> 4;
    if ver == 4 && slice.len() >= 20 {
        let ihl = ((slice[0] & 0x0f) as usize) * 4;
        if ihl < 20 || slice.len() < ihl {
            return None;
        }
        let proto = slice[9];
        let src = Ipv4Addr::new(slice[12], slice[13], slice[14], slice[15]);
        let dst = Ipv4Addr::new(slice[16], slice[17], slice[18], slice[19]);
        if (proto == 6 || proto == 17) && slice.len() >= ihl + 4 {
            let sp = u16::from_be_bytes([slice[ihl], slice[ihl + 1]]);
            let dp = u16::from_be_bytes([slice[ihl + 2], slice[ihl + 3]]);
            let pname = if proto == 6 { "TCP" } else { "UDP" };
            return Some(format!("{pname} {src}:{sp} -> {dst}:{dp}"));
        }
        return Some(format!("IPv4 {} {src} -> {dst}", format_ip_proto(proto)));
    }
    if ver == 6 && slice.len() >= 40 {
        let nh = slice[6];
        let mut sb = [0u8; 16];
        let mut db = [0u8; 16];
        sb.copy_from_slice(&slice[8..24]);
        db.copy_from_slice(&slice[24..40]);
        let src = Ipv6Addr::from(sb);
        let dst = Ipv6Addr::from(db);
        if (nh == 6 || nh == 17) && slice.len() >= 44 {
            let sp = u16::from_be_bytes([slice[40], slice[41]]);
            let dp = u16::from_be_bytes([slice[42], slice[43]]);
            let pname = if nh == 6 { "TCP" } else { "UDP" };
            return Some(format!("{pname} [{src}]:{sp} -> [{dst}]:{dp}"));
        }
        return Some(format!("IPv6 {} {src} -> {dst}", format_ip_proto(nh)));
    }
    None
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
    let hdr_end = (offset + 8).min(l3_end);
    let is_v6 = proto_num == 58;
    let label = if is_v6 { "ICMPv6" } else { "ICMP" };
    let mut title = label.to_string();
    if l3_end >= offset + 2 && data.len() >= offset + 2 {
        let itype = data[offset];
        let icode = data[offset + 1];
        let tname = if is_v6 {
            icmpv6_type_name(itype)
        } else {
            icmpv4_type_name(itype)
        };
        title = format!("{label} ({tname})");
        fields.push(FieldSpan {
            name: "Type".to_string(),
            value: format!("{itype} ({tname})"),
            byte_range: ByteRange::new(offset, offset + 1),
            source: ByteSource::Frame,
        });
        let code_val = if !is_v6 {
            match icmpv4_code_name(itype, icode) {
                Some(cn) => format!("{icode} ({cn})"),
                None => icode.to_string(),
            }
        } else {
            icode.to_string()
        };
        fields.push(FieldSpan {
            name: "Code".to_string(),
            value: code_val,
            byte_range: ByteRange::new(offset + 1, offset + 2),
            source: ByteSource::Frame,
        });

        if l3_end >= offset + 4 && data.len() >= offset + 4 {
            let cksum = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
            let cksum_str = if !is_v6 {
                let rem = ones_complement_checksum(0, &data[offset..l3_end]);
                if rem == 0 {
                    format!("0x{cksum:04x} (Valid)")
                } else {
                    format!("0x{cksum:04x}")
                }
            } else {
                format!("0x{cksum:04x}")
            };
            fields.push(FieldSpan {
                name: "Checksum".to_string(),
                value: cksum_str,
                byte_range: ByteRange::new(offset + 2, offset + 4),
                source: ByteSource::Frame,
            });
        }

        if l3_end >= offset + 8 && data.len() >= offset + 8 {
            if (!is_v6 && (itype == 0 || itype == 8)) || (is_v6 && (itype == 128 || itype == 129)) {
                let ident = u16::from_be_bytes([data[offset + 4], data[offset + 5]]);
                let seq = u16::from_be_bytes([data[offset + 6], data[offset + 7]]);
                fields.push(FieldSpan {
                    name: "Identifier".to_string(),
                    value: format!("0x{ident:04x} ({ident})"),
                    byte_range: ByteRange::new(offset + 4, offset + 6),
                    source: ByteSource::Frame,
                });
                fields.push(FieldSpan {
                    name: "Sequence".to_string(),
                    value: seq.to_string(),
                    byte_range: ByteRange::new(offset + 6, offset + 8),
                    source: ByteSource::Frame,
                });
            } else if !is_v6 && itype == 3 && icode == 4 {
                let mtu = u16::from_be_bytes([data[offset + 6], data[offset + 7]]);
                fields.push(FieldSpan {
                    name: "Next-Hop MTU".to_string(),
                    value: mtu.to_string(),
                    byte_range: ByteRange::new(offset + 6, offset + 8),
                    source: ByteSource::Frame,
                });
            } else if is_v6 && itype == 2 {
                let mtu = u32::from_be_bytes([
                    data[offset + 4],
                    data[offset + 5],
                    data[offset + 6],
                    data[offset + 7],
                ]);
                fields.push(FieldSpan {
                    name: "MTU".to_string(),
                    value: mtu.to_string(),
                    byte_range: ByteRange::new(offset + 4, offset + 8),
                    source: ByteSource::Frame,
                });
            }

            let is_error = (!is_v6 && matches!(itype, 3 | 4 | 5 | 11 | 12))
                || (is_v6 && matches!(itype, 1 | 2 | 3 | 4));
            if is_error && offset + 8 < l3_end {
                let quoted = &data[offset + 8..l3_end];
                if let Some(desc) = decode_embedded_packet(quoted) {
                    fields.push(FieldSpan {
                        name: "Embedded Packet".to_string(),
                        value: desc,
                        byte_range: ByteRange::new(offset + 8, l3_end),
                        source: ByteSource::Frame,
                    });
                }
            }
        }
    }
    let layer_end = hdr_end.max((offset + 4).min(l3_end));
    layers.push(LayerNode {
        level: LayerLevel::L4,
        title,
        byte_range: ByteRange::new(offset, layer_end),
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
        tcp_wscale: None,
        tcp_mss: None,
        l4_payload_range: ByteRange::new((offset + 4).min(l3_end), l3_end),
        l2_service_name: None,
        routing_alert: None,
        layers_bottom_up: layers,
    })
}

fn format_mac(b: &[u8]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_tcp(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = (20 + 20 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[32] = 0x50; // 20-byte TCP header
        pkt[33] = TcpFlags::PSH | TcpFlags::ACK;
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    fn build_ipv6_tcp(
        payload_len_field: u16,
        next_hdr: u8,
        ext_hdr: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + ext_hdr.len() + 20 + payload.len()];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&payload_len_field.to_be_bytes());
        pkt[6] = next_hdr;
        pkt[7] = 64;
        pkt[23] = 1; // ::1
        pkt[39] = 1; // ::1
        pkt[40..40 + ext_hdr.len()].copy_from_slice(ext_hdr);
        let tcp_off = 40 + ext_hdr.len();
        pkt[tcp_off..tcp_off + 2].copy_from_slice(&50000u16.to_be_bytes());
        pkt[tcp_off + 2..tcp_off + 4].copy_from_slice(&443u16.to_be_bytes());
        pkt[tcp_off + 12] = 0x50;
        pkt[tcp_off + 13] = TcpFlags::PSH | TcpFlags::ACK;
        pkt[tcp_off + 20..].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn dissects_linux_sll_sll2_loop_and_dlt_raw_12() {
        assert_eq!(LinkType::from_dlt(12), LinkType::RawIp);
        assert_eq!(LinkType::from_dlt(108), LinkType::Loop);
        assert_eq!(LinkType::from_dlt(113), LinkType::LinuxSll);
        assert_eq!(LinkType::from_dlt(276), LinkType::LinuxSll2);

        let ip = build_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 12345, 80, b"hi");

        // LinuxSll (16B header, EtherType at [14..16])
        let mut sll = vec![0u8; 16 + ip.len()];
        sll[14..16].copy_from_slice(&0x0800u16.to_be_bytes());
        sll[16..].copy_from_slice(&ip);
        let out = dissect_lower_layers(&sll, LinkType::LinuxSll, sll.len() as u32).unwrap();
        assert_eq!(out.transport, Some(TransportProto::Tcp));
        assert_eq!(out.dst.unwrap().port, 80);

        // LinuxSll2 (20B header, EtherType at [0..2])
        let mut sll2 = vec![0u8; 20 + ip.len()];
        sll2[0..2].copy_from_slice(&0x0800u16.to_be_bytes());
        sll2[20..].copy_from_slice(&ip);
        let out = dissect_lower_layers(&sll2, LinkType::LinuxSll2, sll2.len() as u32).unwrap();
        assert_eq!(out.transport, Some(TransportProto::Tcp));
        assert_eq!(out.src.unwrap().port, 12345);

        // OpenBSD DLT_LOOP (4B BE AF header)
        let mut lp = vec![0u8; 4 + ip.len()];
        lp[0..4].copy_from_slice(&2u32.to_be_bytes());
        lp[4..].copy_from_slice(&ip);
        let out = dissect_lower_layers(&lp, LinkType::Loop, lp.len() as u32).unwrap();
        assert_eq!(out.transport, Some(TransportProto::Tcp));
    }

    #[test]
    fn dissects_null_loopback_windows_and_linux_ipv6() {
        let ipv6 = build_ipv6_tcp(22, 6, &[], b"ok");
        for af in [10u32, 23u32, 24u32, 28u32, 30u32] {
            let mut frame = vec![0u8; 4 + ipv6.len()];
            frame[0..4].copy_from_slice(&af.to_le_bytes());
            frame[4..].copy_from_slice(&ipv6);
            let out = dissect_lower_layers(&frame, LinkType::NullLoopback, frame.len() as u32)
                .unwrap_or_else(|e| panic!("af={af} failed: {e}"));
            assert_eq!(out.transport, Some(TransportProto::Tcp));
            assert_eq!(out.dst.unwrap().port, 443);
        }
    }

    #[test]
    fn dissects_vlan_8021q_and_qinq_ethernet_frames() {
        let ip = build_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 5555, 8080, b"vlan");
        let mut frame = vec![0u8; 14 + 8 + ip.len()];
        frame[12..14].copy_from_slice(&0x88A8u16.to_be_bytes()); // outer QinQ
        frame[14..16].copy_from_slice(&100u16.to_be_bytes());
        frame[16..18].copy_from_slice(&0x8100u16.to_be_bytes()); // inner 802.1Q
        frame[18..20].copy_from_slice(&200u16.to_be_bytes());
        frame[20..22].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4
        frame[22..].copy_from_slice(&ip);
        let out = dissect_lower_layers(&frame, LinkType::Ethernet, frame.len() as u32).unwrap();
        assert_eq!(out.transport, Some(TransportProto::Tcp));
        assert_eq!(out.dst.unwrap().port, 8080);
    }

    #[test]
    fn dissects_ipv6_tso_zero_payload_len_and_extension_headers() {
        // Hop-by-Hop (0) ext header of 8 bytes pointing to TCP (6)
        let ext = [6u8, 0u8, 0, 0, 0, 0, 0, 0];
        let ipv6 = build_ipv6_tcp(0, 0, &ext, b"tso-data");
        let out = dissect_lower_layers(&ipv6, LinkType::RawIp, ipv6.len() as u32).unwrap();
        assert_eq!(out.transport, Some(TransportProto::Tcp));
        assert_eq!(
            &ipv6[out.l4_payload_range.start..out.l4_payload_range.end],
            b"tso-data"
        );
    }

    #[test]
    fn dissects_l1_truncation_mac_oui_vlan_pcp_dei_and_arp_gratuitous() {
        assert_eq!(lookup_mac_oui(&[0xff; 6]), Some("Broadcast"));
        assert_eq!(
            lookup_mac_oui(&[0x28, 0x6e, 0xd4, 1, 2, 3]),
            Some("Hikvision")
        );
        assert_eq!(lookup_mac_oui(&[0xa4, 0x5e, 0x60, 1, 2, 3]), Some("Apple"));
        assert_eq!(
            lookup_mac_oui(&[0x01, 0x00, 0x5e, 0, 0, 1]),
            Some("IPv4 Multicast")
        );
        assert_eq!(
            lookup_mac_oui(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
            Some("Locally Administered")
        );

        // ARP Request (Gratuitous: Sender IP == Target IP) inside 802.1Q VLAN PCP=5 DEI=1 VID=200
        let mut frame = vec![0u8; 14 + 4 + 28];
        frame[0..6].copy_from_slice(&[0xff; 6]); // Broadcast dst
        frame[6..12].copy_from_slice(&[0x28, 0x6e, 0xd4, 0xaa, 0xbb, 0xcc]); // Hikvision src
        frame[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        let tci: u16 = (5 << 13) | (1 << 12) | 200;
        frame[14..16].copy_from_slice(&tci.to_be_bytes());
        frame[16..18].copy_from_slice(&0x0806u16.to_be_bytes()); // ARP
        let a = 18;
        frame[a..a + 2].copy_from_slice(&1u16.to_be_bytes()); // Ethernet
        frame[a + 2..a + 4].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4
        frame[a + 4] = 6;
        frame[a + 5] = 4;
        frame[a + 6..a + 8].copy_from_slice(&1u16.to_be_bytes()); // Request
        frame[a + 8..a + 14].copy_from_slice(&[0x28, 0x6e, 0xd4, 0xaa, 0xbb, 0xcc]);
        frame[a + 14..a + 18].copy_from_slice(&[192, 168, 1, 50]);
        frame[a + 18..a + 24].copy_from_slice(&[0x00; 6]);
        frame[a + 24..a + 28].copy_from_slice(&[192, 168, 1, 50]); // Gratuitous

        // Pass wire_len larger than captured length to test Truncated field
        let out =
            dissect_lower_layers(&frame, LinkType::Ethernet, (frame.len() + 18) as u32).unwrap();
        let l1 = out
            .layers_bottom_up
            .iter()
            .find(|l| l.level == LayerLevel::L1)
            .unwrap();
        assert!(
            l1.fields
                .iter()
                .any(|f| f.name == "Encapsulation" && f.value == "Ethernet")
        );
        assert!(
            l1.fields
                .iter()
                .any(|f| f.name == "Truncated" && f.value.contains("18 B"))
        );

        let l2 = out
            .layers_bottom_up
            .iter()
            .find(|l| l.level == LayerLevel::L2)
            .unwrap();
        assert!(
            l2.fields
                .iter()
                .any(|f| f.name == "Destination" && f.value.contains("Broadcast"))
        );
        assert!(
            l2.fields
                .iter()
                .any(|f| f.name == "Source" && f.value.contains("Hikvision"))
        );
        assert!(
            l2.fields
                .iter()
                .any(|f| f.name == "VLAN PCP" && f.value == "5 (Voice/Video)")
        );
        assert!(
            l2.fields
                .iter()
                .any(|f| f.name == "VLAN DEI" && f.value == "1")
        );

        let l3 = out
            .layers_bottom_up
            .iter()
            .find(|l| l.level == LayerLevel::L3)
            .unwrap();
        assert!(l3.title.contains("Gratuitous"));
        assert!(
            l3.fields
                .iter()
                .any(|f| f.name == "Opcode" && f.value == "1 (Request)")
        );
        assert!(
            l3.fields
                .iter()
                .any(|f| f.name == "Sender IP" && f.value == "192.168.1.50")
        );
        assert!(l3.fields.iter().any(|f| f.name == "Gratuitous ARP"));
    }

    #[test]
    fn dissects_ipv4_dscp_frag_checksum_ipv6_frag_and_tcp_options() {
        // IPv4 with DSCP EF(46)+ECT(0)=0xBA, DF+MF, frag offset 1480B, valid RFC 1071 checksum
        let mut ip = build_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 12345, 443, b"hi");
        ip[1] = (46 << 2) | 2; // EF · ECT(0)
        ip[4..6].copy_from_slice(&0xabcd_u16.to_be_bytes());
        let ff: u16 = 0x6000 | (1480 / 8); // DF + MF + offset 1480
        ip[6..8].copy_from_slice(&ff.to_be_bytes());
        ip[10..12].copy_from_slice(&[0, 0]);
        let valid_cksum = compute_ipv4_header_checksum(&ip[0..20]);
        ip[10..12].copy_from_slice(&valid_cksum.to_be_bytes());
        let ok = dissect_lower_layers(&ip, LinkType::RawIp, ip.len() as u32).unwrap();
        let l3 = ok
            .layers_bottom_up
            .iter()
            .find(|l| l.level == LayerLevel::L3)
            .unwrap();
        assert!(
            l3.fields
                .iter()
                .any(|f| f.name == "DSCP / ECN" && f.value.contains("EF (46)"))
        );
        assert!(
            l3.fields
                .iter()
                .any(|f| f.name == "Flags" && f.value.contains("DF, MF"))
        );
        assert!(
            l3.fields
                .iter()
                .any(|f| f.name == "Fragment Offset" && f.value.contains("1480 B (Fragmented)"))
        );
        assert!(
            l3.fields
                .iter()
                .any(|f| f.name == "Header Checksum" && f.value.contains("(Valid)"))
        );
        assert!(
            l3.fields
                .iter()
                .any(|f| f.name == "Protocol" && f.value == "6 (TCP)")
        );

        // Corrupt checksum
        ip[10] ^= 0xff;
        let bad = dissect_lower_layers(&ip, LinkType::RawIp, ip.len() as u32).unwrap();
        let l3_bad = bad
            .layers_bottom_up
            .iter()
            .find(|l| l.level == LayerLevel::L3)
            .unwrap();
        assert!(
            l3_bad
                .fields
                .iter()
                .any(|f| f.name == "Header Checksum" && f.value.contains("Incorrect, expected"))
        );

        // IPv6 with Fragment ext header (44)
        let mut frag_ext = [0u8; 8];
        frag_ext[0] = 6; // next: TCP
        frag_ext[2..4].copy_from_slice(&((16u16 << 3) | 1).to_be_bytes()); // offset=128B, M=1
        frag_ext[4..8].copy_from_slice(&0x11223344_u32.to_be_bytes());
        let ipv6 = build_ipv6_tcp(8 + 20 + 2, 44, &frag_ext, b"ok");
        let v6_out = dissect_lower_layers(&ipv6, LinkType::RawIp, ipv6.len() as u32).unwrap();
        let v6_l3 = v6_out
            .layers_bottom_up
            .iter()
            .find(|l| l.level == LayerLevel::L3)
            .unwrap();
        assert!(
            v6_l3
                .fields
                .iter()
                .any(|f| f.name == "Extension Header · Fragment"
                    && f.value.contains("0x11223344")
                    && f.value.contains("Offset=128 B")
                    && f.value.contains("M=1"))
        );

        // TCP with MSS, Window Scale, SACK Permitted, SACK Blocks, Timestamps, ECE+CWR
        let mut opts = Vec::new();
        opts.extend_from_slice(&[2, 4, 0x05, 0xb4]); // MSS 1460
        opts.extend_from_slice(&[3, 3, 7]); // WScale shift=7 (x128)
        opts.extend_from_slice(&[4, 2]); // SACK Permitted
        opts.extend_from_slice(&[5, 10]); // SACK 1 block
        opts.extend_from_slice(&100u32.to_be_bytes());
        opts.extend_from_slice(&200u32.to_be_bytes());
        opts.extend_from_slice(&[8, 10]); // Timestamps
        opts.extend_from_slice(&12345u32.to_be_bytes());
        opts.extend_from_slice(&67890u32.to_be_bytes());
        opts.push(1); // NOP pad to multiple of 4 (29 -> 32)
        opts.push(1);
        opts.push(0); // EOL
        assert_eq!(opts.len(), 32);

        let total = (20 + 20 + opts.len()) as u16;
        let mut tcp_pkt = vec![0u8; total as usize];
        tcp_pkt[0] = 0x45;
        tcp_pkt[2..4].copy_from_slice(&total.to_be_bytes());
        tcp_pkt[9] = 6;
        tcp_pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        tcp_pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        tcp_pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        tcp_pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        tcp_pkt[32] = (((20 + opts.len()) / 4) as u8) << 4;
        tcp_pkt[33] = TcpFlags::SYN | TcpFlags::ECE | TcpFlags::CWR;
        tcp_pkt[40..].copy_from_slice(&opts);

        let t_out = dissect_lower_layers(&tcp_pkt, LinkType::RawIp, tcp_pkt.len() as u32).unwrap();
        assert_eq!(t_out.tcp_mss, Some(1460));
        assert_eq!(t_out.tcp_wscale, Some(7));
        let l4 = t_out
            .layers_bottom_up
            .iter()
            .find(|l| l.level == LayerLevel::L4)
            .unwrap();
        assert!(
            l4.fields
                .iter()
                .any(|f| f.name == "Flags" && f.value.contains("ECE") && f.value.contains("CWR"))
        );
        assert!(
            l4.fields
                .iter()
                .any(|f| f.name == "Option · MSS" && f.value == "1460 bytes")
        );
        assert!(
            l4.fields
                .iter()
                .any(|f| f.name == "Option · Window Scale" && f.value == "shift=7 (×128)")
        );
        assert!(
            l4.fields
                .iter()
                .any(|f| f.name == "Option · SACK Permitted")
        );
        assert!(
            l4.fields
                .iter()
                .any(|f| f.name == "Option · SACK Blocks" && f.value == "[100..200]")
        );
        assert!(
            l4.fields
                .iter()
                .any(|f| f.name == "Option · Timestamps" && f.value == "TSval=12345, TSecr=67890")
        );
    }

    #[test]
    fn dissects_udp_checksum_and_icmp_frag_needed_with_embedded_packet() {
        // UDP checksum valid & mismatch (mismatch must NOT say Incorrect/Bad)
        let udp_payload = b"hello";
        let udp_len = (8 + udp_payload.len()) as u16;
        let ip_len = 20 + udp_len;
        let mut pkt = vec![0u8; ip_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&ip_len.to_be_bytes());
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20..22].copy_from_slice(&5000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&5001u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(udp_payload);
        let cksum = compute_udp_checksum(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            &pkt[20..],
        );
        pkt[26..28].copy_from_slice(&cksum.to_be_bytes());
        let ok = dissect_lower_layers(&pkt, LinkType::RawIp, pkt.len() as u32).unwrap();
        let l4 = ok
            .layers_bottom_up
            .iter()
            .find(|l| l.level == LayerLevel::L4)
            .unwrap();
        assert!(
            l4.fields
                .iter()
                .any(|f| f.name == "Payload Length" && f.value == "5 B")
        );
        assert!(
            l4.fields
                .iter()
                .any(|f| f.name == "Checksum" && f.value.contains("(Valid)"))
        );

        pkt[26] ^= 0x01;
        let off = dissect_lower_layers(&pkt, LinkType::RawIp, pkt.len() as u32).unwrap();
        let l4_off = off
            .layers_bottom_up
            .iter()
            .find(|l| l.level == LayerLevel::L4)
            .unwrap();
        let ck_val = &l4_off
            .fields
            .iter()
            .find(|f| f.name == "Checksum")
            .unwrap()
            .value;
        assert!(ck_val.contains("Unverified/Offload"));
        assert!(!ck_val.contains("Incorrect") && !ck_val.contains("Bad"));

        // ICMP Dest Unreachable Code 4 (Frag Needed, Next-Hop MTU = 1400) + embedded IPv4 TCP
        let mut embedded = vec![0u8; 28];
        embedded[0] = 0x45;
        embedded[9] = 6;
        embedded[12..16].copy_from_slice(&[192, 168, 1, 10]);
        embedded[16..20].copy_from_slice(&[93, 184, 216, 34]);
        embedded[20..22].copy_from_slice(&54321u16.to_be_bytes());
        embedded[22..24].copy_from_slice(&443u16.to_be_bytes());

        let icmp_len = 8 + embedded.len();
        let mut icmp_pkt = vec![0u8; 20 + icmp_len];
        icmp_pkt[0] = 0x45;
        icmp_pkt[2..4].copy_from_slice(&((20 + icmp_len) as u16).to_be_bytes());
        icmp_pkt[9] = 1;
        icmp_pkt[12..16].copy_from_slice(&[192, 168, 1, 1]);
        icmp_pkt[16..20].copy_from_slice(&[192, 168, 1, 10]);
        icmp_pkt[20] = 3; // Dest Unreachable
        icmp_pkt[21] = 4; // Frag Needed
        icmp_pkt[26..28].copy_from_slice(&1400u16.to_be_bytes()); // Next-Hop MTU
        icmp_pkt[28..].copy_from_slice(&embedded);

        let ic = dissect_lower_layers(&icmp_pkt, LinkType::RawIp, icmp_pkt.len() as u32).unwrap();
        let ic_l4 = ic
            .layers_bottom_up
            .iter()
            .find(|l| l.level == LayerLevel::L4)
            .unwrap();
        assert!(
            ic_l4
                .fields
                .iter()
                .any(|f| f.name == "Type" && f.value == "3 (Destination Unreachable)")
        );
        assert!(
            ic_l4
                .fields
                .iter()
                .any(|f| f.name == "Code" && f.value == "4 (Fragmentation Needed)")
        );
        assert!(
            ic_l4
                .fields
                .iter()
                .any(|f| f.name == "Next-Hop MTU" && f.value == "1400")
        );
        assert!(ic_l4.fields.iter().any(|f| {
            f.name == "Embedded Packet"
                && f.value
                    .contains("TCP 192.168.1.10:54321 -> 93.184.216.34:443")
        }));
    }
}
