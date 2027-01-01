//! Human-readable flow report formatter and deterministic demo `.pcapng` fixture builder.

use std::fmt::Write as _;
use std::sync::Arc;

use wirefin_core::{FlowChain, LinkType, PacketId, ProcessInfo, RawPacket};
use wirefin_protocol::TcpFlags;

/// Formats analyzed flows into a concise hierarchical timeline report for CLI output.
pub fn format_flow_report(flows: &[FlowChain]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Wirefin — {} flow(s)", flows.len());
    for flow in flows {
        let proc_label = flow
            .process
            .as_ref()
            .map(|p| format!(" [{}({})]", p.name, p.pid))
            .unwrap_or_default();
        let flag = flow
            .flag_text
            .as_deref()
            .map(|f| format!(" · {f}"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "\nFlow #{} · {} · {}{} ({:.1}ms, {} pkts){}",
            flow.id.0,
            flow.app_proto.label(),
            flow.title,
            flag,
            flow.duration_ms(),
            flow.packet_count(),
            proc_label
        );
        let _ = writeln!(out, "  {} <-> {}", flow.key.client, flow.key.server);
        for stage in &flow.stages {
            let _ = writeln!(out, "  ├─ {} ({:.1}ms)", stage.title, stage.duration_ms());
            for pkt in &stage.packets {
                let pair = pkt
                    .pair_id
                    .map(|id| format!(" [pair #{id}]"))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "  │  #{:<3} +{:>6.1}ms  {}  {}{}",
                    pkt.frame_no,
                    pkt.rel_ns as f64 / 1_000_000.0,
                    pkt.direction.glyph(),
                    pkt.summary,
                    pair
                );
            }
            if let Some(ref brk) = stage.break_event {
                let _ = writeln!(
                    out,
                    "  │  ┄┄┄ +{:>6.1}ms  ✕  {}",
                    brk.rel_ns as f64 / 1_000_000.0,
                    brk.summary
                );
            }
        }
    }
    out
}

/// Builds a deterministic set of raw packets covering:
/// 1. DNS query/response paired by TxID
/// 2. HTTP/1.1 Keep-Alive with first request paired and second reset by RST
/// 3. TCP port rejection (`SYN` -> `RST, ACK`)
/// 4. TLS handshake with SNI aborted by fatal Alert 40
/// 5. DNS retry timeout (> 1.5s with no response)
pub fn build_demo_packets() -> Vec<RawPacket> {
    let base = 1_734_600_000_000_000_000u64;
    let client = [10, 0, 0, 12];
    let api_ip = [93, 184, 216, 34];
    let dns_ip = [1, 1, 1, 1];
    let curl = Some(ProcessInfo {
        pid: 4820,
        name: "curl".to_string(),
        exe_path: Some("/usr/bin/curl".to_string()),
    });
    let node = Some(ProcessInfo {
        pid: 5112,
        name: "node".to_string(),
        exe_path: None,
    });

    vec![
        // 1. DNS paired
        eth_udp_dns(
            1,
            base,
            client,
            dns_ip,
            53100,
            53,
            0x1024,
            false,
            "api.example.com",
            None,
            curl.clone(),
        ),
        eth_udp_dns(
            2,
            base + 14_000_000,
            dns_ip,
            client,
            53,
            53100,
            0x1024,
            true,
            "api.example.com",
            Some(api_ip),
            None,
        ),
        // 2. HTTP/1.1 Keep-Alive + RST on request #2
        eth_tcp(
            3,
            base + 20_000_000,
            client,
            api_ip,
            54001,
            80,
            1,
            0,
            TcpFlags::SYN,
            &[],
            curl.clone(),
        ),
        eth_tcp(
            4,
            base + 32_000_000,
            api_ip,
            client,
            80,
            54001,
            100,
            2,
            TcpFlags::SYN | TcpFlags::ACK,
            &[],
            None,
        ),
        eth_tcp(
            5,
            base + 33_000_000,
            client,
            api_ip,
            54001,
            80,
            2,
            101,
            TcpFlags::ACK,
            &[],
            None,
        ),
        eth_tcp(
            6,
            base + 35_000_000,
            client,
            api_ip,
            54001,
            80,
            2,
            101,
            TcpFlags::PSH | TcpFlags::ACK,
            b"GET /v1/health HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: curl/8.7\r\n\r\n",
            None,
        ),
        eth_tcp(
            7,
            base + 52_000_000,
            api_ip,
            client,
            80,
            54001,
            101,
            74,
            TcpFlags::PSH | TcpFlags::ACK,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            None,
        ),
        eth_tcp(
            8,
            base + 80_000_000,
            client,
            api_ip,
            54001,
            80,
            74,
            141,
            TcpFlags::PSH | TcpFlags::ACK,
            b"POST /v1/orders HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 2\r\n\r\n{}",
            None,
        ),
        eth_tcp(
            9,
            base + 125_000_000,
            api_ip,
            client,
            80,
            54001,
            141,
            146,
            TcpFlags::RST | TcpFlags::ACK,
            &[],
            None,
        ),
        // 3. TCP port rejected
        eth_tcp(
            10,
            base + 200_000_000,
            client,
            [127, 0, 0, 1],
            54002,
            9999,
            1,
            0,
            TcpFlags::SYN,
            &[],
            node.clone(),
        ),
        eth_tcp(
            11,
            base + 201_000_000,
            [127, 0, 0, 1],
            client,
            9999,
            54002,
            0,
            2,
            TcpFlags::RST | TcpFlags::ACK,
            &[],
            None,
        ),
        // 4. TLS handshake fatal alert 40
        eth_tcp(
            12,
            base + 300_000_000,
            client,
            [104, 18, 2, 1],
            54003,
            443,
            1,
            0,
            TcpFlags::SYN,
            &[],
            node.clone(),
        ),
        eth_tcp(
            13,
            base + 318_000_000,
            [104, 18, 2, 1],
            client,
            443,
            54003,
            50,
            2,
            TcpFlags::SYN | TcpFlags::ACK,
            &[],
            None,
        ),
        eth_tcp(
            14,
            base + 319_000_000,
            client,
            [104, 18, 2, 1],
            54003,
            443,
            2,
            51,
            TcpFlags::ACK,
            &[],
            None,
        ),
        eth_tcp(
            15,
            base + 321_000_000,
            client,
            [104, 18, 2, 1],
            54003,
            443,
            2,
            51,
            TcpFlags::PSH | TcpFlags::ACK,
            &tls_client_hello("auth.example.com"),
            None,
        ),
        eth_tcp(
            16,
            base + 345_000_000,
            [104, 18, 2, 1],
            client,
            443,
            54003,
            51,
            90,
            TcpFlags::PSH | TcpFlags::ACK,
            &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40],
            None,
        ),
        // 5. DNS timeout (> 1.5s retry without response)
        eth_udp_dns(
            17,
            base + 500_000_000,
            client,
            dns_ip,
            53101,
            53,
            0x2048,
            false,
            "slow.internal",
            None,
            node,
        ),
        eth_udp_dns(
            18,
            base + 2_300_000_000,
            client,
            dns_ip,
            53101,
            53,
            0x2048,
            false,
            "slow.internal",
            None,
            None,
        ),
    ]
}

fn eth_tcp(
    id: u64,
    ts_ns: u64,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
    process: Option<ProcessInfo>,
) -> RawPacket {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
    frame.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x02]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let l4_len = 20 + payload.len();
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&((20 + l4_len) as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 1, 0, 0, 64, 6, 0, 0]);
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    frame.extend_from_slice(&sport.to_be_bytes());
    frame.extend_from_slice(&dport.to_be_bytes());
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&ack.to_be_bytes());
    frame.push(0x50);
    frame.push(flags);
    frame.extend_from_slice(&65535u16.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 0]);
    frame.extend_from_slice(payload);
    let len = frame.len() as u32;
    RawPacket {
        id: PacketId(id),
        timestamp_ns: ts_ns,
        link_type: LinkType::Ethernet,
        wire_len: len,
        data: Arc::from(frame),
        process,
        iface: Some("en0".to_string()),
        capture_node: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn eth_udp_dns(
    id: u64,
    ts_ns: u64,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    txid: u16,
    is_resp: bool,
    domain: &str,
    answer: Option<[u8; 4]>,
    process: Option<ProcessInfo>,
) -> RawPacket {
    let mut dns = Vec::new();
    dns.extend_from_slice(&txid.to_be_bytes());
    dns.extend_from_slice(&(if is_resp { 0x8180u16 } else { 0x0100u16 }).to_be_bytes());
    dns.extend_from_slice(&1u16.to_be_bytes());
    dns.extend_from_slice(&(if answer.is_some() { 1u16 } else { 0u16 }).to_be_bytes());
    dns.extend_from_slice(&[0, 0, 0, 0]);
    for label in domain.split('.') {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.push(0);
    dns.extend_from_slice(&1u16.to_be_bytes()); // A
    dns.extend_from_slice(&1u16.to_be_bytes()); // IN
    if let Some(ip) = answer {
        dns.extend_from_slice(&[0xc0, 0x0c]);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&60u32.to_be_bytes());
        dns.extend_from_slice(&4u16.to_be_bytes());
        dns.extend_from_slice(&ip);
    }

    let mut udp = Vec::new();
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(&dns);

    let mut frame = Vec::new();
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
    frame.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x02]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0]);
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    frame.extend_from_slice(&udp);
    let len = frame.len() as u32;
    RawPacket {
        id: PacketId(id),
        timestamp_ns: ts_ns,
        link_type: LinkType::Ethernet,
        wire_len: len,
        data: Arc::from(frame),
        process,
        iface: Some("en0".to_string()),
        capture_node: None,
    }
}

fn tls_client_hello(sni: &str) -> Vec<u8> {
    let host = sni.as_bytes();
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
    sni_ext.extend_from_slice(&((5 + host.len()) as u16).to_be_bytes());
    sni_ext.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host);

    let mut hs = Vec::new();
    hs.push(0x01);
    hs.extend_from_slice(&[0, 0, 0]);
    hs.extend_from_slice(&[0x03, 0x03]);
    hs.extend_from_slice(&[0u8; 32]);
    hs.push(0);
    hs.extend_from_slice(&2u16.to_be_bytes());
    hs.extend_from_slice(&0x1301u16.to_be_bytes());
    hs.push(1);
    hs.push(0);
    hs.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    hs.extend_from_slice(&sni_ext);
    let body_len = hs.len() - 4;
    hs[1] = ((body_len >> 16) & 0xff) as u8;
    hs[2] = ((body_len >> 8) & 0xff) as u8;
    hs[3] = (body_len & 0xff) as u8;

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}
