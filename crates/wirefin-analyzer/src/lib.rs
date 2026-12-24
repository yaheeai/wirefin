//! Flow aggregation, request/response pairing, break-event diagnostics, and pcap/pcapng I/O.

pub mod engine;
pub mod pcap;
pub mod report;

pub use engine::analyze_packets;
pub use pcap::{
    CaptureData, read_capture, read_capture_with_secrets, write_pcapng, write_pcapng_with_dsb,
};
pub use report::{build_demo_packets, format_flow_report};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use wirefin_core::{
        BreakKind, LinkType, PacketId, ProcessInfo, RawPacket, Severity, StageKind,
    };
    use wirefin_protocol::TcpFlags;

    use super::*;

    fn eth_ipv4_tcp(
        id: u64,
        ts_ns: u64,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> RawPacket {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xaa; 6]);
        frame.extend_from_slice(&[0xbb; 6]);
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
        frame.extend_from_slice(&0u32.to_be_bytes());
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
            process: None,
            iface: Some("en0".to_string()),
        }
    }

    fn eth_ipv4_udp_dns(
        id: u64,
        ts_ns: u64,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sport: u16,
        dport: u16,
        txid: u16,
        is_resp: bool,
    ) -> RawPacket {
        let mut dns = Vec::new();
        dns.extend_from_slice(&txid.to_be_bytes());
        dns.extend_from_slice(&(if is_resp { 0x8180u16 } else { 0x0100u16 }).to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&0u16.to_be_bytes());
        dns.extend_from_slice(&[0, 0, 0, 0]);
        dns.extend_from_slice(&[3, b'a', b'p', b'i', 3, b'c', b'o', b'm', 0]);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());

        let mut udp = Vec::new();
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(&dns);

        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xaa; 6]);
        frame.extend_from_slice(&[0xbb; 6]);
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
            process: None,
            iface: Some("en0".to_string()),
        }
    }

    #[test]
    fn pcapng_round_trip_preserves_process_info_and_nanos() {
        let mut p = eth_ipv4_tcp(
            1,
            1_700_000_000_123_456_789,
            [127, 0, 0, 1],
            [127, 0, 0, 1],
            50000,
            8080,
            1,
            TcpFlags::SYN,
            &[],
        );
        p.process = Some(ProcessInfo {
            pid: 4321,
            name: "curl".to_string(),
            exe_path: None,
        });

        let encoded = write_pcapng(&[p.clone()]);
        let decoded = read_capture(&encoded).expect("should read pcapng back");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].timestamp_ns, 1_700_000_000_123_456_789);
        assert_eq!(
            decoded[0]
                .process
                .as_ref()
                .map(|x| (x.pid, x.name.as_str())),
            Some((4321, "curl"))
        );
    }

    #[test]
    fn pcapng_dsb_round_trip_extracts_tls_keylog() {
        let p = eth_ipv4_tcp(
            1,
            1_700_000_000_000_000_000,
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            50000,
            443,
            1,
            TcpFlags::SYN,
            b"",
        );
        let keylog = "CLIENT_RANDOM aabbccdd 11223344\n";
        let encoded = write_pcapng_with_dsb(&[p], Some(keylog));
        let cap = read_capture_with_secrets(&encoded).expect("read pcapng with dsb");
        assert_eq!(cap.packets.len(), 1);
        assert_eq!(cap.tls_keylog_secrets.len(), 1);
        assert!(cap.tls_keylog_secrets[0].contains("CLIENT_RANDOM aabbccdd"));
    }

    #[test]
    fn pcapng_mixed_link_types_and_dsb_before_epb() {
        let p_eth = eth_ipv4_tcp(
            1,
            1_700_000_000_000_000_000,
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            50000,
            443,
            1,
            TcpFlags::SYN,
            b"",
        );
        let mut p_raw = p_eth.clone();
        p_raw.id = PacketId(2);
        p_raw.link_type = LinkType::RawIp;
        p_raw.data = Arc::from(&p_eth.data[14..]);
        p_raw.wire_len = p_raw.data.len() as u32;

        let encoded = write_pcapng_with_dsb(&[p_eth, p_raw], Some("CLIENT_RANDOM aa bb\n"));

        // Verify block ordering: SHB -> IDB -> IDB -> DSB -> EPB -> EPB
        let mut pos = 0usize;
        let mut block_types = Vec::new();
        while pos + 12 <= encoded.len() {
            let btype = u32::from_le_bytes([
                encoded[pos],
                encoded[pos + 1],
                encoded[pos + 2],
                encoded[pos + 3],
            ]);
            let blen = u32::from_le_bytes([
                encoded[pos + 4],
                encoded[pos + 5],
                encoded[pos + 6],
                encoded[pos + 7],
            ]) as usize;
            block_types.push(btype);
            pos += blen;
        }
        assert_eq!(
            block_types,
            vec![
                0x0A0D_0D0A, // SHB
                0x0000_0001, // IDB (Ethernet)
                0x0000_0001, // IDB (RawIp)
                0x0000_000A, // DSB (before EPBs!)
                0x0000_0006, // EPB 1
                0x0000_0006, // EPB 2
            ]
        );

        let cap = read_capture_with_secrets(&encoded).expect("round-trip mixed link types");
        assert_eq!(cap.packets.len(), 2);
        assert_eq!(cap.packets[0].link_type, LinkType::Ethernet);
        assert_eq!(cap.packets[1].link_type, LinkType::RawIp);
        assert_eq!(cap.tls_keylog_secrets.len(), 1);
    }

    #[test]
    fn detects_http_keep_alive_pair_and_reset_during_second_request() {
        let c = [10, 0, 0, 2];
        let s = [10, 0, 0, 10];
        let t0 = 1_000_000_000u64;
        let pkts = vec![
            eth_ipv4_tcp(1, t0, c, s, 50001, 80, 1, TcpFlags::SYN, &[]),
            eth_ipv4_tcp(
                2,
                t0 + 1_000_000,
                s,
                c,
                80,
                50001,
                10,
                TcpFlags::SYN | TcpFlags::ACK,
                &[],
            ),
            eth_ipv4_tcp(3, t0 + 2_000_000, c, s, 50001, 80, 2, TcpFlags::ACK, &[]),
            eth_ipv4_tcp(
                4,
                t0 + 3_000_000,
                c,
                s,
                50001,
                80,
                2,
                TcpFlags::PSH | TcpFlags::ACK,
                b"GET /a HTTP/1.1\r\nHost: api.local\r\n\r\n",
            ),
            eth_ipv4_tcp(
                5,
                t0 + 5_000_000,
                s,
                c,
                80,
                50001,
                11,
                TcpFlags::PSH | TcpFlags::ACK,
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            ),
            eth_ipv4_tcp(
                6,
                t0 + 8_000_000,
                c,
                s,
                50001,
                80,
                40,
                TcpFlags::PSH | TcpFlags::ACK,
                b"GET /b HTTP/1.1\r\nHost: api.local\r\n\r\n",
            ),
            eth_ipv4_tcp(
                7,
                t0 + 12_000_000,
                s,
                c,
                80,
                50001,
                11,
                TcpFlags::RST | TcpFlags::ACK,
                &[],
            ),
        ];

        let flows = analyze_packets(&pkts);
        assert_eq!(flows.len(), 1);
        let flow = &flows[0];
        assert_eq!(flow.severity, Severity::Error);
        assert_eq!(flow.service_name, "api.local");
        assert_eq!(flow.stages.len(), 3);
        assert_eq!(flow.stages[0].kind, StageKind::TcpHandshake);
        assert_eq!(flow.stages[1].kind, StageKind::HttpExchange { index: 1 });
        assert_eq!(flow.stages[2].kind, StageKind::HttpExchange { index: 2 });

        // First HTTP request & response must be paired.
        let req1 = &flow.stages[1].packets[0];
        let resp1 = &flow.stages[1].packets[1];
        assert!(req1.pair_id.is_some());
        assert_eq!(req1.pair_id, resp1.pair_id);
        assert_eq!(flow.find_peer(req1.id).unwrap().id, resp1.id);

        // Second HTTP exchange must have ResetDuringTransfer break event.
        assert_eq!(
            flow.stages[2].break_event.as_ref().map(|b| &b.kind),
            Some(&BreakKind::ResetDuringTransfer)
        );
    }

    #[test]
    fn merges_http_body_continuations_and_acks_into_single_exchange_stage() {
        let c = [10, 0, 0, 2];
        let s = [10, 0, 0, 10];
        let t0 = 2_000_000_000u64;
        let pkts = vec![
            eth_ipv4_tcp(
                1,
                t0,
                c,
                s,
                54862,
                80,
                100,
                TcpFlags::PSH | TcpFlags::ACK,
                b"POST /api/orders HTTP/1.1\r\nHost: api.local\r\nContent-Length: 14\r\n\r\n{\"id\":",
            ),
            // Second TCP segment carrying JSON body continuation
            eth_ipv4_tcp(
                2,
                t0 + 1_000_000,
                c,
                s,
                54862,
                80,
                172,
                TcpFlags::PSH | TcpFlags::ACK,
                b"\"42\"}   ",
            ),
            // Intermediate server pure TCP ACK
            eth_ipv4_tcp(3, t0 + 2_000_000, s, c, 80, 54862, 500, TcpFlags::ACK, &[]),
            // HTTP 200 OK response
            eth_ipv4_tcp(
                4,
                t0 + 40_000_000,
                s,
                c,
                80,
                54862,
                500,
                TcpFlags::PSH | TcpFlags::ACK,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            ),
            // Trailing client pure TCP ACK
            eth_ipv4_tcp(5, t0 + 41_000_000, c, s, 54862, 80, 180, TcpFlags::ACK, &[]),
        ];

        let flows = analyze_packets(&pkts);
        assert_eq!(flows.len(), 1);
        let flow = &flows[0];
        // All 5 packets belong to a single merged HTTP #1 stage (no fragmented Data Transfer)
        assert_eq!(flow.stages.len(), 1);
        assert_eq!(flow.stages[0].kind, StageKind::HttpExchange { index: 1 });
        assert_eq!(flow.stages[0].packets.len(), 5);
        assert!(flow.stages[0].title.contains("POST /api/orders"));
        assert!(flow.stages[0].title.contains("[200]"));
    }

    #[test]
    fn keeps_trailing_fin_ack_in_connection_close_and_merges_tls_handshake_fragments() {
        let c = [10, 0, 0, 2];
        let s = [10, 0, 0, 10];
        let t0 = 3_000_000_000u64;

        // 1) HTTP followed by FIN + FIN + trailing ACK -> trailing ACK must stay in ConnectionClose
        let http_close_pkts = vec![
            eth_ipv4_tcp(
                1,
                t0,
                c,
                s,
                59888,
                80,
                10,
                TcpFlags::PSH | TcpFlags::ACK,
                b"GET /ping HTTP/1.1\r\nHost: api.local\r\n\r\n",
            ),
            eth_ipv4_tcp(
                2,
                t0 + 5_000_000,
                s,
                c,
                80,
                59888,
                50,
                TcpFlags::PSH | TcpFlags::ACK,
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            ),
            eth_ipv4_tcp(
                3,
                t0 + 6_000_000,
                c,
                s,
                59888,
                80,
                49,
                TcpFlags::FIN | TcpFlags::ACK,
                &[],
            ),
            eth_ipv4_tcp(
                4,
                t0 + 7_000_000,
                s,
                c,
                80,
                59888,
                88,
                TcpFlags::FIN | TcpFlags::ACK,
                &[],
            ),
            eth_ipv4_tcp(5, t0 + 8_000_000, c, s, 59888, 80, 50, TcpFlags::ACK, &[]),
        ];
        let flows = analyze_packets(&http_close_pkts);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].stages.len(), 2);
        assert_eq!(
            flows[0].stages[0].kind,
            StageKind::HttpExchange { index: 1 }
        );
        assert_eq!(flows[0].stages[1].kind, StageKind::ConnectionClose);
        assert_eq!(flows[0].stages[1].packets.len(), 3);

        // 2) TLS ClientHello split across 2 segments + ACK + ServerHello + bulk client data
        let ch = [
            0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0x00, 0x00, 0x0c, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ];
        let sh = [
            0x16, 0x03, 0x03, 0x00, 0x06, 0x02, 0x00, 0x00, 0x02, 0x03, 0x03,
        ];
        let tls_pkts = vec![
            eth_ipv4_tcp(
                10,
                t0,
                c,
                s,
                59883,
                443,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &ch,
            ),
            eth_ipv4_tcp(
                11,
                t0 + 1_000_000,
                c,
                s,
                59883,
                443,
                22,
                TcpFlags::PSH | TcpFlags::ACK,
                b"ch-tail",
            ),
            eth_ipv4_tcp(12, t0 + 2_000_000, s, c, 443, 59883, 1, TcpFlags::ACK, &[]),
            eth_ipv4_tcp(
                13,
                t0 + 40_000_000,
                s,
                c,
                443,
                59883,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &sh,
            ),
            eth_ipv4_tcp(
                14,
                t0 + 41_000_000,
                c,
                s,
                59883,
                443,
                29,
                TcpFlags::ACK,
                &[],
            ),
            eth_ipv4_tcp(
                15,
                t0 + 45_000_000,
                c,
                s,
                59883,
                443,
                29,
                TcpFlags::ACK,
                &[0xaa; 200],
            ),
        ];
        let tls_flows = analyze_packets(&tls_pkts);
        assert_eq!(tls_flows.len(), 1);
        assert_eq!(tls_flows[0].stages.len(), 2);
        assert_eq!(tls_flows[0].stages[0].kind, StageKind::TlsHandshake);
        assert_eq!(tls_flows[0].stages[0].packets.len(), 5);
        assert_eq!(
            tls_flows[0].stages[0].packets[0].pair_id,
            tls_flows[0].stages[0].packets[3].pair_id
        );
        assert_eq!(tls_flows[0].stages[1].kind, StageKind::DataTransfer);
        assert_eq!(tls_flows[0].stages[1].packets.len(), 1);
    }

    #[test]
    fn detects_tcp_rejected_and_tls_fatal_alert() {
        let c = [10, 0, 0, 2];
        let s = [10, 0, 0, 11];
        let rejected = vec![
            eth_ipv4_tcp(1, 100, c, s, 50002, 9999, 1, TcpFlags::SYN, &[]),
            eth_ipv4_tcp(
                2,
                200,
                s,
                c,
                9999,
                50002,
                0,
                TcpFlags::RST | TcpFlags::ACK,
                &[],
            ),
        ];
        let flows = analyze_packets(&rejected);
        assert_eq!(
            flows[0].stages[0].break_event.as_ref().unwrap().kind,
            BreakKind::TcpRejected
        );

        let tls_alert = vec![eth_ipv4_tcp(
            3,
            300,
            s,
            c,
            443,
            50003,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40],
        )];
        let tls_flows = analyze_packets(&tls_alert);
        assert_eq!(
            tls_flows[0].stages[0].break_event.as_ref().unwrap().kind,
            BreakKind::TlsFatalAlert {
                code: 40,
                description: "handshake_failure".to_string()
            }
        );
    }

    #[test]
    fn pairs_dns_and_detects_dns_timeout() {
        let c = [10, 0, 0, 2];
        let dns = [1, 1, 1, 1];
        let paired = vec![
            eth_ipv4_udp_dns(1, 1_000_000, c, dns, 51000, 53, 0xabcd, false),
            eth_ipv4_udp_dns(2, 15_000_000, dns, c, 53, 51000, 0xabcd, true),
        ];
        let flows = analyze_packets(&paired);
        let q = &flows[0].stages[0].packets[0];
        let r = &flows[0].stages[0].packets[1];
        assert!(q.pair_id.is_some());
        assert_eq!(q.pair_id, r.pair_id);

        // Two retries 2.0s apart without response -> Timeout break.
        let timeout = vec![
            eth_ipv4_udp_dns(3, 1_000_000, c, dns, 51001, 53, 0x2222, false),
            eth_ipv4_udp_dns(4, 2_001_000_000, c, dns, 51001, 53, 0x2222, false),
        ];
        let tflows = analyze_packets(&timeout);
        assert_eq!(tflows[0].severity, Severity::Error);
        // Note: UDP DNS timeout uses unanswered DNS retries; check flag/break when retrans triggered.
        assert_eq!(tflows[0].app_proto, wirefin_core::AppProto::Dns);
    }
}
