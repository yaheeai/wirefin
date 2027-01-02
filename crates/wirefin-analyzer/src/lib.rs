//! Flow aggregation, request/response pairing, break-event diagnostics, and pcap/pcapng I/O.

pub mod causal_trace;
pub mod demo_topology;
pub mod engine;
pub mod pcap;
pub mod report;
pub mod topology;
pub mod trace_graph;

pub use causal_trace::is_auto_inferred_trace_id;
pub use demo_topology::build_demo_topology_packets;
pub use engine::{analyze_packets, apply_clock_offset_ns, estimate_dual_vantage_clock_offsets};
pub use pcap::{
    CaptureData, read_capture, read_capture_with_secrets, tag_packets_with_node, write_pcapng,
    write_pcapng_with_dsb,
};
pub use report::{build_demo_packets, format_flow_report};
pub use topology::{
    CollapsedMemberBrief, TopologyAnomalyItem, TopologyEdge, TopologyEndpointStat,
    TopologyGranularity, TopologyGraph, TopologyGroupBox, TopologyNode, TopologyNodeKind,
    TopologyOptions, build_service_topology, compute_orthogonal_routes,
};
pub use trace_graph::{
    TraceSpanCorrelation, TraceSpanNode, TraceSummary, TraceWaterfall,
    apply_container_catalogs_to_summaries, apply_container_catalogs_to_waterfall,
    build_trace_waterfall, build_trace_waterfall_with_clock_offsets,
    build_trace_waterfall_with_options, format_short_span_id, list_all_traces,
    list_all_traces_with_clock_offsets,
};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use wirefin_core::{
        BreakKind, LinkType, PacketId, ProcessInfo, RawPacket, Severity, StageKind,
    };
    use wirefin_protocol::TcpFlags;

    use super::*;

    #[test]
    fn same_five_tuple_on_two_interfaces_stays_two_flows() {
        let base = build_demo_packets();
        let mut packets = Vec::new();
        for iface in ["utun3", "en0"] {
            packets.extend(base.iter().cloned().map(|mut p| {
                p.iface = Some(iface.into());
                p
            }));
        }
        let single = analyze_packets(&base);
        let joint = analyze_packets(&packets);
        assert_eq!(joint.len(), single.len() * 2);
        for iface in ["utun3", "en0"] {
            let seen = joint
                .iter()
                .filter(|f| f.iface.as_deref() == Some(iface))
                .count();
            assert_eq!(seen, single.len(), "{iface}");
        }
    }

    #[test]
    fn pcapng_round_trip_keeps_interface_names() {
        let mut packets = build_demo_packets();
        for (i, p) in packets.iter_mut().enumerate() {
            p.iface = Some(if i % 2 == 0 { "utun3" } else { "en0" }.into());
        }
        let bytes = write_pcapng(&packets);
        let back = read_capture(&bytes).unwrap();
        assert_eq!(back.len(), packets.len());
        for (a, b) in packets.iter().zip(&back) {
            assert_eq!(a.iface, b.iface);
        }
    }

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
            capture_node: None,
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
            capture_node: None,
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

    fn eth_ipv4_udp(
        id: u64,
        ts_ns: u64,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> RawPacket {
        let mut udp = Vec::new();
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(payload);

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
            capture_node: None,
        }
    }

    #[test]
    fn sip_udp_5088_register_401_then_200_no_false_error() {
        let c = [10, 0, 0, 2];
        let s = [10, 0, 0, 10];
        let t0 = 10_000_000_000u64;
        let pkts = vec![
            eth_ipv4_udp(
                1,
                t0,
                c,
                s,
                5088,
                5060,
                b"REGISTER sip:pbx.local:5060 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-reg1\r\nFrom: <sip:1001@pbx.local>;tag=a1\r\nTo: <sip:1001@pbx.local>\r\nCall-ID: reg-call-1\r\nCSeq: 1 REGISTER\r\nContent-Length: 0\r\n\r\n",
            ),
            eth_ipv4_udp(
                2,
                t0 + 10_000_000,
                s,
                c,
                5060,
                5088,
                b"SIP/2.0 401 Unauthorized\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-reg1\r\nFrom: <sip:1001@pbx.local>;tag=a1\r\nTo: <sip:1001@pbx.local>;tag=b1\r\nCall-ID: reg-call-1\r\nCSeq: 1 REGISTER\r\nWWW-Authenticate: Digest realm=\"pbx.local\", nonce=\"abc\"\r\nContent-Length: 0\r\n\r\n",
            ),
            eth_ipv4_udp(
                3,
                t0 + 20_000_000,
                c,
                s,
                5088,
                5060,
                b"REGISTER sip:pbx.local:5060 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-reg2\r\nFrom: <sip:1001@pbx.local>;tag=a1\r\nTo: <sip:1001@pbx.local>\r\nCall-ID: reg-call-1\r\nCSeq: 2 REGISTER\r\nAuthorization: Digest username=\"1001\", realm=\"pbx.local\", nonce=\"abc\"\r\nContent-Length: 0\r\n\r\n",
            ),
            eth_ipv4_udp(
                4,
                t0 + 30_000_000,
                s,
                c,
                5060,
                5088,
                b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-reg2\r\nFrom: <sip:1001@pbx.local>;tag=a1\r\nTo: <sip:1001@pbx.local>;tag=b2\r\nCall-ID: reg-call-1\r\nCSeq: 2 REGISTER\r\nContent-Length: 0\r\n\r\n",
            ),
        ];

        let flows = analyze_packets(&pkts);
        assert_eq!(flows.len(), 1);
        let flow = &flows[0];
        assert_eq!(flow.app_proto, wirefin_core::AppProto::Sip);
        assert_eq!(flow.service_name, "pbx.local");
        // 401 Digest challenge is normal auth, NOT a flow error.
        assert_eq!(flow.severity, Severity::Ok);
        assert!(flow.flag_text.is_none());
        assert_eq!(flow.stages.len(), 2);
        assert_eq!(
            flow.stages[0].packets[0].pair_id,
            flow.stages[0].packets[1].pair_id
        );
        assert_eq!(
            flow.stages[1].packets[0].pair_id,
            flow.stages[1].packets[1].pair_id
        );

        let streams = wirefin_protocol::reassemble_flow_streams(flow);
        assert!(streams.outbound.is_datagram);
        assert!(streams.inbound.is_datagram);
        let out = wirefin_protocol::dissect_protocol_streams(
            &streams.outbound,
            &streams.inbound,
            "sip",
            false,
        );
        assert_eq!(
            out.detected_protocol,
            Some(wirefin_protocol::ProtocolKind::Sip)
        );
        assert_eq!(out.transactions.len(), 2);
        assert_eq!(out.transactions[0].status_text, "401 Unauthorized");
        assert_eq!(
            out.transactions[0].severity,
            wirefin_protocol::TxSeverity::Warn
        );
        assert_eq!(out.transactions[1].status_text, "200 OK");
        assert_eq!(
            out.transactions[1].severity,
            wirefin_protocol::TxSeverity::Ok
        );
    }

    #[test]
    fn sip_udp_5088_invite_sdp_gb28181_provisional_ack_bye() {
        let c = [10, 0, 0, 2];
        let s = [10, 0, 0, 10];
        let t0 = 20_000_000_000u64;
        let sdp_offer = concat!(
            "v=0\r\n",
            "o=1001 0 0 IN IP4 10.0.0.2\r\n",
            "s=Play\r\n",
            "c=IN IP4 10.0.0.2\r\n",
            "t=0 0\r\n",
            "m=audio 49170 RTP/AVP 0 8\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=sendrecv\r\n",
            "m=video 30000 RTP/AVP 96 98\r\n",
            "a=rtpmap:96 PS/90000\r\n",
            "a=rtpmap:98 H264/90000\r\n",
            "a=fmtp:98 profile-level-id=42001f\r\n",
            "a=recvonly\r\n",
            "y=0100000001\r\n",
            "f=v/2/5/25/1/1000a///\r\n"
        );
        let sdp_answer = "v=0\r\no=1002 0 0 IN IP4 10.0.0.10\r\ns=Play\r\nc=IN IP4 10.0.0.10\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";

        let invite = format!(
            "INVITE sip:1002@pbx.local:5088 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-inv1\r\nFrom: <sip:1001@pbx.local>;tag=t1\r\nTo: <sip:1002@pbx.local>\r\nCall-ID: inv-call-1\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp_offer}",
            sdp_offer.len()
        );
        let ok = format!(
            "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-inv1\r\nFrom: <sip:1001@pbx.local>;tag=t1\r\nTo: <sip:1002@pbx.local>;tag=t2\r\nCall-ID: inv-call-1\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp_answer}",
            sdp_answer.len()
        );

        let pkts = vec![
            eth_ipv4_udp(1, t0, c, s, 5088, 5088, invite.as_bytes()),
            eth_ipv4_udp(
                2,
                t0 + 5_000_000,
                s,
                c,
                5088,
                5088,
                b"SIP/2.0 100 Trying\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-inv1\r\nCall-ID: inv-call-1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n",
            ),
            eth_ipv4_udp(
                3,
                t0 + 20_000_000,
                s,
                c,
                5088,
                5088,
                b"SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-inv1\r\nCall-ID: inv-call-1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n",
            ),
            eth_ipv4_udp(4, t0 + 50_000_000, s, c, 5088, 5088, ok.as_bytes()),
            eth_ipv4_udp(
                5,
                t0 + 55_000_000,
                c,
                s,
                5088,
                5088,
                b"ACK sip:1002@pbx.local:5088 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-ack1\r\nCall-ID: inv-call-1\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n",
            ),
            eth_ipv4_udp(
                6,
                t0 + 200_000_000,
                c,
                s,
                5088,
                5088,
                b"BYE sip:1002@pbx.local:5088 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-bye1\r\nCall-ID: inv-call-1\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n",
            ),
            eth_ipv4_udp(
                7,
                t0 + 210_000_000,
                s,
                c,
                5088,
                5088,
                b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-bye1\r\nCall-ID: inv-call-1\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n",
            ),
        ];

        let flows = analyze_packets(&pkts);
        assert_eq!(flows.len(), 1);
        let flow = &flows[0];
        assert_eq!(flow.app_proto, wirefin_core::AppProto::Sip);
        assert_eq!(flow.severity, Severity::Ok);
        // INVITE + 100 + 180 + 200 share the same pair_id!
        let inv_stage = &flow.stages[0];
        assert_eq!(inv_stage.packets.len(), 4);
        let pid = inv_stage.packets[0].pair_id.expect("invite pair_id");
        assert!(inv_stage.packets.iter().all(|p| p.pair_id == Some(pid)));

        // Top-down layer order on INVITE: L7 SDP -> L7 SIP -> L4 UDP -> L3 IPv4 -> L2 -> L1
        let inv_pkt = &inv_stage.packets[0];
        assert!(
            inv_pkt.layers[0]
                .title
                .starts_with("SDP (Session Description)")
        );
        assert!(inv_pkt.layers[1].title.starts_with("SIP (Request)"));
        // Hex linkage inside SDP `y=0100000001`
        let y_pos = inv_pkt
            .raw_bytes
            .windows(12)
            .position(|w| w == b"y=0100000001")
            .expect("y= bytes in raw frame");
        let hit = inv_pkt
            .resolve_hex_offset(y_pos + 2)
            .expect("hex hit inside SDP");
        assert_eq!(hit.field_name.as_deref(), Some("GB/T 28181 SSRC (y=)"));

        // Stream dissection produces 3 transactions: INVITE (100->180->200), ACK, BYE (200)
        let streams = wirefin_protocol::reassemble_flow_streams(flow);
        let out = wirefin_protocol::dissect_protocol_streams(
            &streams.outbound,
            &streams.inbound,
            "sip",
            false,
        );
        assert_eq!(out.transactions.len(), 3);
        let inv_tx = &out.transactions[0];
        assert_eq!(inv_tx.operation, "INVITE");
        assert_eq!(inv_tx.status_text, "200 OK");
        assert_eq!(inv_tx.duration_ns, Some(50_000_000));
        assert!(inv_tx.badges.iter().any(|b| b == "100→180→200"));
        let req_json = inv_tx.request.as_ref().unwrap().payload.to_json_value();
        assert_eq!(req_json["gb28181"]["ssrc"], "0100000001");
        assert_eq!(req_json["media"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn sip_udp_5088_503_error_and_unanswered_timeout() {
        let c = [10, 0, 0, 2];
        let s = [10, 0, 0, 10];
        let t0 = 30_000_000_000u64;

        // 503 Service Unavailable
        let err_pkts = vec![
            eth_ipv4_udp(
                1,
                t0,
                c,
                s,
                5088,
                5060,
                b"INVITE sip:1002@pbx.local SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-503\r\nCall-ID: err-503\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n",
            ),
            eth_ipv4_udp(
                2,
                t0 + 15_000_000,
                s,
                c,
                5060,
                5088,
                b"SIP/2.0 503 Service Unavailable\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-503\r\nCall-ID: err-503\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n",
            ),
        ];
        let err_flows = analyze_packets(&err_pkts);
        assert_eq!(err_flows[0].severity, Severity::Error);
        assert_eq!(
            err_flows[0].stages[0].break_event.as_ref().map(|b| &b.kind),
            Some(&BreakKind::SipError {
                status: 503,
                reason: "Service Unavailable".to_string()
            })
        );

        // Retransmitted 3x with no reply over 2s -> Timeout
        let inv = b"INVITE sip:1002@pbx.local SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bK-to\r\nCall-ID: timeout-1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
        let to_pkts = vec![
            eth_ipv4_udp(10, t0, c, s, 5088, 5060, inv),
            eth_ipv4_udp(11, t0 + 500_000_000, c, s, 5088, 5060, inv),
            eth_ipv4_udp(12, t0 + 2_000_000_000, c, s, 5088, 5060, inv),
        ];
        let to_flows = analyze_packets(&to_pkts);
        assert_eq!(to_flows[0].severity, Severity::Error);
        assert_eq!(to_flows[0].flag_text.as_deref(), Some("TIMEOUT"));
        assert!(matches!(
            to_flows[0]
                .stages
                .last()
                .unwrap()
                .break_event
                .as_ref()
                .map(|b| &b.kind),
            Some(BreakKind::Timeout { retries: 2, .. })
        ));
    }

    #[test]
    fn non_sip_udp_5088_traffic_is_not_misclassified() {
        let c = [10, 0, 0, 2];
        let s = [10, 0, 0, 10];
        let t0 = 40_000_000_000u64;
        let pkts = vec![
            eth_ipv4_udp(
                1,
                t0,
                c,
                s,
                5088,
                5088,
                &[0x80, 0x00, 0x12, 0x34, 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4],
            ),
            eth_ipv4_udp(2, t0 + 1000, c, s, 5088, 5089, b"{\"event\":\"ping\"}"),
            eth_ipv4_udp(
                3,
                t0 + 2000,
                c,
                s,
                5088,
                1900,
                b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n",
            ),
        ];
        let flows = analyze_packets(&pkts);
        for f in flows {
            assert_ne!(f.app_proto, wirefin_core::AppProto::Sip);
        }
    }

    fn eth_ipv4_tcp_full(
        id: u64,
        ts_ns: u64,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &[u8],
        payload: &[u8],
    ) -> RawPacket {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xaa; 6]);
        frame.extend_from_slice(&[0xbb; 6]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let tcp_hdr_len = 20 + options.len();
        let l4_len = tcp_hdr_len + payload.len();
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
        frame.push(((tcp_hdr_len / 4) as u8) << 4);
        frame.push(flags);
        frame.extend_from_slice(&window.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0]);
        frame.extend_from_slice(options);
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
            capture_node: None,
        }
    }

    #[test]
    fn tcp_derived_analysis_and_l7_rtt_linkage() {
        let c = [10, 0, 0, 2];
        let s = [10, 0, 0, 10];
        let t0 = 50_000_000_000u64;
        let ws_opt = [3u8, 3, 7, 0]; // Window Scale shift=7 (×128) + EOL pad
        let req = b"GET /ok HTTP/1.1\r\nHost: api.local\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let pkts = vec![
            eth_ipv4_tcp_full(
                1,
                t0,
                c,
                s,
                52000,
                80,
                1000,
                0,
                TcpFlags::SYN,
                512,
                &ws_opt,
                &[],
            ),
            eth_ipv4_tcp_full(
                2,
                t0 + 7_000_000,
                s,
                c,
                80,
                52000,
                5000,
                1001,
                TcpFlags::SYN | TcpFlags::ACK,
                512,
                &ws_opt,
                &[],
            ),
            eth_ipv4_tcp_full(
                3,
                t0 + 14_000_000,
                c,
                s,
                52000,
                80,
                1001,
                5001,
                TcpFlags::ACK,
                512,
                &[],
                &[],
            ),
            eth_ipv4_tcp_full(
                4,
                t0 + 15_000_000,
                c,
                s,
                52000,
                80,
                1001,
                5001,
                TcpFlags::PSH | TcpFlags::ACK,
                512,
                &[],
                req,
            ),
            // Retransmission of frame #4
            eth_ipv4_tcp_full(
                5,
                t0 + 25_000_000,
                c,
                s,
                52000,
                80,
                1001,
                5001,
                TcpFlags::PSH | TcpFlags::ACK,
                512,
                &[],
                req,
            ),
            // Response ACKing frame #4/#5
            eth_ipv4_tcp_full(
                6,
                t0 + 40_000_000,
                s,
                c,
                80,
                52000,
                5001,
                1001 + req.len() as u32,
                TcpFlags::PSH | TcpFlags::ACK,
                0,
                &[],
                resp,
            ),
        ];

        let flows = analyze_packets(&pkts);
        assert_eq!(flows.len(), 1);
        let all_pkts: Vec<_> = flows[0]
            .stages
            .iter()
            .flat_map(|s| s.packets.iter())
            .collect();
        // Frame 3: 3-way handshake ACK has iRTT=14.00ms, Relative Seq=1, Relative Ack=1, Calculated Window=65536
        let f3_l4 = all_pkts[2]
            .layers
            .iter()
            .find(|l| l.level == wirefin_core::LayerLevel::L4)
            .unwrap();
        assert!(
            f3_l4
                .fields
                .iter()
                .any(|f| f.name == "Initial RTT (iRTT)" && f.value == "14.00ms")
        );
        assert!(
            f3_l4
                .fields
                .iter()
                .any(|f| f.name == "Relative Seq" && f.value == "1")
        );
        assert!(
            f3_l4
                .fields
                .iter()
                .any(|f| f.name == "Relative Ack" && f.value == "1")
        );
        assert!(
            f3_l4
                .fields
                .iter()
                .any(|f| f.name == "Calculated Window" && f.value == "65536 (raw 512 × 128)")
        );

        // Frame 4: Bytes in Flight
        let f4_l4 = all_pkts[3]
            .layers
            .iter()
            .find(|l| l.level == wirefin_core::LayerLevel::L4)
            .unwrap();
        assert!(
            f4_l4
                .fields
                .iter()
                .any(|f| f.name == "Bytes in Flight" && f.value == format!("{} B", req.len()))
        );

        // Frame 5: Retransmission of Frame #4
        let f5_l4 = all_pkts[4]
            .layers
            .iter()
            .find(|l| l.level == wirefin_core::LayerLevel::L4)
            .unwrap();
        assert!(f5_l4.fields.iter().any(|f| f.name == "TCP Analysis" && f.value.contains("Retransmission of Frame #4")));

        // Frame 6: Zero Window + ACKs Frame + L7 Request in Frame #4 + Response Time 25.00ms
        let f6_l4 = all_pkts[5]
            .layers
            .iter()
            .find(|l| l.level == wirefin_core::LayerLevel::L4)
            .unwrap();
        assert!(
            f6_l4
                .fields
                .iter()
                .any(|f| f.name == "Calculated Window" && f.value == "0 (Zero Window)")
        );
        assert!(
            f6_l4
                .fields
                .iter()
                .any(|f| f.name == "TCP Analysis" && f.value.contains("ACKs Frame #"))
        );
        let f6_l7 = all_pkts[5]
            .layers
            .iter()
            .find(|l| l.level == wirefin_core::LayerLevel::L7)
            .unwrap();
        assert!(
            f6_l7
                .fields
                .iter()
                .any(|f| f.name == "Request in Frame" && f.value == "#4")
        );
        assert!(
            f6_l7
                .fields
                .iter()
                .any(|f| f.name == "Response Time" && f.value == "25.00ms")
        );
    }

    #[test]
    fn correlates_gb28181_sip_sdp_to_tcp_rtp_avp_ps_and_udp_rtp_loss_stats() {
        let cam = [10, 0, 0, 50];
        let nvr = [10, 0, 0, 10];
        let t0 = 60_000_000_000u64;

        // 1) GB/T 28181 SIP INVITE over UDP/5088 announcing TCP/RTP/AVP port 30000, PT 96 PS/90000, y=0183000018
        let sdp = concat!(
            "v=0\r\n",
            "o=34020000001320000001 0 0 IN IP4 10.0.0.10\r\n",
            "s=Play\r\n",
            "c=IN IP4 10.0.0.10\r\n",
            "t=0 0\r\n",
            "m=video 30000 TCP/RTP/AVP 96\r\n",
            "a=rtpmap:96 PS/90000\r\n",
            "a=recvonly\r\n",
            "y=0183000018\r\n"
        );
        let invite = format!(
            "INVITE sip:34020000001320000001@10.0.0.50:5088 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.10:5088;branch=z9hG4bK-gb1\r\nCall-ID: gb-media-1\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
            sdp.len()
        );

        let build_tcp_rtp_ps = |seq: u16, rtp_ts: u32| -> Vec<u8> {
            let mut rtp = vec![0x80, 96 | 0x80]; // V=2, PT=96, M=1
            rtp.extend_from_slice(&seq.to_be_bytes());
            rtp.extend_from_slice(&rtp_ts.to_be_bytes());
            rtp.extend_from_slice(&183_000_018u32.to_be_bytes()); // matches y=0183000018
            rtp.extend_from_slice(&[0x00, 0x00, 0x01, 0xba, 0x44, 0x00, 0x04, 0x00]); // MPEG-PS Pack Header
            let mut framed = Vec::with_capacity(2 + rtp.len());
            framed.extend_from_slice(&(rtp.len() as u16).to_be_bytes());
            framed.extend_from_slice(&rtp);
            framed
        };

        // 2) Standalone UDP RTP+RTCP flow with packet loss (seq 1, 2, 5 -> 2 lost out of 5 = 40%)
        let build_udp_rtp = |seq: u16, rtp_ts: u32| -> Vec<u8> {
            let mut rtp = vec![0x80, 0]; // V=2, PT=0 (PCMU/8000)
            rtp.extend_from_slice(&seq.to_be_bytes());
            rtp.extend_from_slice(&rtp_ts.to_be_bytes());
            rtp.extend_from_slice(&0xdead_beefu32.to_be_bytes());
            rtp.extend_from_slice(&[0xff; 16]);
            rtp
        };
        let mut rtcp_rr = vec![0x81, 201, 0, 7]; // V=2, RC=1, PT=201 (RR), len=7 (32 bytes)
        rtcp_rr.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        rtcp_rr.extend_from_slice(&0xdead_beefu32.to_be_bytes());
        rtcp_rr.push(64); // 25% fraction lost
        rtcp_rr.extend_from_slice(&[0, 0, 2]); // cumulative lost = 2
        rtcp_rr.extend_from_slice(&[0; 4]); // ext highest seq
        rtcp_rr.extend_from_slice(&42u32.to_be_bytes()); // jitter = 42
        rtcp_rr.extend_from_slice(&[0; 8]); // LSR + DLSR

        let pkts = vec![
            eth_ipv4_udp(1, t0, nvr, cam, 5088, 5088, invite.as_bytes()),
            eth_ipv4_tcp(
                2,
                t0 + 10_000_000,
                cam,
                nvr,
                45000,
                30000,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &build_tcp_rtp_ps(100, 90000),
            ),
            eth_ipv4_tcp(
                3,
                t0 + 50_000_000,
                cam,
                nvr,
                45000,
                30000,
                23,
                TcpFlags::PSH | TcpFlags::ACK,
                &build_tcp_rtp_ps(101, 93600),
            ),
            // Standalone UDP RTP with loss
            eth_ipv4_udp(
                4,
                t0 + 100_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 21],
                40000,
                40002,
                &build_udp_rtp(1, 160),
            ),
            eth_ipv4_udp(
                5,
                t0 + 120_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 21],
                40000,
                40002,
                &build_udp_rtp(2, 320),
            ),
            eth_ipv4_udp(
                6,
                t0 + 180_000_000,
                [10, 0, 0, 20],
                [10, 0, 0, 21],
                40000,
                40002,
                &build_udp_rtp(5, 800),
            ),
            eth_ipv4_udp(
                7,
                t0 + 200_000_000,
                [10, 0, 0, 21],
                [10, 0, 0, 20],
                40002,
                40000,
                &rtcp_rr,
            ),
        ];

        let flows = analyze_packets(&pkts);
        assert_eq!(flows.len(), 3);

        // Verify TCP/RTP/AVP GB/T 28181 flow was auto-correlated
        let gb_flow = flows
            .iter()
            .find(|f| f.key.proto == wirefin_core::TransportProto::Tcp)
            .unwrap();
        assert_eq!(gb_flow.app_proto, wirefin_core::AppProto::Rtp);
        assert!(gb_flow.title.contains("RTP video PS/90000"));
        assert!(gb_flow.title.contains("0183000018"));
        let p0 = &gb_flow.stages[0].packets[0];
        assert_eq!(p0.layers[0].level, wirefin_core::LayerLevel::L7);
        assert!(p0.layers[0].title.starts_with("TCP/RTP"));
        assert!(
            p0.layers[0]
                .fields
                .iter()
                .any(|f| f.name == "Media Payload" && f.value == "MPEG-PS Pack")
        );
        assert!(
            p0.layers[0]
                .fields
                .iter()
                .any(|f| f.name == "SIP Call-ID" && f.value == "gb-media-1")
        );
        assert!(
            p0.layers[0]
                .fields
                .iter()
                .any(|f| f.name == "SIP Signaling Flow")
        );
        assert!(
            p0.layers[0]
                .fields
                .iter()
                .any(|f| f.name == "SSRC" && f.value.contains("GB28181 0183000018"))
        );

        // Verify standalone UDP RTP+RTCP flow detected with loss > 5% error escalation
        let udp_rtp = flows
            .iter()
            .find(|f| f.key.client.port == 40000 || f.key.server.port == 40000)
            .unwrap();
        assert_eq!(udp_rtp.app_proto, wirefin_core::AppProto::Rtp);
        assert_eq!(udp_rtp.severity, Severity::Error);
        assert_eq!(udp_rtp.flag_text.as_deref(), Some("RTP LOSS"));
        let rtp_pkt = &udp_rtp.stages[0].packets[0];
        assert!(
            rtp_pkt.layers[0]
                .fields
                .iter()
                .any(|f| f.name == "RTP Stream Stats" && f.value.contains("2 lost"))
        );
        let rtcp_pkt = &udp_rtp.stages[0].packets[3];
        assert!(rtcp_pkt.layers[0].title.starts_with("RTCP (RR)"));
        assert!(
            rtcp_pkt.layers[0]
                .fields
                .iter()
                .any(|f| f.name == "Cumulative Lost" && f.value == "2")
        );
        assert!(
            rtcp_pkt.layers[0]
                .fields
                .iter()
                .any(|f| f.name == "Interarrival Jitter" && f.value == "42")
        );
    }

    #[test]
    fn classifies_icmp_icmpv6_igmp_and_arp_instead_of_other() {
        // 1. Ethernet + IPv6 (fe80::1 -> ff02::1) + ICMPv6 Router Advertisement (type 134)
        let mut icmpv6_frame = Vec::new();
        icmpv6_frame.extend_from_slice(&[0x33, 0x33, 0x00, 0x00, 0x00, 0x01]);
        icmpv6_frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        icmpv6_frame.extend_from_slice(&0x86DDu16.to_be_bytes());
        icmpv6_frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // v6
        icmpv6_frame.extend_from_slice(&16u16.to_be_bytes()); // payload len
        icmpv6_frame.push(58); // ICMPv6
        icmpv6_frame.push(255); // Hop Limit
        icmpv6_frame.extend_from_slice(&[
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x10, 0x0d, 0xe5, 0x25, 0x1b, 0x91, 0x84, 0xc6,
        ]);
        icmpv6_frame.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        icmpv6_frame.extend_from_slice(&[134, 0, 0x12, 0x34, 64, 0, 0x07, 0x08]);
        icmpv6_frame.extend_from_slice(&[0; 8]);

        // 2. Ethernet + IPv4 + ICMPv4 Echo Request (type 8)
        let mut icmp4_frame = Vec::new();
        icmp4_frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        icmp4_frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        icmp4_frame.extend_from_slice(&0x0800u16.to_be_bytes());
        icmp4_frame.extend_from_slice(&[
            0x45, 0x00, 0x00, 28, 0x00, 0x01, 0x00, 0x00, 64, 1, 0, 0, 192, 168, 1, 10, 8, 8, 8, 8,
        ]);
        icmp4_frame.extend_from_slice(&[8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01]);

        // 3. Ethernet + IPv4 + IGMPv2 Membership Report (proto 2, type 0x16)
        let mut igmp_frame = Vec::new();
        igmp_frame.extend_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);
        igmp_frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        igmp_frame.extend_from_slice(&0x0800u16.to_be_bytes());
        igmp_frame.extend_from_slice(&[
            0x45, 0x00, 0x00, 28, 0x00, 0x02, 0x00, 0x00, 1, 2, 0, 0, 192, 168, 1, 10, 224, 0, 0,
            251,
        ]);
        igmp_frame.extend_from_slice(&[0x16, 0x00, 0x00, 0x00, 224, 0, 0, 251]);

        // 4. Ethernet + ARP Request (Who has 192.168.1.1? Tell 192.168.1.10)
        let mut arp_frame = Vec::new();
        arp_frame.extend_from_slice(&[0xff; 6]);
        arp_frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        arp_frame.extend_from_slice(&0x0806u16.to_be_bytes());
        arp_frame.extend_from_slice(&[
            0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 192, 168,
            1, 10, 0, 0, 0, 0, 0, 0, 192, 168, 1, 1,
        ]);

        let mk_raw = |id: u64, data: Vec<u8>, ts: u64| RawPacket {
            id: PacketId(id),
            wire_len: data.len() as u32,
            data: data.into(),
            timestamp_ns: ts,
            link_type: LinkType::Ethernet,
            iface: None,
            process: None,
            capture_node: None,
        };
        let flows = analyze_packets(&[
            mk_raw(1, icmpv6_frame, 1_000),
            mk_raw(2, icmp4_frame, 2_000),
            mk_raw(3, igmp_frame, 3_000),
            mk_raw(4, arp_frame, 4_000),
        ]);
        assert_eq!(flows.len(), 4);

        let f_v6 = flows
            .iter()
            .find(|f| f.app_proto == wirefin_core::AppProto::Icmpv6)
            .expect("ICMPv6 flow");
        assert!(f_v6.title.contains("Router Advertisement"));

        let f_v4 = flows
            .iter()
            .find(|f| f.app_proto == wirefin_core::AppProto::Icmp)
            .expect("ICMPv4 flow");
        assert!(f_v4.title.contains("Echo Request"));

        let f_igmp = flows
            .iter()
            .find(|f| f.app_proto == wirefin_core::AppProto::Igmp)
            .expect("IGMP flow");
        assert!(f_igmp.title.contains("Membership Report"));

        let f_arp = flows
            .iter()
            .find(|f| f.app_proto == wirefin_core::AppProto::Arp)
            .expect("ARP flow");
        assert!(f_arp.title.contains("Who has 192.168.1.1"));
    }

    #[test]
    fn analyzes_routing_and_control_plane_protocols_end_to_end() {
        use wirefin_core::AppProto;

        let eth_ip = |id: u64, ts: u64, proto: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8]| {
            let mut f = Vec::new();
            f.extend_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0x05]);
            f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
            f.extend_from_slice(&0x0800u16.to_be_bytes());
            f.push(0x45);
            f.push(0x00);
            f.extend_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
            f.extend_from_slice(&[0, 1, 0, 0, 1, proto, 0, 0]);
            f.extend_from_slice(&src);
            f.extend_from_slice(&dst);
            f.extend_from_slice(l4);
            let len = f.len() as u32;
            RawPacket {
                id: PacketId(id),
                timestamp_ns: ts,
                link_type: LinkType::Ethernet,
                wire_len: len,
                data: Arc::from(f),
                process: None,
                iface: Some("eth0".to_string()),
                capture_node: None,
            }
        };

        let eth_8023 = |id: u64, ts: u64, dst_mac: [u8; 6], src_mac: [u8; 6], payload: &[u8]| {
            let mut f = Vec::new();
            f.extend_from_slice(&dst_mac);
            f.extend_from_slice(&src_mac);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            f.extend_from_slice(payload);
            let len = f.len() as u32;
            RawPacket {
                id: PacketId(id),
                timestamp_ns: ts,
                link_type: LinkType::Ethernet,
                wire_len: len,
                data: Arc::from(f),
                process: None,
                iface: Some("eth0".to_string()),
                capture_node: None,
            }
        };

        // 1. OSPF Hello
        let mut ospf = vec![2, 1, 0, 44, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        ospf.extend_from_slice(&[0; 8]);
        ospf.extend_from_slice(&[255, 255, 255, 0, 0, 10, 0x02, 1, 0, 0, 0, 40]);
        ospf.extend_from_slice(&[10, 0, 0, 1, 0, 0, 0, 0]);
        let p_ospf = eth_ip(1, 1000, 89, [10, 0, 0, 1], [224, 0, 0, 5], &ospf);

        // 2. BGP OPEN + NOTIFICATION
        let mut bgp_open = vec![0xff; 16];
        bgp_open.extend_from_slice(&29u16.to_be_bytes());
        bgp_open.extend_from_slice(&[1, 4, 0xfd, 0xe9, 0, 180, 10, 0, 0, 1, 0]);
        let mut bgp_notif = vec![0xff; 16];
        bgp_notif.extend_from_slice(&21u16.to_be_bytes());
        bgp_notif.extend_from_slice(&[3, 6, 2]);
        let p_bgp1 = eth_ipv4_tcp(
            2,
            2000,
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            50123,
            179,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            &bgp_open,
        );
        let p_bgp2 = eth_ipv4_tcp(
            3,
            2100,
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            179,
            50123,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            &bgp_notif,
        );

        // 3. IS-IS L2 LSP with Overload bit + Hostname
        let mut isis = vec![0xfe, 0xfe, 0x03, 0x83, 27, 1, 0, 20, 1, 0, 0];
        isis.extend_from_slice(&[
            0, 39, 0x04, 0xb0, 0x19, 0x21, 0x68, 0x00, 0x10, 0x01, 0x00, 0x00,
        ]);
        isis.extend_from_slice(&[0, 0, 0, 5, 0xab, 0xcd, 0x07]);
        isis.extend_from_slice(&[137, 7, b'c', b'o', b'r', b'e', b'-', b'r', b'1']);
        let p_isis = eth_8023(
            4,
            3000,
            [0x01, 0x80, 0xc2, 0x00, 0x00, 0x15],
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            &isis,
        );

        // 4. BFD Down
        let mut bfd = [0u8; 24];
        bfd[0] = (1 << 5) | 1; // Control Detection Time Expired
        bfd[1] = 1 << 6; // Down
        bfd[2] = 3;
        bfd[3] = 24;
        bfd[4..8].copy_from_slice(&0x1111u32.to_be_bytes());
        let p_bfd = eth_ipv4_udp(5, 4000, [10, 0, 0, 1], [10, 0, 0, 2], 49152, 3784, &bfd);

        // 5. VRRPv2 Priority 0
        let vrrp = [0x21, 10, 0, 1, 0, 1, 0, 0, 192, 168, 1, 254];
        let p_vrrp = eth_ip(6, 5000, 112, [192, 168, 1, 2], [224, 0, 0, 18], &vrrp);

        // 6. EIGRP Hello
        let eigrp = [2, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100];
        let p_eigrp = eth_ip(7, 6000, 88, [10, 0, 0, 1], [224, 0, 0, 10], &eigrp);

        // 7. GRE
        let gre = [0x20, 0x00, 0x08, 0x00, 0, 0, 0, 99];
        let p_gre = eth_ip(8, 7000, 47, [10, 0, 0, 1], [10, 0, 0, 2], &gre);

        // 8. IPsec ESP
        let esp = [0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 1, 1, 2, 3, 4];
        let p_esp = eth_ip(9, 8000, 50, [10, 0, 0, 1], [10, 0, 0, 2], &esp);

        // 9. PIMv2 Hello
        let pim = [0x20, 0, 0, 0, 0, 1, 0, 2, 0, 105];
        let p_pim = eth_ip(10, 9000, 103, [10, 0, 0, 1], [224, 0, 0, 13], &pim);

        // 10. LLDP
        let mut lldp = Vec::new();
        lldp.extend_from_slice(&[0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]);
        lldp.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        lldp.extend_from_slice(&0x88CCu16.to_be_bytes());
        lldp.extend_from_slice(&((5u16 << 9) | 7).to_be_bytes());
        lldp.extend_from_slice(b"sw-01-a");
        lldp.extend_from_slice(&0u16.to_be_bytes());
        let p_lldp = RawPacket {
            id: PacketId(11),
            timestamp_ns: 10000,
            link_type: LinkType::Ethernet,
            wire_len: lldp.len() as u32,
            data: Arc::from(lldp),
            process: None,
            iface: Some("eth0".to_string()),
            capture_node: None,
        };

        // 11. RSTP
        let mut stp = vec![0x42, 0x42, 0x03, 0, 0, 2, 0x02, 0x3c];
        stp.extend_from_slice(&[0x80, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        stp.extend_from_slice(&20000u32.to_be_bytes());
        stp.extend_from_slice(&[0x80, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        stp.extend_from_slice(&[0x80, 0x01, 0, 0, 20, 0, 2, 0, 15, 0]);
        let p_stp = eth_8023(
            12,
            11000,
            [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00],
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            &stp,
        );

        let flows = analyze_packets(&[
            p_ospf, p_bgp1, p_bgp2, p_isis, p_bfd, p_vrrp, p_eigrp, p_gre, p_esp, p_pim, p_lldp,
            p_stp,
        ]);

        let by_proto = |p: AppProto| {
            flows
                .iter()
                .find(|f| f.app_proto == p)
                .expect("flow missing")
        };

        assert!(by_proto(AppProto::Ospf).title.contains("OSPFv2 Hello"));
        let f_bgp = by_proto(AppProto::Bgp);
        assert_eq!(f_bgp.severity, Severity::Error);
        assert_eq!(f_bgp.flag_text.as_deref(), Some("BGP NOTIF"));
        let f_isis = by_proto(AppProto::Isis);
        assert_eq!(f_isis.service_name, "core-r1");
        assert_eq!(f_isis.severity, Severity::Warn);
        let f_bfd = by_proto(AppProto::Bfd);
        assert_eq!(f_bfd.severity, Severity::Error);
        assert_eq!(f_bfd.flag_text.as_deref(), Some("BFD DOWN"));
        let f_vrrp = by_proto(AppProto::Vrrp);
        assert_eq!(f_vrrp.severity, Severity::Warn);
        assert!(by_proto(AppProto::Eigrp).title.contains("EIGRP Hello"));
        assert!(by_proto(AppProto::Gre).title.contains("GRE"));
        assert!(by_proto(AppProto::Ipsec).title.contains("IPsec ESP"));
        assert!(by_proto(AppProto::Pim).title.contains("PIMv2 Hello"));
        let f_lldp = by_proto(AppProto::Lldp);
        assert_eq!(f_lldp.service_name, "sw-01-a");
        let f_stp = by_proto(AppProto::Stp);
        assert!(f_stp.service_name.starts_with("RSTP "));
        assert!(f_stp.title.contains("RSTP"));
    }

    #[test]
    fn multi_node_isolates_identical_five_tuple_without_false_retrans_and_roundtrips_pcapng() {
        let c = [10, 0, 1, 10];
        let s = [10, 0, 2, 20];
        let p1_gw = eth_ipv4_tcp(
            1,
            1_000_000_000,
            c,
            s,
            51000,
            8080,
            1000,
            TcpFlags::SYN,
            b"",
        );
        let p2_gw = eth_ipv4_tcp(
            2,
            1_004_000_000,
            s,
            c,
            8080,
            51000,
            2000,
            TcpFlags::SYN | TcpFlags::ACK,
            b"",
        );
        let p3_gw = eth_ipv4_tcp(
            3,
            1_006_000_000,
            c,
            s,
            51000,
            8080,
            1001,
            TcpFlags::PSH | TcpFlags::ACK,
            b"GET /orders HTTP/1.1\r\nHost: order-svc\r\n\r\n",
        );

        // Same 5-tuple observed on order-02 with +50ms clock skew
        let skew_ns = 50_000_000u64;
        let p1_ord = eth_ipv4_tcp(
            4,
            1_002_000_000 + skew_ns,
            c,
            s,
            51000,
            8080,
            1000,
            TcpFlags::SYN,
            b"",
        );
        let p2_ord = eth_ipv4_tcp(
            5,
            1_002_500_000 + skew_ns,
            s,
            c,
            8080,
            51000,
            2000,
            TcpFlags::SYN | TcpFlags::ACK,
            b"",
        );
        let p3_ord = eth_ipv4_tcp(
            6,
            1_008_000_000 + skew_ns,
            c,
            s,
            51000,
            8080,
            1001,
            TcpFlags::PSH | TcpFlags::ACK,
            b"GET /orders HTTP/1.1\r\nHost: order-svc\r\n\r\n",
        );

        let mut gw_pkts = vec![p1_gw, p2_gw, p3_gw];
        let mut ord_pkts = vec![p1_ord, p2_ord, p3_ord];
        tag_packets_with_node(&mut gw_pkts, "gw-01");
        tag_packets_with_node(&mut ord_pkts, "order-02");
        let mut combined = Vec::new();
        combined.extend(gw_pkts);
        combined.extend(ord_pkts);

        // Verify pcapng round-trip preserves capture_node
        let bytes = write_pcapng(&combined);
        let reloaded = read_capture(&bytes).expect("read_capture");
        assert_eq!(reloaded.len(), 6);
        assert_eq!(reloaded[0].capture_node.as_deref(), Some("gw-01"));
        assert_eq!(reloaded[3].capture_node.as_deref(), Some("order-02"));

        // Analyze combined packets: must produce 2 isolated flows with ZERO false retransmissions!
        let flows = analyze_packets(&reloaded);
        assert_eq!(flows.len(), 2);
        assert!(flows.iter().all(|f| f.severity == Severity::Ok));
        for flow in &flows {
            for stage in &flow.stages {
                for pkt in &stage.packets {
                    assert_ne!(
                        pkt.direction,
                        wirefin_core::Direction::Retransmission,
                        "dual-vantage packet must not be flagged as retransmission"
                    );
                }
            }
        }

        // Verify dual-vantage clock offset estimation (~ -50ms for order-02 relative to anchor gw-01)
        let offsets = estimate_dual_vantage_clock_offsets(&flows);
        assert_eq!(offsets.get("gw-01").copied(), Some(0));
        let ord_off = offsets.get("order-02").copied().expect("order-02 offset");
        assert!(
            (ord_off + 50_000_000).abs() < 2_000_000,
            "expected ~ -50ms offset, got {ord_off}ns"
        );
    }

    #[test]
    fn ssh_sessions_never_misclassify_as_http() {
        let client = [10, 0, 0, 10];
        let server = [10, 0, 0, 20];
        let t0 = 1_700_000_000_000_000_000u64;

        // Simulated SSH aes-gcm@openssh.com packet colliding with HTTP/2 FRAME_DATA (type 0x00).
        let mut ssh_data = vec![0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
        ssh_data.resize(9 + 512 + 32, 0xaa);
        // Also craft a fake exact-length WINDOW_UPDATE-like frame (13 bytes) to prove port-22 and
        // banner locking protect against even rarer single-packet binary collisions.
        let fake_wu = [0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00];

        let pkts = vec![
            // Case 1: mid-stream capture on port 22 (no banner captured)
            eth_ipv4_tcp(
                1,
                t0,
                client,
                server,
                59902,
                22,
                100,
                TcpFlags::PSH | TcpFlags::ACK,
                &ssh_data,
            ),
            eth_ipv4_tcp(
                2,
                t0 + 1_000_000,
                server,
                client,
                22,
                59902,
                200,
                TcpFlags::PSH | TcpFlags::ACK,
                &fake_wu,
            ),
            // Case 2: SSH on custom port 2222 with RFC 4253 banner
            eth_ipv4_tcp(
                3,
                t0,
                client,
                server,
                59903,
                2222,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                b"SSH-2.0-OpenSSH_9.6\r\n",
            ),
            eth_ipv4_tcp(
                4,
                t0 + 1_000_000,
                server,
                client,
                2222,
                59903,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                b"SSH-2.0-OpenSSH_9.6p1\r\n",
            ),
            eth_ipv4_tcp(
                5,
                t0 + 2_000_000,
                server,
                client,
                2222,
                59903,
                24,
                TcpFlags::PSH | TcpFlags::ACK,
                &ssh_data,
            ),
            eth_ipv4_tcp(
                6,
                t0 + 3_000_000,
                server,
                client,
                2222,
                59903,
                577,
                TcpFlags::PSH | TcpFlags::ACK,
                &fake_wu,
            ),
        ];

        let flows = analyze_packets(&pkts);
        assert_eq!(flows.len(), 2);
        for flow in &flows {
            assert_eq!(flow.app_proto, wirefin_core::AppProto::Tcp);
            assert!(
                flow.stages
                    .iter()
                    .all(|st| !matches!(st.kind, StageKind::HttpExchange { .. })),
                "SSH flow {} unexpectedly created an HttpExchange stage",
                flow.title
            );
        }
    }

    #[test]
    fn demo_topology_fixture_builds_multi_node_traces_and_layers() {
        let pkts = build_demo_topology_packets();
        let bytes = write_pcapng(&pkts);
        let reloaded = read_capture(&bytes).expect("read_capture demo-topology");
        let flows = analyze_packets(&reloaded);

        assert!(
            flows.len() >= 18,
            "expected rich multi-service flows, got {}",
            flows.len()
        );
        let offsets = estimate_dual_vantage_clock_offsets(&flows);
        assert!(
            offsets.len() >= 2,
            "expected dual-vantage clock offsets, got {offsets:?}"
        );

        let empty_txs = std::collections::HashMap::new();
        let traces = list_all_traces(&flows, &empty_txs);
        assert!(
            traces.len() >= 2,
            "expected sw8 + W3C traces, got {}",
            traces.len()
        );

        let topo = build_service_topology(&flows, &empty_txs, &TopologyOptions::default());
        assert!(
            topo.nodes.len() >= 8,
            "expected >= 8 topology nodes, got {}",
            topo.nodes.len()
        );
        assert!(
            topo.edges.len() >= 8,
            "expected >= 8 topology edges, got {}",
            topo.edges.len()
        );
        assert!(
            topo.edges.iter().any(|e| e.error_count > 0),
            "expected error edge in checkout failure cascade"
        );
    }

    #[test]
    fn dedups_linux_any_docker_veth_bridge_and_gso_without_dropping_real_retrans() {
        use std::sync::Arc;
        use wirefin_core::{LinkType, PacketId, RawPacket};

        fn sll2_ipv4_tcp(
            id: u64,
            ts_ns: u64,
            ifindex: u32,
            pkt_type: u8,
            ttl: u8,
            ip_id: u16,
            src_ip: [u8; 4],
            dst_ip: [u8; 4],
            sport: u16,
            dport: u16,
            seq: u32,
            ack: u32,
            flags: u8,
            tcp_csum: u16,
            payload: &[u8],
            node: &str,
        ) -> RawPacket {
            let ip_len = 20 + 20 + payload.len();
            let mut buf = vec![0u8; 20 + ip_len];
            buf[0..2].copy_from_slice(&0x0800u16.to_be_bytes());
            buf[4..8].copy_from_slice(&ifindex.to_be_bytes());
            buf[10] = pkt_type;
            buf[20] = 0x45;
            buf[22..24].copy_from_slice(&(ip_len as u16).to_be_bytes());
            buf[24..26].copy_from_slice(&ip_id.to_be_bytes());
            buf[28] = ttl;
            buf[29] = 6;
            buf[32..36].copy_from_slice(&src_ip);
            buf[36..40].copy_from_slice(&dst_ip);
            buf[40..42].copy_from_slice(&sport.to_be_bytes());
            buf[42..44].copy_from_slice(&dport.to_be_bytes());
            buf[44..48].copy_from_slice(&seq.to_be_bytes());
            buf[48..52].copy_from_slice(&ack.to_be_bytes());
            buf[52] = 0x50;
            buf[53] = flags;
            buf[54..56].copy_from_slice(&65535u16.to_be_bytes());
            buf[56..58].copy_from_slice(&tcp_csum.to_be_bytes());
            buf[60..].copy_from_slice(payload);
            let wire_len = buf.len() as u32;
            RawPacket {
                id: PacketId(id),
                timestamp_ns: ts_ns,
                link_type: LinkType::LinuxSll2,
                wire_len,
                data: Arc::from(buf),
                process: None,
                iface: Some("any".to_string()),
                capture_node: Some(node.to_string()),
            }
        }

        let t0 = 1_700_000_000_000_000_000u64;
        let c = [172, 27, 0, 27];
        let s = [172, 27, 0, 9];
        let req = b"POST /inner/v1/resolve HTTP/1.1\r\nHost: svc\r\nContent-Length: 0\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

        // Same host (node-a) sees request on veth (ifindex=11), docker0 (ifindex=4), and eth0 (ifindex=2, TTL-1, updated csum).
        // Plus a genuine retransmission 25ms later on veth (ifindex=11) with a new IP ID!
        // Plus node-b observes the exact same 5-tuple 100us later — must stay isolated as a second flow!
        let pkts = vec![
            sll2_ipv4_tcp(
                1, t0, 11, 0, 64, 100, c, s, 50000, 8080, 1, 1, 0x18, 0x0011, req, "node-a",
            ),
            sll2_ipv4_tcp(
                2,
                t0 + 30_000,
                4,
                0,
                64,
                100,
                c,
                s,
                50000,
                8080,
                1,
                1,
                0x18,
                0xbeef,
                req,
                "node-a",
            ),
            sll2_ipv4_tcp(
                3,
                t0 + 60_000,
                2,
                4,
                63,
                100,
                c,
                s,
                50000,
                8080,
                1,
                1,
                0x18,
                0xbeef,
                req,
                "node-a",
            ),
            sll2_ipv4_tcp(
                4,
                t0 + 2_000_000,
                11,
                4,
                64,
                200,
                s,
                c,
                8080,
                50000,
                1,
                1 + req.len() as u32,
                0x18,
                0x0022,
                resp,
                "node-a",
            ),
            sll2_ipv4_tcp(
                5,
                t0 + 2_040_000,
                4,
                4,
                64,
                200,
                s,
                c,
                8080,
                50000,
                1,
                1 + req.len() as u32,
                0x18,
                0xcafe,
                resp,
                "node-a",
            ),
            // Real retransmission on same interface (ifindex=11) 25ms later
            sll2_ipv4_tcp(
                6,
                t0 + 25_000_000,
                11,
                0,
                64,
                101,
                c,
                s,
                50000,
                8080,
                1,
                1,
                0x18,
                0x0011,
                req,
                "node-a",
            ),
            // Distinct capture node observing the same 5-tuple within 100us must NOT be deduped against node-a
            sll2_ipv4_tcp(
                7,
                t0 + 100_000,
                2,
                0,
                63,
                100,
                c,
                s,
                50000,
                8080,
                1,
                1,
                0x18,
                0xbeef,
                req,
                "node-b",
            ),
            sll2_ipv4_tcp(
                8,
                t0 + 2_100_000,
                2,
                4,
                64,
                200,
                s,
                c,
                8080,
                50000,
                1,
                1 + req.len() as u32,
                0x18,
                0xcafe,
                resp,
                "node-b",
            ),
        ];

        let flows = analyze_packets(&pkts);
        assert_eq!(
            flows.len(),
            2,
            "node-a and node-b must remain distinct flows"
        );

        let flow_a = flows
            .iter()
            .find(|f| f.capture_node.as_deref() == Some("node-a"))
            .unwrap();
        assert_eq!(
            flow_a.packet_count(),
            3,
            "veth+docker0+eth0 copies must collapse to 3 logical frames (req, resp, real retrans)"
        );
        let retrans_a = flow_a
            .stages
            .iter()
            .flat_map(|s| s.packets.iter())
            .filter(|p| p.direction == wirefin_core::Direction::Retransmission)
            .count();
        assert_eq!(
            retrans_a, 1,
            "only the genuine 25ms retransmission should count"
        );

        let flow_b = flows
            .iter()
            .find(|f| f.capture_node.as_deref() == Some("node-b"))
            .unwrap();
        assert_eq!(flow_b.packet_count(), 2);
        let retrans_b = flow_b
            .stages
            .iter()
            .flat_map(|s| s.packets.iter())
            .filter(|p| p.direction == wirefin_core::Direction::Retransmission)
            .count();
        assert_eq!(retrans_b, 0);
    }
}
