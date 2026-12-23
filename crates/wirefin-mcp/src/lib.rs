//! Wirefin headless MCP server over stdio JSON-RPC 2.0.

pub mod json;
pub mod server;

pub use server::{McpServer, TOOL_NAMES};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use wirefin_analyzer::build_demo_packets;
    use wirefin_core::{LinkType, PacketId, RawPacket};
    use wirefin_protocol::{ReassembledStream, StreamSegment, TcpFlags};

    fn make_eth_ipv4_tcp(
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
            process: None,
            iface: Some("en0".to_string()),
        }
    }

    fn make_mysql_pkt(seq_id: u8, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = Vec::with_capacity(4 + len);
        out.push((len & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(seq_id);
        out.extend_from_slice(payload);
        out
    }

    fn make_stream(pid: u64, ts_ns: u64, data: &[u8]) -> ReassembledStream {
        ReassembledStream {
            direction: None,
            bytes: data.to_vec(),
            segments: vec![StreamSegment {
                packet_id: PacketId(pid),
                frame_no: pid,
                timestamp_ns: ts_ns,
                stream_start: 0,
                stream_end: data.len(),
                frame_offset: 0,
            }],
            retransmit_count: 0,
            out_of_order_count: 0,
            gap_count: 0,
        }
    }

    #[test]
    fn initialize_and_list_tools() {
        let mut srv = McpServer::new();
        let init = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
            .expect("initialize replies");
        assert!(init.contains("\"protocolVersion\":\"2024-11-05\""));
        assert!(init.contains("\"wirefin-mcp\""));

        assert!(
            srv.handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
                .is_none()
        );

        let list = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .expect("tools/list replies");
        assert_eq!(TOOL_NAMES.len(), 12);
        for name in TOOL_NAMES {
            assert!(list.contains(name), "missing tool {name}");
        }
    }

    #[test]
    fn tool_calls_query_demo_flows_layers_hex_and_compare() {
        let mut srv = McpServer::new();
        srv.load_packets("demo", &build_demo_packets());
        assert!(srv.flows.len() >= 2);
        let f1 = srv.flows[0].id.0;
        let f2 = srv.flows[1].id.0;
        let p1 = srv.flows[0].stages[0].packets[0].frame_no;

        let flows_reply = srv
            .handle_line(
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_flows","arguments":{}}}"#,
            )
            .unwrap();
        assert!(flows_reply.contains("\"isError\":false"));

        let timeline_req = format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"get_flow_timeline","arguments":{{"flow_id":{f1}}}}}}}"#
        );
        let timeline_reply = srv.handle_line(&timeline_req).unwrap();
        assert!(timeline_reply.contains(&format!("Flow #{f1}")));

        let layers_req = format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"get_packet_layers","arguments":{{"packet_id":{p1}}}}}}}"#
        );
        let layers_reply = srv.handle_line(&layers_req).unwrap();
        assert!(layers_reply.contains("L1 "));

        let hex_req = format!(
            r#"{{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{{"name":"get_packet_hex","arguments":{{"packet_id":{p1}}}}}}}"#
        );
        let hex_reply = srv.handle_line(&hex_req).unwrap();
        assert!(hex_reply.contains("0000  "));

        let cmp_req = format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"compare_flows","arguments":{{"flow_a":{f1},"flow_b":{f2}}}}}}}"#
        );
        let cmp_reply = srv.handle_line(&cmp_req).unwrap();
        assert!(cmp_reply.contains(&format!("Compare Flow #{f1}")));
    }

    #[test]
    fn stdio_loop_handles_multiple_lines() {
        let mut srv = McpServer::new();
        let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";
        let mut out = Vec::new();
        srv.run_stdio(input.as_bytes(), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("open_capture"));
        assert!(text.contains("get_flow_transactions"));
    }

    #[test]
    fn deep_tools_cover_http_redis_mysql_search_findings_stream_and_summary() {
        let base_ts = 1_700_000_000_000_000_000u64;
        let client = [10, 0, 0, 2];

        // 1. HTTP/1.1 flow with JSON error and Bearer secret (should be redacted!)
        let http_req = concat!(
            "POST /v1/orders HTTP/1.1\r\n",
            "Host: orders.internal\r\n",
            "Authorization: Bearer super-secret-token\r\n",
            "Content-Type: application/json\r\n",
            "Content-Length: 18\r\n",
            "\r\n",
            "{\"orderId\":\"ORD9\"}"
        );
        let http_resp = concat!(
            "HTTP/1.1 500 Internal Server Error\r\n",
            "Content-Type: application/json\r\n",
            "Content-Length: 27\r\n",
            "\r\n",
            "{\"error\":\"db_conn_refused\"}"
        );
        // 2. Redis RESP2 flow with -ERR response
        let redis_req = b"*2\r\n$3\r\nGET\r\n$11\r\nsession:abc\r\n";
        let redis_resp = b"-ERR wrong number of arguments for 'get' command\r\n";
        // 3. MySQL flow with COM_QUERY and ERR packet
        let mut mysql_query = vec![0x03];
        mysql_query.extend_from_slice(b"SELECT * FROM missing_tbl");
        let mysql_req = make_mysql_pkt(0, &mysql_query);
        let mut mysql_err = vec![0xff, 0x7a, 0x04]; // 1146 ER_NO_SUCH_TABLE
        mysql_err.extend_from_slice(b"#42S02Table 'app.missing_tbl' doesn't exist");
        let mysql_resp = make_mysql_pkt(1, &mysql_err);

        let packets = vec![
            make_eth_ipv4_tcp(
                1,
                base_ts,
                client,
                [10, 0, 1, 10],
                50001,
                80,
                1,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                http_req.as_bytes(),
            ),
            make_eth_ipv4_tcp(
                2,
                base_ts + 25_000_000,
                [10, 0, 1, 10],
                client,
                80,
                50001,
                1,
                1 + http_req.len() as u32,
                TcpFlags::PSH | TcpFlags::ACK,
                http_resp.as_bytes(),
            ),
            make_eth_ipv4_tcp(
                3,
                base_ts + 40_000_000,
                client,
                [10, 0, 1, 20],
                50002,
                6379,
                1,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                redis_req,
            ),
            make_eth_ipv4_tcp(
                4,
                base_ts + 45_000_000,
                [10, 0, 1, 20],
                client,
                6379,
                50002,
                1,
                1 + redis_req.len() as u32,
                TcpFlags::PSH | TcpFlags::ACK,
                redis_resp,
            ),
            make_eth_ipv4_tcp(
                5,
                base_ts + 60_000_000,
                client,
                [10, 0, 1, 30],
                50003,
                3306,
                1,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_req,
            ),
            make_eth_ipv4_tcp(
                6,
                base_ts + 90_000_000,
                [10, 0, 1, 30],
                client,
                3306,
                50003,
                1,
                1 + mysql_req.len() as u32,
                TcpFlags::PSH | TcpFlags::ACK,
                &mysql_resp,
            ),
        ];

        let mut srv = McpServer::new();
        srv.load_packets("multi", &packets);
        assert_eq!(srv.flows.len(), 3);

        // get_capture_summary via call_tool_direct with empty args
        let summary_str = srv.call_tool_direct("get_capture_summary", "   ").unwrap();
        let summary: serde_json::Value = serde_json::from_str(&summary_str).unwrap();
        assert_eq!(summary["total_flows"], 3);
        assert_eq!(summary["total_packets"], 6);

        let http_flow_id = srv
            .flows
            .iter()
            .find(|f| f.key.server.port == 80)
            .unwrap()
            .id
            .0;
        let redis_flow_id = srv
            .flows
            .iter()
            .find(|f| f.key.server.port == 6379)
            .unwrap()
            .id
            .0;
        let mysql_flow_id = srv
            .flows
            .iter()
            .find(|f| f.key.server.port == 3306)
            .unwrap()
            .id
            .0;

        // get_flow_transactions: HTTP (secret redacted!)
        let http_txs_str = srv
            .call_tool_direct(
                "get_flow_transactions",
                &format!(r#"{{"flow_id":{http_flow_id}}}"#),
            )
            .unwrap();
        assert!(http_txs_str.contains("ORD9"));
        assert!(http_txs_str.contains("db_conn_refused"));
        assert!(!http_txs_str.contains("super-secret-token"));
        assert!(http_txs_str.contains("[REDACTED]"));

        // get_flow_transactions: Redis
        let redis_txs_str = srv
            .call_tool_direct(
                "get_flow_transactions",
                &format!(r#"{{"flow_id":{redis_flow_id},"only_errors":true}}"#),
            )
            .unwrap();
        assert!(redis_txs_str.contains("session:abc"));
        assert!(redis_txs_str.contains("ERR"));

        // get_flow_transactions: MySQL
        let mysql_txs_str = srv
            .call_tool_direct(
                "get_flow_transactions",
                &format!(r#"{{"flow_id":{mysql_flow_id}}}"#),
            )
            .unwrap();
        assert!(mysql_txs_str.contains("missing_tbl"));
        assert!(mysql_txs_str.contains("1146"));

        // search_payloads across HTTP, Redis, MySQL
        let search_str = srv
            .call_tool_direct("search_payloads", r#"{"query":"db_conn_refused"}"#)
            .unwrap();
        assert!(search_str.contains("ORD9") || search_str.contains("db_conn_refused"));
        assert!(search_str.contains(&format!("\"flow_id\": {http_flow_id}")));

        let search_sql = srv
            .call_tool_direct("search_payloads", r#"{"query":"missing_tbl"}"#)
            .unwrap();
        assert!(search_sql.contains(&format!("\"flow_id\": {mysql_flow_id}")));

        // get_expert_findings surfaces all 3 L7 protocol errors
        let findings_str = srv
            .call_tool_direct("get_expert_findings", r#"{"severity":"error"}"#)
            .unwrap();
        let findings: serde_json::Value = serde_json::from_str(&findings_str).unwrap();
        assert!(findings["total_findings"].as_u64().unwrap() >= 3);

        // follow_stream in json, text, hex
        let stream_json = srv
            .call_tool_direct(
                "follow_stream",
                &format!(r#"{{"flow_id":{http_flow_id},"format":"json"}}"#),
            )
            .unwrap();
        assert!(stream_json.contains("ORD9"));
        assert!(!stream_json.contains("super-secret-token"));

        let stream_text = srv
            .call_tool_direct(
                "follow_stream",
                &format!(r#"{{"flow_id":{http_flow_id},"format":"text"}}"#),
            )
            .unwrap();
        assert!(stream_text.contains("POST /v1/orders"));
        assert!(!stream_text.contains("super-secret-token"));

        let stream_hex = srv
            .call_tool_direct(
                "follow_stream",
                &format!(r#"{{"flow_id":{http_flow_id},"format":"hex"}}"#),
            )
            .unwrap();
        assert!(stream_hex.contains("0000  "));

        // get_packet_layers includes decoded L7 transaction preview
        let layers_str = srv
            .call_tool_direct("get_packet_layers", r#"{"packet_id":1}"#)
            .unwrap();
        assert!(layers_str.contains("Decoded L7 Transaction"));
        assert!(!layers_str.contains("super-secret-token"));

        // get_packet_hex with source=reassembled
        let hex_reasm = srv
            .call_tool_direct(
                "get_packet_hex",
                r#"{"packet_id":1,"source":"reassembled"}"#,
            )
            .unwrap();
        assert!(hex_reasm.contains("Reassembled Request Hex"));

        // compare_flows includes L7 transaction stats
        let cmp = srv
            .call_tool_direct(
                "compare_flows",
                &format!(r#"{{"flow_a":{http_flow_id},"flow_b":{mysql_flow_id}}}"#),
            )
            .unwrap();
        assert!(cmp.contains("L7 Transactions:"));
        assert!(cmp.contains("L7 Error Transactions:"));

        // set_decrypted_stream overrides dissection cleanly
        let dec_req = make_stream(
            1,
            base_ts,
            b"GET /secret-health HTTP/1.1\r\nHost: tls.local\r\n\r\n",
        );
        let dec_resp = make_stream(
            2,
            base_ts + 5_000_000,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        );
        srv.set_decrypted_stream(
            wirefin_core::FlowId(http_flow_id),
            dec_req,
            dec_resp,
            Some("TLS_AES_128_GCM_SHA256".to_string()),
        );
        let dec_txs = srv
            .call_tool_direct(
                "get_flow_transactions",
                &format!(r#"{{"flow_id":{http_flow_id}}}"#),
            )
            .unwrap();
        assert!(dec_txs.contains("/secret-health"));
        assert!(dec_txs.contains("\"decrypted\": true"));
    }

    #[test]
    fn dns_correlations_work_in_both_directions() {
        let mut srv = McpServer::new();
        srv.load_packets("demo", &build_demo_packets());
        if let Some(dns_flow) = srv
            .flows
            .iter()
            .find(|f| f.app_proto == wirefin_core::AppProto::Dns)
        {
            let dns_id = dns_flow.id.0;
            let res_str = srv
                .call_tool_direct(
                    "get_dns_correlations",
                    &format!(r#"{{"flow_id":{dns_id}}}"#),
                )
                .unwrap();
            let res: serde_json::Value = serde_json::from_str(&res_str).unwrap();
            assert_eq!(res["role"], "dns_flow");
        }
        if let Some(client_flow) = srv
            .flows
            .iter()
            .find(|f| f.app_proto != wirefin_core::AppProto::Dns)
        {
            let cid = client_flow.id.0;
            let res_str = srv
                .call_tool_direct("get_dns_correlations", &format!(r#"{{"flow_id":{cid}}}"#))
                .unwrap();
            let res: serde_json::Value = serde_json::from_str(&res_str).unwrap();
            assert_eq!(res["role"], "client_flow");
        }
    }

    #[test]
    fn load_flows_and_list_flows_filters() {
        let mut srv = McpServer::new();
        srv.load_packets("demo", &build_demo_packets());
        let flows = srv.flows.clone();

        let mut srv2 = McpServer::new();
        srv2.load_flows("cloned", flows);
        let listed = srv2
            .call_tool_direct(
                "list_flows",
                r#"{"sort_by":"duration","limit":1}"#,
            )
            .unwrap();
        assert!(listed.contains('#'));
    }
}
