//! Wirefin headless MCP server over stdio JSON-RPC 2.0 and loopback Streamable HTTP.

pub mod http;
pub mod installer;
pub mod json;
pub mod server;

pub use http::{
    DEFAULT_HTTP_PORT, HttpMcpConfig, HttpMcpHandle, run_http_blocking, validate_loopback_host,
};
pub use installer::{
    McpClientKind, McpClientStatus, McpInstallOptions, McpLocalSettings, McpTransportMode,
    default_mcp_settings_path, detect_mcp_clients, detect_mcp_clients_in_home,
    generate_random_token, install_mcp_at, install_mcp_for_client, load_mcp_settings,
    load_mcp_settings_from, render_claude_cli_commands, render_client_config_preview,
    render_codex_toml_snippet, render_dsh_yaml_snippet, render_mcp_json_snippet,
    resolve_wirefin_cli_path, save_mcp_settings, save_mcp_settings_to, uninstall_mcp_at,
    uninstall_mcp_for_client,
};
pub use server::{LIVE_CAPTURE_TOOL_NAMES, McpServer, READONLY_TOOL_NAMES, TOOL_NAMES};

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
            capture_node: None,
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
            gap_offsets: Vec::new(),
            is_datagram: false,
        }
    }

    #[test]
    fn initialize_and_list_tools() {
        let mut srv = McpServer::new().with_live_capture(true);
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
        assert_eq!(READONLY_TOOL_NAMES.len(), 15);
        assert_eq!(LIVE_CAPTURE_TOOL_NAMES.len(), 4);
        assert_eq!(TOOL_NAMES.len(), 19);
        for name in TOOL_NAMES {
            assert!(list.contains(name), "missing tool {name}");
        }

        let mut ro_srv = McpServer::new().with_live_capture(false);
        let ro_list = ro_srv
            .handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#)
            .expect("readonly tools/list replies");
        for name in READONLY_TOOL_NAMES {
            assert!(ro_list.contains(name), "missing readonly tool {name}");
        }
        for name in LIVE_CAPTURE_TOOL_NAMES {
            assert!(
                !ro_list.contains(name),
                "readonly server should not advertise live tool {name}"
            );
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
            .call_tool_direct("list_flows", r#"{"sort_by":"duration","limit":1}"#)
            .unwrap();
        assert!(listed.contains('#'));
    }

    #[test]
    fn live_capture_tools_and_readonly_guard() {
        let mut srv = McpServer::new().with_live_capture(true);
        assert!(srv.allow_live_capture);

        let ifaces_str = srv.call_tool_direct("list_interfaces", "{}").unwrap();
        let ifaces: serde_json::Value = serde_json::from_str(&ifaces_str).unwrap();
        assert!(ifaces["permission"]["ready"].is_boolean());
        assert!(ifaces["permission"]["detail"].is_string());
        assert!(ifaces["interfaces"].is_array());

        let stop_err = srv.call_tool_direct("stop_capture", "{}").unwrap_err();
        assert!(stop_err.contains("No active live capture"));

        let mut ro = McpServer::new().with_live_capture(false);
        for name in LIVE_CAPTURE_TOOL_NAMES {
            let err = ro.call_tool_direct(name, "{}").unwrap_err();
            assert!(
                err.contains("disabled on this read-only server"),
                "unexpected error for {name}: {err}"
            );
        }
    }

    #[test]
    fn validate_loopback_host_accepts_only_loopback() {
        assert!(validate_loopback_host("127.0.0.1").is_ok());
        assert!(validate_loopback_host("localhost").is_ok());
        assert!(validate_loopback_host("::1").is_ok());
        assert!(validate_loopback_host("[::1]").is_ok());
        assert!(validate_loopback_host("0.0.0.0").is_err());
        assert!(validate_loopback_host("::").is_err());
        assert!(validate_loopback_host("192.168.1.10").is_err());
        assert!(validate_loopback_host("example.com").is_err());
    }

    fn http_exchange(addr: std::net::SocketAddr, raw_req: &str) -> (u16, String) {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(addr).expect("connect loopback http");
        stream.write_all(raw_req.as_bytes()).expect("write request");
        stream.flush().expect("flush");
        let mut resp = String::new();
        stream.read_to_string(&mut resp).expect("read response");
        let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (status, body.to_string())
    }

    #[test]
    fn mcp_defaults_require_auth_and_capture_opt_in() {
        assert!(!McpServer::new().allow_live_capture);
        assert!(!McpLocalSettings::default().stdio_allow_capture);
        for auth_token in [None, Some("  ".into()), Some("bad token".into())] {
            let server = std::sync::Arc::new(std::sync::Mutex::new(McpServer::new()));
            assert!(
                HttpMcpHandle::start(
                    server,
                    HttpMcpConfig {
                        auth_token,
                        port: 0,
                        ..Default::default()
                    }
                )
                .is_err()
            );
        }
    }

    #[test]
    fn http_mcp_end_to_end_and_security_guards() {
        use std::sync::{Arc, Mutex};

        let mut srv = McpServer::new().with_live_capture(true);
        srv.load_packets("demo", &build_demo_packets());
        let shared = Arc::new(Mutex::new(srv));

        let mut handle = HttpMcpHandle::start(
            shared,
            HttpMcpConfig {
                host: "127.0.0.1".to_string(),
                port: 0,
                auth_token: Some("test-token".into()),
            },
        )
        .expect("start http mcp");
        let addr = handle.bound_addr();
        let host = format!("127.0.0.1:{}", addr.port());

        // GET /health
        let (code, body) = http_exchange(
            addr,
            &format!(
                "GET /health HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer test-token\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(code, 200);
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["ok"], true);
        assert_eq!(health["tools"], TOOL_NAMES.len());

        // POST /mcp initialize
        let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let (code, body) = http_exchange(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer test-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
                init_body.len()
            ),
        );
        assert_eq!(code, 200);
        assert!(body.contains("wirefin-mcp"));

        // POST /mcp tools/list
        let list_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
        let (code, body) = http_exchange(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer test-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{list_body}",
                list_body.len()
            ),
        );
        assert_eq!(code, 200);
        assert!(body.contains("capture_live"));

        // POST /mcp tools/call get_capture_summary
        let call_body = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_capture_summary","arguments":{}}}"#;
        let (code, body) = http_exchange(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer test-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{call_body}",
                call_body.len()
            ),
        );
        assert_eq!(code, 200);
        assert!(body.contains("total_flows"));

        // DNS rebinding guard: evil Host -> 403
        let (code, _) = http_exchange(
            addr,
            "GET /health HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(code, 403);

        // Origin guard: evil Origin -> 403
        let (code, _) = http_exchange(
            addr,
            &format!(
                "GET /health HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer test-token\r\nOrigin: https://evil.com\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(code, 403);

        handle.stop();
        assert!(!handle.is_running());
    }

    #[test]
    fn http_mcp_enforces_bearer_token() {
        use std::sync::{Arc, Mutex};

        let shared = Arc::new(Mutex::new(McpServer::new()));
        let mut handle = HttpMcpHandle::start(
            shared,
            HttpMcpConfig {
                host: "127.0.0.1".to_string(),
                port: 0,
                auth_token: Some("secret-tok-123".to_string()),
            },
        )
        .expect("start authed http mcp");
        let addr = handle.bound_addr();
        let host = format!("127.0.0.1:{}", addr.port());

        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let (code, _) = http_exchange(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        );
        assert_eq!(code, 401);

        let (code, resp) = http_exchange(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer secret-tok-123\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        );
        assert_eq!(code, 200);
        assert!(resp.contains("open_capture"));

        // /health hides capture details when unauthorized
        let (code, h_unauth) = http_exchange(
            addr,
            &format!("GET /health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        );
        assert_eq!(code, 200);
        let hv: serde_json::Value = serde_json::from_str(&h_unauth).unwrap();
        assert_eq!(hv["auth_required"], true);
        assert!(hv.get("source").is_none());

        handle.stop();
    }

    #[test]
    fn installer_json_merge_detect_and_uninstall() {
        let dir =
            std::env::temp_dir().join(format!("wirefin_mcp_json_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cursor_path = McpClientKind::Cursor.config_path_in_home(&dir);
        std::fs::create_dir_all(cursor_path.parent().unwrap()).unwrap();
        std::fs::write(
            &cursor_path,
            r#"{"theme":"dark","mcpServers":{"other":{"command":"echo","args":["hi"]}}}"#,
        )
        .unwrap();

        let opts = McpInstallOptions {
            mode: McpTransportMode::Both,
            binary_path: "/usr/local/bin/wirefin".to_string(),
            http_url: "http://127.0.0.1:17890/mcp".to_string(),
            auth_token: Some("tok123".to_string()),
        };
        install_mcp_at(&cursor_path, McpClientKind::Cursor, &opts).unwrap();

        let statuses = detect_mcp_clients_in_home(&dir);
        let cursor_status = statuses
            .iter()
            .find(|s| s.kind == McpClientKind::Cursor)
            .unwrap();
        assert!(cursor_status.detected);
        assert!(cursor_status.stdio_installed);
        assert!(cursor_status.http_installed);

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&cursor_path).unwrap()).unwrap();
        assert_eq!(parsed["theme"], "dark");
        assert!(parsed["mcpServers"]["other"].is_object());
        assert_eq!(
            parsed["mcpServers"]["wirefin"]["command"],
            "/usr/local/bin/wirefin"
        );
        assert_eq!(
            parsed["mcpServers"]["wirefin-live"]["headers"]["Authorization"],
            "Bearer tok123"
        );

        uninstall_mcp_at(&cursor_path, McpClientKind::Cursor, McpTransportMode::Both).unwrap();
        let after: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&cursor_path).unwrap()).unwrap();
        assert!(after["mcpServers"]["other"].is_object());
        assert!(after["mcpServers"].get("wirefin").is_none());
        assert!(after["mcpServers"].get("wirefin-live").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn installer_codex_toml_upsert_and_uninstall() {
        let dir =
            std::env::temp_dir().join(format!("wirefin_mcp_toml_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let codex_path = McpClientKind::Codex.config_path_in_home(&dir);
        std::fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
        std::fs::write(
            &codex_path,
            "model = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"other\"\n",
        )
        .unwrap();

        let opts = McpInstallOptions {
            mode: McpTransportMode::Both,
            binary_path: "/opt/homebrew/bin/wirefin".to_string(),
            http_url: "http://127.0.0.1:17890/mcp".to_string(),
            auth_token: Some("tok456".to_string()),
        };
        install_mcp_at(&codex_path, McpClientKind::Codex, &opts).unwrap();
        // Re-install to verify no duplicates.
        install_mcp_at(&codex_path, McpClientKind::Codex, &opts).unwrap();

        let text = std::fs::read_to_string(&codex_path).unwrap();
        assert!(text.contains("model = \"gpt-5\""));
        assert!(text.contains("[mcp_servers.other]"));
        assert_eq!(text.matches("[mcp_servers.wirefin]").count(), 1);
        assert_eq!(text.matches("[mcp_servers.wirefin-live]").count(), 1);
        assert_eq!(
            text.matches("[mcp_servers.wirefin-live.http_headers]")
                .count(),
            1
        );

        uninstall_mcp_at(&codex_path, McpClientKind::Codex, McpTransportMode::Both).unwrap();
        let after = std::fs::read_to_string(&codex_path).unwrap();
        assert!(after.contains("[mcp_servers.other]"));
        assert!(!after.contains("wirefin"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_local_settings_round_trip() {
        let dir = std::env::temp_dir().join(format!("wirefin_mcp_cfg_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg_path = dir.join("mcp.json");
        let settings = McpLocalSettings {
            http_port: 19999,
            http_autostart: true,
            http_token: "abc123def456".to_string(),
            stdio_enabled: false,
            stdio_allow_capture: false,
            redact_secrets: false,
            custom_cli_path: "/opt/bin/wirefin".to_string(),
        };
        save_mcp_settings_to(&cfg_path, &settings).unwrap();
        let loaded = load_mcp_settings_from(&cfg_path);
        assert_eq!(loaded, settings);
        assert_eq!(generate_random_token().unwrap().len(), 32);

        let opts = McpInstallOptions {
            mode: McpTransportMode::Both,
            binary_path: "/opt/bin/wirefin".to_string(),
            http_url: "http://127.0.0.1:17890/mcp".to_string(),
            auth_token: Some("tok".to_string()),
        };
        let (fmt_codex, body_codex) =
            render_client_config_preview(Some(McpClientKind::Codex), &opts);
        assert_eq!(fmt_codex, "TOML");
        assert!(body_codex.contains("[mcp_servers.wirefin]"));
        assert!(body_codex.contains("[mcp_servers.wirefin-live.http_headers]"));

        let (fmt_agy, body_agy) =
            render_client_config_preview(Some(McpClientKind::Antigravity), &opts);
        assert_eq!(fmt_agy, "JSON");
        assert!(body_agy.contains("\"serverUrl\""));

        let (fmt_dsh, body_dsh) =
            render_client_config_preview(Some(McpClientKind::DeepSeekHarness), &opts);
        assert_eq!(fmt_dsh, "YAML");
        assert!(body_dsh.contains("id: mcp-wirefin"));
        assert!(body_dsh.contains("transport: stdio"));
        assert!(body_dsh.contains("id: mcp-wirefin-live"));
        assert!(body_dsh.contains("transport: streamable-http"));
        assert!(body_dsh.contains("Authorization: \"Bearer tok\""));

        let dsh_path = dir.join(".dsh/profiles/desktop/cordis.patch.yml");
        std::fs::create_dir_all(dsh_path.parent().unwrap()).unwrap();
        std::fs::write(
            &dsh_path,
            "- insert:\n    - id: mcp-dbx\n      name: '@deepseek-ai/dsh-mcp-client'\n",
        )
        .unwrap();
        install_mcp_at(&dsh_path, McpClientKind::DeepSeekHarness, &opts).unwrap();
        // Idempotent re-install must not duplicate entries
        install_mcp_at(&dsh_path, McpClientKind::DeepSeekHarness, &opts).unwrap();
        let dsh_text = std::fs::read_to_string(&dsh_path).unwrap();
        assert!(dsh_text.contains("id: mcp-dbx"));
        assert_eq!(dsh_text.matches("id: mcp-wirefin\n").count(), 1);
        assert_eq!(dsh_text.matches("id: mcp-wirefin-live\n").count(), 1);

        let statuses = detect_mcp_clients_in_home(&dir);
        let dsh_st = statuses
            .iter()
            .find(|s| s.kind == McpClientKind::DeepSeekHarness)
            .unwrap();
        assert!(dsh_st.detected);
        assert!(dsh_st.stdio_installed);
        assert!(dsh_st.http_installed);

        uninstall_mcp_at(
            &dsh_path,
            McpClientKind::DeepSeekHarness,
            McpTransportMode::Both,
        )
        .unwrap();
        let after = std::fs::read_to_string(&dsh_path).unwrap();
        assert!(after.contains("id: mcp-dbx"));
        assert!(!after.contains("mcp-wirefin"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_tools_dissect_udp_5088_sip_sdp_and_correlate_call_ids() {
        use std::sync::Arc;
        use wirefin_core::{LinkType, PacketId, RawPacket};

        let make_udp_raw =
            |id: u64, ts_ms: u64, sip: [u8; 4], dip: [u8; 4], sp: u16, dp: u16, payload: &[u8]| {
                let mut frame = Vec::new();
                frame.extend_from_slice(&[0xaa; 6]);
                frame.extend_from_slice(&[0xbb; 6]);
                frame.extend_from_slice(&0x0800u16.to_be_bytes());
                let ip_len = (20 + 8 + payload.len()) as u16;
                frame.push(0x45);
                frame.push(0x00);
                frame.extend_from_slice(&ip_len.to_be_bytes());
                frame.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0]);
                frame.extend_from_slice(&sip);
                frame.extend_from_slice(&dip);
                frame.extend_from_slice(&sp.to_be_bytes());
                frame.extend_from_slice(&dp.to_be_bytes());
                frame.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
                frame.extend_from_slice(&0u16.to_be_bytes());
                frame.extend_from_slice(payload);
                RawPacket {
                    id: PacketId(id),
                    timestamp_ns: 1_700_000_000_000_000_000 + ts_ms * 1_000_000,
                    link_type: LinkType::Ethernet,
                    wire_len: frame.len() as u32,
                    data: Arc::from(frame),
                    process: None,
                    iface: None,
                    capture_node: None,
                }
            };

        let sdp = "v=0\r\no=uac 1 1 IN IP4 10.0.0.10\r\ns=Talk\r\nc=IN IP4 10.0.0.10\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:SECRETKEYMATERIAL123456\r\n";
        let inv1 = format!(
            "INVITE sip:1002@pbx.local:5088 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.10:5088;branch=z9hG4bKmcp1\r\nFrom: <sip:1001@pbx.local>;tag=1\r\nTo: <sip:1002@pbx.local>\r\nCall-ID: mcp-call-5088@pbx.local\r\nCSeq: 1 INVITE\r\nAuthorization: Digest username=\"1001\", response=\"deadbeefdeadbeefdeadbeefdeadbeef\"\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
            sdp.len()
        );
        let err503 = "SIP/2.0 503 Service Unavailable\r\nVia: SIP/2.0/UDP 10.0.0.10:5088;branch=z9hG4bKmcp1\r\nFrom: <sip:1001@pbx.local>;tag=1\r\nTo: <sip:1002@pbx.local>;tag=2\r\nCall-ID: mcp-call-5088@pbx.local\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";
        let leg2 = "INVITE sip:1002@10.0.0.20:5060 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.2:5088;branch=z9hG4bKmcp2\r\nFrom: <sip:1001@pbx.local>;tag=1\r\nTo: <sip:1002@pbx.local>\r\nCall-ID: mcp-call-5088@pbx.local\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n";

        let mut srv = McpServer::new();
        srv.load_packets(
            "sip-5088.pcapng",
            &[
                make_udp_raw(
                    1,
                    0,
                    [10, 0, 0, 10],
                    [10, 0, 0, 2],
                    5088,
                    5088,
                    inv1.as_bytes(),
                ),
                make_udp_raw(
                    2,
                    25,
                    [10, 0, 0, 2],
                    [10, 0, 0, 10],
                    5088,
                    5088,
                    err503.as_bytes(),
                ),
                make_udp_raw(
                    3,
                    40,
                    [10, 0, 0, 2],
                    [10, 0, 0, 20],
                    5088,
                    5060,
                    leg2.as_bytes(),
                ),
            ],
        );

        let flows_json = srv
            .call_tool_direct("list_flows", r#"{"protocol":"sip"}"#)
            .expect("list_flows sip");
        assert!(flows_json.contains("INVITE sip:1002@pbx.local:5088"));

        let sdp_flows = srv
            .call_tool_direct("list_flows", r#"{"protocol":"sdp"}"#)
            .expect("list_flows sdp");
        assert!(sdp_flows.contains("pbx.local"));

        let txs_json = srv
            .call_tool_direct("get_flow_transactions", r#"{"flow_id":1}"#)
            .expect("get_flow_transactions");
        assert!(txs_json.contains("\"protocol\": \"SIP\""));
        assert!(txs_json.contains("503 Service Unavailable"));
        assert!(txs_json.contains("PCMU"));
        assert!(!txs_json.contains("deadbeefdeadbeef"));
        assert!(!txs_json.contains("SECRETKEYMATERIAL123456"));

        let expert_json = srv
            .call_tool_direct("get_expert_findings", r#"{"protocol":"sip"}"#)
            .expect("get_expert_findings");
        assert!(expert_json.contains("503 Service Unavailable"));

        let corr_json = srv
            .call_tool_direct("get_dns_correlations", r#"{"flow_id":1}"#)
            .expect("get_dns_correlations");
        assert!(corr_json.contains("mcp-call-5088@pbx.local"));
        assert!(corr_json.contains("\"flow_id\": 2"));

        let stream_txt = srv
            .call_tool_direct("follow_stream", r#"{"flow_id":1,"format":"text"}"#)
            .expect("follow_stream");
        assert!(stream_txt.contains("INVITE sip:1002@pbx.local:5088"));
        assert!(!stream_txt.contains("SECRETKEYMATERIAL123456"));
    }

    #[test]
    fn mcp_tools_filter_search_and_diagnose_routing_protocols() {
        // 1. OSPFv2 Hello (IP proto 89, Router ID 10.10.10.1, Area 0.0.0.0)
        let mut ospf_payload = Vec::new();
        ospf_payload.push(2); // v2
        ospf_payload.push(1); // Hello
        ospf_payload.extend_from_slice(&44u16.to_be_bytes());
        ospf_payload.extend_from_slice(&[10, 10, 10, 1]); // Router ID
        ospf_payload.extend_from_slice(&[0, 0, 0, 0]); // Area 0.0.0.0
        ospf_payload.extend_from_slice(&[0, 0, 0, 0]); // csum + auth type
        ospf_payload.extend_from_slice(&[0; 8]); // auth
        ospf_payload.extend_from_slice(&[255, 255, 255, 0]); // mask
        ospf_payload.extend_from_slice(&10u16.to_be_bytes()); // hello int
        ospf_payload.push(0x02); // options E
        ospf_payload.push(1); // prio
        ospf_payload.extend_from_slice(&40u32.to_be_bytes()); // dead int
        ospf_payload.extend_from_slice(&[10, 10, 10, 1]); // DR
        ospf_payload.extend_from_slice(&[0, 0, 0, 0]); // BDR
        let mut ospf_frame = Vec::new();
        ospf_frame.extend_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0x05]);
        ospf_frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0x00, 0x01, 0x01]);
        ospf_frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let ospf_ip_len = (20 + ospf_payload.len()) as u16;
        ospf_frame.extend_from_slice(&[0x45, 0xc0]);
        ospf_frame.extend_from_slice(&ospf_ip_len.to_be_bytes());
        ospf_frame.extend_from_slice(&[0, 1, 0, 0, 1, 89, 0, 0, 10, 0, 0, 1, 224, 0, 0, 5]);
        ospf_frame.extend_from_slice(&ospf_payload);

        // 2. IS-IS L2 LSP over IEEE 802.3 LLC (FE:FE:03 + 0x83) with Overload bit & Dynamic Hostname "Core-R2"
        let mut isis_pdu = Vec::new();
        isis_pdu.extend_from_slice(&[0x83, 27, 1, 0, 20, 1, 0, 3]); // common hdr (type 20 = L2 LSP)
        let mut tlv = vec![137u8, 7]; // TLV 137 Dynamic Hostname
        tlv.extend_from_slice(b"Core-R2");
        let pdu_len = (27 + tlv.len()) as u16;
        isis_pdu.extend_from_slice(&pdu_len.to_be_bytes());
        isis_pdu.extend_from_slice(&1200u16.to_be_bytes()); // remaining lifetime
        isis_pdu.extend_from_slice(&[0x19, 0x21, 0x68, 0x00, 0x10, 0x02, 0x00, 0x00]); // LSP ID
        isis_pdu.extend_from_slice(&5u32.to_be_bytes()); // seq
        isis_pdu.extend_from_slice(&0x1234u16.to_be_bytes()); // checksum
        isis_pdu.push(0x07); // OL (bit 2) + IS Type L1/L2 (3)
        isis_pdu.extend_from_slice(&tlv);
        let llc_len = (3 + isis_pdu.len()) as u16;
        let mut isis_frame = Vec::new();
        isis_frame.extend_from_slice(&[0x01, 0x80, 0xc2, 0x00, 0x00, 0x15]); // AllL2ISs
        isis_frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0x00, 0x02, 0x02]);
        isis_frame.extend_from_slice(&llc_len.to_be_bytes());
        isis_frame.extend_from_slice(&[0xfe, 0xfe, 0x03]);
        isis_frame.extend_from_slice(&isis_pdu);

        // 3. VRRPv2 Master Step-Down (Priority 0)
        let vrrp_payload = [0x21, 10, 0, 1, 0, 1, 0x00, 0x00, 192, 168, 1, 254];
        let mut vrrp_frame = Vec::new();
        vrrp_frame.extend_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0x12]);
        vrrp_frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0x00, 0x03, 0x03]);
        vrrp_frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let vrrp_ip_len = (20 + vrrp_payload.len()) as u16;
        vrrp_frame.extend_from_slice(&[0x45, 0xc0]);
        vrrp_frame.extend_from_slice(&vrrp_ip_len.to_be_bytes());
        vrrp_frame.extend_from_slice(&[0, 2, 0, 0, 255, 112, 0, 0, 192, 168, 1, 1, 224, 0, 0, 18]);
        vrrp_frame.extend_from_slice(&vrrp_payload);

        let mk_raw = |id: u64, data: Vec<u8>, ts: u64| wirefin_core::RawPacket {
            id: wirefin_core::PacketId(id),
            timestamp_ns: ts,
            wire_len: data.len() as u32,
            data: data.into(),
            link_type: wirefin_core::LinkType::Ethernet,
            iface: None,
            process: None,
            capture_node: None,
        };
        let flows = wirefin_analyzer::analyze_packets(&[
            mk_raw(1, ospf_frame, 1_000_000),
            mk_raw(2, isis_frame, 2_000_000),
            mk_raw(3, vrrp_frame, 3_000_000),
        ]);

        let mut srv = McpServer::new();
        srv.load_flows("routing-test", flows);

        let ospf_flows = srv
            .call_tool_direct("list_flows", r#"{"protocol":"ospf"}"#)
            .expect("list_flows ospf");
        assert!(ospf_flows.contains("OSPFv2 Hello"));

        // Plain-text query via FlowFilter must match OSPF Router ID in L3/L4 fields
        let ospf_by_router_id = srv
            .call_tool_direct("list_flows", r#"{"query":"10.10.10.1"}"#)
            .expect("list_flows query router id");
        assert!(ospf_by_router_id.contains("OSPFv2 Hello"));

        let isis_flows = srv
            .call_tool_direct("list_flows", r#"{"protocol":"isis"}"#)
            .expect("list_flows isis");
        assert!(isis_flows.contains("Core-R2"));

        // Search L3/L4 routing fields directly via search_payloads
        let search_ospf = srv
            .call_tool_direct("search_payloads", r#"{"query":"10.10.10.1"}"#)
            .expect("search_payloads ospf router id");
        assert!(search_ospf.contains("Router ID") || search_ospf.contains("10.10.10.1"));

        let search_isis = srv
            .call_tool_direct("search_payloads", r#"{"query":"Core-R2"}"#)
            .expect("search_payloads isis hostname");
        assert!(search_isis.contains("Core-R2"));

        // Expert findings must surface IS-IS Overload & VRRP Priority 0 Step-Down warnings
        let findings = srv
            .call_tool_direct("get_expert_findings", r#"{"severity":"warn"}"#)
            .expect("get_expert_findings warn");
        assert!(findings.contains("IS-IS Routing Warning"));
        assert!(findings.contains("VRRP Master Step-Down"));
    }

    #[test]
    fn mcp_tools_list_traces_and_build_cross_flow_waterfall() {
        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let req1 = format!(
            "POST /api/orders HTTP/1.1\r\nHost: gw.local\r\ntraceparent: 00-{trace_id}-00f067aa0ba902b7-01\r\nContent-Length: 0\r\n\r\n"
        );
        let resp1 = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let req2 = format!(
            "POST /internal/pay HTTP/1.1\r\nHost: pay.local\r\nX-B3-TraceId: {trace_id}\r\nX-B3-SpanId: 1122334455667788\r\nX-B3-ParentSpanId: 00f067aa0ba902b7\r\nContent-Length: 0\r\n\r\n"
        );
        let resp2 = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\n\r\nerr";

        let p1 = make_eth_ipv4_tcp(
            1,
            10_000_000,
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            50001,
            8080,
            1,
            1,
            0x18,
            req1.as_bytes(),
        );
        let p2 = make_eth_ipv4_tcp(
            2,
            35_000_000,
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            8080,
            50001,
            1,
            1 + req1.len() as u32,
            0x18,
            resp1,
        );
        let p3 = make_eth_ipv4_tcp(
            3,
            15_000_000,
            [10, 0, 0, 2],
            [10, 0, 0, 3],
            50002,
            8081,
            1,
            1,
            0x18,
            req2.as_bytes(),
        );
        let p4 = make_eth_ipv4_tcp(
            4,
            30_000_000,
            [10, 0, 0, 3],
            [10, 0, 0, 2],
            8081,
            50002,
            1,
            1 + req2.len() as u32,
            0x18,
            resp2,
        );

        let flows = wirefin_analyzer::analyze_packets(&[p1, p2, p3, p4]);
        let mut srv = McpServer::new();
        srv.load_flows("trace-test", flows);

        let listed = srv
            .call_tool_direct("list_traces", "{}")
            .expect("list_traces");
        assert!(listed.contains(trace_id));
        assert!(listed.contains("\"span_count\": 2"));
        assert!(listed.contains("\"error_spans\": 1"));

        let wf = srv
            .call_tool_direct(
                "get_trace_waterfall",
                &format!(r#"{{"trace_id":"{trace_id}"}}"#),
            )
            .expect("get_trace_waterfall");
        assert!(wf.contains("\"total_flows\": 2"));
        assert!(wf.contains("\"depth\": 0"));
        assert!(wf.contains("\"depth\": 1"));
        assert!(wf.contains("/api/orders"));
        assert!(wf.contains("/internal/pay"));

        let by_trace = srv
            .call_tool_direct("list_flows", &format!(r#"{{"trace_id":"{trace_id}"}}"#))
            .expect("list_flows trace_id");
        assert!(by_trace.contains("gw.local"));
        assert!(by_trace.contains("pay.local"));
    }

    #[test]
    fn mcp_redaction_blocks_hex_and_search_oracle_leaks() {
        let base_ts = 1_700_000_000_000_000_000u64;
        let client = [10, 0, 0, 2];
        let body = r#"{"user":"alice","password":"my-db-password-99","note":"hello-world"}"#;
        let http_req = format!(
            "POST /v1/login HTTP/1.1\r\nHost: auth.internal\r\nAuthorization: Bearer super-secret-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let http_resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";

        let packets = vec![
            make_eth_ipv4_tcp(
                1,
                base_ts,
                client,
                [10, 0, 1, 50],
                50100,
                80,
                1,
                1,
                TcpFlags::PSH | TcpFlags::ACK,
                http_req.as_bytes(),
            ),
            make_eth_ipv4_tcp(
                2,
                base_ts + 10_000_000,
                [10, 0, 1, 50],
                client,
                80,
                50100,
                1,
                1 + http_req.len() as u32,
                TcpFlags::PSH | TcpFlags::ACK,
                http_resp.as_bytes(),
            ),
        ];

        let mut srv = McpServer::new();
        srv.load_packets("redact-test", &packets);
        let flow_id = srv.flows[0].id.0;

        let hex_ascii = |dump: &str| -> String {
            dump.lines()
                .filter_map(|line| {
                    // Hex dump format: `0000  xx xx ...  ASCII` (16-byte rows, double space before ASCII column)
                    if line.len() > 56 && line.as_bytes().get(4..6) == Some(b"  ") {
                        Some(&line[56..])
                    } else {
                        None
                    }
                })
                .collect::<String>()
        };

        // 1. get_packet_hex masks secrets in both frame & reassembled modes when redaction is ON
        let hex_frame = srv
            .call_tool_direct("get_packet_hex", r#"{"packet_id":1,"source":"frame"}"#)
            .unwrap();
        let hex_frame_ascii = hex_ascii(&hex_frame);
        assert!(hex_frame.contains("[redacted]"));
        assert!(!hex_frame_ascii.contains("super-secret-token"));
        assert!(!hex_frame_ascii.contains("my-db-password-99"));

        let hex_reasm = srv
            .call_tool_direct(
                "get_packet_hex",
                r#"{"packet_id":1,"source":"reassembled"}"#,
            )
            .unwrap();
        let hex_reasm_ascii = hex_ascii(&hex_reasm);
        assert!(hex_reasm.contains("[redacted]"));
        assert!(!hex_reasm_ascii.contains("super-secret-token"));
        assert!(!hex_reasm_ascii.contains("my-db-password-99"));

        // 2. search_payloads returns 0 matches for secret values (no oracle leak),
        //    while non-secret payload terms are still searchable.
        let secret_search = srv
            .call_tool_direct("search_payloads", r#"{"query":"super-secret-token"}"#)
            .unwrap();
        let secret_hits: serde_json::Value = serde_json::from_str(&secret_search).unwrap();
        assert_eq!(secret_hits.as_array().unwrap().len(), 0);

        let pwd_search = srv
            .call_tool_direct("search_payloads", r#"{"query":"my-db-password-99"}"#)
            .unwrap();
        let pwd_hits: serde_json::Value = serde_json::from_str(&pwd_search).unwrap();
        assert_eq!(pwd_hits.as_array().unwrap().len(), 0);

        let safe_search = srv
            .call_tool_direct("search_payloads", r#"{"query":"hello-world"}"#)
            .unwrap();
        let safe_hits: serde_json::Value = serde_json::from_str(&safe_search).unwrap();
        assert!(!safe_hits.as_array().unwrap().is_empty());

        // 3. JSON body password is redacted across get_flow_transactions and follow_stream
        let txs = srv
            .call_tool_direct(
                "get_flow_transactions",
                &format!(r#"{{"flow_id":{flow_id}}}"#),
            )
            .unwrap();
        assert!(!txs.contains("my-db-password-99"));
        assert!(!txs.contains("super-secret-token"));
        assert!(txs.contains("hello-world"));

        let stream_txt = srv
            .call_tool_direct(
                "follow_stream",
                &format!(r#"{{"flow_id":{flow_id},"format":"text"}}"#),
            )
            .unwrap();
        assert!(!stream_txt.contains("my-db-password-99"));
        assert!(!stream_txt.contains("super-secret-token"));
        assert!(stream_txt.contains("hello-world"));

        // 4. When redaction is disabled, raw hex reveals the original token
        srv.redactor.enabled = false;
        let hex_raw_frame = srv
            .call_tool_direct("get_packet_hex", r#"{"packet_id":1,"source":"frame"}"#)
            .unwrap();
        assert!(!hex_raw_frame.contains("[redacted]"));
        assert!(hex_ascii(&hex_raw_frame).contains("super-secret-token"));

        let hex_raw_reasm = srv
            .call_tool_direct(
                "get_packet_hex",
                r#"{"packet_id":1,"source":"reassembled"}"#,
            )
            .unwrap();
        assert!(!hex_raw_reasm.contains("[redacted]"));
        assert!(hex_ascii(&hex_raw_reasm).contains("super-secret-token"));
    }

    #[test]
    fn service_topology_tool_json_mermaid_and_list_flows_node_filter() {
        let base_ts = 1_700_000_000_000_000_000u64;
        let mut p1 = make_eth_ipv4_tcp(
            1,
            base_ts,
            [10, 0, 0, 1],
            [10, 0, 1, 10],
            50001,
            80,
            1,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            b"GET /api/orders?token=secret-tok-1 HTTP/1.1\r\nHost: orders.internal\r\n\r\n",
        );
        p1.iface = Some("eth1".into());
        p1.capture_node = Some("gw-01 token=private-node-label".to_string());
        let mut p2 = make_eth_ipv4_tcp(
            2,
            base_ts + 25_000_000,
            [10, 0, 1, 10],
            [10, 0, 0, 1],
            80,
            50001,
            1,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
        );
        p2.iface = p1.iface.clone();
        p2.capture_node = Some("gw-01 token=private-node-label".to_string());
        let mut p3 = make_eth_ipv4_tcp(
            3,
            base_ts + 1_000_000,
            [10, 0, 0, 2],
            [10, 0, 1, 20],
            50002,
            80,
            1,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            b"GET /health HTTP/1.1\r\nHost: billing.internal\r\n\r\n",
        );
        p3.capture_node = Some("bill-02".to_string());

        let mut srv = McpServer::new();
        srv.load_packets("multi", &[p1, p2, p3]);

        // list_flows node filter
        let filtered = srv
            .call_tool_direct("list_flows", r#"{"node":"gw-01"}"#)
            .unwrap();
        assert!(filtered.contains("orders.internal"));
        assert!(filtered.contains("node=gw-01"));
        assert!(!filtered.contains("private-node-label"));
        assert!(!filtered.contains("billing.internal"));

        for args in [
            r#"{"node":"private-node-label"}"#,
            r#"{"query":"private-node-label"}"#,
        ] {
            let hidden = srv.call_tool_direct("list_flows", args).unwrap();
            assert!(!hidden.contains("orders.internal"));
        }
        let summary = srv.call_tool_direct("get_capture_summary", "{}").unwrap();
        assert!(summary.contains("gw-01"));
        assert!(!summary.contains("private-node-label"));

        // get_service_topology JSON format
        let topo_json = srv
            .call_tool_direct(
                "get_service_topology",
                r#"{"granularity":"hybrid","format":"json"}"#,
            )
            .unwrap();
        let val: serde_json::Value = serde_json::from_str(&topo_json).unwrap();
        assert_eq!(val["granularity"], "hybrid");
        assert!(!val["nodes"].as_array().unwrap().is_empty());
        assert!(!val["edges"].as_array().unwrap().is_empty());
        assert!(!topo_json.contains("secret-tok-1"));
        assert!(!topo_json.contains("private-node-label"));

        // get_service_topology Mermaid format
        let topo_mmd = srv
            .call_tool_direct(
                "get_service_topology",
                r#"{"granularity":"hybrid","format":"mermaid"}"#,
            )
            .unwrap();
        assert!(topo_mmd.contains("flowchart LR"));
        assert!(!topo_mmd.contains("private-node-label"));
        assert!(topo_mmd.contains("orders.internal"));
        assert!(!topo_mmd.contains("secret-tok-1"));
    }
}
