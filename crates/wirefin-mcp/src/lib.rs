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
            is_datagram: false,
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
        assert_eq!(READONLY_TOOL_NAMES.len(), 12);
        assert_eq!(LIVE_CAPTURE_TOOL_NAMES.len(), 4);
        assert_eq!(TOOL_NAMES.len(), 16);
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
        let mut srv = McpServer::new();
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
    fn http_mcp_end_to_end_and_security_guards() {
        use std::sync::{Arc, Mutex};

        let mut srv = McpServer::new();
        srv.load_packets("demo", &build_demo_packets());
        let shared = Arc::new(Mutex::new(srv));

        let mut handle = HttpMcpHandle::start(
            shared,
            HttpMcpConfig {
                host: "127.0.0.1".to_string(),
                port: 0,
                auth_token: None,
            },
        )
        .expect("start http mcp");
        let addr = handle.bound_addr();
        let host = format!("127.0.0.1:{}", addr.port());

        // GET /health
        let (code, body) = http_exchange(
            addr,
            &format!("GET /health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        );
        assert_eq!(code, 200);
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["ok"], true);
        assert_eq!(health["tools"], 16);

        // POST /mcp initialize
        let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let (code, body) = http_exchange(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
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
                "POST /mcp HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{list_body}",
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
                "POST /mcp HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{call_body}",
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
                "GET /health HTTP/1.1\r\nHost: {host}\r\nOrigin: https://evil.com\r\nConnection: close\r\n\r\n"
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
        assert_eq!(generate_random_token().len(), 32);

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
}
