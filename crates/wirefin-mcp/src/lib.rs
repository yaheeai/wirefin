//! Wirefin headless MCP server over stdio JSON-RPC 2.0.

pub mod json;
pub mod server;

pub use server::{McpServer, TOOL_NAMES};

#[cfg(test)]
mod tests {
    use super::*;
    use wirefin_analyzer::build_demo_packets;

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
    }
}
