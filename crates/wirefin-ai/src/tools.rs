//! Universal model-agnostic `<wirefin_tool>` parser, streaming filter, and forensic system prompt.

const OPEN_TAG_PREFIX: &str = "<wirefin_tool";
const CLOSE_TAG_PREFIX: &str = "</wirefin_tool";
const MAX_TOOL_CALLS_PER_TURN: usize = 8;

/// Parsed tool invocation extracted from an assistant response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirefinToolCall {
    /// Name of the requested Wirefin forensic tool.
    pub name: String,
    /// JSON object string containing tool arguments (defaults to `"{}"`).
    pub arguments_json: String,
}

/// Extracts up to 8 `<wirefin_tool name="...">...</wirefin_tool>` (or self-closing) calls from `text`.
///
/// Tolerates single or double quotes around `name`, optional whitespace around `=`, optional
/// markdown code fences around the JSON body, and empty bodies (normalized to `"{}"`).
/// Never panics on malformed or unclosed tags.
pub fn extract_wirefin_tool_calls(text: &str) -> Vec<WirefinToolCall> {
    let mut calls = Vec::new();
    let mut cursor = 0;

    while cursor < text.len() && calls.len() < MAX_TOOL_CALLS_PER_TURN {
        let rest = &text[cursor..];
        let Some(rel_start) = rest.find(OPEN_TAG_PREFIX) else {
            break;
        };
        let tag_start = cursor + rel_start;
        let after_prefix = &text[tag_start + OPEN_TAG_PREFIX.len()..];

        let Some(first_ch) = after_prefix.chars().next() else {
            break;
        };
        if !matches!(first_ch, ' ' | '\t' | '\r' | '\n' | '/' | '>') {
            cursor = tag_start + OPEN_TAG_PREFIX.len();
            continue;
        }

        let Some((attrs_str, open_end_rel, self_closing)) = find_open_tag_end(after_prefix) else {
            break;
        };

        let name = parse_name_attribute(attrs_str);
        let content_start = tag_start + OPEN_TAG_PREFIX.len() + open_end_rel + 1;

        if self_closing {
            if let Some(name) = name
                && !name.is_empty()
            {
                calls.push(WirefinToolCall {
                    name,
                    arguments_json: "{}".to_string(),
                });
            }
            cursor = content_start;
            continue;
        }

        let Some((close_start_rel, close_end_rel)) = find_close_tag(&text[content_start..]) else {
            // Unclosed tag: do not emit incomplete call or panic.
            break;
        };

        let raw_body = &text[content_start..content_start + close_start_rel];
        let args_json = normalize_tool_args_json(raw_body);
        if let Some(name) = name
            && !name.is_empty()
        {
            calls.push(WirefinToolCall {
                name,
                arguments_json: args_json,
            });
        }
        cursor = content_start + close_end_rel + 1;
    }

    calls
}

/// Removes all `<wirefin_tool ...>...</wirefin_tool>` and `<wirefin_tool ... />` blocks from `text`,
/// collapses excessive blank lines, and trims outer whitespace.
pub fn strip_wirefin_tool_calls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;

    while cursor < text.len() {
        let rest = &text[cursor..];
        let Some(rel_start) = rest.find(OPEN_TAG_PREFIX) else {
            out.push_str(rest);
            break;
        };
        let tag_start = cursor + rel_start;
        let after_prefix = &text[tag_start + OPEN_TAG_PREFIX.len()..];

        let Some(first_ch) = after_prefix.chars().next() else {
            // Trailing truncated `<wirefin_tool` at end of output.
            out.push_str(&text[cursor..tag_start]);
            break;
        };
        if !matches!(first_ch, ' ' | '\t' | '\r' | '\n' | '/' | '>') {
            out.push_str(&text[cursor..tag_start + OPEN_TAG_PREFIX.len()]);
            cursor = tag_start + OPEN_TAG_PREFIX.len();
            continue;
        }

        out.push_str(&text[cursor..tag_start]);

        let Some((_attrs_str, open_end_rel, self_closing)) = find_open_tag_end(after_prefix) else {
            // Unclosed opening tag: strip the truncated tail.
            break;
        };
        let content_start = tag_start + OPEN_TAG_PREFIX.len() + open_end_rel + 1;

        if self_closing {
            cursor = content_start;
            continue;
        }

        let Some((_close_start_rel, close_end_rel)) = find_close_tag(&text[content_start..]) else {
            // Unclosed tool body: strip the truncated tail.
            break;
        };
        cursor = content_start + close_end_rel + 1;
    }

    collapse_blank_lines(&out).trim().to_string()
}

/// Incremental streaming filter that hides `<wirefin_tool ...>` tags and bodies across arbitrary
/// chunk boundaries so raw XML never flashes into the user's chat bubble.
#[derive(Debug, Default, Clone)]
pub struct WirefinToolStreamFilter {
    in_tool: bool,
    in_open_tag: bool,
    saw_tool_call: bool,
    pending: String,
}

impl WirefinToolStreamFilter {
    /// Creates a new empty streaming filter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if any `<wirefin_tool` tag has been observed during the stream.
    pub fn saw_tool_call(&self) -> bool {
        self.saw_tool_call
    }

    /// Feeds the next streamed chunk and returns only safe user-visible text outside tool blocks.
    pub fn push(&mut self, chunk: &str) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        self.pending.push_str(chunk);
        let mut visible = String::new();

        loop {
            if !self.in_tool {
                if let Some(pos) = self.pending.find(OPEN_TAG_PREFIX) {
                    visible.push_str(&self.pending[..pos]);
                    let after_idx = pos + OPEN_TAG_PREFIX.len();
                    let Some(next_ch) = self.pending[after_idx..].chars().next() else {
                        // Wait for one more char to distinguish `<wirefin_tool ` from `<wirefin_tools>`.
                        self.pending.drain(..pos);
                        break;
                    };
                    if matches!(next_ch, ' ' | '\t' | '\r' | '\n' | '/' | '>') {
                        self.saw_tool_call = true;
                        self.in_tool = true;
                        self.in_open_tag = true;
                        self.pending.drain(..after_idx);
                        continue;
                    } else {
                        visible.push_str(OPEN_TAG_PREFIX);
                        self.pending.drain(..after_idx);
                        continue;
                    }
                } else {
                    let keep = longest_prefix_suffix(&self.pending, OPEN_TAG_PREFIX);
                    let emit_end = self.pending.len() - keep;
                    if emit_end > 0 {
                        visible.push_str(&self.pending[..emit_end]);
                        self.pending.drain(..emit_end);
                    }
                    break;
                }
            } else if self.in_open_tag {
                let Some((_attrs, end_rel, self_closing)) = find_open_tag_end(&self.pending) else {
                    break;
                };
                self.pending.drain(..=end_rel);
                self.in_open_tag = false;
                if self_closing {
                    self.in_tool = false;
                }
            } else if let Some(pos) = self.pending.find(CLOSE_TAG_PREFIX) {
                let after_idx = pos + CLOSE_TAG_PREFIX.len();
                let tail = &self.pending[after_idx..];
                let mut offset = 0;
                let mut status = CloseScan::NeedMore;
                for (i, ch) in tail.char_indices() {
                    if ch == '>' {
                        offset = after_idx + i;
                        status = CloseScan::Closed;
                        break;
                    } else if !matches!(ch, ' ' | '\t' | '\r' | '\n') {
                        offset = after_idx;
                        status = CloseScan::FalseAlarm;
                        break;
                    }
                }
                match status {
                    CloseScan::NeedMore => {
                        self.pending.drain(..pos);
                        break;
                    }
                    CloseScan::Closed => {
                        self.pending.drain(..=offset);
                        self.in_tool = false;
                    }
                    CloseScan::FalseAlarm => {
                        self.pending.drain(..offset);
                    }
                }
            } else {
                let keep = longest_prefix_suffix(&self.pending, CLOSE_TAG_PREFIX);
                let drop_end = self.pending.len() - keep;
                if drop_end > 0 {
                    self.pending.drain(..drop_end);
                }
                break;
            }
        }

        visible
    }

    /// Flushes any remaining safe non-tool buffered text at the end of the stream.
    pub fn finish(&mut self) -> String {
        if self.in_tool {
            self.pending.clear();
            String::new()
        } else {
            std::mem::take(&mut self.pending)
        }
    }
}

/// The assistant can only inspect its in-memory snapshot. Never open local files.
pub fn assistant_tool_allowed(name: &str, strict: bool, redact: bool) -> bool {
    !strict
        && (matches!(
            name,
            "get_capture_summary"
                | "list_flows"
                | "get_flow_timeline"
                | "get_expert_findings"
                | "compare_flows"
                | "get_dns_correlations"
                | "list_traces"
                | "get_trace_waterfall"
                | "get_service_topology"
        ) || (!redact
            && matches!(
                name,
                "get_flow_transactions" | "search_payloads" | "get_packet_layers" | "follow_stream"
            )))
}

#[test]
fn assistant_permissions_are_opt_in() {
    for name in ["open_capture", "capture_live", "get_packet_hex", "unknown"] {
        assert!(!assistant_tool_allowed(name, false, false));
    }
    for name in [
        "follow_stream",
        "search_payloads",
        "get_packet_layers",
        "get_flow_transactions",
    ] {
        assert!(!assistant_tool_allowed(name, false, true));
        assert!(assistant_tool_allowed(name, false, false));
    }
    assert!(assistant_tool_allowed("get_service_topology", false, true));
    assert!(!assistant_tool_allowed("get_service_topology", true, true));
    assert!(!assistant_tool_allowed("get_service_topology", true, false));
    assert!(!assistant_tool_allowed("list_flows", true, false));
    assert!(assistant_tool_allowed("list_flows", false, true));
}

/// Builds a concise, bilingual-aware forensic system prompt with optional live capture tool access.
pub fn build_forensic_tool_system_prompt(
    has_capture: bool,
    has_explicit_attachments: bool,
) -> String {
    let mut prompt = String::from(
        "你是 Wirefin 内置的网络抓包与协议取证助手 (Wirefin Forensic AI Assistant)。\
         默认跟随用户的提问语言回答（中文提问用中文，英文提问用英文）。\
         不要编造或猜测未观测到的报文、字节、URL、SQL、错误码或耗时。\n\n",
    );

    if has_capture {
        prompt.push_str(
            "你拥有对当前 Wirefin 抓包会话的只读实时取证工具权限。需要真实证据时，请使用以下格式发起调用：\n\
             <wirefin_tool name=\"TOOL_NAME\">{\"param\":\"value\"}</wirefin_tool>\n\n\
             可用工具（参数均为 JSON 对象，无参可传 {}）：\n\
             - get_capture_summary {}: 获取当前抓包总览（总帧数、流数、错误/警告数、协议分布、最慢流 Top 列表）。\n\
             - list_flows {\"limit\":20,\"protocol\":\"\",\"trace_id\":\"\",\"node\":\"\",\"query\":\"\",\"only_errors\":false,\"sort_by\":\"time|duration|packets|errors\"}: 按协议/Trace ID/采集节点/关键词筛选并排序流列表。\n\
             - list_traces {\"format\":\"\",\"only_errors\":false,\"limit\":30}: 列出抓包中自动识别出的全部分布式 Trace（显式 W3C traceparent / Zipkin B3 / SkyWalking sw8 / Jaeger / AWS X-Ray / X-Request-Id / Kafka RecordBatch v2 Header / SQL sqlcommenter / SIP Call-ID，以及无头场景下基于业务键、同主机时间窗、进程亲和与多节点双视角自动串联的 `auto-*` 因果调用链，`format:\"inferred\"`）。\n\
             - get_trace_waterfall {\"trace_id\":\"...\"}: 按 parent_span_id 或因果父子层级与时间偏移还原指定显式 Trace ID 或无头 `auto-*` 调用链的跨流瀑布树（含关联类型、置信度与原因），并叠加每跳的 TCP 重传/RST/TLS 握手耗时网络诊断。\n\
             - get_service_topology {\"granularity\":\"service|host|hybrid\",\"include_dns\":false,\"only_anomalies\":false,\"trace_id\":\"\",\"format\":\"json|mermaid\",\"max_nodes\":24}: 构建服务/主机调用拓扑图（含依赖关系、P50/P95/P99 延迟、错误率、TCP 重传/RST、Top 接口与多节点双视角传输延迟），适合回答服务依赖、架构拓扑、跨服务瓶颈与多节点抓包问题。\n\
             - get_flow_transactions {\"flow_id\":1,\"limit\":20}: 获取指定流的解码事务摘要（HTTP/gRPC/WebSocket/SIP·SDP/RTP·RTCP/Redis/MySQL/PostgreSQL/Kafka/Oracle 请求、响应、状态码、Trace Context、SQL/key/topic/Call-ID/SSRC、耗时）。\n\
             - get_flow_timeline {\"flow_id\":1,\"max_packets\":40}: 获取指定流的时间线阶段、报文间隔与异常断点。\n\
             - search_payloads {\"query\":\"keyword\",\"flow_id\":null,\"limit\":20}: 在解码载荷、Header、Trace ID/Span ID、URL、SQL、Call-ID/SSRC、路由控制面字段（OSPF/BGP/IS-IS/LLDP/VRRP 等）与文本内容中搜索关键词。\n\
             - get_expert_findings {\"severity\":\"all|error|warn\",\"limit\":25}: 获取专家诊断发现（高延迟、RST、重传、校验和异常、分片、证书过期、RTP 丢包、BGP NOTIFICATION、BFD Down、IS-IS Overload/Purge、VRRP 主备切换、L7 错误响应等）。\n\
             - get_packet_layers {\"packet_id\":1}: 查看指定帧号/包 ID 的协议分层解析详情（含 L1–L4 字段、OSPF/BGP/IS-IS/BFD/VRRP/EIGRP/GRE/IPsec/PIM/LLDP/STP 路由与控制面字段、TCP Options/iRTT/Bytes in Flight、DNS RR、TLS JA3/证书摘要、RTP/RTCP/GB28181 PS）。\n\
             - get_dns_correlations {\"flow_id\":1}: 查看指定流的 DNS 解析关联、SIP Call-ID 跨流关联及 SDP ↔ RTP/RTCP/GB28181 媒体流关联。\n\
             - follow_stream {\"flow_id\":1,\"format\":\"text|json|hex\",\"max_chars\":4096}: 读取指定流的重组应用层双向文本流（已脱敏）。\n\
             - compare_flows {\"flow_a\":1,\"flow_b\":2}: 对比两条流的耗时、阶段、状态与关键差异。\n\n\
             工作规则：\n\
             1. 当你还需要更多真实证据（慢流、错误细节、HTTP/gRPC/WS/SIP·SDP/Redis/MySQL/PG/Kafka/Oracle 载荷、SQL、Header、DNS 耗时或跨流关联）时，仅输出一个或多个 <wirefin_tool ...> 调用并立即停止，等待 Wirefin 执行并返回真实结果。\n\
             2. 拿到足够证据后，直接输出清晰、可执行的根因分析：引用具体的 #Flow、#Frame、URL/SQL/key/topic、状态/错误码与毫秒级耗时（ms）。\n\
             3. 使用简洁自然的段落与编号列表排版，不要使用装饰性横线或占位符模板，也不要在最终回答中输出任何 <wirefin_tool> 标签。\n",
        );
    } else {
        prompt.push_str(
            "当前没有打开的抓包会话。请基于用户提供的信息直接给出专业解答；若需要具体抓包证据才能判断，请直接说明需要用户开始抓包或打开 pcap 文件。\
             使用简洁自然的段落与编号列表排版，不要使用装饰性横线或占位符模板。\n",
        );
    }

    if has_explicit_attachments {
        prompt.push_str(
            "\n用户已显式附加部分上下文（流/报文摘要）。若信息仍不足以定位根因且当前有抓包会话，可继续调用工具深入核实。",
        );
    }

    prompt
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseScan {
    NeedMore,
    Closed,
    FalseAlarm,
}

fn find_open_tag_end(s: &str) -> Option<(&str, usize, bool)> {
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for (idx, ch) in s.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '>' => {
                let raw_attrs = &s[..idx];
                let trimmed = raw_attrs.trim_end();
                if let Some(without_slash) = trimmed.strip_suffix('/') {
                    return Some((without_slash, idx, true));
                }
                return Some((raw_attrs, idx, false));
            }
            _ => {}
        }
    }
    None
}

fn find_close_tag(s: &str) -> Option<(usize, usize)> {
    let mut search_from = 0;
    while let Some(rel) = s[search_from..].find(CLOSE_TAG_PREFIX) {
        let start = search_from + rel;
        let after = start + CLOSE_TAG_PREFIX.len();
        for (i, ch) in s[after..].char_indices() {
            if ch == '>' {
                return Some((start, after + i));
            } else if !matches!(ch, ' ' | '\t' | '\r' | '\n') {
                break;
            }
        }
        search_from = after;
    }
    None
}

fn parse_name_attribute(attrs: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Skip whitespace
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let key = &attrs[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            if i == key_start && i < bytes.len() {
                i += 1;
            }
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote == b'"' || quote == b'\'' {
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            if i <= bytes.len() {
                let val = attrs[val_start..i].trim();
                if key.eq_ignore_ascii_case("name") {
                    return Some(val.to_string());
                }
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
                i += 1;
            }
            let val = attrs[val_start..i].trim();
            if key.eq_ignore_ascii_case("name") {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn normalize_tool_args_json(raw_body: &str) -> String {
    let mut s = raw_body.trim();
    if let Some(rest) = s.strip_prefix("```") {
        // Skip optional language identifier on the first line (e.g. "json").
        let after_lang = if let Some(nl) = rest.find('\n') {
            &rest[nl + 1..]
        } else {
            rest
        };
        if let Some(inner) = after_lang.trim_end().strip_suffix("```") {
            s = inner.trim();
        }
    }
    if s.is_empty() {
        "{}".to_string()
    } else {
        s.to_string()
    }
}

fn longest_prefix_suffix(haystack: &str, needle: &str) -> usize {
    let max_check = haystack.len().min(needle.len().saturating_sub(1));
    for len in (1..=max_check).rev() {
        let start = haystack.len() - len;
        if haystack.is_char_boundary(start) && &haystack[start..] == &needle[..len] {
            return len;
        }
    }
    0
}

fn collapse_blank_lines(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut consecutive_newlines = 0usize;
    for ch in s.chars() {
        if ch == '\n' {
            consecutive_newlines += 1;
            if consecutive_newlines <= 2 {
                out.push('\n');
            }
        } else {
            if ch != '\r' {
                consecutive_newlines = 0;
            }
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_multiple_variants_and_bounds() {
        let text = r#"
我先查看概览：
<wirefin_tool name="get_capture_summary"></wirefin_tool>
再查错误流：
<wirefin_tool name = 'list_flows'>
```json
{"only_errors":true,"nested":{"min_duration_ms":200}}
```
</wirefin_tool>
以及自闭合：
<wirefin_tool name="get_expert_findings" />
以及无参数空白：
<wirefin_tool name="get_dns_correlations">   </wirefin_tool >
"#;
        let calls = extract_wirefin_tool_calls(text);
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[0].name, "get_capture_summary");
        assert_eq!(calls[0].arguments_json, "{}");
        assert_eq!(calls[1].name, "list_flows");
        assert_eq!(
            calls[1].arguments_json,
            r#"{"only_errors":true,"nested":{"min_duration_ms":200}}"#
        );
        assert_eq!(calls[2].name, "get_expert_findings");
        assert_eq!(calls[2].arguments_json, "{}");
        assert_eq!(calls[3].name, "get_dns_correlations");
        assert_eq!(calls[3].arguments_json, "{}");

        // Bounds to 8 calls max.
        let many: String = (0..12)
            .map(|i| format!(r#"<wirefin_tool name="t{i}"/>"#))
            .collect();
        assert_eq!(extract_wirefin_tool_calls(&many).len(), 8);
    }

    #[test]
    fn handles_malformed_and_unclosed_tags_safely() {
        assert!(extract_wirefin_tool_calls("<wirefin_tool").is_empty());
        assert!(extract_wirefin_tool_calls("<wirefin_tool name=\"x\">{\"a\":1}").is_empty());
        assert!(
            extract_wirefin_tool_calls("<wirefin_tools name=\"x\">{}</wirefin_tools>").is_empty()
        );
        assert!(extract_wirefin_tool_calls("<wirefin_tool></wirefin_tool>").is_empty());
        assert_eq!(
            strip_wirefin_tool_calls("Hello\n<wirefin_tool name=\"x\">unclosed"),
            "Hello"
        );
    }

    #[test]
    fn strips_tool_blocks_and_collapses_blank_lines() {
        let raw = "开头\n\n\n<wirefin_tool name=\"list_flows\">{\"limit\":5}</wirefin_tool>\n\n\n<wirefin_tool name=\"get_capture_summary\" />\n\n\n结尾";
        assert_eq!(strip_wirefin_tool_calls(raw), "开头\n\n结尾");
    }

    #[test]
    fn streaming_filter_hides_tool_tags_char_by_char() {
        let input = "分析前<wirefin_tool name=\"list_flows\">{\"only_errors\":true}</wirefin_tool>中间<wirefin_tool name='a' />结束<wirefin_tools>保留</wirefin_tools>";
        let mut filter = WirefinToolStreamFilter::new();
        let mut out = String::new();
        for ch in input.chars() {
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            out.push_str(&filter.push(s));
        }
        out.push_str(&filter.finish());
        assert!(filter.saw_tool_call());
        assert_eq!(out, "分析前中间结束<wirefin_tools>保留</wirefin_tools>");

        // Chunk split right inside opening tag and closing tag.
        let mut f2 = WirefinToolStreamFilter::new();
        let mut out2 = String::new();
        for piece in [
            "Hi ",
            "<wire",
            "fin_tool ",
            "name=\"get_packet_layers\">",
            "{\"frame\":42}",
            "</wire",
            "fin_tool>",
            " Done",
        ] {
            out2.push_str(&f2.push(piece));
        }
        out2.push_str(&f2.finish());
        assert!(f2.saw_tool_call());
        assert_eq!(out2, "Hi  Done");

        // Normal text containing `<` without tool tag flushes cleanly.
        let mut f3 = WirefinToolStreamFilter::new();
        let mut out3 = f3.push("a < b and <wire");
        out3.push_str(&f3.finish());
        assert!(!f3.saw_tool_call());
        assert_eq!(out3, "a < b and <wire");
    }

    #[test]
    fn builds_forensic_system_prompt_variants() {
        let with_cap = build_forensic_tool_system_prompt(true, true);
        assert!(with_cap.contains("get_capture_summary"));
        assert!(with_cap.contains("compare_flows"));
        assert!(with_cap.contains("<wirefin_tool"));
        assert!(with_cap.contains("已显式附加"));
        assert!(with_cap.contains("\"packet_id\":1"));
        assert!(with_cap.contains("\"sort_by\""));
        assert!(with_cap.contains("\"max_packets\":40"));
        assert!(with_cap.contains("\"max_chars\":4096"));
        assert!(with_cap.contains("get_dns_correlations {\"flow_id\":1}"));

        let no_cap = build_forensic_tool_system_prompt(false, false);
        assert!(!no_cap.contains("get_capture_summary"));
        assert!(no_cap.contains("没有打开的抓包会话"));
    }

    #[test]
    fn malformed_slash_attributes_never_hang() {
        assert!(extract_wirefin_tool_calls("<wirefin_tool //>").is_empty());
        let c1 = extract_wirefin_tool_calls("<wirefin_tool /name=\"list_flows\"/>");
        assert_eq!(c1.len(), 1);
        assert_eq!(c1[0].name, "list_flows");
        let c2 = extract_wirefin_tool_calls("<wirefin_tool path=a/b name=\"list_flows\"/>");
        assert_eq!(c2.len(), 1);
        assert_eq!(c2[0].name, "list_flows");
    }
}
