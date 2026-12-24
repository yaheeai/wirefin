//! Lightweight Wireshark-style display filter parser and evaluator for `FlowChain`.
//!
//! Supported syntax (case-insensitive):
//! - Bare protocol flags: `tcp`, `udp`, `http`, `https`, `tls`, `dns`, `ws`, `websocket`
//! - Bare analysis/flag flags: `tcp.analysis.retransmission`, `tcp.flags.reset`, `tcp.flags.rst`,
//!   `tcp.flags.syn`, `tcp.flags.fin`
//! - IP comparisons: `ip.addr == 1.2.3.4`, `ip.src != 10.0.0.1`, `ip.dst == ...`
//! - Port comparisons: `tcp.port == 443`, `udp.port == 53`, `port == 8080`,
//!   `tcp.srcport`, `tcp.dstport`, `udp.srcport`, `udp.dstport` (`==`, `!=`, `>`, `<`, `>=`, `<=`)
//! - Numeric comparisons: `frame.len > 1000`, `http.status >= 400`, `tcp.flags.reset == 1`
//! - Substring matches: `host contains foo`, `sni contains bar`, `service contains baz`,
//!   `dns.qry.name contains example.com`, `proc contains curl`
//! - Boolean combinators: `&&` / `and`, `||` / `or`, unary `!` / `not`

use std::net::IpAddr;
use wirefin_core::{AppProto, Direction, FlowChain, LayerLevel, TransportProto};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayFilterStatus {
    Empty,
    PlainText,
    Expr(FilterExpr),
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterExpr {
    And(Box<FilterExpr>, Box<FilterExpr>),
    Or(Box<FilterExpr>, Box<FilterExpr>),
    Not(Box<FilterExpr>),
    Proto(ProtoFilter),
    Ip(IpField, EqOp, IpAddr),
    Port(PortField, CmpOp, u16),
    FrameLen(CmpOp, u32),
    HttpStatus(CmpOp, u16),
    SipStatus(CmpOp, u16),
    SipMethod(EqOp, String),
    SipCallId(String),
    RtpSsrc(String),
    TlsJa3(String),
    IpFragmented(bool),
    TcpReset(bool),
    TcpSyn(bool),
    TcpFin(bool),
    Retransmission(bool),
    TextContains(TextField, String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoFilter {
    Tcp,
    Udp,
    Http,
    Https,
    Tls,
    Dns,
    Sip,
    Sdp,
    Rtp,
    Rtcp,
    Arp,
    Icmp,
    Icmpv6,
    Igmp,
    WebSocket,
    Grpc,
    Redis,
    MySql,
    Postgres,
    Kafka,
    Oracle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpField {
    Addr,
    Src,
    Dst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortField {
    Any,
    TcpAny,
    TcpSrc,
    TcpDst,
    UdpAny,
    UdpSrc,
    UdpDst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextField {
    Host,
    Process,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EqOp {
    Eq,
    Ne,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
}

impl CmpOp {
    fn eval_u32(self, lhs: u32, rhs: u32) -> bool {
        match self {
            Self::Eq => lhs == rhs,
            Self::Ne => lhs != rhs,
            Self::Gt => lhs > rhs,
            Self::Lt => lhs < rhs,
            Self::Ge => lhs >= rhs,
            Self::Le => lhs <= rhs,
        }
    }

    fn eval_u16(self, lhs: u16, rhs: u16) -> bool {
        self.eval_u32(u32::from(lhs), u32::from(rhs))
    }
}

impl FilterExpr {
    pub fn matches(&self, flow: &FlowChain) -> bool {
        match self {
            Self::And(a, b) => a.matches(flow) && b.matches(flow),
            Self::Or(a, b) => a.matches(flow) || b.matches(flow),
            Self::Not(inner) => !inner.matches(flow),
            Self::Proto(p) => match p {
                ProtoFilter::Tcp => flow.key.proto == TransportProto::Tcp,
                ProtoFilter::Udp => flow.key.proto == TransportProto::Udp,
                ProtoFilter::Http => {
                    matches!(flow.app_proto, AppProto::Http1)
                        || flow.title.to_ascii_lowercase().starts_with("get ")
                        || flow.title.to_ascii_lowercase().starts_with("post ")
                }
                ProtoFilter::Https => matches!(flow.app_proto, AppProto::Https),
                ProtoFilter::Tls => matches!(flow.app_proto, AppProto::Tls | AppProto::Https),
                ProtoFilter::Dns => matches!(flow.app_proto, AppProto::Dns),
                ProtoFilter::Sip => matches!(flow.app_proto, AppProto::Sip),
                ProtoFilter::Sdp => flow_has_sdp(flow),
                ProtoFilter::Rtp => matches!(flow.app_proto, AppProto::Rtp),
                ProtoFilter::Rtcp => flow.stages.iter().flat_map(|s| &s.packets).any(|pkt| {
                    pkt.layers
                        .iter()
                        .any(|l| l.level == LayerLevel::L7 && l.title.starts_with("RTCP"))
                }),
                ProtoFilter::Arp => {
                    matches!(flow.app_proto, AppProto::Arp)
                        || flow.key.proto == TransportProto::Arp
                        || flow.stages.iter().flat_map(|s| &s.packets).any(|pkt| {
                            pkt.layers
                                .iter()
                                .any(|l| l.level == LayerLevel::L3 && l.title.starts_with("ARP"))
                        })
                }
                ProtoFilter::Icmp => {
                    flow.key.proto == TransportProto::Icmp
                        || matches!(flow.app_proto, AppProto::Icmp | AppProto::Icmpv6)
                }
                ProtoFilter::Icmpv6 => matches!(flow.app_proto, AppProto::Icmpv6),
                ProtoFilter::Igmp => {
                    matches!(flow.app_proto, AppProto::Igmp)
                        || flow.key.proto == TransportProto::Other(2)
                }
                ProtoFilter::WebSocket => matches!(flow.app_proto, AppProto::WebSocket),
                ProtoFilter::Grpc => matches!(flow.app_proto, AppProto::Grpc),
                ProtoFilter::Redis => matches!(flow.app_proto, AppProto::Redis),
                ProtoFilter::MySql => matches!(flow.app_proto, AppProto::MySql),
                ProtoFilter::Postgres => matches!(flow.app_proto, AppProto::Postgres),
                ProtoFilter::Kafka => matches!(flow.app_proto, AppProto::Kafka),
                ProtoFilter::Oracle => matches!(flow.app_proto, AppProto::Oracle),
            },
            Self::Ip(field, op, target) => {
                let hit = match field {
                    IpField::Addr => flow.key.client.ip == *target || flow.key.server.ip == *target,
                    IpField::Src => flow.key.client.ip == *target,
                    IpField::Dst => flow.key.server.ip == *target,
                };
                match op {
                    EqOp::Eq => hit,
                    EqOp::Ne => !hit,
                }
            }
            Self::Port(field, op, target) => {
                let proto_ok = match field {
                    PortField::Any => true,
                    PortField::TcpAny | PortField::TcpSrc | PortField::TcpDst => {
                        flow.key.proto == TransportProto::Tcp
                    }
                    PortField::UdpAny | PortField::UdpSrc | PortField::UdpDst => {
                        flow.key.proto == TransportProto::Udp
                    }
                };
                if !proto_ok {
                    return false;
                }
                match field {
                    PortField::Any | PortField::TcpAny | PortField::UdpAny => match op {
                        CmpOp::Ne => {
                            flow.key.client.port != *target && flow.key.server.port != *target
                        }
                        _ => {
                            op.eval_u16(flow.key.client.port, *target)
                                || op.eval_u16(flow.key.server.port, *target)
                        }
                    },
                    PortField::TcpSrc | PortField::UdpSrc => {
                        op.eval_u16(flow.key.client.port, *target)
                    }
                    PortField::TcpDst | PortField::UdpDst => {
                        op.eval_u16(flow.key.server.port, *target)
                    }
                }
            }
            Self::FrameLen(op, target) => flow
                .stages
                .iter()
                .flat_map(|s| s.packets.iter())
                .any(|p| op.eval_u32(p.wire_len, *target)),
            Self::HttpStatus(op, target) => {
                let mut found = extract_http_status(&flow.title);
                if found.is_none() {
                    if let Some(flag) = flow.flag_text.as_deref() {
                        found = extract_http_status(flag);
                    }
                }
                if found.is_none() {
                    for pkt in flow.stages.iter().flat_map(|s| s.packets.iter()) {
                        if let Some(code) = extract_http_status(&pkt.summary) {
                            if op.eval_u16(code, *target) {
                                return true;
                            }
                            found = Some(code);
                        }
                    }
                }
                found.map(|c| op.eval_u16(c, *target)).unwrap_or(false)
            }
            Self::SipStatus(op, target) => {
                let mut saw_any = false;
                for pkt in flow.stages.iter().flat_map(|s| s.packets.iter()) {
                    if let Some(code) = extract_sip_status_from_packet(pkt) {
                        saw_any = true;
                        if op.eval_u16(code, *target) {
                            return true;
                        }
                    }
                }
                if !saw_any && flow.app_proto == AppProto::Sip {
                    if let Some(flag) = flow.flag_text.as_deref()
                        && let Some(code) = extract_sip_status_from_text(flag)
                    {
                        return op.eval_u16(code, *target);
                    }
                }
                false
            }
            Self::SipMethod(op, expected) => {
                let matched = flow
                    .stages
                    .iter()
                    .flat_map(|s| s.packets.iter())
                    .any(|pkt| {
                        extract_sip_method_from_packet(pkt)
                            .is_some_and(|m| m.eq_ignore_ascii_case(expected))
                    });
                match op {
                    EqOp::Eq => matched,
                    EqOp::Ne => flow.app_proto == AppProto::Sip && !matched,
                }
            }
            Self::SipCallId(needle) => {
                flow.stages
                    .iter()
                    .flat_map(|s| s.packets.iter())
                    .any(|pkt| {
                        pkt.layers.iter().any(|l| {
                            l.level == LayerLevel::L7
                                && (l.title.starts_with("SIP")
                                    || l.title.starts_with("RTP")
                                    || l.title.starts_with("TCP/RTP")
                                    || l.title.starts_with("RTCP"))
                                && l.fields.iter().any(|f| {
                                    (f.name.eq_ignore_ascii_case("Call-ID")
                                        || f.name.eq_ignore_ascii_case("SIP Call-ID"))
                                        && f.value.to_ascii_lowercase().contains(needle)
                                })
                        })
                    })
            }
            Self::RtpSsrc(needle) => flow
                .stages
                .iter()
                .flat_map(|s| s.packets.iter())
                .any(|pkt| {
                    pkt.layers.iter().any(|l| {
                        l.level == LayerLevel::L7
                            && l.fields.iter().any(|f| {
                                (f.name.eq_ignore_ascii_case("SSRC") || f.name.contains("SSRC"))
                                    && f.value.to_ascii_lowercase().contains(needle)
                            })
                    })
                }),
            Self::TlsJa3(needle) => flow
                .stages
                .iter()
                .flat_map(|s| s.packets.iter())
                .any(|pkt| {
                    pkt.layers.iter().any(|l| {
                        l.level == LayerLevel::L7
                            && l.fields.iter().any(|f| {
                                f.name == "JA3 Fingerprint"
                                    && f.value.to_ascii_lowercase().contains(needle)
                            })
                    })
                }),
            Self::IpFragmented(want) => {
                let is_frag = flow
                    .stages
                    .iter()
                    .flat_map(|s| s.packets.iter())
                    .any(|pkt| {
                        pkt.layers.iter().any(|l| {
                            l.level == LayerLevel::L3
                                && l.fields.iter().any(|f| {
                                    f.name == "Fragment Offset" && f.value.contains("Fragmented")
                                })
                        })
                    });
                is_frag == *want
            }
            Self::TcpReset(want) => {
                let has_rst = flow
                    .flag_text
                    .as_deref()
                    .map(|f| f.to_ascii_uppercase().contains("RST"))
                    .unwrap_or(false)
                    || flow.stages.iter().flat_map(|s| s.packets.iter()).any(|p| {
                        p.direction == Direction::Error
                            || p.summary.to_ascii_uppercase().contains("RST")
                    });
                has_rst == *want
            }
            Self::TcpSyn(want) => {
                let has_syn = flow
                    .stages
                    .iter()
                    .flat_map(|s| s.packets.iter())
                    .any(|p| p.summary.to_ascii_uppercase().contains("SYN"));
                has_syn == *want
            }
            Self::TcpFin(want) => {
                let has_fin = flow
                    .stages
                    .iter()
                    .flat_map(|s| s.packets.iter())
                    .any(|p| p.summary.to_ascii_uppercase().contains("FIN"));
                has_fin == *want
            }
            Self::Retransmission(want) => {
                let has_ret = flow
                    .stages
                    .iter()
                    .flat_map(|s| s.packets.iter())
                    .any(|p| p.direction == Direction::Retransmission);
                has_ret == *want
            }
            Self::TextContains(field, needle) => match field {
                TextField::Host => {
                    flow.service_name.to_ascii_lowercase().contains(needle)
                        || flow.title.to_ascii_lowercase().contains(needle)
                }
                TextField::Process => flow
                    .process
                    .as_ref()
                    .map(|p| {
                        p.name.to_ascii_lowercase().contains(needle)
                            || p.pid.to_string().contains(needle)
                    })
                    .unwrap_or(false),
            },
        }
    }
}

fn flow_has_sdp(flow: &FlowChain) -> bool {
    flow.stages
        .iter()
        .flat_map(|s| s.packets.iter())
        .any(|pkt| {
            pkt.layers
                .iter()
                .any(|l| l.level == LayerLevel::L7 && l.title.starts_with("SDP"))
                || pkt.summary.contains("SDP:")
        })
}

fn extract_sip_status_from_packet(pkt: &wirefin_core::DecodedPacket) -> Option<u16> {
    for layer in &pkt.layers {
        if layer.level == LayerLevel::L7 && layer.title.starts_with("SIP") {
            for field in &layer.fields {
                if field.name == "Status"
                    && let Ok(code) = field.value.trim().parse::<u16>()
                    && (100..=699).contains(&code)
                {
                    return Some(code);
                }
            }
        }
    }
    extract_sip_status_from_text(&pkt.summary)
}

fn extract_sip_status_from_text(text: &str) -> Option<u16> {
    let lower = text.to_ascii_lowercase();
    if let Some(pos) = lower.find("sip/2.0 ") {
        let tok = lower[pos + "sip/2.0 ".len()..].split_whitespace().next()?;
        if tok.len() == 3 && tok.bytes().all(|b| b.is_ascii_digit()) {
            let code = tok.parse::<u16>().ok()?;
            if (100..=699).contains(&code) {
                return Some(code);
            }
        }
    }
    if let Some(rest) = lower.strip_prefix("sip ") {
        let tok = rest.split_whitespace().next()?;
        if tok.len() == 3 && tok.bytes().all(|b| b.is_ascii_digit()) {
            let code = tok.parse::<u16>().ok()?;
            if (100..=699).contains(&code) {
                return Some(code);
            }
        }
    }
    None
}

fn extract_sip_method_from_packet(pkt: &wirefin_core::DecodedPacket) -> Option<&str> {
    for layer in &pkt.layers {
        if layer.level == LayerLevel::L7 && layer.title.starts_with("SIP") {
            for field in &layer.fields {
                if field.name == "Method" {
                    let v = field.value.trim();
                    if !v.is_empty() {
                        return Some(v);
                    }
                }
                if field.name.eq_ignore_ascii_case("CSeq")
                    && let Some(m) = field.value.split_whitespace().nth(1)
                {
                    return Some(m);
                }
            }
        }
    }
    if let Some(rest) = pkt.summary.strip_prefix("SIP ") {
        let first = rest.split_whitespace().next()?;
        if first.bytes().all(|b| b.is_ascii_uppercase()) {
            return Some(first);
        }
    }
    None
}

fn extract_http_status(text: &str) -> Option<u16> {
    let lower = text.to_ascii_lowercase();
    if let Some(pos) = lower.find("http/1.") {
        let rest = lower[pos..].split_whitespace().nth(1)?;
        if rest.len() == 3 && rest.bytes().all(|b| b.is_ascii_digit()) {
            return rest.parse::<u16>().ok();
        }
    }
    for tok in text.split(|c: char| !c.is_ascii_digit()) {
        if tok.len() == 3 {
            if let Ok(code) = tok.parse::<u16>() {
                if (100..=599).contains(&code)
                    && (lower.contains("http") || lower.contains("status"))
                {
                    return Some(code);
                }
            }
        }
    }
    None
}

/// Checks whether the raw input is intended as a Wireshark-style display filter
/// rather than a normal host/keyword substring search.
fn looks_like_filter(input: &str) -> bool {
    let t = input.trim();
    if t.is_empty() {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "tcp"
            | "udp"
            | "http"
            | "https"
            | "tls"
            | "dns"
            | "sip"
            | "sips"
            | "sdp"
            | "rtp"
            | "rtcp"
            | "arp"
            | "icmp"
            | "icmpv6"
            | "igmp"
            | "ws"
            | "websocket"
            | "grpc"
            | "redis"
            | "mysql"
            | "postgres"
            | "pg"
            | "kafka"
            | "oracle"
            | "tns"
    ) {
        return true;
    }
    if lower.contains("==")
        || lower.contains("!=")
        || lower.contains(">=")
        || lower.contains("<=")
        || lower.contains("&&")
        || lower.contains("||")
        || lower.contains(" contains ")
    {
        return true;
    }
    let prefixes = [
        "ip.", "tcp.", "udp.", "frame.", "http.", "dns.", "tls.", "sip.", "sdp.", "rtp.", "rtcp.",
        "port ", "port>", "port<", "port=", "host ", "sni ", "service ", "proc ", "process ", "!",
    ];
    prefixes.iter().any(|p| lower.starts_with(p))
}

pub fn parse_display_filter(raw: &str) -> DisplayFilterStatus {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DisplayFilterStatus::Empty;
    }
    if !looks_like_filter(trimmed) {
        return DisplayFilterStatus::PlainText;
    }
    match parse_or(trimmed) {
        Ok(expr) => DisplayFilterStatus::Expr(expr),
        Err(err) => DisplayFilterStatus::Invalid(err),
    }
}

fn split_top_level<'a>(input: &'a str, sep_sym: &str, sep_word: &str) -> Vec<&'a str> {
    let mut parts = Vec::new();
    let bytes = input.as_bytes();
    let sym_bytes = sep_sym.as_bytes();
    let word_bytes = sep_word.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_quote = false;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if !in_quote {
            if !sym_bytes.is_empty() && bytes[i..].starts_with(sym_bytes) {
                parts.push(input[start..i].trim());
                i += sym_bytes.len();
                start = i;
                continue;
            }
            let wlen = word_bytes.len();
            if wlen > 0
                && bytes.len() >= i + wlen
                && bytes[i..i + wlen].eq_ignore_ascii_case(word_bytes)
            {
                let prev_ws = i == 0 || bytes[i - 1].is_ascii_whitespace();
                let next_ws = i + wlen == bytes.len() || bytes[i + wlen].is_ascii_whitespace();
                if prev_ws && next_ws {
                    parts.push(input[start..i].trim());
                    i += wlen;
                    start = i;
                    continue;
                }
            }
        }
        i += 1;
    }
    parts.push(input[start..].trim());
    parts
}

fn parse_or(input: &str) -> Result<FilterExpr, String> {
    let parts = split_top_level(input, "||", "or");
    if parts.iter().any(|p| p.is_empty()) {
        return Err(crate::i18n::tr("逻辑运算符 || 两侧不能为空").to_string());
    }
    let mut iter = parts.into_iter();
    let mut expr = parse_and(iter.next().unwrap())?;
    for part in iter {
        expr = FilterExpr::Or(Box::new(expr), Box::new(parse_and(part)?));
    }
    Ok(expr)
}

fn parse_and(input: &str) -> Result<FilterExpr, String> {
    let parts = split_top_level(input, "&&", "and");
    if parts.iter().any(|p| p.is_empty()) {
        return Err(crate::i18n::tr("逻辑运算符 && 两侧不能为空").to_string());
    }
    let mut iter = parts.into_iter();
    let mut expr = parse_atom(iter.next().unwrap())?;
    for part in iter {
        expr = FilterExpr::And(Box::new(expr), Box::new(parse_atom(part)?));
    }
    Ok(expr)
}

fn parse_atom(input: &str) -> Result<FilterExpr, String> {
    let s = input.trim();
    if let Some(rest) = s.strip_prefix('!') {
        return Ok(FilterExpr::Not(Box::new(parse_atom(rest)?)));
    }
    let lower = s.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("not ") {
        let orig_rest = &s[s.len() - rest.len()..];
        return Ok(FilterExpr::Not(Box::new(parse_atom(orig_rest)?)));
    }

    // Bare flags / protocol keywords
    match lower.as_str() {
        "tcp" => return Ok(FilterExpr::Proto(ProtoFilter::Tcp)),
        "udp" => return Ok(FilterExpr::Proto(ProtoFilter::Udp)),
        "http" => return Ok(FilterExpr::Proto(ProtoFilter::Http)),
        "https" => return Ok(FilterExpr::Proto(ProtoFilter::Https)),
        "tls" => return Ok(FilterExpr::Proto(ProtoFilter::Tls)),
        "dns" => return Ok(FilterExpr::Proto(ProtoFilter::Dns)),
        "sip" | "sips" => return Ok(FilterExpr::Proto(ProtoFilter::Sip)),
        "sdp" => return Ok(FilterExpr::Proto(ProtoFilter::Sdp)),
        "rtp" => return Ok(FilterExpr::Proto(ProtoFilter::Rtp)),
        "rtcp" => return Ok(FilterExpr::Proto(ProtoFilter::Rtcp)),
        "arp" => return Ok(FilterExpr::Proto(ProtoFilter::Arp)),
        "icmp" => return Ok(FilterExpr::Proto(ProtoFilter::Icmp)),
        "icmpv6" => return Ok(FilterExpr::Proto(ProtoFilter::Icmpv6)),
        "igmp" => return Ok(FilterExpr::Proto(ProtoFilter::Igmp)),
        "ip.frag" | "ip.flags.mf" => return Ok(FilterExpr::IpFragmented(true)),
        "ws" | "websocket" => return Ok(FilterExpr::Proto(ProtoFilter::WebSocket)),
        "grpc" => return Ok(FilterExpr::Proto(ProtoFilter::Grpc)),
        "redis" => return Ok(FilterExpr::Proto(ProtoFilter::Redis)),
        "mysql" => return Ok(FilterExpr::Proto(ProtoFilter::MySql)),
        "postgres" | "pg" => return Ok(FilterExpr::Proto(ProtoFilter::Postgres)),
        "kafka" => return Ok(FilterExpr::Proto(ProtoFilter::Kafka)),
        "oracle" | "tns" => return Ok(FilterExpr::Proto(ProtoFilter::Oracle)),
        "tcp.flags.reset" | "tcp.flags.rst" => return Ok(FilterExpr::TcpReset(true)),
        "tcp.flags.syn" => return Ok(FilterExpr::TcpSyn(true)),
        "tcp.flags.fin" => return Ok(FilterExpr::TcpFin(true)),
        "tcp.analysis.retransmission" => return Ok(FilterExpr::Retransmission(true)),
        _ => {}
    }

    // `field contains value`
    if let Some(pos) = lower.find(" contains ") {
        let field = lower[..pos].trim();
        let val = s[pos + " contains ".len()..]
            .trim()
            .trim_matches('"')
            .to_ascii_lowercase();
        if val.is_empty() {
            return Err(crate::i18n::tr("contains 右侧不能为空").to_string());
        }
        return match field {
            "host" | "sni" | "service" | "dns.qry.name" => {
                Ok(FilterExpr::TextContains(TextField::Host, val))
            }
            "proc" | "process" => Ok(FilterExpr::TextContains(TextField::Process, val)),
            "sip.call_id" | "sip.call-id" => Ok(FilterExpr::SipCallId(val)),
            "rtp.ssrc" => Ok(FilterExpr::RtpSsrc(val)),
            "tls.ja3" => Ok(FilterExpr::TlsJa3(val)),
            _ => Err(format!("不支持的字段：{field}")),
        };
    }

    // Binary comparison operators (longest first)
    let ops = [
        ("==", CmpOp::Eq),
        ("!=", CmpOp::Ne),
        (">=", CmpOp::Ge),
        ("<=", CmpOp::Le),
        (">", CmpOp::Gt),
        ("<", CmpOp::Lt),
    ];
    for (sym, op) in ops {
        if let Some(pos) = s.find(sym) {
            let field = s[..pos].trim().to_ascii_lowercase();
            let val = s[pos + sym.len()..].trim().trim_matches('"');
            if val.is_empty() {
                return Err(format!("操作符 {sym} 右侧缺少值"));
            }
            return build_cmp_expr(&field, op, val);
        }
    }

    Err(format!("无法识别过滤条件：{s}"))
}

fn build_cmp_expr(field: &str, op: CmpOp, val: &str) -> Result<FilterExpr, String> {
    match field {
        "ip.addr" | "ip.src" | "ip.dst" => {
            let eq_op = match op {
                CmpOp::Eq => EqOp::Eq,
                CmpOp::Ne => EqOp::Ne,
                _ => return Err(format!("{field} 仅支持 == / !=")),
            };
            let ip: IpAddr = val.parse().map_err(|_| format!("无效 IP 地址：{val}"))?;
            let ip_field = match field {
                "ip.addr" => IpField::Addr,
                "ip.src" => IpField::Src,
                _ => IpField::Dst,
            };
            Ok(FilterExpr::Ip(ip_field, eq_op, ip))
        }
        "port" | "tcp.port" | "tcp.srcport" | "tcp.dstport" | "udp.port" | "udp.srcport"
        | "udp.dstport" => {
            let port: u16 = val.parse().map_err(|_| format!("无效端口号：{val}"))?;
            let pf = match field {
                "port" => PortField::Any,
                "tcp.port" => PortField::TcpAny,
                "tcp.srcport" => PortField::TcpSrc,
                "tcp.dstport" => PortField::TcpDst,
                "udp.port" => PortField::UdpAny,
                "udp.srcport" => PortField::UdpSrc,
                _ => PortField::UdpDst,
            };
            Ok(FilterExpr::Port(pf, op, port))
        }
        "frame.len" => {
            let len: u32 = val.parse().map_err(|_| format!("无效帧长度：{val}"))?;
            Ok(FilterExpr::FrameLen(op, len))
        }
        "http.status" | "http.response.code" => {
            let code: u16 = val
                .parse()
                .map_err(|_| format!("无效 HTTP 状态码：{val}"))?;
            Ok(FilterExpr::HttpStatus(op, code))
        }
        "sip.status" | "sip.status_code" | "sip.response.code" => {
            let code: u16 = val.parse().map_err(|_| format!("无效 SIP 状态码：{val}"))?;
            Ok(FilterExpr::SipStatus(op, code))
        }
        "sip.method" => {
            let eq_op = match op {
                CmpOp::Eq => EqOp::Eq,
                CmpOp::Ne => EqOp::Ne,
                _ => return Err(format!("{field} 仅支持 == / !=")),
            };
            Ok(FilterExpr::SipMethod(eq_op, val.to_ascii_uppercase()))
        }
        "sip.call_id" | "sip.call-id" => match op {
            CmpOp::Eq => Ok(FilterExpr::SipCallId(val.to_ascii_lowercase())),
            _ => Err(format!("{field} 仅支持 == 或 contains")),
        },
        "rtp.ssrc" => match op {
            CmpOp::Eq => Ok(FilterExpr::RtpSsrc(val.to_ascii_lowercase())),
            _ => Err(format!("{field} 仅支持 == 或 contains")),
        },
        "tls.ja3" => match op {
            CmpOp::Eq => Ok(FilterExpr::TlsJa3(val.to_ascii_lowercase())),
            _ => Err(format!("{field} 仅支持 == 或 contains")),
        },
        "ip.frag" | "ip.flags.mf" => {
            let b = parse_flag_bool(val)?;
            let want = match op {
                CmpOp::Eq => b,
                CmpOp::Ne => !b,
                _ => return Err(format!("{field} 仅支持 == / !=")),
            };
            Ok(FilterExpr::IpFragmented(want))
        }
        "tcp.flags.reset" | "tcp.flags.rst" => {
            let b = parse_flag_bool(val)?;
            let want = match op {
                CmpOp::Eq => b,
                CmpOp::Ne => !b,
                _ => return Err(format!("{field} 仅支持 == / !=")),
            };
            Ok(FilterExpr::TcpReset(want))
        }
        "tcp.flags.syn" => {
            let b = parse_flag_bool(val)?;
            let want = match op {
                CmpOp::Eq => b,
                CmpOp::Ne => !b,
                _ => return Err(format!("{field} 仅支持 == / !=")),
            };
            Ok(FilterExpr::TcpSyn(want))
        }
        "tcp.flags.fin" => {
            let b = parse_flag_bool(val)?;
            let want = match op {
                CmpOp::Eq => b,
                CmpOp::Ne => !b,
                _ => return Err(format!("{field} 仅支持 == / !=")),
            };
            Ok(FilterExpr::TcpFin(want))
        }
        "tcp.analysis.retransmission" => {
            let b = parse_flag_bool(val)?;
            let want = match op {
                CmpOp::Eq => b,
                CmpOp::Ne => !b,
                _ => return Err(format!("{field} 仅支持 == / !=")),
            };
            Ok(FilterExpr::Retransmission(want))
        }
        _ => Err(format!("不支持的字段：{field}")),
    }
}

fn parse_flag_bool(val: &str) -> Result<bool, String> {
    match val.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        _ => Err(format!("标志位取值应为 0/1 或 true/false：{val}")),
    }
}

/// A single interactive Wireshark-style autocomplete suggestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSuggestion {
    /// Complete filter text to place in the input box when this suggestion is clicked.
    pub insert_text: String,
    /// Primary monospace chip label (e.g. `ip.addr`, `==`, `443`, `&&`).
    pub label: String,
    /// Short localized description (zh-CN; translated via `crate::i18n::tr`).
    pub desc: &'static str,
    /// Category tag: `"field"`, `"proto"`, `"op"`, `"value"`, `"logic"`.
    pub kind: &'static str,
}

#[derive(Clone, Copy)]
enum FieldKind {
    Ip,
    Port,
    UdpPort,
    HttpStatus,
    SipStatus,
    SipMethod,
    SipCallId,
    RtpSsrc,
    TlsJa3,
    FrameLen,
    TextHost,
    TextProc,
    BareProto,
    BareFlag,
}

struct FieldSpec {
    name: &'static str,
    desc: &'static str,
    kind: FieldKind,
    starter: bool,
}

const FIELD_SPECS: &[FieldSpec] = &[
    FieldSpec {
        name: "ip.addr",
        desc: "匹配源或目的 IP",
        kind: FieldKind::Ip,
        starter: true,
    },
    FieldSpec {
        name: "ip.src",
        desc: "源 IP 地址",
        kind: FieldKind::Ip,
        starter: false,
    },
    FieldSpec {
        name: "ip.dst",
        desc: "目的 IP 地址",
        kind: FieldKind::Ip,
        starter: false,
    },
    FieldSpec {
        name: "tcp.port",
        desc: "TCP 端口",
        kind: FieldKind::Port,
        starter: true,
    },
    FieldSpec {
        name: "tcp.srcport",
        desc: "TCP 源端口",
        kind: FieldKind::Port,
        starter: false,
    },
    FieldSpec {
        name: "tcp.dstport",
        desc: "TCP 目的端口",
        kind: FieldKind::Port,
        starter: false,
    },
    FieldSpec {
        name: "udp.port",
        desc: "UDP 端口",
        kind: FieldKind::UdpPort,
        starter: false,
    },
    FieldSpec {
        name: "udp.srcport",
        desc: "UDP 源端口",
        kind: FieldKind::UdpPort,
        starter: false,
    },
    FieldSpec {
        name: "udp.dstport",
        desc: "UDP 目的端口",
        kind: FieldKind::UdpPort,
        starter: false,
    },
    FieldSpec {
        name: "port",
        desc: "任意 TCP/UDP 端口",
        kind: FieldKind::Port,
        starter: false,
    },
    FieldSpec {
        name: "http.status",
        desc: "HTTP 状态码",
        kind: FieldKind::HttpStatus,
        starter: true,
    },
    FieldSpec {
        name: "http.response.code",
        desc: "HTTP 响应码",
        kind: FieldKind::HttpStatus,
        starter: false,
    },
    FieldSpec {
        name: "sip.method",
        desc: "SIP 请求方法",
        kind: FieldKind::SipMethod,
        starter: false,
    },
    FieldSpec {
        name: "sip.status",
        desc: "SIP 状态码",
        kind: FieldKind::SipStatus,
        starter: false,
    },
    FieldSpec {
        name: "sip.call_id",
        desc: "SIP 会话 Call-ID",
        kind: FieldKind::SipCallId,
        starter: false,
    },
    FieldSpec {
        name: "rtp.ssrc",
        desc: "RTP 媒体流 SSRC",
        kind: FieldKind::RtpSsrc,
        starter: false,
    },
    FieldSpec {
        name: "tls.ja3",
        desc: "TLS 客户端 JA3 指纹",
        kind: FieldKind::TlsJa3,
        starter: false,
    },
    FieldSpec {
        name: "ip.frag",
        desc: "IPv4 分片报文",
        kind: FieldKind::BareFlag,
        starter: false,
    },
    FieldSpec {
        name: "host",
        desc: "域名 / SNI 包含",
        kind: FieldKind::TextHost,
        starter: true,
    },
    FieldSpec {
        name: "sni",
        desc: "TLS SNI 包含",
        kind: FieldKind::TextHost,
        starter: false,
    },
    FieldSpec {
        name: "dns.qry.name",
        desc: "DNS 查询域名",
        kind: FieldKind::TextHost,
        starter: true,
    },
    FieldSpec {
        name: "service",
        desc: "服务名包含",
        kind: FieldKind::TextHost,
        starter: false,
    },
    FieldSpec {
        name: "proc",
        desc: "进程名包含",
        kind: FieldKind::TextProc,
        starter: true,
    },
    FieldSpec {
        name: "frame.len",
        desc: "报文长度 (字节)",
        kind: FieldKind::FrameLen,
        starter: true,
    },
    FieldSpec {
        name: "tcp.flags.reset",
        desc: "TCP RST 重置",
        kind: FieldKind::BareFlag,
        starter: true,
    },
    FieldSpec {
        name: "tcp.analysis.retransmission",
        desc: "TCP 重传异常",
        kind: FieldKind::BareFlag,
        starter: true,
    },
    FieldSpec {
        name: "tcp.flags.syn",
        desc: "TCP SYN 握手",
        kind: FieldKind::BareFlag,
        starter: false,
    },
    FieldSpec {
        name: "tcp.flags.fin",
        desc: "TCP FIN 挥手",
        kind: FieldKind::BareFlag,
        starter: false,
    },
    FieldSpec {
        name: "tls",
        desc: "仅 TLS/HTTPS 流量",
        kind: FieldKind::BareProto,
        starter: true,
    },
    FieldSpec {
        name: "http",
        desc: "仅 HTTP 流量",
        kind: FieldKind::BareProto,
        starter: true,
    },
    FieldSpec {
        name: "dns",
        desc: "仅 DNS 流量",
        kind: FieldKind::BareProto,
        starter: true,
    },
    FieldSpec {
        name: "sip",
        desc: "仅 SIP 信令流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "sdp",
        desc: "含 SDP 媒体描述的流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "rtp",
        desc: "仅 RTP/PS 媒体流",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "rtcp",
        desc: "仅 RTCP 媒体控制流",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "icmp",
        desc: "仅 ICMP 诊断报文",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "icmpv6",
        desc: "仅 ICMPv6 / NDP / MLD 流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "igmp",
        desc: "仅 IGMP 组播控制流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "arp",
        desc: "仅 ARP 地址解析流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "tcp",
        desc: "仅 TCP 流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "udp",
        desc: "仅 UDP 流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "websocket",
        desc: "仅 WebSocket 流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
];

fn find_field(name: &str) -> Option<&'static FieldSpec> {
    let lower = name.to_ascii_lowercase();
    FIELD_SPECS.iter().find(|f| f.name == lower)
}

fn is_combinator(tok: &str) -> bool {
    matches!(
        tok.to_ascii_lowercase().as_str(),
        "&&" | "||" | "and" | "or" | "!" | "not" | "("
    )
}

fn is_operator(tok: &str) -> bool {
    matches!(
        tok.to_ascii_lowercase().as_str(),
        "==" | "!=" | ">" | "<" | ">=" | "<=" | "contains"
    )
}

fn operators_for(kind: FieldKind) -> &'static [(&'static str, &'static str)] {
    match kind {
        FieldKind::Ip | FieldKind::SipMethod => &[("==", "等于"), ("!=", "不等于")],
        FieldKind::Port
        | FieldKind::UdpPort
        | FieldKind::HttpStatus
        | FieldKind::SipStatus
        | FieldKind::FrameLen => &[
            ("==", "等于"),
            ("!=", "不等于"),
            (">=", "大于等于"),
            ("<=", "小于等于"),
            (">", "大于"),
            ("<", "小于"),
        ],
        FieldKind::SipCallId | FieldKind::RtpSsrc | FieldKind::TlsJa3 => {
            &[("contains", "包含子串"), ("==", "等于")]
        }
        FieldKind::TextHost | FieldKind::TextProc => &[("contains", "包含子串")],
        FieldKind::BareProto | FieldKind::BareFlag => &[],
    }
}

fn sample_values_for(kind: FieldKind) -> &'static [(&'static str, &'static str)] {
    match kind {
        FieldKind::Port => &[
            ("443", "HTTPS / TLS"),
            ("80", "HTTP"),
            ("8080", "代理 / Web"),
            ("8443", "HTTPS 备用"),
            ("5060", "SIP"),
            ("22", "SSH"),
            ("3306", "MySQL"),
            ("6379", "Redis"),
        ],
        FieldKind::UdpPort => &[
            ("53", "DNS"),
            ("5060", "SIP 默认端口"),
            ("5088", "SIP 自定义端口"),
            ("443", "QUIC / HTTP3"),
            ("123", "NTP"),
        ],
        FieldKind::HttpStatus => &[
            ("200", "OK"),
            ("301", "重定向"),
            ("400", "错误请求"),
            ("403", "拒绝访问"),
            ("404", "未找到"),
            ("500", "服务器错误"),
            ("502", "网关错误"),
        ],
        FieldKind::SipStatus => &[
            ("200", "OK"),
            ("180", "振铃 (Ringing)"),
            ("401", "鉴权挑战"),
            ("404", "未找到"),
            ("486", "忙线 (Busy)"),
            ("503", "服务不可用"),
        ],
        FieldKind::SipMethod => &[
            ("INVITE", "发起呼叫"),
            ("REGISTER", "终端注册"),
            ("BYE", "挂断会话"),
            ("OPTIONS", "心跳探测"),
            ("MESSAGE", "即时消息 / 国标信令"),
            ("ACK", "确认应答"),
        ],
        FieldKind::SipCallId => &[("\"call-\"", "按 Call-ID 串联会话")],
        FieldKind::RtpSsrc => &[("\"0x\"", "十六进制或国标十进制 SSRC")],
        FieldKind::TlsJa3 => &[("\"771\"", "32 位 MD5 JA3 指纹")],
        FieldKind::FrameLen => &[("1000", ">1KB 大包"), ("1400", "接近 MTU"), ("64", "小包")],
        FieldKind::Ip => &[
            ("127.0.0.1", "本机回环"),
            ("192.168.1.1", "内网网关"),
            ("10.0.0.1", "内网网段"),
        ],
        FieldKind::TextHost => &[
            ("\"api\"", "API 接口"),
            ("\"google.com\"", "示例域名"),
            ("\"github.com\"", "示例域名"),
        ],
        FieldKind::TextProc => &[
            ("\"chrome\"", "浏览器"),
            ("\"curl\"", "命令行"),
            ("\"node\"", "Node.js"),
        ],
        FieldKind::BareProto | FieldKind::BareFlag => &[],
    }
}

/// Produce step-by-step Wireshark display-filter completion suggestions for `input`.
pub fn suggest_completions(input: &str) -> Vec<FilterSuggestion> {
    let trailing_space = input.ends_with(char::is_whitespace);
    let trimmed = input.trim();

    if trimmed.is_empty() {
        return FIELD_SPECS
            .iter()
            .filter(|f| f.starter)
            .take(10)
            .map(|f| FilterSuggestion {
                insert_text: format!("{} ", f.name),
                label: f.name.to_string(),
                desc: f.desc,
                kind: if matches!(f.kind, FieldKind::BareProto) {
                    "proto"
                } else {
                    "field"
                },
            })
            .collect();
    }

    let words: Vec<&str> = trimmed.split_whitespace().collect();
    let last = *words.last().unwrap_or(&"");
    let prev = if words.len() >= 2 {
        Some(words[words.len() - 2])
    } else {
        None
    };
    let prev2 = if words.len() >= 3 {
        Some(words[words.len() - 3])
    } else {
        None
    };

    // Prefix string excluding the last token (used when replacing a partial token)
    let prefix_before_last = if words.len() <= 1 {
        String::new()
    } else {
        format!("{} ", words[..words.len() - 1].join(" "))
    };
    let prefix_all = format!("{trimmed} ");

    // Case 1: Ends with a boolean combinator (e.g. "tcp.port == 443 &&" or "&& ")
    if is_combinator(last) {
        return FIELD_SPECS
            .iter()
            .filter(|f| f.starter)
            .take(9)
            .map(|f| FilterSuggestion {
                insert_text: format!("{prefix_all}{} ", f.name),
                label: f.name.to_string(),
                desc: f.desc,
                kind: if matches!(f.kind, FieldKind::BareProto) {
                    "proto"
                } else {
                    "field"
                },
            })
            .collect();
    }

    // Case 2: Previous token is a field and last token is an operator (e.g. "tcp.port ==" or "tcp.port == ")
    if is_operator(last) {
        if let Some(field_tok) = prev {
            if let Some(spec) = find_field(field_tok) {
                return sample_values_for(spec.kind)
                    .iter()
                    .map(|(val, desc)| FilterSuggestion {
                        insert_text: format!("{prefix_all}{val} "),
                        label: (*val).to_string(),
                        desc,
                        kind: "value",
                    })
                    .collect();
            }
        }
    }

    // Case 3: Typing a partial value right after "<field> <op> <partial_val>" (no trailing space)
    if !trailing_space {
        if let (Some(op_tok), Some(field_tok)) = (prev, prev2) {
            if is_operator(op_tok) {
                if let Some(spec) = find_field(field_tok) {
                    let needle = last.trim_matches('"').to_ascii_lowercase();
                    let matches: Vec<FilterSuggestion> = sample_values_for(spec.kind)
                        .iter()
                        .filter(|(val, _)| {
                            let clean = val.trim_matches('"').to_ascii_lowercase();
                            clean.starts_with(&needle) && clean != needle
                        })
                        .map(|(val, desc)| FilterSuggestion {
                            insert_text: format!("{prefix_before_last}{val} "),
                            label: (*val).to_string(),
                            desc,
                            kind: "value",
                        })
                        .collect();
                    if !matches.is_empty() {
                        return matches;
                    }
                }
            }
        }
    }

    // Case 4: Last token is an exact known field name
    if let Some(spec) = find_field(last) {
        let ops = operators_for(spec.kind);
        if !ops.is_empty() {
            // If no trailing space yet, still offer operators directly (inserting a space first)
            return ops
                .iter()
                .map(|(op, desc)| FilterSuggestion {
                    insert_text: format!("{prefix_all}{op} "),
                    label: (*op).to_string(),
                    desc,
                    kind: "op",
                })
                .collect();
        } else if trailing_space {
            // Bare protocol / flag followed by space -> offer boolean combinators
            return vec![
                FilterSuggestion {
                    insert_text: format!("{prefix_all}&& "),
                    label: "&&".to_string(),
                    desc: "并且 (AND)",
                    kind: "logic",
                },
                FilterSuggestion {
                    insert_text: format!("{prefix_all}|| "),
                    label: "||".to_string(),
                    desc: "或者 (OR)",
                    kind: "logic",
                },
            ];
        } else {
            // Bare protocol typed without trailing space (e.g. "sip", "http", "tcp"):
            // surface sub-fields ("sip.method", "sip.status", "sip.call_id") alongside combinators!
            let needle = last.to_ascii_lowercase();
            let mut sub_matches: Vec<FilterSuggestion> = FIELD_SPECS
                .iter()
                .filter(|f| f.name != needle && f.name.starts_with(&needle))
                .map(|f| FilterSuggestion {
                    insert_text: format!("{prefix_before_last}{} ", f.name),
                    label: f.name.to_string(),
                    desc: f.desc,
                    kind: if matches!(f.kind, FieldKind::BareProto) {
                        "proto"
                    } else {
                        "field"
                    },
                })
                .collect();
            if !sub_matches.is_empty() {
                sub_matches.push(FilterSuggestion {
                    insert_text: format!("{prefix_all}&& "),
                    label: "&&".to_string(),
                    desc: "并且 (AND)",
                    kind: "logic",
                });
                sub_matches.push(FilterSuggestion {
                    insert_text: format!("{prefix_all}|| "),
                    label: "||".to_string(),
                    desc: "或者 (OR)",
                    kind: "logic",
                });
                sub_matches.truncate(10);
                return sub_matches;
            }
        }
    }

    // Case 5: Expression is already a valid complete Display Filter -> offer combinators
    if matches!(parse_display_filter(trimmed), DisplayFilterStatus::Expr(_)) {
        return vec![
            FilterSuggestion {
                insert_text: format!("{prefix_all}&& "),
                label: "&&".to_string(),
                desc: "并且 (AND)",
                kind: "logic",
            },
            FilterSuggestion {
                insert_text: format!("{prefix_all}|| "),
                label: "||".to_string(),
                desc: "或者 (OR)",
                kind: "logic",
            },
        ];
    }

    // Case 6: Partial field name match (when not ending with space)
    if !trailing_space {
        let needle = last.to_ascii_lowercase();
        let mut out: Vec<FilterSuggestion> = Vec::new();
        // Prefix matches first
        for f in FIELD_SPECS {
            if f.name.starts_with(&needle) {
                out.push(FilterSuggestion {
                    insert_text: format!("{prefix_before_last}{} ", f.name),
                    label: f.name.to_string(),
                    desc: f.desc,
                    kind: if matches!(f.kind, FieldKind::BareProto) {
                        "proto"
                    } else {
                        "field"
                    },
                });
            }
        }
        // Then substring matches
        for f in FIELD_SPECS {
            if !f.name.starts_with(&needle) && f.name.contains(&needle) {
                out.push(FilterSuggestion {
                    insert_text: format!("{prefix_before_last}{} ", f.name),
                    label: f.name.to_string(),
                    desc: f.desc,
                    kind: if matches!(f.kind, FieldKind::BareProto) {
                        "proto"
                    } else {
                        "field"
                    },
                });
            }
        }
        if !out.is_empty() {
            out.truncate(10);
            return out;
        }
    }

    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_does_not_trigger_filter_syntax() {
        assert_eq!(parse_display_filter(""), DisplayFilterStatus::Empty);
        assert_eq!(
            parse_display_filter("google.com"),
            DisplayFilterStatus::PlainText
        );
        assert_eq!(
            parse_display_filter("autoSign"),
            DisplayFilterStatus::PlainText
        );
    }

    #[test]
    fn parses_compound_wireshark_expression() {
        let status = parse_display_filter(
            "ip.addr == 192.168.1.10 && tcp.port == 443 || tcp.flags.reset == 1",
        );
        assert!(matches!(status, DisplayFilterStatus::Expr(_)));
    }

    #[test]
    fn reports_invalid_expression() {
        let status = parse_display_filter("ip.addr == not_an_ip");
        assert!(matches!(status, DisplayFilterStatus::Invalid(_)));
    }

    #[test]
    fn parses_frame_len_and_http_status() {
        assert!(matches!(
            parse_display_filter("frame.len > 1000"),
            DisplayFilterStatus::Expr(_)
        ));
        assert!(matches!(
            parse_display_filter("http.status >= 400"),
            DisplayFilterStatus::Expr(_)
        ));
        assert!(matches!(
            parse_display_filter("tcp.analysis.retransmission"),
            DisplayFilterStatus::Expr(_)
        ));
    }

    #[test]
    fn suggests_step_by_step_wireshark_completions() {
        // Step 1: empty -> starter fields
        let s0 = suggest_completions("");
        assert!(s0.iter().any(|s| s.label == "ip.addr"));
        assert!(s0.iter().any(|s| s.label == "tcp.port"));

        // Step 2: prefix -> matching fields
        let s1 = suggest_completions("tcp.");
        assert!(s1.iter().any(|s| s.label == "tcp.port"));
        assert!(s1.iter().any(|s| s.label == "tcp.flags.reset"));

        // Step 3: complete field -> valid operators
        let s2 = suggest_completions("tcp.port ");
        assert!(s2.iter().any(|s| s.label == "=="));
        assert!(s2.iter().any(|s| s.label == ">="));
        assert!(!s2.iter().any(|s| s.label == "contains"));

        let s2_host = suggest_completions("host ");
        assert_eq!(s2_host.len(), 1);
        assert_eq!(s2_host[0].label, "contains");

        // Step 4: field + op -> sample values
        let s3 = suggest_completions("tcp.port == ");
        assert!(s3.iter().any(|s| s.label == "443"));
        assert!(s3.iter().any(|s| s.insert_text == "tcp.port == 443 "));

        // Step 5: valid expression -> boolean combinators
        let s4 = suggest_completions("tcp.port == 443 ");
        assert!(s4.iter().any(|s| s.label == "&&"));
        assert!(s4.iter().any(|s| s.label == "||"));

        // Step 6: after combinator -> next field
        let s5 = suggest_completions("tcp.port == 443 && ");
        assert!(s5.iter().any(|s| s.label == "ip.addr"));
    }

    #[test]
    fn parses_non_ascii_utf8_filter_values_without_panicking() {
        assert!(matches!(
            parse_display_filter("host contains 中文 || proc contains 微信"),
            DisplayFilterStatus::Expr(_)
        ));
        assert!(matches!(
            parse_display_filter("ip.addr == 10.0.0.1 && host contains \"测试节点\""),
            DisplayFilterStatus::Expr(_)
        ));
        assert!(matches!(
            parse_display_filter("proc contains 浏览器 or host contains 日本語"),
            DisplayFilterStatus::Expr(_)
        ));
    }

    #[test]
    fn parses_and_suggests_sip_and_sdp_display_filters() {
        assert!(matches!(
            parse_display_filter("sip"),
            DisplayFilterStatus::Expr(FilterExpr::Proto(ProtoFilter::Sip))
        ));
        assert!(matches!(
            parse_display_filter("sdp"),
            DisplayFilterStatus::Expr(FilterExpr::Proto(ProtoFilter::Sdp))
        ));
        assert!(matches!(
            parse_display_filter("sip && udp.port == 5088 && sip.method == INVITE"),
            DisplayFilterStatus::Expr(_)
        ));
        assert!(matches!(
            parse_display_filter("sip.status >= 400 || sip.call_id contains abc123"),
            DisplayFilterStatus::Expr(_)
        ));

        let s_sip_bare = suggest_completions("sip");
        assert!(s_sip_bare.iter().any(|s| s.label == "sip.method"));
        assert!(s_sip_bare.iter().any(|s| s.label == "sip.status"));
        assert!(s_sip_bare.iter().any(|s| s.label == "sip.call_id"));
        assert!(s_sip_bare.iter().any(|s| s.label == "&&"));

        let s_sip = suggest_completions("sip.");
        assert!(s_sip.iter().any(|s| s.label == "sip.method"));
        assert!(s_sip.iter().any(|s| s.label == "sip.status"));
        assert!(s_sip.iter().any(|s| s.label == "sip.call_id"));

        let s_method = suggest_completions("sip.method == ");
        assert!(s_method.iter().any(|s| s.label == "INVITE"));
        assert!(s_method.iter().any(|s| s.label == "REGISTER"));
    }
}
