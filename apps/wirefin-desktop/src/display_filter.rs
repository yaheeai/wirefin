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

use std::collections::HashMap;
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
    DurationMs(CmpOp, u64),
    FrameNumber(CmpOp, u64),
    HttpStatus(CmpOp, u16),
    SipStatus(CmpOp, u16),
    SipMethod(EqOp, String),
    SipCallId(String),
    TracePresent,
    TraceId(String),
    TraceSpan(String),
    TraceFormat(String),
    Node(EqOp, String),
    RtpSsrc(String),
    TlsJa3(String),
    IpFragmented(bool),
    TcpReset(bool),
    TcpSyn(bool),
    TcpFin(bool),
    Retransmission(bool),
    Iface(EqOp, String),
    TextContains(TextField, String),
    PayloadContains(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoFilter {
    Tcp,
    Udp,
    Ipv6,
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
    Ospf,
    Bgp,
    Isis,
    Bfd,
    Vrrp,
    Eigrp,
    Gre,
    Ipsec,
    Pim,
    Lldp,
    Stp,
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
    Interface,
    Host,
    Process,
    Node,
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
    fn eval_u64(self, lhs: u64, rhs: u64) -> bool {
        match self {
            Self::Eq => lhs == rhs,
            Self::Ne => lhs != rhs,
            Self::Gt => lhs > rhs,
            Self::Lt => lhs < rhs,
            Self::Ge => lhs >= rhs,
            Self::Le => lhs <= rhs,
        }
    }

    fn eval_u32(self, lhs: u32, rhs: u32) -> bool {
        self.eval_u64(u64::from(lhs), u64::from(rhs))
    }

    fn eval_u16(self, lhs: u16, rhs: u16) -> bool {
        self.eval_u64(u64::from(lhs), u64::from(rhs))
    }
}

impl FilterExpr {
    /// Returns `true` if this filter expression references trace metadata (`trace`, `trace.id`, `trace.format`).
    pub fn references_trace(&self) -> bool {
        match self {
            Self::And(a, b) | Self::Or(a, b) => a.references_trace() || b.references_trace(),
            Self::Not(inner) => inner.references_trace(),
            Self::TracePresent | Self::TraceId(_) | Self::TraceFormat(_) => true,
            _ => false,
        }
    }

    #[cfg(test)]
    pub fn matches(&self, flow: &FlowChain) -> bool {
        self.matches_with_auto_traces(flow, None)
    }

    pub fn matches_with_auto_traces(
        &self,
        flow: &FlowChain,
        auto_traces: Option<&std::collections::HashMap<wirefin_core::FlowId, Vec<String>>>,
    ) -> bool {
        match self {
            Self::And(a, b) => {
                a.matches_with_auto_traces(flow, auto_traces)
                    && b.matches_with_auto_traces(flow, auto_traces)
            }
            Self::Or(a, b) => {
                a.matches_with_auto_traces(flow, auto_traces)
                    || b.matches_with_auto_traces(flow, auto_traces)
            }
            Self::Not(inner) => !inner.matches_with_auto_traces(flow, auto_traces),
            Self::Proto(p) => match p {
                ProtoFilter::Tcp => flow.key.proto == TransportProto::Tcp,
                ProtoFilter::Udp => flow.key.proto == TransportProto::Udp,
                ProtoFilter::Ipv6 => flow.key.client.ip.is_ipv6() || flow.key.server.ip.is_ipv6(),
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
                ProtoFilter::Ospf => {
                    matches!(flow.app_proto, AppProto::Ospf)
                        || flow.key.proto == TransportProto::Other(89)
                }
                ProtoFilter::Bgp => matches!(flow.app_proto, AppProto::Bgp),
                ProtoFilter::Isis => {
                    matches!(flow.app_proto, AppProto::Isis)
                        || flow.key.proto == TransportProto::Isis
                }
                ProtoFilter::Bfd => matches!(flow.app_proto, AppProto::Bfd),
                ProtoFilter::Vrrp => {
                    matches!(flow.app_proto, AppProto::Vrrp)
                        || flow.key.proto == TransportProto::Other(112)
                }
                ProtoFilter::Eigrp => {
                    matches!(flow.app_proto, AppProto::Eigrp)
                        || flow.key.proto == TransportProto::Other(88)
                }
                ProtoFilter::Gre => {
                    matches!(flow.app_proto, AppProto::Gre)
                        || flow.key.proto == TransportProto::Other(47)
                }
                ProtoFilter::Ipsec => {
                    matches!(flow.app_proto, AppProto::Ipsec)
                        || matches!(flow.key.proto, TransportProto::Other(50 | 51))
                }
                ProtoFilter::Pim => {
                    matches!(flow.app_proto, AppProto::Pim)
                        || flow.key.proto == TransportProto::Other(103)
                }
                ProtoFilter::Lldp => {
                    matches!(flow.app_proto, AppProto::Lldp)
                        || flow.key.proto == TransportProto::L2(0x88CC)
                }
                ProtoFilter::Stp => {
                    matches!(flow.app_proto, AppProto::Stp)
                        || flow.key.proto == TransportProto::L2(0x0042)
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
            Self::DurationMs(op, target) => op.eval_u64(flow.duration_ns() / 1_000_000, *target),
            Self::FrameNumber(op, target) => flow
                .stages
                .iter()
                .flat_map(|s| s.packets.iter())
                .any(|p| op.eval_u64(p.frame_no, *target)),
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
            Self::TracePresent => {
                flow.has_trace() || auto_traces.is_some_and(|m| m.contains_key(&flow.id))
            }
            Self::TraceId(needle) => {
                flow.has_trace_id(needle)
                    || auto_traces.is_some_and(|m| {
                        m.get(&flow.id).is_some_and(|ids| {
                            ids.iter()
                                .any(|id| id.to_ascii_lowercase().contains(needle))
                        })
                    })
            }
            Self::TraceSpan(needle) => flow.traces.iter().any(|t| {
                t.span_id
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(needle))
                    || t.parent_span_id
                        .as_deref()
                        .is_some_and(|s| s.to_ascii_lowercase().contains(needle))
            }),
            Self::TraceFormat(expected) => {
                flow.traces.iter().any(|t| {
                    t.format.code().eq_ignore_ascii_case(expected)
                        || t.format.label().eq_ignore_ascii_case(expected)
                }) || ((expected.eq_ignore_ascii_case("inferred")
                    || expected.eq_ignore_ascii_case("auto"))
                    && auto_traces.is_some_and(|m| m.contains_key(&flow.id)))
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
            Self::Iface(op, name) => {
                flow.iface
                    .as_ref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(name))
                    == (*op == EqOp::Eq)
            }
            Self::Node(op, target) => {
                let matched = flow
                    .capture_node
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(target));
                match op {
                    EqOp::Eq => matched,
                    EqOp::Ne => !matched,
                }
            }
            Self::TextContains(field, needle) => match field {
                TextField::Host => {
                    flow.service_name.to_ascii_lowercase().contains(needle)
                        || flow.title.to_ascii_lowercase().contains(needle)
                }
                TextField::Interface => flow
                    .iface
                    .as_ref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(needle)),
                TextField::Process => flow
                    .process
                    .as_ref()
                    .map(|p| {
                        p.name.to_ascii_lowercase().contains(needle)
                            || p.pid.to_string().contains(needle)
                    })
                    .unwrap_or(false),
                TextField::Node => flow
                    .capture_node
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase().contains(needle)),
            },
            Self::PayloadContains(needle) => flow_payload_contains(flow, needle),
        }
    }
}

fn flow_payload_contains(flow: &FlowChain, needle: &str) -> bool {
    if flow.title.to_ascii_lowercase().contains(needle)
        || flow.service_name.to_ascii_lowercase().contains(needle)
        || flow.ai_summary.to_ascii_lowercase().contains(needle)
    {
        return true;
    }
    flow.stages
        .iter()
        .flat_map(|s| s.packets.iter())
        .any(|pkt| {
            if pkt.summary.to_ascii_lowercase().contains(needle) {
                return true;
            }
            if let Some(preview) = pkt.payload_preview.as_deref()
                && preview.to_ascii_lowercase().contains(needle)
            {
                return true;
            }
            pkt.layers.iter().any(|l| {
                l.title.to_ascii_lowercase().contains(needle)
                    || l.fields.iter().any(|f| {
                        f.name.to_ascii_lowercase().contains(needle)
                            || f.value.to_ascii_lowercase().contains(needle)
                    })
            })
        })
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

fn has_word_ci(input: &str, word: &str) -> bool {
    let bytes = input.as_bytes();
    let wb = word.as_bytes();
    let mut in_quote = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if !in_quote
            && bytes.len() >= i + wb.len()
            && bytes[i..i + wb.len()].eq_ignore_ascii_case(wb)
        {
            let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b')';
            let next_ok = i + wb.len() == bytes.len()
                || bytes[i + wb.len()].is_ascii_whitespace()
                || bytes[i + wb.len()] == b'('
                || bytes[i + wb.len()] == b'{';
            if prev_ok && next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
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
            | "ipv6"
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
            | "ospf"
            | "bgp"
            | "isis"
            | "is-is"
            | "bfd"
            | "vrrp"
            | "eigrp"
            | "gre"
            | "ipsec"
            | "esp"
            | "ah"
            | "pim"
            | "lldp"
            | "stp"
            | "rstp"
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
            | "trace"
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
        || lower.contains(" in {")
        || lower.contains('(')
    {
        return true;
    }
    if lower.starts_with("not ")
        || lower.starts_with("not(")
        || has_word_ci(t, "and")
        || has_word_ci(t, "or")
        || has_word_ci(t, "eq")
        || has_word_ci(t, "ne")
        || has_word_ci(t, "gt")
        || has_word_ci(t, "lt")
        || has_word_ci(t, "ge")
        || has_word_ci(t, "le")
    {
        return true;
    }
    let prefixes = [
        "ip.",
        "tcp.",
        "udp.",
        "frame.",
        "http.",
        "dns.",
        "tls.",
        "sip.",
        "sdp.",
        "rtp.",
        "rtcp.",
        "trace.",
        "trace_id",
        "port ",
        "port>",
        "port<",
        "port=",
        "duration ",
        "duration>",
        "duration<",
        "duration=",
        "flow.duration",
        "payload ",
        "host ",
        "sni ",
        "service ",
        "proc ",
        "iface ",
        "process ",
        "!",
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

fn split_top_level<'a>(
    input: &'a str,
    sep_sym: &str,
    sep_word: &str,
) -> Result<Vec<&'a str>, String> {
    let mut parts = Vec::new();
    let bytes = input.as_bytes();
    let sym_bytes = sep_sym.as_bytes();
    let word_bytes = sep_word.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_quote = false;
    let mut paren_depth = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if !in_quote {
            if bytes[i] == b'(' {
                paren_depth += 1;
                i += 1;
                continue;
            }
            if bytes[i] == b')' {
                if paren_depth == 0 {
                    return Err("括号不匹配：缺少左括号 (".to_string());
                }
                paren_depth -= 1;
                i += 1;
                continue;
            }
            if paren_depth == 0 {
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
                    let prev_ok =
                        i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b')';
                    let next_ok = i + wlen == bytes.len()
                        || bytes[i + wlen].is_ascii_whitespace()
                        || bytes[i + wlen] == b'(';
                    if prev_ok && next_ok {
                        parts.push(input[start..i].trim());
                        i += wlen;
                        start = i;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    if paren_depth != 0 {
        return Err("括号不匹配：缺少右括号 )".to_string());
    }
    parts.push(input[start..].trim());
    Ok(parts)
}

fn find_matching_paren(input: &str) -> Result<usize, String> {
    let bytes = input.as_bytes();
    let mut in_quote = false;
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' {
            in_quote = !in_quote;
            continue;
        }
        if !in_quote {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                if depth == 0 {
                    return Err("括号不匹配：缺少左括号 (".to_string());
                }
                depth -= 1;
                if depth == 0 {
                    return Ok(i);
                }
            }
        }
    }
    Err("括号不匹配：缺少右括号 )".to_string())
}

fn find_keyword_outside_quotes(input: &str, keyword: &str) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    let kb = keyword.as_bytes();
    let mut in_quote = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if !in_quote
            && bytes.len() >= i + kb.len()
            && bytes[i..i + kb.len()].eq_ignore_ascii_case(kb)
        {
            let prev_ws = i > 0 && bytes[i - 1].is_ascii_whitespace();
            let next_ok = i + kb.len() < bytes.len()
                && (bytes[i + kb.len()].is_ascii_whitespace() || bytes[i + kb.len()] == b'{');
            if prev_ws && next_ok {
                return Some((i, i + kb.len()));
            }
        }
        i += 1;
    }
    None
}

fn find_symbol_outside_quotes(input: &str, sym: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    let sb = sym.as_bytes();
    let mut in_quote = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if !in_quote && bytes[i..].starts_with(sb) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_in_set_values(raw: &str) -> Result<Vec<String>, String> {
    let mut values = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            if i >= bytes.len() {
                return Err("集合表达式缺少闭合引号 \"".to_string());
            }
            let val = raw[start..i].to_string();
            i += 1;
            if !val.is_empty() {
                values.push(val);
            }
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b',' {
                i += 1;
            }
            let val = raw[start..i].to_string();
            if !val.is_empty() {
                values.push(val);
            }
        }
    }
    Ok(values)
}

fn is_in_supported_field(field: &str) -> bool {
    matches!(
        field,
        "port"
            | "tcp.port"
            | "tcp.srcport"
            | "tcp.dstport"
            | "udp.port"
            | "udp.srcport"
            | "udp.dstport"
            | "ip.addr"
            | "ip.src"
            | "ip.dst"
            | "http.status"
            | "http.response.code"
            | "sip.status"
            | "sip.status_code"
            | "sip.response.code"
            | "sip.method"
            | "node"
            | "capture.node"
    )
}

fn parse_or(input: &str) -> Result<FilterExpr, String> {
    let parts = split_top_level(input, "||", "or")?;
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
    let parts = split_top_level(input, "&&", "and")?;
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
    if s.is_empty() {
        return Err("过滤条件不能为空".to_string());
    }
    if let Some(rest) = s.strip_prefix('!') {
        return Ok(FilterExpr::Not(Box::new(parse_atom(rest)?)));
    }
    let lower = s.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("not")
        && (rest.starts_with(char::is_whitespace) || rest.starts_with('('))
    {
        let orig_rest = &s[s.len() - rest.len()..];
        return Ok(FilterExpr::Not(Box::new(parse_atom(orig_rest)?)));
    }
    if s.starts_with('(') {
        let close = find_matching_paren(s)?;
        if close != s.len() - 1 {
            return Err("括号后存在多余内容".to_string());
        }
        let inner = s[1..close].trim();
        if inner.is_empty() {
            return Err("括号内表达式不能为空".to_string());
        }
        return parse_or(inner);
    }

    // Bare flags / protocol keywords
    match lower.as_str() {
        "tcp" => return Ok(FilterExpr::Proto(ProtoFilter::Tcp)),
        "udp" => return Ok(FilterExpr::Proto(ProtoFilter::Udp)),
        "ipv6" => return Ok(FilterExpr::Proto(ProtoFilter::Ipv6)),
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
        "ospf" => return Ok(FilterExpr::Proto(ProtoFilter::Ospf)),
        "bgp" => return Ok(FilterExpr::Proto(ProtoFilter::Bgp)),
        "isis" | "is-is" => return Ok(FilterExpr::Proto(ProtoFilter::Isis)),
        "bfd" => return Ok(FilterExpr::Proto(ProtoFilter::Bfd)),
        "vrrp" => return Ok(FilterExpr::Proto(ProtoFilter::Vrrp)),
        "eigrp" => return Ok(FilterExpr::Proto(ProtoFilter::Eigrp)),
        "gre" => return Ok(FilterExpr::Proto(ProtoFilter::Gre)),
        "ipsec" | "esp" | "ah" => return Ok(FilterExpr::Proto(ProtoFilter::Ipsec)),
        "pim" => return Ok(FilterExpr::Proto(ProtoFilter::Pim)),
        "lldp" => return Ok(FilterExpr::Proto(ProtoFilter::Lldp)),
        "stp" | "rstp" => return Ok(FilterExpr::Proto(ProtoFilter::Stp)),
        "ip.frag" | "ip.flags.mf" => return Ok(FilterExpr::IpFragmented(true)),
        "trace" => return Ok(FilterExpr::TracePresent),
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

    // `field in { v1 v2 ... }`
    if let Some((start, end)) = find_keyword_outside_quotes(s, "in") {
        let rest = s[end..].trim_start();
        if let Some(after_brace) = rest.strip_prefix('{') {
            let field = s[..start].trim().to_ascii_lowercase();
            if !is_in_supported_field(&field) {
                return Err(format!("字段 {field} 暂不支持 in {{ ... }} 集合匹配"));
            }
            let Some(close_idx) = after_brace.find('}') else {
                return Err("集合表达式缺少右花括号 }".to_string());
            };
            if !after_brace[close_idx + 1..].trim().is_empty() {
                return Err("集合表达式右花括号后存在多余内容".to_string());
            }
            let vals = parse_in_set_values(&after_brace[..close_idx])?;
            if vals.is_empty() {
                return Err("in { } 集合不能为空".to_string());
            }
            let mut iter = vals.into_iter();
            let first = iter.next().unwrap();
            let mut expr = build_cmp_expr(&field, CmpOp::Eq, &first)?;
            for v in iter {
                let next = build_cmp_expr(&field, CmpOp::Eq, &v)?;
                expr = FilterExpr::Or(Box::new(expr), Box::new(next));
            }
            return Ok(expr);
        }
    }

    // `field contains value`
    if let Some((start, end)) = find_keyword_outside_quotes(s, "contains") {
        let field = s[..start].trim().to_ascii_lowercase();
        let val = s[end..].trim().trim_matches('"').to_ascii_lowercase();
        if val.is_empty() {
            return Err(crate::i18n::tr("contains 右侧不能为空").to_string());
        }
        return match field.as_str() {
            "host" | "sni" | "service" | "dns.qry.name" => {
                Ok(FilterExpr::TextContains(TextField::Host, val))
            }
            "iface" | "frame.interface_name" => {
                Ok(FilterExpr::TextContains(TextField::Interface, val))
            }
            "proc" | "process" => Ok(FilterExpr::TextContains(TextField::Process, val)),
            "node" | "capture.node" => Ok(FilterExpr::TextContains(TextField::Node, val)),
            "payload" => Ok(FilterExpr::PayloadContains(val)),
            "sip.call_id" | "sip.call-id" => Ok(FilterExpr::SipCallId(val)),
            "trace.id" | "trace_id" => Ok(FilterExpr::TraceId(val)),
            "trace.span" | "trace.span_id" => Ok(FilterExpr::TraceSpan(val)),
            "trace.format" => Ok(FilterExpr::TraceFormat(val)),
            "rtp.ssrc" => Ok(FilterExpr::RtpSsrc(val)),
            "tls.ja3" => Ok(FilterExpr::TlsJa3(val)),
            _ => Err(format!("不支持的字段：{field}")),
        };
    }

    // Binary comparison operators (symbolic, longest first)
    let ops = [
        ("==", CmpOp::Eq),
        ("!=", CmpOp::Ne),
        (">=", CmpOp::Ge),
        ("<=", CmpOp::Le),
        (">", CmpOp::Gt),
        ("<", CmpOp::Lt),
    ];
    for (sym, op) in ops {
        if let Some(pos) = find_symbol_outside_quotes(s, sym) {
            let field = s[..pos].trim().to_ascii_lowercase();
            let val = s[pos + sym.len()..].trim().trim_matches('"');
            if val.is_empty() {
                return Err(format!("操作符 {sym} 右侧缺少值"));
            }
            return build_cmp_expr(&field, op, val);
        }
    }

    // Binary comparison operators (English word aliases)
    let word_ops = [
        ("eq", CmpOp::Eq),
        ("ne", CmpOp::Ne),
        ("ge", CmpOp::Ge),
        ("le", CmpOp::Le),
        ("gt", CmpOp::Gt),
        ("lt", CmpOp::Lt),
    ];
    for (word, op) in word_ops {
        if let Some((start, end)) = find_keyword_outside_quotes(s, word) {
            let field = s[..start].trim().to_ascii_lowercase();
            let val = s[end..].trim().trim_matches('"');
            if val.is_empty() {
                return Err(format!("操作符 {word} 右侧缺少值"));
            }
            return build_cmp_expr(&field, op, val);
        }
    }

    Err(format!("无法识别过滤条件：{s}"))
}

fn build_cmp_expr(field: &str, op: CmpOp, val: &str) -> Result<FilterExpr, String> {
    match field {
        "iface" | "frame.interface_name" => Ok(FilterExpr::Iface(
            match op {
                CmpOp::Eq => EqOp::Eq,
                CmpOp::Ne => EqOp::Ne,
                _ => return Err(format!("{field} == / !=")),
            },
            val.trim_matches('"').into(),
        )),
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
        "duration" | "flow.duration" => {
            let ms: u64 = val
                .parse()
                .map_err(|_| format!("无效持续时间 (ms)：{val}"))?;
            Ok(FilterExpr::DurationMs(op, ms))
        }
        "frame.number" => {
            let num: u64 = val.parse().map_err(|_| format!("无效帧序号：{val}"))?;
            Ok(FilterExpr::FrameNumber(op, num))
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
        "trace.id" | "trace_id" => match op {
            CmpOp::Eq => Ok(FilterExpr::TraceId(val.to_ascii_lowercase())),
            _ => Err(format!("{field} 仅支持 == 或 contains")),
        },
        "trace.span" | "trace.span_id" => match op {
            CmpOp::Eq => Ok(FilterExpr::TraceSpan(val.to_ascii_lowercase())),
            _ => Err(format!("{field} 仅支持 == 或 contains")),
        },
        "trace.format" => match op {
            CmpOp::Eq => Ok(FilterExpr::TraceFormat(val.to_ascii_lowercase())),
            _ => Err(format!("{field} 仅支持 == 或 contains")),
        },
        "node" | "capture.node" => {
            let eq_op = match op {
                CmpOp::Eq => EqOp::Eq,
                CmpOp::Ne => EqOp::Ne,
                _ => return Err(format!("{field} 仅支持 == / != / in / contains")),
            };
            Ok(FilterExpr::Node(eq_op, val.to_ascii_lowercase()))
        }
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
    TraceId,
    TraceSpan,
    TraceFormat,
    Node,
    RtpSsrc,
    TlsJa3,
    FrameLen,
    Duration,
    FrameNumber,
    Payload,
    TextHost,
    TextIface,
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
        name: "trace",
        desc: "包含分布式 Trace ID 的流",
        kind: FieldKind::BareFlag,
        starter: false,
    },
    FieldSpec {
        name: "trace.id",
        desc: "分布式 Trace ID (W3C/B3/SW8/ReqID)",
        kind: FieldKind::TraceId,
        starter: true,
    },
    FieldSpec {
        name: "trace.span",
        desc: "分布式 Span ID / Parent Span ID",
        kind: FieldKind::TraceSpan,
        starter: false,
    },
    FieldSpec {
        name: "trace.format",
        desc: "Trace 协议格式 (w3c/b3/sw8/jaeger)",
        kind: FieldKind::TraceFormat,
        starter: false,
    },
    FieldSpec {
        name: "node",
        desc: "多机采集节点名 (如 gw-01 / order-02)",
        kind: FieldKind::Node,
        starter: true,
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
        name: "iface",
        desc: "抓包网卡",
        kind: FieldKind::TextIface,
        starter: true,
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
        name: "duration",
        desc: "流持续时间 (毫秒)",
        kind: FieldKind::Duration,
        starter: true,
    },
    FieldSpec {
        name: "frame.number",
        desc: "报文帧序号",
        kind: FieldKind::FrameNumber,
        starter: false,
    },
    FieldSpec {
        name: "payload",
        desc: "载荷或摘要包含",
        kind: FieldKind::Payload,
        starter: false,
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
        name: "ospf",
        desc: "仅 OSPF 路由协议流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "bgp",
        desc: "仅 BGP 边界网关路由流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "isis",
        desc: "仅 IS-IS (802.3 LLC) 路由流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "bfd",
        desc: "仅 BFD 双向转发检测流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "vrrp",
        desc: "仅 VRRP 网关冗余协议流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "eigrp",
        desc: "仅 EIGRP 路由协议流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "gre",
        desc: "仅 GRE 隧道封装流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "ipsec",
        desc: "仅 IPsec ESP / AH 加密隧道",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "pim",
        desc: "仅 PIM 组播路由流量",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "lldp",
        desc: "仅 LLDP 链路层邻居发现",
        kind: FieldKind::BareProto,
        starter: false,
    },
    FieldSpec {
        name: "stp",
        desc: "仅 STP / RSTP 生成树协议",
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
        name: "ipv6",
        desc: "仅 IPv6 流量",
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
        "==" | "!="
            | ">"
            | "<"
            | ">="
            | "<="
            | "contains"
            | "eq"
            | "ne"
            | "gt"
            | "lt"
            | "ge"
            | "le"
    )
}

fn operators_for(kind: FieldKind) -> &'static [(&'static str, &'static str)] {
    match kind {
        FieldKind::Ip | FieldKind::SipMethod => &[("==", "等于"), ("!=", "不等于")],
        FieldKind::Port
        | FieldKind::UdpPort
        | FieldKind::HttpStatus
        | FieldKind::SipStatus
        | FieldKind::FrameLen
        | FieldKind::Duration
        | FieldKind::FrameNumber => &[
            ("==", "等于"),
            ("!=", "不等于"),
            (">=", "大于等于"),
            ("<=", "小于等于"),
            (">", "大于"),
            ("<", "小于"),
        ],
        FieldKind::SipCallId
        | FieldKind::TraceId
        | FieldKind::TraceSpan
        | FieldKind::RtpSsrc
        | FieldKind::TlsJa3 => &[("contains", "包含子串"), ("==", "等于")],
        FieldKind::TraceFormat => &[("==", "等于")],
        FieldKind::TextIface => &[("==", "等于"), ("!=", "不等于"), ("contains", "包含子串")],
        FieldKind::Node => &[
            ("==", "等于"),
            ("!=", "不等于"),
            ("contains", "包含子串"),
            ("in", "属于集合"),
        ],
        FieldKind::TextHost | FieldKind::TextProc | FieldKind::Payload => {
            &[("contains", "包含子串")]
        }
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
        FieldKind::TraceId => &[("\"4bf92f35\"", "按 W3C / B3 / SW8 / Request-Id 过滤")],
        FieldKind::TraceSpan => &[("\"00f067aa\"", "按 Span ID / Parent Span ID 过滤")],
        FieldKind::TraceFormat => &[
            ("w3c", "W3C traceparent (OTel)"),
            ("b3", "Zipkin B3"),
            ("sw8", "SkyWalking sw8"),
            ("jaeger", "Jaeger uber-trace-id"),
            ("xray", "AWS X-Ray"),
            ("sqlcommenter", "SQL 注释 Trace"),
            ("request-id", "X-Request-Id / Correlation-Id"),
            ("sip", "SIP Call-ID"),
            ("inferred", "无头因果推断调用链 (Auto)"),
        ],
        FieldKind::Node => &[("\"gw-01\"", "按采集节点名过滤")],
        FieldKind::RtpSsrc => &[("\"0x\"", "十六进制或国标十进制 SSRC")],
        FieldKind::TlsJa3 => &[("\"771\"", "32 位 MD5 JA3 指纹")],
        FieldKind::FrameLen => &[("1000", ">1KB 大包"), ("1400", "接近 MTU"), ("64", "小包")],
        FieldKind::Duration => &[("100", ">100ms"), ("500", ">500ms 慢流"), ("1000", ">1s")],
        FieldKind::FrameNumber => &[("1", "首帧"), ("10", "第 10 帧")],
        FieldKind::Payload => &[
            ("\"error\"", "错误关键字"),
            ("\"keepalive\"", "心跳载荷"),
            ("\"token\"", "令牌信息"),
        ],
        FieldKind::Ip => &[
            ("127.0.0.1", "本机回环"),
            ("192.168.1.1", "内网网关"),
            ("10.0.0.1", "内网网段"),
        ],
        FieldKind::TextIface => &[("en1", "抓包网卡")],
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

/// Join operator between consecutive [`FilterChip`] entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterJoinOp {
    And,
    Or,
}

impl FilterJoinOp {
    pub fn label(self) -> &'static str {
        match self {
            Self::And => "AND",
            Self::Or => "OR",
        }
    }

    pub fn symbol(self) -> &'static str {
        match self {
            Self::And => "&&",
            Self::Or => "||",
        }
    }
}

/// A committed filter chip displayed in the hybrid filter bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterChip {
    pub expr: String,
    pub join: FilterJoinOp,
}

fn is_l3_control_proto(p: ProtoFilter) -> bool {
    matches!(
        p,
        ProtoFilter::Arp
            | ProtoFilter::Icmp
            | ProtoFilter::Icmpv6
            | ProtoFilter::Igmp
            | ProtoFilter::Ospf
            | ProtoFilter::Isis
            | ProtoFilter::Vrrp
            | ProtoFilter::Eigrp
            | ProtoFilter::Gre
            | ProtoFilter::Ipsec
            | ProtoFilter::Pim
            | ProtoFilter::Lldp
            | ProtoFilter::Stp
    )
}

fn is_transport_proto(p: ProtoFilter) -> bool {
    matches!(p, ProtoFilter::Tcp | ProtoFilter::Udp)
}

fn is_l7_proto(p: ProtoFilter) -> bool {
    !is_l3_control_proto(p) && !is_transport_proto(p) && p != ProtoFilter::Ipv6
}

fn is_distinct_l7_app(p: ProtoFilter) -> bool {
    matches!(
        p,
        ProtoFilter::Http
            | ProtoFilter::Https
            | ProtoFilter::Dns
            | ProtoFilter::Sip
            | ProtoFilter::Rtp
            | ProtoFilter::Bgp
            | ProtoFilter::Bfd
            | ProtoFilter::WebSocket
            | ProtoFilter::Grpc
            | ProtoFilter::Redis
            | ProtoFilter::MySql
            | ProtoFilter::Postgres
            | ProtoFilter::Kafka
            | ProtoFilter::Oracle
    )
}

fn is_tcp_capable_l7(p: ProtoFilter) -> bool {
    matches!(
        p,
        ProtoFilter::Http
            | ProtoFilter::Https
            | ProtoFilter::Tls
            | ProtoFilter::Sip
            | ProtoFilter::Rtp
            | ProtoFilter::Bgp
            | ProtoFilter::WebSocket
            | ProtoFilter::Grpc
            | ProtoFilter::Redis
            | ProtoFilter::MySql
            | ProtoFilter::Postgres
            | ProtoFilter::Kafka
            | ProtoFilter::Oracle
    )
}

fn is_udp_capable_l7(p: ProtoFilter) -> bool {
    matches!(
        p,
        ProtoFilter::Dns
            | ProtoFilter::Sip
            | ProtoFilter::Sdp
            | ProtoFilter::Rtp
            | ProtoFilter::Rtcp
            | ProtoFilter::Bfd
    )
}

/// Returns `true` only when `a` and `b` parse to bare positive protocol filters
/// that cannot match the same flow simultaneously.
pub fn is_mutually_exclusive_proto_pair(a: &str, b: &str) -> bool {
    let (
        DisplayFilterStatus::Expr(FilterExpr::Proto(pa)),
        DisplayFilterStatus::Expr(FilterExpr::Proto(pb)),
    ) = (parse_display_filter(a), parse_display_filter(b))
    else {
        return false;
    };
    if pa == pb {
        return false;
    }
    if pa == ProtoFilter::Ipv6 || pb == ProtoFilter::Ipv6 {
        let other = if pa == ProtoFilter::Ipv6 { pb } else { pa };
        return matches!(
            other,
            ProtoFilter::Arp
                | ProtoFilter::Igmp
                | ProtoFilter::Isis
                | ProtoFilter::Lldp
                | ProtoFilter::Stp
        );
    }
    if (is_l3_control_proto(pa) || is_transport_proto(pa))
        && (is_l3_control_proto(pb) || is_transport_proto(pb))
    {
        return true;
    }
    if (is_l3_control_proto(pa) && is_l7_proto(pb)) || (is_l3_control_proto(pb) && is_l7_proto(pa))
    {
        return true;
    }
    if pa == ProtoFilter::Tcp && is_l7_proto(pb) {
        return !is_tcp_capable_l7(pb);
    }
    if pb == ProtoFilter::Tcp && is_l7_proto(pa) {
        return !is_tcp_capable_l7(pa);
    }
    if pa == ProtoFilter::Udp && is_l7_proto(pb) {
        return !is_udp_capable_l7(pb);
    }
    if pb == ProtoFilter::Udp && is_l7_proto(pa) {
        return !is_udp_capable_l7(pa);
    }
    let compatible_l7 = matches!(
        (pa, pb),
        (ProtoFilter::Tls, ProtoFilter::Https)
            | (ProtoFilter::Https, ProtoFilter::Tls)
            | (ProtoFilter::Sip, ProtoFilter::Sdp)
            | (ProtoFilter::Sdp, ProtoFilter::Sip)
            | (ProtoFilter::Rtp, ProtoFilter::Rtcp)
            | (ProtoFilter::Rtcp, ProtoFilter::Rtp)
    );
    if compatible_l7 {
        return false;
    }
    is_distinct_l7_app(pa) && is_distinct_l7_app(pb)
}

/// Suggest `OR` when joining two mutually exclusive bare protocols, else `AND`.
pub fn suggested_join_op(prev_expr: Option<&str>, next_expr: &str) -> FilterJoinOp {
    if prev_expr.is_some_and(|p| is_mutually_exclusive_proto_pair(p, next_expr)) {
        FilterJoinOp::Or
    } else {
        FilterJoinOp::And
    }
}

/// Returns `true` if `input` parses as a complete valid display filter expression.
pub fn can_chipify(input: &str) -> bool {
    matches!(
        parse_display_filter(input.trim()),
        DisplayFilterStatus::Expr(_)
    )
}

fn contains_boolean_combinator(text: &str) -> bool {
    text.contains("&&")
        || text.contains("||")
        || has_word_ci(text, "and")
        || has_word_ci(text, "or")
}

/// Join `chips` into a single Wireshark filter expression string preserving precedence.
pub fn compose_chips_expression(chips: &[FilterChip]) -> String {
    if chips.is_empty() {
        return String::new();
    }
    let wrap_needed = chips.len() > 1;
    let mut out = String::new();
    for (idx, chip) in chips.iter().enumerate() {
        let trimmed = chip.expr.trim();
        let needs_paren = wrap_needed && contains_boolean_combinator(trimmed);
        if idx > 0 {
            out.push(' ');
            out.push_str(chip.join.symbol());
            out.push(' ');
        }
        if needs_paren {
            out.push('(');
            out.push_str(trimmed);
            out.push(')');
        } else {
            out.push_str(trimmed);
        }
    }
    out
}

/// Evaluated plan combining committed filter chips with any pending text in the input box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CombinedFilterPlan {
    Empty,
    PlainText(String),
    Expr {
        expr: FilterExpr,
        extra_plain_text: Option<String>,
        composed_text: String,
    },
    Invalid(String),
}

pub fn evaluate_combined_filter(chips: &[FilterChip], pending_text: &str) -> CombinedFilterPlan {
    let trimmed = pending_text.trim();
    if chips.is_empty() {
        return match parse_display_filter(trimmed) {
            DisplayFilterStatus::Empty => CombinedFilterPlan::Empty,
            DisplayFilterStatus::PlainText => CombinedFilterPlan::PlainText(trimmed.to_string()),
            DisplayFilterStatus::Expr(expr) => CombinedFilterPlan::Expr {
                expr,
                extra_plain_text: None,
                composed_text: trimmed.to_string(),
            },
            DisplayFilterStatus::Invalid(err) => CombinedFilterPlan::Invalid(err),
        };
    }

    let chips_str = compose_chips_expression(chips);
    let chips_expr = match parse_display_filter(&chips_str) {
        DisplayFilterStatus::Expr(expr) => expr,
        DisplayFilterStatus::Invalid(err) => return CombinedFilterPlan::Invalid(err),
        _ => return CombinedFilterPlan::Invalid("条件标签解析失败".to_string()),
    };

    if trimmed.is_empty() {
        return CombinedFilterPlan::Expr {
            expr: chips_expr,
            extra_plain_text: None,
            composed_text: chips_str,
        };
    }

    match parse_display_filter(trimmed) {
        DisplayFilterStatus::Empty => CombinedFilterPlan::Expr {
            expr: chips_expr,
            extra_plain_text: None,
            composed_text: chips_str,
        },
        DisplayFilterStatus::PlainText => CombinedFilterPlan::Expr {
            expr: chips_expr,
            extra_plain_text: Some(trimmed.to_string()),
            composed_text: format!("{chips_str} {trimmed}"),
        },
        DisplayFilterStatus::Invalid(err) => CombinedFilterPlan::Invalid(err),
        DisplayFilterStatus::Expr(pending_expr) => {
            let join = suggested_join_op(chips.last().map(|c| c.expr.as_str()), trimmed);
            let combined = match join {
                FilterJoinOp::And => FilterExpr::And(Box::new(chips_expr), Box::new(pending_expr)),
                FilterJoinOp::Or => FilterExpr::Or(Box::new(chips_expr), Box::new(pending_expr)),
            };
            CombinedFilterPlan::Expr {
                expr: combined,
                extra_plain_text: None,
                composed_text: format!("{chips_str} {} {trimmed}", join.symbol()),
            }
        }
    }
}

/// Live capture values extracted from active flows for context-aware autocomplete.
#[derive(Debug, Default, Clone)]
pub struct FilterSuggestContext {
    pub ips: Vec<String>,
    pub tcp_ports: Vec<u16>,
    pub udp_ports: Vec<u16>,
    pub hosts: Vec<String>,
    pub interfaces: Vec<String>,
    pub processes: Vec<String>,
    pub sip_call_ids: Vec<String>,
    pub trace_ids: Vec<String>,
    pub nodes: Vec<String>,
    pub rtp_ssrcs: Vec<String>,
    pub tls_ja3s: Vec<String>,
}

fn top_freq_strings(counts: HashMap<String, usize>, limit: usize) -> Vec<String> {
    let mut items: Vec<(String, usize)> = counts.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.into_iter().take(limit).map(|(k, _)| k).collect()
}

fn top_freq_u16s(counts: HashMap<u16, usize>, limit: usize) -> Vec<u16> {
    let mut items: Vec<(u16, usize)> = counts.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.into_iter().take(limit).map(|(k, _)| k).collect()
}

impl FilterSuggestContext {
    pub fn from_flows(flows: &[FlowChain]) -> Self {
        const TOP_LIMIT: usize = 8;
        let mut ip_counts: HashMap<String, usize> = HashMap::new();
        let mut tcp_port_counts: HashMap<u16, usize> = HashMap::new();
        let mut udp_port_counts: HashMap<u16, usize> = HashMap::new();
        let mut host_counts: HashMap<String, usize> = HashMap::new();
        let mut interfaces = HashMap::new();
        let mut proc_counts: HashMap<String, usize> = HashMap::new();
        let mut call_id_counts: HashMap<String, usize> = HashMap::new();
        let mut trace_id_counts: HashMap<String, usize> = HashMap::new();
        let mut node_counts: HashMap<String, usize> = HashMap::new();
        let mut ssrc_counts: HashMap<String, usize> = HashMap::new();
        let mut ja3_counts: HashMap<String, usize> = HashMap::new();

        for flow in flows {
            let client_ip = flow.key.client.ip.to_string();
            let server_ip = flow.key.server.ip.to_string();
            *ip_counts.entry(client_ip.clone()).or_insert(0) += 1;
            *ip_counts.entry(server_ip.clone()).or_insert(0) += 1;

            match flow.key.proto {
                TransportProto::Tcp => {
                    if flow.key.client.port != 0 {
                        *tcp_port_counts.entry(flow.key.client.port).or_insert(0) += 1;
                    }
                    if flow.key.server.port != 0 {
                        *tcp_port_counts.entry(flow.key.server.port).or_insert(0) += 1;
                    }
                }
                TransportProto::Udp => {
                    if flow.key.client.port != 0 {
                        *udp_port_counts.entry(flow.key.client.port).or_insert(0) += 1;
                    }
                    if flow.key.server.port != 0 {
                        *udp_port_counts.entry(flow.key.server.port).or_insert(0) += 1;
                    }
                }
                _ => {}
            }

            if let Some(name) = &flow.iface {
                *interfaces.entry(name.clone()).or_insert(0) += 1;
            }
            let svc = flow.service_name.trim();
            if !svc.is_empty() && svc != client_ip && svc != server_ip {
                *host_counts.entry(svc.to_string()).or_insert(0) += 1;
            }

            if let Some(proc_info) = flow.process.as_ref() {
                let pname = proc_info.name.trim();
                if !pname.is_empty() {
                    *proc_counts.entry(pname.to_string()).or_insert(0) += 1;
                }
            }

            for tr in &flow.traces {
                if !tr.trace_id.is_empty() {
                    *trace_id_counts.entry(tr.trace_id.clone()).or_insert(0) += 1;
                }
            }
            if let Some(ref node) = flow.capture_node
                && !node.trim().is_empty()
            {
                *node_counts.entry(node.clone()).or_insert(0) += 1;
            }

            // Cap deep packet scans per flow so context extraction stays fast.
            for pkt in flow.stages.iter().flat_map(|s| s.packets.iter()).take(16) {
                for layer in &pkt.layers {
                    if layer.level != LayerLevel::L7 {
                        continue;
                    }
                    for field in &layer.fields {
                        let v = field.value.trim();
                        if v.is_empty() {
                            continue;
                        }
                        if field.name.eq_ignore_ascii_case("Call-ID")
                            || field.name.eq_ignore_ascii_case("SIP Call-ID")
                        {
                            *call_id_counts.entry(v.to_string()).or_insert(0) += 1;
                        } else if field.name.eq_ignore_ascii_case("SSRC") {
                            *ssrc_counts.entry(v.to_string()).or_insert(0) += 1;
                        } else if field.name == "JA3 Fingerprint" {
                            *ja3_counts.entry(v.to_string()).or_insert(0) += 1;
                        }
                    }
                }
            }
        }

        Self {
            ips: top_freq_strings(ip_counts, TOP_LIMIT),
            tcp_ports: top_freq_u16s(tcp_port_counts, TOP_LIMIT),
            udp_ports: top_freq_u16s(udp_port_counts, TOP_LIMIT),
            hosts: top_freq_strings(host_counts, TOP_LIMIT),
            interfaces: top_freq_strings(interfaces, TOP_LIMIT),
            processes: top_freq_strings(proc_counts, TOP_LIMIT),
            sip_call_ids: top_freq_strings(call_id_counts, TOP_LIMIT),
            trace_ids: top_freq_strings(trace_id_counts, TOP_LIMIT),
            nodes: top_freq_strings(node_counts, TOP_LIMIT),
            rtp_ssrcs: top_freq_strings(ssrc_counts, TOP_LIMIT),
            tls_ja3s: top_freq_strings(ja3_counts, TOP_LIMIT),
        }
    }
}

/// Reusable one-click filter template shown in the filter dropdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterTemplate {
    pub expr: &'static str,
    pub label: &'static str,
    pub desc: &'static str,
}

pub const FILTER_TEMPLATES: &[FilterTemplate] = &[
    FilterTemplate {
        expr: "tcp.analysis.retransmission || tcp.flags.rst",
        label: "异常与重传",
        desc: "筛选 TCP 重传与 RST 断连",
    },
    FilterTemplate {
        expr: "!arp && !icmpv6 && !igmp",
        label: "过滤局域网噪音",
        desc: "隐藏 ARP / ICMPv6 / IGMP 广播控制流",
    },
    FilterTemplate {
        expr: "duration > 500",
        label: "慢流 (>500ms)",
        desc: "排查耗时超过 500ms 的慢连接",
    },
    FilterTemplate {
        expr: "sip || rtp",
        label: "SIP + RTP 联查",
        desc: "同时展示 SIP 信令与关联 RTP 媒体流",
    },
    FilterTemplate {
        expr: "trace",
        label: "带 Trace 调用链",
        desc: "筛选含 W3C / B3 / SW8 / Request-Id 的追踪会话",
    },
    FilterTemplate {
        expr: "frame.len > 1400",
        label: "大包 (>1400B)",
        desc: "定位接近 MTU 的大帧传输",
    },
];

fn context_values_for(kind: FieldKind, ctx: &FilterSuggestContext) -> Vec<String> {
    match kind {
        FieldKind::Ip => ctx.ips.clone(),
        FieldKind::Port => ctx.tcp_ports.iter().map(ToString::to_string).collect(),
        FieldKind::UdpPort => ctx.udp_ports.iter().map(ToString::to_string).collect(),
        FieldKind::TextHost => ctx.hosts.iter().map(|v| format!("\"{v}\"")).collect(),
        FieldKind::TextIface => ctx.interfaces.iter().map(|v| format!("\"{v}\"")).collect(),
        FieldKind::TextProc => ctx.processes.iter().map(|v| format!("\"{v}\"")).collect(),
        FieldKind::SipCallId => ctx
            .sip_call_ids
            .iter()
            .map(|v| format!("\"{v}\""))
            .collect(),
        FieldKind::TraceId => ctx.trace_ids.iter().map(|v| format!("\"{v}\"")).collect(),
        FieldKind::Node => ctx.nodes.iter().map(|v| format!("\"{v}\"")).collect(),
        FieldKind::RtpSsrc => ctx.rtp_ssrcs.iter().map(|v| format!("\"{v}\"")).collect(),
        FieldKind::TlsJa3 => ctx.tls_ja3s.iter().map(|v| format!("\"{v}\"")).collect(),
        _ => Vec::new(),
    }
}

fn value_suggestions_for(
    kind: FieldKind,
    ctx: &FilterSuggestContext,
    prefix: &str,
    needle: Option<&str>,
) -> Vec<FilterSuggestion> {
    let live = context_values_for(kind, ctx);
    let mut out = Vec::new();
    if !live.is_empty() {
        for val in live {
            if let Some(n) = needle {
                let clean = val.trim_matches('"').to_ascii_lowercase();
                if !clean.starts_with(n) || clean == n {
                    continue;
                }
            }
            out.push(FilterSuggestion {
                insert_text: format!("{prefix}{val} "),
                label: val,
                desc: "当前抓包",
                kind: "value",
            });
        }
    }
    if out.is_empty() {
        for (val, desc) in sample_values_for(kind) {
            if let Some(n) = needle {
                let clean = val.trim_matches('"').to_ascii_lowercase();
                if !clean.starts_with(n) || clean == n {
                    continue;
                }
            }
            out.push(FilterSuggestion {
                insert_text: format!("{prefix}{val} "),
                label: (*val).to_string(),
                desc,
                kind: "value",
            });
        }
    }
    out
}

fn chip_suggestion(trimmed: &str) -> FilterSuggestion {
    FilterSuggestion {
        insert_text: trimmed.to_string(),
        label: trimmed.to_string(),
        desc: "按 Tab 转为条件标签并继续输入",
        kind: "chip",
    }
}

/// Produce step-by-step Wireshark display-filter completion suggestions for `input`.
#[cfg(test)]
pub fn suggest_completions(input: &str) -> Vec<FilterSuggestion> {
    suggest_completions_with_context(input, &FilterSuggestContext::default())
}

/// Produce context-aware Wireshark display-filter completion suggestions using live flows.
pub fn suggest_completions_with_context(
    input: &str,
    ctx: &FilterSuggestContext,
) -> Vec<FilterSuggestion> {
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
                return value_suggestions_for(spec.kind, ctx, &prefix_all, None);
            }
        }
    }

    // Case 3: Typing a partial value right after "<field> <op> <partial_val>" (no trailing space)
    if !trailing_space {
        if let (Some(op_tok), Some(field_tok)) = (prev, prev2) {
            if is_operator(op_tok) {
                if let Some(spec) = find_field(field_tok) {
                    let needle = last.trim_matches('"').to_ascii_lowercase();
                    let matches =
                        value_suggestions_for(spec.kind, ctx, &prefix_before_last, Some(&needle));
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
            let mut out = Vec::new();
            if can_chipify(trimmed) {
                out.push(chip_suggestion(trimmed));
            }
            out.push(FilterSuggestion {
                insert_text: format!("{prefix_all}&& "),
                label: "&&".to_string(),
                desc: "并且 (AND)",
                kind: "logic",
            });
            out.push(FilterSuggestion {
                insert_text: format!("{prefix_all}|| "),
                label: "||".to_string(),
                desc: "或者 (OR)",
                kind: "logic",
            });
            return out;
        } else {
            let needle = last.to_ascii_lowercase();
            let mut sub_matches: Vec<FilterSuggestion> = Vec::new();
            if can_chipify(trimmed) {
                sub_matches.push(chip_suggestion(trimmed));
            }
            sub_matches.extend(
                FIELD_SPECS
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
                    }),
            );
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

    // Case 5: Expression is already a valid complete Display Filter -> chip + combinators
    if can_chipify(trimmed) {
        return vec![
            chip_suggestion(trimmed),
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
        assert_eq!(s_sip_bare[0].kind, "chip");
        assert_eq!(s_sip_bare[0].label, "sip");
        assert!(s_sip_bare.iter().any(|s| s.label == "sip.method"));
        assert!(s_sip_bare.iter().any(|s| s.label == "sip.status"));
        assert!(s_sip_bare.iter().any(|s| s.label == "sip.call_id"));
        assert!(s_sip_bare.iter().any(|s| s.label == "&&"));

        let s_sip = suggest_completions("sip.");
        assert_ne!(s_sip[0].kind, "chip");
        assert!(s_sip.iter().any(|s| s.label == "sip.method"));
        assert!(s_sip.iter().any(|s| s.label == "sip.status"));
        assert!(s_sip.iter().any(|s| s.label == "sip.call_id"));

        let s_method = suggest_completions("sip.method == ");
        assert!(s_method.iter().any(|s| s.label == "INVITE"));
        assert!(s_method.iter().any(|s| s.label == "REGISTER"));
    }

    #[test]
    fn filters_by_capture_interface() {
        let mut flow = make_test_flow(
            1,
            TransportProto::Tcp,
            "10.0.0.1",
            3000,
            "10.0.0.2",
            443,
            1,
            1,
            "host",
            "TLS",
            None,
        );
        flow.iface = Some("utun3".into());
        for (query, want) in [
            ("iface == utun3", true),
            ("iface == utun1", false),
            ("iface contains utun", true),
            ("iface != en1", true),
        ] {
            let DisplayFilterStatus::Expr(expr) = parse_display_filter(query) else {
                panic!("{query}")
            };
            assert_eq!(expr.matches(&flow), want);
        }
    }
    fn make_test_flow(
        id: u64,
        proto: TransportProto,
        client_ip: &str,
        client_port: u16,
        server_ip: &str,
        server_port: u16,
        duration_ms: u64,
        frame_no: u64,
        service_name: &str,
        summary: &str,
        payload_preview: Option<&str>,
    ) -> FlowChain {
        use std::sync::Arc;
        use wirefin_core::{
            ByteRange, ByteSource, DecodedPacket, Endpoint, FieldSpan, FlowId, FlowKey, FlowStage,
            LayerNode, LinkType, PacketId, ProcessInfo, Severity, StageId, StageKind,
        };
        let pkt = DecodedPacket {
            id: PacketId(id),
            frame_no,
            timestamp_ns: 1_000_000,
            link_type: LinkType::Ethernet,
            rel_ns: 0,
            delta_prev_ns: 0,
            wire_len: 120,
            direction: Direction::Outbound,
            summary: summary.to_string(),
            pair_id: None,
            layers: vec![LayerNode {
                level: LayerLevel::L7,
                title: "SIP/2.0 INVITE".to_string(),
                byte_range: ByteRange { start: 0, end: 10 },
                source: ByteSource::Frame,
                fields: vec![
                    FieldSpan {
                        name: "Call-ID".to_string(),
                        value: "call-xyz-99".to_string(),
                        byte_range: ByteRange { start: 0, end: 4 },
                        source: ByteSource::Frame,
                    },
                    FieldSpan {
                        name: "SSRC".to_string(),
                        value: "0xdeadbeef".to_string(),
                        byte_range: ByteRange { start: 4, end: 8 },
                        source: ByteSource::Frame,
                    },
                    FieldSpan {
                        name: "JA3 Fingerprint".to_string(),
                        value: "abc123ja3".to_string(),
                        byte_range: ByteRange { start: 8, end: 10 },
                        source: ByteSource::Frame,
                    },
                ],
            }],
            payload_preview: payload_preview.map(ToString::to_string),
            curl: None,
            raw_bytes: Arc::from(vec![0u8; 10]),
            capture_node: None,
        };
        FlowChain {
            iface: None,
            id: FlowId(id),
            key: FlowKey {
                proto,
                client: Endpoint {
                    ip: client_ip.parse().unwrap(),
                    port: client_port,
                },
                server: Endpoint {
                    ip: server_ip.parse().unwrap(),
                    port: server_port,
                },
            },
            app_proto: AppProto::Sip,
            service_name: service_name.to_string(),
            title: "SIP INVITE".to_string(),
            process: Some(ProcessInfo {
                pid: 42,
                name: "wirefin-agent".to_string(),
                exe_path: None,
            }),
            severity: Severity::Ok,
            flag_text: None,
            start_ns: 0,
            end_ns: duration_ms * 1_000_000,
            stages: vec![FlowStage {
                id: StageId(id),
                kind: StageKind::DataTransfer,
                title: "Transfer".to_string(),
                start_ns: 0,
                end_ns: duration_ms * 1_000_000,
                packets: vec![pkt],
                break_event: None,
            }],
            ai_summary: String::new(),
            traces: Vec::new(),
            capture_node: None,
        }
    }

    #[test]
    fn parses_parentheses_precedence_and_errors() {
        let e1 = match parse_display_filter("(sip || rtp) && ip.addr == 10.0.0.1") {
            DisplayFilterStatus::Expr(e) => e,
            other => panic!("expected Expr, got {other:?}"),
        };
        assert!(matches!(e1, FilterExpr::And(lhs, _) if matches!(*lhs, FilterExpr::Or(_, _))));

        let e2 = match parse_display_filter("sip || (rtp && ip.addr == 10.0.0.1)") {
            DisplayFilterStatus::Expr(e) => e,
            other => panic!("expected Expr, got {other:?}"),
        };
        assert!(matches!(e2, FilterExpr::Or(_, rhs) if matches!(*rhs, FilterExpr::And(_, _))));

        assert!(matches!(
            parse_display_filter("(sip || rtp"),
            DisplayFilterStatus::Invalid(_)
        ));
        assert!(matches!(
            parse_display_filter("()"),
            DisplayFilterStatus::Invalid(_)
        ));
        assert!(matches!(
            parse_display_filter("sip || rtp)"),
            DisplayFilterStatus::Invalid(_)
        ));
        assert!(matches!(
            parse_display_filter("not (arp || igmp)"),
            DisplayFilterStatus::Expr(FilterExpr::Not(_))
        ));
    }

    #[test]
    fn parses_english_boolean_and_comparison_aliases() {
        assert!(matches!(
            parse_display_filter("tcp.port eq 443 and duration gt 500"),
            DisplayFilterStatus::Expr(FilterExpr::And(_, _))
        ));
        assert!(matches!(
            parse_display_filter("http.status ge 400 or http.status le 201"),
            DisplayFilterStatus::Expr(FilterExpr::Or(_, _))
        ));
        assert!(matches!(
            parse_display_filter("frame.number lt 10 and ip.addr ne 127.0.0.1"),
            DisplayFilterStatus::Expr(FilterExpr::And(_, _))
        ));
        assert!(matches!(
            parse_display_filter("NOT arp"),
            DisplayFilterStatus::Expr(FilterExpr::Not(_))
        ));
        // Plain identifier starting with "not" must remain plain text.
        assert_eq!(
            parse_display_filter("nothing"),
            DisplayFilterStatus::PlainText
        );
    }

    #[test]
    fn parses_in_set_membership_expressions() {
        assert!(matches!(
            parse_display_filter("tcp.port in {80 443 8080}"),
            DisplayFilterStatus::Expr(FilterExpr::Or(_, _))
        ));
        assert!(matches!(
            parse_display_filter("ip.addr in {10.0.0.1, 10.0.0.2}"),
            DisplayFilterStatus::Expr(FilterExpr::Or(_, _))
        ));
        assert!(matches!(
            parse_display_filter("http.status in {400 404 500}"),
            DisplayFilterStatus::Expr(FilterExpr::Or(_, _))
        ));
        assert!(matches!(
            parse_display_filter("sip.method in {\"INVITE\", BYE}"),
            DisplayFilterStatus::Expr(FilterExpr::Or(_, _))
        ));
        assert!(matches!(
            parse_display_filter("tcp.port in {}"),
            DisplayFilterStatus::Invalid(_)
        ));
        assert!(matches!(
            parse_display_filter("tcp.port in {80 443"),
            DisplayFilterStatus::Invalid(_)
        ));
    }

    #[test]
    fn evaluates_ipv6_duration_frame_number_and_payload_contains() {
        let f_v6 = make_test_flow(
            1,
            TransportProto::Udp,
            "2001:db8::1",
            5060,
            "2001:db8::2",
            5060,
            650,
            7,
            "sip.example.com",
            "SIP INVITE keepalive",
            Some("User-Agent: WirefinKeepAlive"),
        );
        let f_v4 = make_test_flow(
            2,
            TransportProto::Tcp,
            "10.0.0.1",
            12345,
            "10.0.0.2",
            443,
            120,
            2,
            "api.internal",
            "GET /health",
            None,
        );

        let expr_v6 = match parse_display_filter("ipv6") {
            DisplayFilterStatus::Expr(e) => e,
            other => panic!("{other:?}"),
        };
        assert!(expr_v6.matches(&f_v6));
        assert!(!expr_v6.matches(&f_v4));

        let expr_dur = match parse_display_filter("duration > 500") {
            DisplayFilterStatus::Expr(e) => e,
            other => panic!("{other:?}"),
        };
        assert!(expr_dur.matches(&f_v6));
        assert!(!expr_dur.matches(&f_v4));

        let expr_fno = match parse_display_filter("frame.number == 2") {
            DisplayFilterStatus::Expr(e) => e,
            other => panic!("{other:?}"),
        };
        assert!(!expr_fno.matches(&f_v6));
        assert!(expr_fno.matches(&f_v4));

        let expr_payload = match parse_display_filter("payload contains \"keepalive\"") {
            DisplayFilterStatus::Expr(e) => e,
            other => panic!("{other:?}"),
        };
        assert!(expr_payload.matches(&f_v6));
        assert!(!expr_payload.matches(&f_v4));
    }

    #[test]
    fn detects_mutually_exclusive_proto_pairs() {
        assert!(is_mutually_exclusive_proto_pair("arp", "icmp"));
        assert!(is_mutually_exclusive_proto_pair("sip", "rtp"));
        assert!(is_mutually_exclusive_proto_pair("http", "dns"));
        assert!(is_mutually_exclusive_proto_pair("ipv6", "arp"));
        assert!(is_mutually_exclusive_proto_pair("ipv6", "igmp"));

        assert!(!is_mutually_exclusive_proto_pair("http", "http"));
        assert!(!is_mutually_exclusive_proto_pair("tcp", "http"));
        assert!(!is_mutually_exclusive_proto_pair("udp", "dns"));
        assert!(!is_mutually_exclusive_proto_pair("tls", "https"));
        assert!(!is_mutually_exclusive_proto_pair("sip", "sdp"));
        assert!(!is_mutually_exclusive_proto_pair("rtp", "rtcp"));
        assert!(!is_mutually_exclusive_proto_pair("ipv6", "tcp"));
        assert!(!is_mutually_exclusive_proto_pair("ipv6", "icmpv6"));
        assert!(!is_mutually_exclusive_proto_pair("!arp", "!icmpv6"));

        assert_eq!(suggested_join_op(Some("sip"), "rtp"), FilterJoinOp::Or);
        assert_eq!(suggested_join_op(Some("tcp"), "http"), FilterJoinOp::And);
    }

    #[test]
    fn evaluates_combined_chips_and_pending_text() {
        let chips = vec![
            FilterChip {
                expr: "sip || rtp".to_string(),
                join: FilterJoinOp::And,
            },
            FilterChip {
                expr: "duration > 500".to_string(),
                join: FilterJoinOp::And,
            },
        ];
        assert_eq!(
            compose_chips_expression(&chips),
            "(sip || rtp) && duration > 500"
        );

        match evaluate_combined_filter(&chips, "ip.addr == 10.0.0.1") {
            CombinedFilterPlan::Expr {
                expr,
                extra_plain_text,
                composed_text,
            } => {
                assert!(matches!(expr, FilterExpr::And(_, _)));
                assert!(extra_plain_text.is_none());
                assert!(composed_text.contains("ip.addr == 10.0.0.1"));
            }
            other => panic!("expected Expr, got {other:?}"),
        }

        match evaluate_combined_filter(&chips, "mysearch") {
            CombinedFilterPlan::Expr {
                extra_plain_text, ..
            } => assert_eq!(extra_plain_text.as_deref(), Some("mysearch")),
            other => panic!("expected Expr with plain text, got {other:?}"),
        }

        assert!(matches!(
            evaluate_combined_filter(&chips, "ip.addr == bad"),
            CombinedFilterPlan::Invalid(_)
        ));
    }

    #[test]
    fn extracts_live_context_and_prioritizes_chip_suggestions() {
        let flows = vec![
            make_test_flow(
                1,
                TransportProto::Tcp,
                "10.1.2.3",
                50000,
                "10.9.9.9",
                8443,
                100,
                1,
                "edge.wirefin.dev",
                "GET /",
                None,
            ),
            make_test_flow(
                2,
                TransportProto::Udp,
                "10.1.2.3",
                5060,
                "10.9.9.8",
                5088,
                200,
                2,
                "pbx.wirefin.dev",
                "SIP INVITE",
                None,
            ),
        ];
        let ctx = FilterSuggestContext::from_flows(&flows);
        assert_eq!(ctx.ips[0], "10.1.2.3");
        assert!(ctx.tcp_ports.contains(&8443));
        assert!(ctx.udp_ports.contains(&5088));
        assert!(ctx.hosts.contains(&"edge.wirefin.dev".to_string()));
        assert!(ctx.processes.contains(&"wirefin-agent".to_string()));
        assert!(ctx.sip_call_ids.contains(&"call-xyz-99".to_string()));
        assert!(ctx.rtp_ssrcs.contains(&"0xdeadbeef".to_string()));
        assert!(ctx.tls_ja3s.contains(&"abc123ja3".to_string()));

        let ip_sugs = suggest_completions_with_context("ip.addr == ", &ctx);
        assert_eq!(ip_sugs[0].label, "10.1.2.3");
        assert_eq!(ip_sugs[0].desc, "当前抓包");

        let host_sugs = suggest_completions_with_context("host contains ", &ctx);
        assert!(host_sugs.iter().any(|s| s.label == "\"edge.wirefin.dev\""));

        let complete_sugs = suggest_completions_with_context("duration > 500", &ctx);
        assert_eq!(complete_sugs[0].kind, "chip");
        assert_eq!(complete_sugs[0].label, "duration > 500");

        assert_eq!(FILTER_TEMPLATES.len(), 6);
    }

    #[test]
    fn parses_and_evaluates_trace_filters_and_suggestions() {
        let mut traced_flow = make_test_flow(
            1,
            TransportProto::Tcp,
            "10.0.0.1",
            51000,
            "10.0.0.2",
            8080,
            120,
            1,
            "api.local",
            "POST /orders",
            None,
        );
        traced_flow.app_proto = AppProto::Http1;
        traced_flow.traces.push(wirefin_core::TraceContext {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
            span_id: Some("00f067aa0ba902b7".to_string()),
            parent_span_id: None,
            sampled: Some(true),
            format: wirefin_core::TraceFormat::W3c,
            trace_state: None,
            parent_service: None,
            parent_endpoint: None,
            source_header: "traceparent".to_string(),
            raw_value: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
        });
        let mut plain_flow = make_test_flow(
            2,
            TransportProto::Udp,
            "10.0.0.1",
            52000,
            "8.8.8.8",
            53,
            25,
            2,
            "dns.google",
            "DNS A",
            None,
        );
        plain_flow.app_proto = AppProto::Dns;

        let DisplayFilterStatus::Expr(e_trace) = parse_display_filter("trace") else {
            panic!("trace should parse");
        };
        assert!(e_trace.matches(&traced_flow));
        assert!(!e_trace.matches(&plain_flow));

        let DisplayFilterStatus::Expr(e_id) =
            parse_display_filter("trace.id contains 4bf92f35 && trace.format == w3c")
        else {
            panic!("trace.id + format should parse");
        };
        assert!(e_id.matches(&traced_flow));
        assert!(!e_id.matches(&plain_flow));

        let DisplayFilterStatus::Expr(e_span) =
            parse_display_filter("trace.span == \"00f067aa0ba902b7\"")
        else {
            panic!("trace.span should parse");
        };
        assert!(e_span.matches(&traced_flow));

        let ctx = FilterSuggestContext::from_flows(&[traced_flow]);
        assert_eq!(ctx.trace_ids, vec!["4bf92f3577b34da6a3ce929d0e0e4736"]);
        let sugs = suggest_completions_with_context("trace.id == ", &ctx);
        assert_eq!(sugs[0].label, "\"4bf92f3577b34da6a3ce929d0e0e4736\"");
    }

    #[test]
    fn parses_and_evaluates_capture_node_filters_and_suggestions() {
        let mut f_gw = make_test_flow(
            1,
            TransportProto::Tcp,
            "10.0.1.10",
            51000,
            "10.0.2.20",
            8080,
            12,
            1,
            "order-svc",
            "GET /orders",
            None,
        );
        f_gw.capture_node = Some("gw-01".to_string());

        let mut f_ord = make_test_flow(
            2,
            TransportProto::Tcp,
            "10.0.2.20",
            52000,
            "10.0.3.30",
            3306,
            8,
            2,
            "mysql-db",
            "SELECT",
            None,
        );
        f_ord.capture_node = Some("order-02".to_string());

        let DisplayFilterStatus::Expr(e_eq) = parse_display_filter("node == \"gw-01\"") else {
            panic!("node == should parse");
        };
        assert!(e_eq.matches(&f_gw));
        assert!(!e_eq.matches(&f_ord));

        let DisplayFilterStatus::Expr(e_ne) = parse_display_filter("node != \"gw-01\"") else {
            panic!("node != should parse");
        };
        assert!(!e_ne.matches(&f_gw));
        assert!(e_ne.matches(&f_ord));

        let DisplayFilterStatus::Expr(e_contains) = parse_display_filter("node contains order")
        else {
            panic!("node contains should parse");
        };
        assert!(!e_contains.matches(&f_gw));
        assert!(e_contains.matches(&f_ord));

        let DisplayFilterStatus::Expr(e_in) =
            parse_display_filter("node in {\"gw-01\", \"order-02\"}")
        else {
            panic!("node in should parse");
        };
        assert!(e_in.matches(&f_gw));
        assert!(e_in.matches(&f_ord));

        let ctx = FilterSuggestContext::from_flows(&[f_gw, f_ord]);
        assert!(ctx.nodes.contains(&"gw-01".to_string()));
        assert!(ctx.nodes.contains(&"order-02".to_string()));
        let sugs = suggest_completions_with_context("node == ", &ctx);
        assert!(sugs.iter().any(|s| s.label == "\"gw-01\""));
    }

    #[test]
    fn matches_auto_inferred_causal_trace_filters() {
        let f1 = make_test_flow(
            1,
            TransportProto::Tcp,
            "10.0.0.1",
            50001,
            "10.0.0.10",
            8080,
            50,
            1,
            "gateway",
            "POST /orders",
            None,
        );
        let f2 = make_test_flow(
            2,
            TransportProto::Tcp,
            "10.0.0.10",
            50002,
            "10.0.0.20",
            3306,
            20,
            2,
            "mysql",
            "SELECT",
            None,
        );
        let mut auto_map = std::collections::HashMap::new();
        auto_map.insert(f1.id, vec!["auto-f1-t0".to_string()]);

        let DisplayFilterStatus::Expr(e_id) = parse_display_filter("trace.id == \"auto-f1-t0\"")
        else {
            panic!("trace.id == auto-f1-t0 should parse");
        };
        assert!(e_id.references_trace());
        assert!(!e_id.matches(&f1));
        assert!(e_id.matches_with_auto_traces(&f1, Some(&auto_map)));
        assert!(!e_id.matches_with_auto_traces(&f2, Some(&auto_map)));

        let DisplayFilterStatus::Expr(e_fmt) = parse_display_filter("trace.format == inferred")
        else {
            panic!("trace.format == inferred should parse");
        };
        assert!(e_fmt.references_trace());
        assert!(e_fmt.matches_with_auto_traces(&f1, Some(&auto_map)));
        assert!(!e_fmt.matches_with_auto_traces(&f2, Some(&auto_map)));

        let DisplayFilterStatus::Expr(e_present) = parse_display_filter("trace") else {
            panic!("trace should parse");
        };
        assert!(e_present.references_trace());
        assert!(e_present.matches_with_auto_traces(&f1, Some(&auto_map)));
        assert!(!e_present.matches_with_auto_traces(&f2, Some(&auto_map)));
    }
}
