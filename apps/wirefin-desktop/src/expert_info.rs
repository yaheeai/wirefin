//! Cross-flow Expert Information aggregator & unified single-packet diagnostics.
//!
//! Single source of truth shared by TIMEFLOW heat colors, Packet Inspector
//! diagnostic banners, Frame Overview timing highlights, and the Expert Info modal.

use wirefin_core::{DecodedPacket, Direction, FlowChain, FlowId, PacketId};

/// Industry-practice inter-packet latency thresholds:
/// - `< 100ms`: Normal LAN/regional internet RTT & processing (no false warning)
/// - `100ms .. 500ms`: Elevated latency (Amber / Warning — Nielsen 100ms / RAIL floor)
/// - `>= 500ms`: Severe latency / stall (Red / Error — exceeds normal TCP RTO floor)
pub const LATENCY_WARN_NS: u64 = 100_000_000;
pub const LATENCY_ERR_NS: u64 = 500_000_000;
pub const MAX_EXPERT_ITEMS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LatencyLevel {
    Normal,
    Elevated,
    Severe,
}

/// Classifies an inter-packet delta (`delta_prev_ns`) into Normal / Elevated / Severe.
pub fn classify_latency(delta_prev_ns: u64) -> LatencyLevel {
    if delta_prev_ns >= LATENCY_ERR_NS {
        LatencyLevel::Severe
    } else if delta_prev_ns >= LATENCY_WARN_NS {
        LatencyLevel::Elevated
    } else {
        LatencyLevel::Normal
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExpertSeverity {
    Error,
    Warning,
    Note,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpertCategory {
    Rst,
    Break,
    Retransmission,
    HighLatency,
    TlsError,
    DnsError,
    HttpError,
}

impl ExpertCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::Rst => "RST",
            Self::Break => crate::i18n::tr("断口"),
            Self::Retransmission => crate::i18n::tr("重传"),
            Self::HighLatency => crate::i18n::tr("高延迟"),
            Self::TlsError => "TLS",
            Self::DnsError => "DNS",
            Self::HttpError => "HTTP",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketFinding {
    pub severity: ExpertSeverity,
    pub category: ExpertCategory,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpertItem {
    pub severity: ExpertSeverity,
    pub category: ExpertCategory,
    pub flow_id: FlowId,
    pub flow_title: String,
    pub packet_id: Option<PacketId>,
    pub frame_no: Option<u64>,
    pub rel_ns: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpertSummary {
    pub error_count: usize,
    pub warn_count: usize,
    pub note_count: usize,
    pub items: Vec<ExpertItem>,
    pub truncated: bool,
}

impl ExpertSummary {
    pub fn total_count(&self) -> usize {
        self.error_count + self.warn_count + self.note_count
    }

    pub fn push_item(&mut self, item: ExpertItem) {
        match item.severity {
            ExpertSeverity::Error => self.error_count += 1,
            ExpertSeverity::Warning => self.warn_count += 1,
            ExpertSeverity::Note => self.note_count += 1,
        }
        self.items.push(item);
    }
}

fn extract_http_error_status(summary: &str) -> Option<u16> {
    let lower = summary.to_ascii_lowercase();
    if let Some(pos) = lower.find("http/1.") {
        let code_str = lower[pos..].split_whitespace().nth(1)?;
        if code_str.len() == 3 && code_str.bytes().all(|b| b.is_ascii_digit()) {
            let code = code_str.parse::<u16>().ok()?;
            if (400..=599).contains(&code) {
                return Some(code);
            }
        }
    }
    None
}

/// Computes the packet's delta share of the flow's total duration (`0..=100`).
pub fn latency_share_pct(delta_prev_ns: u64, flow_duration_ns: u64) -> Option<u32> {
    if flow_duration_ns == 0 || delta_prev_ns == 0 {
        return None;
    }
    let pct = ((delta_prev_ns as f64 / flow_duration_ns as f64) * 100.0).round() as u32;
    Some(pct.min(100))
}

/// Evaluates a single packet for both protocol anomalies and inter-packet latency issues.
///
/// Ordered by severity (`Error` first, then `Warning`). Shared by TIMEFLOW row
/// highlights, Packet Inspector banners, and Expert Info aggregation so every
/// colored cue in TIMEFLOW has an identical explanation on the right.
pub fn diagnose_packet(pkt: &DecodedPacket, flow_duration_ns: u64) -> Vec<PacketFinding> {
    let mut findings = Vec::new();
    let lower = pkt.summary.to_ascii_lowercase();

    // 1. Protocol-level errors & warnings
    if pkt.direction == Direction::Error
        || lower.contains("[rst")
        || lower.contains("timeout")
        || lower.contains("unreachable")
    {
        let is_tls = lower.contains("tls") && (lower.contains("alert") || lower.contains("fatal"));
        let is_dns = lower.contains("dns")
            && (lower.contains("nxdomain")
                || lower.contains("servfail")
                || lower.contains("refused"));
        let (category, title) = if is_tls {
            (
                ExpertCategory::TlsError,
                crate::tr_fmt!("TLS 告警", "TLS Alert"),
            )
        } else if is_dns {
            (
                ExpertCategory::DnsError,
                crate::tr_fmt!("DNS 错误", "DNS Error"),
            )
        } else if lower.contains("[rst") {
            (
                ExpertCategory::Rst,
                crate::tr_fmt!("TCP RST 断开", "TCP Reset (RST)"),
            )
        } else {
            (
                ExpertCategory::Rst,
                crate::tr_fmt!("异常报文", "Packet Error"),
            )
        };
        findings.push(PacketFinding {
            severity: ExpertSeverity::Error,
            category,
            title,
            detail: pkt.summary.clone(),
        });
    } else if lower.contains("tls") && (lower.contains("alert") || lower.contains("fatal")) {
        findings.push(PacketFinding {
            severity: ExpertSeverity::Error,
            category: ExpertCategory::TlsError,
            title: crate::tr_fmt!("TLS 告警", "TLS Alert"),
            detail: pkt.summary.clone(),
        });
    } else if lower.contains("dns")
        && (lower.contains("nxdomain") || lower.contains("servfail") || lower.contains("refused"))
    {
        findings.push(PacketFinding {
            severity: ExpertSeverity::Error,
            category: ExpertCategory::DnsError,
            title: crate::tr_fmt!("DNS 错误", "DNS Error"),
            detail: pkt.summary.clone(),
        });
    } else if let Some(code) = extract_http_error_status(&pkt.summary) {
        let is_5xx = code >= 500;
        findings.push(PacketFinding {
            severity: if is_5xx {
                ExpertSeverity::Error
            } else {
                ExpertSeverity::Warning
            },
            category: ExpertCategory::HttpError,
            title: if is_5xx {
                crate::tr_fmt!("HTTP {code} 服务端错误", "HTTP {code} Server Error")
            } else {
                crate::tr_fmt!("HTTP {code} 客户端错误", "HTTP {code} Client Error")
            },
            detail: pkt.summary.clone(),
        });
    } else if lower.contains("mysql err")
        || lower.contains("pg error")
        || lower.contains("redis -err")
        || lower.contains("redis -wrongtype")
        || lower.contains("tns refuse")
        || lower.contains("ora-")
    {
        findings.push(PacketFinding {
            severity: ExpertSeverity::Error,
            category: ExpertCategory::HttpError,
            title: crate::tr_fmt!("协议错误响应", "Protocol Error"),
            detail: pkt.summary.clone(),
        });
    } else if pkt.direction == Direction::Retransmission
        || lower.contains("retrans")
        || lower.contains("dup ack")
        || lower.contains("zero window")
    {
        let title = if lower.contains("zero window") {
            crate::tr_fmt!("TCP 零窗口", "TCP Zero Window")
        } else if lower.contains("dup ack") {
            crate::tr_fmt!("TCP 重复 ACK", "TCP Duplicate ACK")
        } else {
            crate::tr_fmt!("TCP 重传", "TCP Retransmission")
        };
        findings.push(PacketFinding {
            severity: ExpertSeverity::Warning,
            category: ExpertCategory::Retransmission,
            title,
            detail: pkt.summary.clone(),
        });
    }

    // 2. Inter-packet latency anomaly (identical thresholds as TIMEFLOW Δt bar)
    let latency_level = classify_latency(pkt.delta_prev_ns);
    if latency_level != LatencyLevel::Normal {
        let ms = pkt.delta_prev_ns as f64 / 1_000_000.0;
        let wait_ctx = match pkt.direction {
            Direction::Inbound => crate::tr_fmt!("等待远端响应", "waiting for response"),
            Direction::Outbound => crate::tr_fmt!("客户端发送间隔", "client send gap"),
            _ => crate::tr_fmt!("包间隔耗时", "packet gap"),
        };
        let detail = format!("{wait_ctx} · +{ms:.1}ms");
        let (severity, title) = match latency_level {
            LatencyLevel::Severe => (
                ExpertSeverity::Error,
                crate::tr_fmt!("高延迟卡顿", "Severe Latency"),
            ),
            LatencyLevel::Elevated => (
                ExpertSeverity::Warning,
                crate::tr_fmt!("延迟偏高", "Elevated Latency"),
            ),
            LatencyLevel::Normal => unreachable!(),
        };
        let _ = flow_duration_ns;
        findings.push(PacketFinding {
            severity,
            category: ExpertCategory::HighLatency,
            title,
            detail,
        });
    }

    findings.sort_by_key(|f| f.severity);
    findings
}

/// Returns the highest diagnostic severity (`Error` or `Warning`) for a packet, if any.
pub fn highest_packet_severity(
    pkt: &DecodedPacket,
    flow_duration_ns: u64,
) -> Option<ExpertSeverity> {
    diagnose_packet(pkt, flow_duration_ns)
        .first()
        .map(|f| f.severity)
}

pub fn collect_expert_info(flows: &[FlowChain]) -> ExpertSummary {
    let mut summary = ExpertSummary::default();

    for flow in flows {
        let flow_title = if flow.title.is_empty() {
            flow.service_name.clone()
        } else {
            flow.title.clone()
        };
        let flow_dur_ns = flow.duration_ns();

        for stage in &flow.stages {
            if let Some(br) = &stage.break_event {
                let first_pkt = stage.packets.last();
                summary.push_item(ExpertItem {
                    severity: ExpertSeverity::Error,
                    category: ExpertCategory::Break,
                    flow_id: flow.id,
                    flow_title: flow_title.clone(),
                    packet_id: first_pkt.map(|p| p.id),
                    frame_no: first_pkt.map(|p| p.frame_no),
                    rel_ns: stage.end_ns.saturating_sub(flow.start_ns),
                    detail: format!("阶段 {} 异常中断：{}", stage.title, br.summary),
                });
            }

            for pkt in &stage.packets {
                for finding in diagnose_packet(pkt, flow_dur_ns) {
                    let detail = if finding.category == ExpertCategory::HighLatency {
                        format!("{} · {}", finding.detail, pkt.summary)
                    } else {
                        finding.detail
                    };
                    summary.push_item(ExpertItem {
                        severity: finding.severity,
                        category: finding.category,
                        flow_id: flow.id,
                        flow_title: flow_title.clone(),
                        packet_id: Some(pkt.id),
                        frame_no: Some(pkt.frame_no),
                        rel_ns: pkt.rel_ns,
                        detail,
                    });
                }
            }
        }
    }

    summary.items.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.frame_no.cmp(&b.frame_no))
            .then_with(|| a.rel_ns.cmp(&b.rel_ns))
    });

    if summary.items.len() > MAX_EXPERT_ITEMS {
        summary.items.truncate(MAX_EXPERT_ITEMS);
        summary.truncated = true;
    }

    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use wirefin_core::PacketId;

    fn dummy_pkt(dir: Direction, summary: &str, delta_ms: u64) -> DecodedPacket {
        DecodedPacket {
            id: PacketId(1),
            frame_no: 1,
            timestamp_ns: 0,
            rel_ns: delta_ms * 1_000_000,
            delta_prev_ns: delta_ms * 1_000_000,
            link_type: wirefin_core::LinkType::Ethernet,
            wire_len: 128,
            direction: dir,
            pair_id: None,
            summary: summary.to_string(),
            layers: Vec::new(),
            raw_bytes: Arc::from([]),
            payload_preview: None,
            curl: None,
        }
    }

    #[test]
    fn extracts_http_error_codes_only_for_4xx_5xx() {
        assert_eq!(extract_http_error_status("HTTP/1.1 200 OK"), None);
        assert_eq!(
            extract_http_error_status("HTTP/1.1 404 Not Found"),
            Some(404)
        );
        assert_eq!(
            extract_http_error_status("HTTP/1.1 502 Bad Gateway"),
            Some(502)
        );
    }

    #[test]
    fn empty_flows_yields_empty_summary() {
        let s = collect_expert_info(&[]);
        assert_eq!(s.total_count(), 0);
        assert!(!s.truncated);
    }

    #[test]
    fn normal_internet_latency_does_not_false_alarm() {
        let pkt = dummy_pkt(Direction::Inbound, "TLS Application Data (1241B)", 39);
        assert_eq!(classify_latency(pkt.delta_prev_ns), LatencyLevel::Normal);
        assert!(diagnose_packet(&pkt, 94_000_000).is_empty());
        assert_eq!(latency_share_pct(pkt.delta_prev_ns, 94_000_000), Some(41));
    }

    #[test]
    fn elevated_and_severe_latency_produce_matching_findings() {
        let slow = dummy_pkt(Direction::Inbound, "TLS Application Data (1241B)", 180);
        let findings = diagnose_packet(&slow, 300_000_000);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, ExpertSeverity::Warning);
        assert_eq!(findings[0].category, ExpertCategory::HighLatency);

        let stalled = dummy_pkt(Direction::Inbound, "TLS Application Data (1241B)", 650);
        let findings = diagnose_packet(&stalled, 800_000_000);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, ExpertSeverity::Error);
        assert_eq!(findings[0].category, ExpertCategory::HighLatency);
    }

    #[test]
    fn combines_protocol_and_latency_findings_sorted_by_severity() {
        let pkt = dummy_pkt(
            Direction::Retransmission,
            "TCP [PSH, ACK] Retransmission",
            600,
        );
        let findings = diagnose_packet(&pkt, 900_000_000);
        assert_eq!(findings.len(), 2);
        // Error (Severe Latency 600ms) sorts before Warning (Retransmission)
        assert_eq!(findings[0].severity, ExpertSeverity::Error);
        assert_eq!(findings[1].severity, ExpertSeverity::Warning);
    }
}
