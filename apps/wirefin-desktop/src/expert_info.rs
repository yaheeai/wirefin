//! Cross-flow Expert Information aggregator (Wireshark-style anomaly summary).

use wirefin_core::{Direction, FlowChain, FlowId, PacketId};

pub const HIGH_LATENCY_THRESHOLD_NS: u64 = 100_000_000; // 100 ms
pub const MAX_EXPERT_ITEMS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExpertSeverity {
    Error,
    Warning,
    Note,
}

impl ExpertSeverity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Error => crate::i18n::tr("错误"),
            Self::Warning => crate::i18n::tr("警告"),
            Self::Note => crate::i18n::tr("提示"),
        }
    }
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

pub fn collect_expert_info(flows: &[FlowChain]) -> ExpertSummary {
    let mut summary = ExpertSummary::default();

    for flow in flows {
        let flow_title = if flow.title.is_empty() {
            flow.service_name.clone()
        } else {
            flow.title.clone()
        };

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
                let lower = pkt.summary.to_ascii_lowercase();

                if pkt.direction == Direction::Error || lower.contains("[rst") {
                    let is_tls = lower.contains("tls") && lower.contains("alert");
                    let is_dns = lower.contains("dns")
                        && (lower.contains("nxdomain")
                            || lower.contains("servfail")
                            || lower.contains("refused"));
                    let category = if is_tls {
                        ExpertCategory::TlsError
                    } else if is_dns {
                        ExpertCategory::DnsError
                    } else {
                        ExpertCategory::Rst
                    };
                    summary.push_item(ExpertItem {
                        severity: ExpertSeverity::Error,
                        category,
                        flow_id: flow.id,
                        flow_title: flow_title.clone(),
                        packet_id: Some(pkt.id),
                        frame_no: Some(pkt.frame_no),
                        rel_ns: pkt.rel_ns,
                        detail: pkt.summary.clone(),
                    });
                    continue;
                }

                if lower.contains("tls") && (lower.contains("alert") || lower.contains("fatal")) {
                    summary.push_item(ExpertItem {
                        severity: ExpertSeverity::Error,
                        category: ExpertCategory::TlsError,
                        flow_id: flow.id,
                        flow_title: flow_title.clone(),
                        packet_id: Some(pkt.id),
                        frame_no: Some(pkt.frame_no),
                        rel_ns: pkt.rel_ns,
                        detail: pkt.summary.clone(),
                    });
                    continue;
                }

                if lower.contains("dns")
                    && (lower.contains("nxdomain")
                        || lower.contains("servfail")
                        || lower.contains("refused"))
                {
                    summary.push_item(ExpertItem {
                        severity: ExpertSeverity::Error,
                        category: ExpertCategory::DnsError,
                        flow_id: flow.id,
                        flow_title: flow_title.clone(),
                        packet_id: Some(pkt.id),
                        frame_no: Some(pkt.frame_no),
                        rel_ns: pkt.rel_ns,
                        detail: pkt.summary.clone(),
                    });
                    continue;
                }

                if let Some(code) = extract_http_error_status(&pkt.summary) {
                    let sev = if code >= 500 {
                        ExpertSeverity::Error
                    } else {
                        ExpertSeverity::Warning
                    };
                    summary.push_item(ExpertItem {
                        severity: sev,
                        category: ExpertCategory::HttpError,
                        flow_id: flow.id,
                        flow_title: flow_title.clone(),
                        packet_id: Some(pkt.id),
                        frame_no: Some(pkt.frame_no),
                        rel_ns: pkt.rel_ns,
                        detail: pkt.summary.clone(),
                    });
                    continue;
                }

                if pkt.direction == Direction::Retransmission {
                    summary.push_item(ExpertItem {
                        severity: ExpertSeverity::Warning,
                        category: ExpertCategory::Retransmission,
                        flow_id: flow.id,
                        flow_title: flow_title.clone(),
                        packet_id: Some(pkt.id),
                        frame_no: Some(pkt.frame_no),
                        rel_ns: pkt.rel_ns,
                        detail: pkt.summary.clone(),
                    });
                    continue;
                }

                if pkt.delta_prev_ns >= HIGH_LATENCY_THRESHOLD_NS {
                    let ms = pkt.delta_prev_ns as f64 / 1_000_000.0;
                    summary.push_item(ExpertItem {
                        severity: ExpertSeverity::Note,
                        category: ExpertCategory::HighLatency,
                        flow_id: flow.id,
                        flow_title: flow_title.clone(),
                        packet_id: Some(pkt.id),
                        frame_no: Some(pkt.frame_no),
                        rel_ns: pkt.rel_ns,
                        detail: format!("间隔 {ms:.1}ms · {}", pkt.summary),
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
}
