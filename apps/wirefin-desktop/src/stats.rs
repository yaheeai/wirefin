//! Cross-flow Protocol Hierarchy and Endpoints statistics (Wireshark-style summary).

use std::collections::BTreeMap;
use std::net::IpAddr;
use wirefin_core::{FlowChain, Severity};

pub const MAX_TOP_ENDPOINTS: usize = 20;

#[derive(Debug, Clone, PartialEq)]
pub struct ProtocolStat {
    pub label: String,
    pub flow_count: usize,
    pub packet_count: usize,
    pub byte_count: u64,
    pub error_flow_count: usize,
    pub packet_pct: f32,
    pub byte_pct: f32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointStat {
    pub endpoint: String,
    pub ip: IpAddr,
    pub flow_count: usize,
    pub packet_count: usize,
    pub byte_count: u64,
    pub error_flow_count: usize,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CaptureStats {
    pub total_flows: usize,
    pub total_packets: usize,
    pub total_bytes: u64,
    pub error_flows: usize,
    pub protocols: Vec<ProtocolStat>,
    pub top_endpoints: Vec<EndpointStat>,
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1_073_741_824 {
        format!("{:.2} GB", bytes as f64 / 1_073_741_824.0)
    } else if bytes >= 1_048_576 {
        format!("{:.2} MB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn compute_capture_stats(flows: &[FlowChain]) -> CaptureStats {
    let mut proto_map: BTreeMap<&'static str, (usize, usize, u64, usize)> = BTreeMap::new();
    let mut ep_map: BTreeMap<String, (IpAddr, usize, usize, u64, usize)> = BTreeMap::new();

    let mut total_flows = 0usize;
    let mut total_packets = 0usize;
    let mut total_bytes = 0u64;
    let mut error_flows = 0usize;

    for flow in flows {
        total_flows += 1;
        let is_err = flow.severity == Severity::Error;
        if is_err {
            error_flows += 1;
        }
        let mut flow_pkts = 0usize;
        let mut flow_bytes = 0u64;
        for stage in &flow.stages {
            for pkt in &stage.packets {
                flow_pkts += 1;
                flow_bytes = flow_bytes.saturating_add(u64::from(pkt.wire_len));
            }
        }
        total_packets += flow_pkts;
        total_bytes = total_bytes.saturating_add(flow_bytes);

        let p_entry = proto_map
            .entry(flow.app_proto.label())
            .or_insert((0, 0, 0, 0));
        p_entry.0 += 1;
        p_entry.1 += flow_pkts;
        p_entry.2 = p_entry.2.saturating_add(flow_bytes);
        if is_err {
            p_entry.3 += 1;
        }

        let ep_key = flow.key.server.to_string();
        let e_entry = ep_map
            .entry(ep_key)
            .or_insert((flow.key.server.ip, 0, 0, 0, 0));
        e_entry.1 += 1;
        e_entry.2 += flow_pkts;
        e_entry.3 = e_entry.3.saturating_add(flow_bytes);
        if is_err {
            e_entry.4 += 1;
        }
    }

    let pkt_den = total_packets.max(1) as f32;
    let byte_den = total_bytes.max(1) as f32;

    let mut protocols: Vec<ProtocolStat> = proto_map
        .into_iter()
        .map(|(label, (fc, pc, bc, ec))| ProtocolStat {
            label: label.to_string(),
            flow_count: fc,
            packet_count: pc,
            byte_count: bc,
            error_flow_count: ec,
            packet_pct: (pc as f32 / pkt_den) * 100.0,
            byte_pct: (bc as f32 / byte_den) * 100.0,
        })
        .collect();
    protocols.sort_by(|a, b| {
        b.byte_count
            .cmp(&a.byte_count)
            .then_with(|| b.packet_count.cmp(&a.packet_count))
    });

    let mut top_endpoints: Vec<EndpointStat> = ep_map
        .into_iter()
        .map(|(endpoint, (ip, fc, pc, bc, ec))| EndpointStat {
            endpoint,
            ip,
            flow_count: fc,
            packet_count: pc,
            byte_count: bc,
            error_flow_count: ec,
        })
        .collect();
    top_endpoints.sort_by(|a, b| {
        b.byte_count
            .cmp(&a.byte_count)
            .then_with(|| b.flow_count.cmp(&a.flow_count))
    });
    top_endpoints.truncate(MAX_TOP_ENDPOINTS);

    CaptureStats {
        total_flows,
        total_packets,
        total_bytes,
        error_flows,
        protocols,
        top_endpoints,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_byte_units() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.00 MB");
    }

    #[test]
    fn empty_flows_returns_zero_stats() {
        let s = compute_capture_stats(&[]);
        assert_eq!(s.total_flows, 0);
        assert_eq!(s.total_packets, 0);
        assert_eq!(s.total_bytes, 0);
        assert!(s.protocols.is_empty());
        assert!(s.top_endpoints.is_empty());
    }
}
