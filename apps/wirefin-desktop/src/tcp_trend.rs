//! Lightweight single-flow TCP latency/jitter and throughput trend bucketing.

use wirefin_core::{Direction, FlowChain};

pub const MAX_DELTA_BARS: usize = 60;
pub const THROUGHPUT_BUCKETS: usize = 24;

#[derive(Debug, Clone, PartialEq)]
pub struct DeltaBar {
    pub frame_no: u64,
    pub rel_ns: u64,
    pub max_delta_ms: f64,
    pub has_retrans: bool,
    pub has_error: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ThroughputBucket {
    pub rel_ns: u64,
    pub bytes: u64,
    pub packets: usize,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct TcpTrendData {
    pub duration_ms: f64,
    pub total_bytes: u64,
    pub total_packets: usize,
    pub max_delta_ms: f64,
    pub avg_delta_ms: f64,
    pub retrans_count: usize,
    pub error_count: usize,
    pub peak_bucket_bytes: u64,
    pub delta_bars: Vec<DeltaBar>,
    pub throughput_buckets: Vec<ThroughputBucket>,
}

pub fn compute_tcp_trend(flow: &FlowChain) -> TcpTrendData {
    let mut packets = Vec::new();
    for st in &flow.stages {
        for p in &st.packets {
            packets.push(p);
        }
    }
    if packets.is_empty() {
        return TcpTrendData::default();
    }

    let duration_ns = flow.duration_ns().max(1);
    let duration_ms = flow.duration_ms();
    let total_packets = packets.len();
    let mut total_bytes = 0u64;
    let mut max_delta_ns = 0u64;
    let mut sum_delta_ns = 0u128;
    let mut retrans_count = 0usize;
    let mut error_count = 0usize;

    let mut tp = vec![
        ThroughputBucket {
            rel_ns: 0,
            bytes: 0,
            packets: 0,
        };
        THROUGHPUT_BUCKETS
    ];
    for (i, b) in tp.iter_mut().enumerate() {
        b.rel_ns = (duration_ns * i as u64) / THROUGHPUT_BUCKETS as u64;
    }

    for p in &packets {
        total_bytes = total_bytes.saturating_add(u64::from(p.wire_len));
        max_delta_ns = max_delta_ns.max(p.delta_prev_ns);
        sum_delta_ns += u128::from(p.delta_prev_ns);
        if p.direction == Direction::Retransmission {
            retrans_count += 1;
        }
        if p.direction == Direction::Error {
            error_count += 1;
        }
        let ratio = (p.rel_ns as f64 / duration_ns as f64).clamp(0.0, 0.9999);
        let idx = (ratio * THROUGHPUT_BUCKETS as f64) as usize;
        let bucket = &mut tp[idx.min(THROUGHPUT_BUCKETS - 1)];
        bucket.bytes = bucket.bytes.saturating_add(u64::from(p.wire_len));
        bucket.packets += 1;
    }

    let peak_bucket_bytes = tp.iter().map(|b| b.bytes).max().unwrap_or(0);

    // Downsample / bucket delta intervals into at most MAX_DELTA_BARS preserving spikes/anomalies.
    let bar_count = total_packets.min(MAX_DELTA_BARS);
    let mut delta_bars = Vec::with_capacity(bar_count);
    for i in 0..bar_count {
        let start = (i * total_packets) / bar_count;
        let end = (((i + 1) * total_packets) / bar_count)
            .max(start + 1)
            .min(total_packets);
        let slice = &packets[start..end];
        let mut local_max_ns = 0u64;
        let mut has_retrans = false;
        let mut has_error = false;
        let first = slice[0];
        for p in slice {
            local_max_ns = local_max_ns.max(p.delta_prev_ns);
            if p.direction == Direction::Retransmission {
                has_retrans = true;
            }
            if p.direction == Direction::Error {
                has_error = true;
            }
        }
        delta_bars.push(DeltaBar {
            frame_no: first.frame_no,
            rel_ns: first.rel_ns,
            max_delta_ms: local_max_ns as f64 / 1_000_000.0,
            has_retrans,
            has_error,
        });
    }

    TcpTrendData {
        duration_ms,
        total_bytes,
        total_packets,
        max_delta_ms: max_delta_ns as f64 / 1_000_000.0,
        avg_delta_ms: (sum_delta_ns as f64 / total_packets as f64) / 1_000_000.0,
        retrans_count,
        error_count,
        peak_bucket_bytes,
        delta_bars,
        throughput_buckets: tp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use wirefin_core::{AppProto, Endpoint, FlowId, FlowKey, Severity, TransportProto};

    #[test]
    fn empty_flow_yields_default_trend() {
        let flow = FlowChain {
            iface: None,
            id: FlowId(1),
            key: FlowKey {
                proto: TransportProto::Tcp,
                client: Endpoint {
                    ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    port: 12345,
                },
                server: Endpoint {
                    ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    port: 80,
                },
            },
            app_proto: AppProto::Tcp,
            service_name: "localhost".to_string(),
            title: "TCP localhost".to_string(),
            process: None,
            severity: Severity::Ok,
            flag_text: None,
            start_ns: 0,
            end_ns: 0,
            stages: Vec::new(),
            ai_summary: String::new(),
            traces: Vec::new(),
            capture_node: None,
        };
        let t = compute_tcp_trend(&flow);
        assert_eq!(t.total_packets, 0);
        assert!(t.delta_bars.is_empty());
        assert!(t.throughput_buckets.is_empty());
    }
}
