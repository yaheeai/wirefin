//! Core domain model, bounded ring-buffer storage, structured filters, and selection state.

pub mod audit;
pub mod error;
pub mod flow;
pub mod model;
pub mod store;
pub mod trace;

pub use audit::{
    AuditLogger, AuditRecord, LogCategory, LogLevel, app_log, app_log_path, audit_event,
    audit_log_path, clear_audit_logs, default_log_dir, init_default_logger, log_dir_path,
    read_recent_app_logs, read_recent_audit_events,
};
pub use error::CoreError;
pub use flow::{
    AppProto, BreakEvent, BreakKind, Endpoint, FlowChain, FlowKey, FlowStage, Severity, StageKind,
    TransportProto,
};
pub use model::{
    ByteRange, ByteSource, CaptureNodeMeta, DecodedPacket, Direction, FieldSpan, FlowId, HexHit,
    LayerLevel, LayerNode, LinkType, PacketId, ProcessInfo, RawPacket, StageId,
};
pub use store::{
    DEFAULT_PACKET_CAPACITY, FlowFilter, FocusRange, PacketStore, SelectionState, SortOrder,
    TimeDisplayMode,
};
pub use trace::{TraceContext, TraceFormat};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use super::*;

    fn sample_packet(id: u64) -> RawPacket {
        RawPacket {
            id: PacketId(id),
            timestamp_ns: 1_700_000_000_000_000_000 + id * 1_000_000,
            link_type: LinkType::Ethernet,
            wire_len: 64,
            data: Arc::from([0u8; 64]),
            process: None,
            iface: Some("en0".to_string()),
            capture_node: None,
        }
    }

    fn sample_flow(
        id: u64,
        service: &str,
        app: &str,
        proto: AppProto,
        severity: Severity,
    ) -> FlowChain {
        FlowChain {
            iface: None,
            id: FlowId(id),
            key: FlowKey {
                proto: TransportProto::Tcp,
                client: Endpoint {
                    ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                    port: 50000 + id as u16,
                },
                server: Endpoint {
                    ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    port: 443,
                },
            },
            app_proto: proto,
            service_name: service.to_string(),
            title: format!("GET {service}/health"),
            process: Some(ProcessInfo {
                pid: 4200 + id as u32,
                name: app.to_string(),
                exe_path: None,
            }),
            severity,
            flag_text: None,
            start_ns: 1_000,
            end_ns: 2_500_000,
            stages: Vec::new(),
            ai_summary: String::new(),
            traces: Vec::new(),
            capture_node: None,
        }
    }

    #[test]
    fn ring_buffer_evicts_oldest_packets() {
        let mut store = PacketStore::new(2);
        store.push(sample_packet(1));
        store.push(sample_packet(2));
        store.push(sample_packet(3));

        assert_eq!(store.len(), 2);
        assert_eq!(store.evicted_count(), 1);
        assert!(store.get(PacketId(1)).is_none());
        assert!(store.get(PacketId(2)).is_some());
        assert!(store.get(PacketId(3)).is_some());
    }

    #[test]
    fn hex_resolution_covers_all_layers_including_l1() {
        let pkt = DecodedPacket {
            id: PacketId(7),
            frame_no: 7,
            timestamp_ns: 1000,
            link_type: LinkType::Ethernet,
            rel_ns: 0,
            delta_prev_ns: 0,
            wire_len: 16,
            direction: Direction::Outbound,
            summary: "test".to_string(),
            pair_id: None,
            layers: vec![
                LayerNode {
                    level: LayerLevel::L7,
                    title: "HTTP".to_string(),
                    byte_range: ByteRange::new(8, 12),
                    source: ByteSource::Frame,
                    fields: vec![FieldSpan {
                        name: "Method".to_string(),
                        value: "GET".to_string(),
                        byte_range: ByteRange::new(8, 11),
                        source: ByteSource::Frame,
                    }],
                },
                LayerNode {
                    level: LayerLevel::L1,
                    title: "Frame".to_string(),
                    byte_range: ByteRange::new(0, 16),
                    source: ByteSource::Frame,
                    fields: Vec::new(),
                },
            ]
            .into(),
            payload_preview: None,
            curl: None,
            raw_bytes: Arc::from([0u8; 16]),
            capture_node: None,
        };

        let l7_hit = pkt.resolve_hex_offset(9).expect("L7 field should match");
        assert_eq!(l7_hit.level, LayerLevel::L7);
        assert_eq!(l7_hit.field_name.as_deref(), Some("Method"));

        let l1_hit = pkt.resolve_hex_offset(2).expect("L1 frame should match");
        assert_eq!(l1_hit.level, LayerLevel::L1);
        assert!(l1_hit.field_name.is_none());
    }

    #[test]
    fn structured_filter_preserves_search_and_excluded_hosts() {
        let f1 = sample_flow(1, "api.example.com", "curl", AppProto::Https, Severity::Ok);
        let f2 = sample_flow(
            2,
            "cdn.example.com",
            "chrome",
            AppProto::Https,
            Severity::Error,
        );

        let mut filter = FlowFilter {
            search_text: "example.com".to_string(),
            ..FlowFilter::default()
        };
        assert!(filter.matches(&f1));
        assert!(filter.matches(&f2));

        filter.excluded_hosts.insert("cdn.example.com".to_string());
        assert!(filter.matches(&f1));
        assert!(!filter.matches(&f2));
        assert!(filter.has_active_chips());

        filter.excluded_hosts.clear();
        filter.only_hosts.insert("cdn.example.com".to_string());
        assert!(!filter.matches(&f1));
        assert!(filter.matches(&f2));

        // Plain-text search finds SIP flows by embedded Call-ID field
        let mut sip_flow = sample_flow(3, "pbx.local", "freeswitch", AppProto::Sip, Severity::Ok);
        sip_flow.title = "INVITE sip:1002@pbx.local".to_string();
        sip_flow.stages.push(FlowStage {
            id: StageId(1),
            kind: StageKind::SipExchange { index: 1 },
            title: "SIP #1 · INVITE".to_string(),
            start_ns: 1_000,
            end_ns: 2_000,
            break_event: None,
            packets: vec![DecodedPacket {
                id: PacketId(30),
                frame_no: 1,
                timestamp_ns: 1_000,
                link_type: LinkType::Ethernet,
                rel_ns: 0,
                delta_prev_ns: 0,
                wire_len: 120,
                direction: Direction::Outbound,
                summary: "SIP INVITE sip:1002@pbx.local".to_string(),
                pair_id: Some(1),
                layers: vec![LayerNode {
                    level: LayerLevel::L7,
                    title: "SIP (Request)".to_string(),
                    byte_range: ByteRange::new(0, 64),
                    source: ByteSource::Frame,
                    fields: vec![FieldSpan {
                        name: "Call-ID".to_string(),
                        value: "dialog-9988@pbx.local".to_string(),
                        byte_range: ByteRange::new(10, 31),
                        source: ByteSource::Frame,
                    }],
                }]
                .into(),
                payload_preview: None,
                curl: None,
                raw_bytes: Arc::from([0u8; 64]),
                capture_node: None,
            }],
        });
        let sip_search = FlowFilter {
            search_text: "dialog-9988".to_string(),
            ..FlowFilter::default()
        };
        assert!(sip_search.matches(&sip_flow));
        assert!(!sip_search.matches(&f1));

        let mut node_flow = sample_flow(4, "order-svc", "java", AppProto::Http1, Severity::Ok);
        node_flow.capture_node = Some("order-02".to_string());
        let mut node_filter = FlowFilter::default();
        node_filter.only_nodes.insert("order-02".to_string());
        assert!(node_filter.has_active_chips());
        assert!(node_filter.matches(&node_flow));
        assert!(!node_filter.matches(&f1));
        node_filter.clear_all();
        assert!(!node_filter.has_active_chips());
        node_flow.iface = Some("private-interface".into());
        node_filter.search_text = "private-interface".into();
        assert!(!node_filter.matches(&node_flow));
        node_filter.search_text = "order-02".into();
        assert!(node_filter.matches(&node_flow));
    }

    #[test]
    fn selection_separates_hover_from_pin_and_reconciles_deleted_flow() {
        let mut sel = SelectionState::new();
        sel.selected_flow = Some(FlowId(1));
        sel.selected_packet = Some(PacketId(10));
        sel.pinned_hex = Some(FocusRange {
            range: ByteRange::new(4, 8),
            label: "TCP · Dst Port".to_string(),
        });
        sel.hovered_hex = Some(FocusRange {
            range: ByteRange::new(0, 2),
            label: "L2 · Dst MAC".to_string(),
        });

        assert_eq!(sel.active_hex_focus().unwrap().range, ByteRange::new(0, 2));
        sel.clear_hover();
        assert_eq!(sel.active_hex_focus().unwrap().range, ByteRange::new(4, 8));

        // First Esc clears pinned hex, second Esc closes packet drawer.
        assert!(sel.handle_escape_in_drawer());
        assert!(sel.pinned_hex.is_none());
        assert!(sel.selected_packet.is_some());
        assert!(sel.handle_escape_in_drawer());
        assert!(sel.selected_packet.is_none());

        // Removing selected flow falls back to the first visible flow.
        sel.selected_packet = Some(PacketId(99));
        sel.reconcile_visible_flows(&[FlowId(2), FlowId(3)]);
        assert_eq!(sel.selected_flow, Some(FlowId(2)));
        assert!(sel.selected_packet.is_none());
    }
}
