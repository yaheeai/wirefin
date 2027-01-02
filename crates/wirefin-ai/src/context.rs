//! Three-tier AI context scope (`Current` / `Attached` / `All Flows`) and compact digest builder.

use std::fmt::Write as _;

use wirefin_core::{FlowChain, FlowId, PacketId};

use crate::redactor::SecretRedactor;

/// Controls what packet/flow context is injected into an AI conversation turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AiContextScope {
    #[default]
    Current,
    Attached,
    AllFlows,
}

/// A flow or packet explicitly attached to AI context via the star icon or context menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiAttachment {
    Flow {
        flow_id: FlowId,
        label: String,
    },
    Packet {
        flow_id: FlowId,
        pkt_id: PacketId,
        label: String,
    },
}

/// Builds a concise, token-efficient summary (no raw Hex) redacted according to policy.
pub fn build_flow_digest(flow: &FlowChain, redactor: &SecretRedactor) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Flow #{} {} {} ({:.1}ms, {} pkts)",
        flow.id.0,
        flow.app_proto.label(),
        redactor.redact_text(&flow.title),
        flow.duration_ms(),
        flow.packet_count()
    );
    let _ = writeln!(
        out,
        "Endpoints: {} <-> {}",
        flow.key.client, flow.key.server
    );
    if let Some(ref p) = flow.process {
        let _ = writeln!(out, "Process: {} (pid {})", p.name, p.pid);
    }
    for stage in &flow.stages {
        let _ = writeln!(
            out,
            "- Stage {} ({:.1}ms, {} pkts)",
            redactor.redact_text(&stage.title),
            stage.duration_ms(),
            stage.packets.len()
        );
        if let Some(ref brk) = stage.break_event {
            let _ = writeln!(out, "  Break: {}", redactor.redact_text(&brk.summary));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use wirefin_core::{
        AppProto, Endpoint, FlowKey, FlowStage, Severity, StageId, StageKind, TransportProto,
    };

    #[test]
    fn flow_digest_redacts_flow_and_stage_titles() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let flow = FlowChain {
            iface: None,
            id: FlowId(1),
            key: FlowKey {
                proto: TransportProto::Tcp,
                client: Endpoint {
                    ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    port: 50000,
                },
                server: Endpoint {
                    ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    port: 8080,
                },
            },
            app_proto: AppProto::Http1,
            service_name: "api.local".to_string(),
            title: format!("GET /login?token={jwt}"),
            start_ns: 0,
            end_ns: 1_000_000,
            severity: Severity::Ok,
            flag_text: None,
            process: None,
            stages: vec![FlowStage {
                id: StageId(1),
                kind: StageKind::DataTransfer,
                title: "Stage Bearer secret_abc".to_string(),
                start_ns: 0,
                end_ns: 1_000_000,
                packets: Vec::new(),
                break_event: None,
            }],
            ai_summary: String::new(),
            traces: Vec::new(),
            capture_node: None,
        };
        let digest = build_flow_digest(&flow, &SecretRedactor::default());
        assert!(!digest.contains("eyJhbGci"));
        assert!(!digest.contains("secret_abc"));
        assert!(digest.contains("[REDACTED_JWT]"));
        assert!(digest.contains("Bearer [REDACTED]"));
    }
}
