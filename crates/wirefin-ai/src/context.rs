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
        flow.title,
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
            stage.title,
            stage.duration_ms(),
            stage.packets.len()
        );
        if let Some(ref brk) = stage.break_event {
            let _ = writeln!(out, "  Break: {}", redactor.redact_text(&brk.summary));
        }
    }
    out
}
