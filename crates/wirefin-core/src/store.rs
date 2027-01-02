//! Bounded packet ring buffer, structured filters, and UI focus/selection state.

use std::collections::{BTreeSet, VecDeque};

use crate::flow::{AppProto, FlowChain, Severity};
use crate::model::{ByteRange, FlowId, PacketId, RawPacket};

/// Default maximum number of raw packets retained in memory.
pub const DEFAULT_PACKET_CAPACITY: usize = 500_000;

/// Bounded FIFO ring buffer storing captured packets without unbounded memory growth.
#[derive(Debug)]
pub struct PacketStore {
    capacity: usize,
    packets: VecDeque<RawPacket>,
    evicted: u64,
}

impl PacketStore {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            packets: VecDeque::new(),
            evicted: 0,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.packets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    pub fn evicted_count(&self) -> u64 {
        self.evicted
    }

    pub fn push(&mut self, packet: RawPacket) {
        if self.packets.len() == self.capacity {
            self.packets.pop_front();
            self.evicted += 1;
        }
        self.packets.push_back(packet);
    }

    pub fn get(&self, id: PacketId) -> Option<&RawPacket> {
        self.packets.iter().find(|p| p.id == id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &RawPacket> {
        self.packets.iter()
    }

    pub fn clear(&mut self) {
        self.packets.clear();
        self.evicted = 0;
    }
}

impl Default for PacketStore {
    fn default() -> Self {
        Self::new(DEFAULT_PACKET_CAPACITY)
    }
}

/// Sort order for the left-hand flow list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortOrder {
    #[default]
    Time,
    Severity,
    Group,
}

/// Timestamp display mode in the middle timeline view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimeDisplayMode {
    /// Relative offset (`+ms`) from the flow's first packet.
    #[default]
    RelativeToFlow,
    /// Step delta (`Δms`) from the immediately preceding packet.
    DeltaPrevPacket,
    /// Original wall-clock timestamp (`HH:mm:ss.SSS`).
    AbsoluteWallClock,
}

/// Structured filter state keeping keyword search separate from host/app/error chips.
///
/// This replaces the prototype pattern where right-click `Filter Only` overwrote the
/// free-text search box and `Hide Host` had no explicit recovery list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowFilter {
    pub search_text: String,
    pub app_filter: Option<String>,
    pub proto_filter: Option<AppProto>,
    pub only_errors: bool,
    pub only_hosts: BTreeSet<String>,
    pub excluded_hosts: BTreeSet<String>,
    /// Optional multi-node allow-list; empty means show all capture nodes.
    pub only_nodes: BTreeSet<String>,
}

impl FlowFilter {
    pub fn has_active_chips(&self) -> bool {
        self.app_filter.is_some()
            || self.proto_filter.is_some()
            || self.only_errors
            || !self.only_hosts.is_empty()
            || !self.excluded_hosts.is_empty()
            || !self.only_nodes.is_empty()
    }

    pub fn clear_all(&mut self) {
        self.search_text.clear();
        self.app_filter = None;
        self.proto_filter = None;
        self.only_errors = false;
        self.only_hosts.clear();
        self.excluded_hosts.clear();
        self.only_nodes.clear();
    }

    pub fn matches(&self, flow: &FlowChain) -> bool {
        self.matches_with_node(flow, flow.capture_node.as_deref().unwrap_or_default())
    }

    /// Use the same source labels for filtering that a caller presents to its users.
    /// This lets redacting clients avoid exposing raw labels through search results.
    pub fn matches_with_node(&self, flow: &FlowChain, node_name: &str) -> bool {
        if !self.only_nodes.is_empty()
            && (node_name.is_empty() || !self.only_nodes.contains(node_name))
        {
            return false;
        }
        if self.excluded_hosts.contains(&flow.service_name) {
            return false;
        }
        if !self.only_hosts.is_empty() && !self.only_hosts.contains(&flow.service_name) {
            return false;
        }
        if let Some(ref app) = self.app_filter
            && flow.group_key() != app
        {
            return false;
        }
        if let Some(proto) = self.proto_filter
            && flow.app_proto != proto
        {
            return false;
        }
        if self.only_errors && flow.severity != Severity::Error {
            return false;
        }

        let query = self.search_text.trim().to_ascii_lowercase();
        if query.is_empty() {
            return true;
        }

        let process_name = flow
            .process
            .as_ref()
            .map(|p| p.name.as_str())
            .unwrap_or_default();
        let haystack = format!(
            "{} {} {} {} {} {} {} {}",
            flow.title,
            flow.service_name,
            flow.app_proto.label(),
            flow.flag_text.as_deref().unwrap_or_default(),
            flow.key.client,
            flow.key.server,
            process_name,
            node_name
        )
        .to_ascii_lowercase();

        if haystack.contains(&query) {
            return true;
        }

        if flow.traces.iter().any(|t| t.matches_query(&query)) {
            return true;
        }

        // For SIP / RTP / TLS and routing/control-plane flows, plain-text search also matches
        // key decoded fields (Call-ID, SSRC, JA3, Cert Subject, Router ID, Area ID, AS_PATH,
        // IS-IS SysID/Hostname, VRRP VIP, LLDP System Name, SPI, etc.) & packet summaries.
        if matches!(
            flow.app_proto,
            AppProto::Sip
                | AppProto::Rtp
                | AppProto::Tls
                | AppProto::Https
                | AppProto::Ospf
                | AppProto::Bgp
                | AppProto::Isis
                | AppProto::Bfd
                | AppProto::Vrrp
                | AppProto::Eigrp
                | AppProto::Gre
                | AppProto::Ipsec
                | AppProto::Pim
                | AppProto::Lldp
                | AppProto::Stp
                | AppProto::Arp
        ) {
            for stage in &flow.stages {
                for pkt in &stage.packets {
                    if pkt.summary.to_ascii_lowercase().contains(&query) {
                        return true;
                    }
                    for layer in pkt.layers.iter() {
                        if matches!(
                            layer.level,
                            crate::model::LayerLevel::L7
                                | crate::model::LayerLevel::L4
                                | crate::model::LayerLevel::L3
                        ) {
                            for field in &layer.fields {
                                if (field.name.eq_ignore_ascii_case("Call-ID")
                                    || field.name.eq_ignore_ascii_case("SIP Call-ID")
                                    || field.name.eq_ignore_ascii_case("From")
                                    || field.name.eq_ignore_ascii_case("To")
                                    || field.name.eq_ignore_ascii_case("Method")
                                    || field.name.eq_ignore_ascii_case("Status")
                                    || field.name.eq_ignore_ascii_case("SSRC")
                                    || field.name == "JA3 Fingerprint"
                                    || field.name == "Certificate Subject"
                                    || field.name == "Certificate SAN"
                                    || field.name == "Router ID"
                                    || field.name == "Area ID"
                                    || field.name == "Active Neighbors"
                                    || field.name == "My AS"
                                    || field.name == "AS_PATH"
                                    || field.name == "NLRI Prefixes"
                                    || field.name == "Withdrawn Routes"
                                    || field.name == "COMMUNITY"
                                    || field.name == "Source ID"
                                    || field.name == "LSP ID"
                                    || field.name == "Dynamic Hostname"
                                    || field.name == "Area Addresses"
                                    || field.name == "Virtual Router ID (VRID)"
                                    || field.name == "Virtual IPs"
                                    || field.name == "Autonomous System (AS)"
                                    || field.name == "SPI"
                                    || field.name == "System Name"
                                    || field.name == "Chassis ID"
                                    || field.name == "Port ID"
                                    || field.name == "Root Bridge ID"
                                    || field.name == "Sender IP"
                                    || field.name == "Target IP")
                                    && field.value.to_ascii_lowercase().contains(&query)
                                {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }

        false
    }
}

/// Active byte-focus highlight shown in the Hex dock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FocusRange {
    pub range: ByteRange,
    pub label: String,
}

/// Single-source-of-truth selection and Hex linkage state.
///
/// Separates transient `hovered_hex` preview from click-locked `pinned_hex` focus so
/// moving the cursor away never destroys a user-selected field highlight.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectionState {
    pub selected_flow: Option<FlowId>,
    pub selected_packet: Option<PacketId>,
    pub hovered_hex: Option<FocusRange>,
    pub pinned_hex: Option<FocusRange>,
    /// Default expansion depth for the `L7 -> L1` tree (`1` = Top, `2` = L7-L4, `5` = All).
    pub layer_expand_depth: u8,
}

impl SelectionState {
    pub fn new() -> Self {
        Self {
            layer_expand_depth: 2,
            ..Self::default()
        }
    }

    /// Returns the effective Hex highlight, giving transient hover preview precedence.
    pub fn active_hex_focus(&self) -> Option<&FocusRange> {
        self.hovered_hex.as_ref().or(self.pinned_hex.as_ref())
    }

    /// Clears transient hover preview while keeping any click-pinned field locked.
    pub fn clear_hover(&mut self) {
        self.hovered_hex = None;
    }

    /// Handles `Esc` inside the packet drawer: clears pinned Hex focus first, then closes drawer.
    ///
    /// Returns `true` if something was cleared or closed.
    pub fn handle_escape_in_drawer(&mut self) -> bool {
        if self.pinned_hex.take().is_some() {
            return true;
        }
        if self.selected_packet.take().is_some() {
            self.hovered_hex = None;
            return true;
        }
        false
    }

    /// Reconciles selection after filtering, hiding, or deleting flows so no dangling IDs remain.
    pub fn reconcile_visible_flows(&mut self, visible_ids: &[FlowId]) {
        if let Some(selected) = self.selected_flow
            && !visible_ids.contains(&selected)
        {
            self.selected_flow = visible_ids.first().copied();
            self.selected_packet = None;
            self.hovered_hex = None;
            self.pinned_hex = None;
        }
    }
}
