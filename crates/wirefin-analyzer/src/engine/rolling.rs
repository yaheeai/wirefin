//! Bounded live packet window. Parse each frame once. Only rebuild timelines whose
//! packets or SDP associations changed, keeping the offline pairing rules intact.
use super::*;

const MAX_FRAMES: usize = 8192;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const PER_FLOW: usize = 2048;

#[derive(Default)]
pub struct FlowChanges {
    pub updated: Vec<FlowChain>,
    pub expired: HashSet<FlowId>,
}

#[derive(Default)]
pub struct LiveAnalyzer {
    frames: VecDeque<(CaptureKey, ParsedPacket)>,
    bytes: usize,
    // id, count, published, process
    flows: HashMap<CaptureKey, LiveFlow>,
    dirty: HashSet<CaptureKey>,
    expired: HashSet<FlowId>,
    next_id: u64,
    media_changed: bool,
}

struct LiveFlow {
    id: FlowId,
    count: usize,
    published: bool,
    process: Option<wirefin_core::ProcessInfo>,
}

impl LiveAnalyzer {
    /// Invalidate published IDs across a preview gap without reusing them.
    pub fn discard_window(&mut self) {
        self.expired
            .extend(self.flows.values().filter(|f| f.published).map(|f| f.id));
        self.flows.clear();
        self.frames.clear();
        self.bytes = 0;
        self.dirty.clear();
        self.media_changed = false;
    }

    pub fn push(&mut self, raw: &RawPacket, frame: u64) {
        let Ok(pkt) = parse_packet(raw, frame, 0, 0) else {
            return;
        };
        let (Some(client), Some(server), Some(proto)) = (pkt.src, pkt.dst, pkt.transport) else {
            return;
        };
        let key = FlowKey {
            client,
            server,
            proto,
        }
        .canonical();
        let key = (key, raw.iface.clone(), raw.capture_node.clone());
        let flow = self.flows.entry(key.clone()).or_insert_with(|| {
            self.next_id += 1;
            LiveFlow {
                id: FlowId(self.next_id),
                count: 0,
                published: false,
                process: None,
            }
        });
        flow.count += 1;
        if flow.process.is_none() {
            flow.process = raw.process.clone();
        }
        self.dirty.insert(key.clone());
        self.media_changed |= !pkt.l7_meta.sip_sdp_media.is_empty();
        self.bytes += pkt.decoded.raw_bytes.len();
        self.frames.push_back((key, pkt));
        while self.frames.len() > MAX_FRAMES || self.bytes > MAX_BYTES {
            let (old, pkt) = self.frames.pop_front().unwrap();
            self.media_changed |= !pkt.l7_meta.sip_sdp_media.is_empty();
            self.bytes -= pkt.decoded.raw_bytes.len();
            let state = self.flows.get_mut(&old).unwrap();
            state.count -= 1;
            if state.count == 0 {
                if state.published {
                    self.expired.insert(state.id);
                }
                self.flows.remove(&old);
                self.dirty.remove(&old);
            } else if state.count < PER_FLOW {
                self.dirty.insert(old);
            }
        }
    }

    pub fn changes(&mut self) -> FlowChanges {
        if self.dirty.is_empty() && !self.media_changed {
            return FlowChanges {
                updated: Vec::new(),
                expired: std::mem::take(&mut self.expired),
            };
        }
        let mut builders = HashMap::new();
        let mut announced = Vec::new();
        for (key, pkt) in self.frames.iter().rev() {
            for ep in &pkt.l7_meta.sip_sdp_media {
                announced.push(AnnouncedMedia {
                    iface: key.1.clone(),
                    capture_node: key.2.clone(),
                    sip_flow_id: self.flows[key].id,
                    endpoint: ep.clone(),
                });
            }
            if !self.media_changed && !self.dirty.contains(key) {
                continue;
            }
            let group = builders.entry(key).or_insert_with(Vec::new);
            if group.len() < PER_FLOW {
                group.push(pkt.clone());
            }
        }
        announced.reverse();
        let mut updated = Vec::with_capacity(builders.len());
        for (key, mut packets) in builders {
            let state = self.flows.get_mut(key).unwrap();
            state.published = true;
            packets.reverse();
            let mut builder = new_flow(state.id, key.0, &packets[0]);
            builder.packets = packets;
            builder.process = state.process.clone();
            // Stage IDs are local to this flow's range; another flow's edits cannot shift them.
            let mut stage_id = (state.id.0 << 32) + 1;
            let mut flow = finalize_flow(builder, &mut stage_id);
            flow.iface = key.1.clone();
            updated.push(flow);
        }
        correlate_rtp_flows(&mut updated, &announced);
        self.dirty.clear();
        self.media_changed = false;
        FlowChanges {
            updated,
            expired: std::mem::take(&mut self.expired),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unchanged_flows_are_not_republished_and_ids_survive_updates() {
        let packets = crate::build_demo_packets();
        let mut live = LiveAnalyzer::default();
        for (i, p) in packets.iter().enumerate() {
            live.push(p, i as u64 + 1);
        }
        let mut result = live.changes().updated;
        result.sort_by_key(|f| f.id);
        let mut expected = analyze_packets(&packets);
        expected.sort_by_key(|f| f.id);
        assert!(!result.is_empty());
        for flow in result.iter_mut().chain(expected.iter_mut()) {
            for stage in &mut flow.stages {
                stage.id = StageId(0);
            }
        }
        assert_eq!(result, expected);
        assert!(live.changes().updated.is_empty());
        let first = result[0].id;
        for i in 0..MAX_FRAMES + 1 {
            let mut p = packets[0].clone();
            p.id = wirefin_core::PacketId(1000 + i as u64);
            live.push(&p, p.id.0);
        }
        let change = live.changes();
        assert_eq!(change.updated.len(), 1);
        assert_eq!(change.updated[0].id, first);
        assert_eq!(change.updated[0].packet_count(), PER_FLOW);
        assert_eq!(change.expired.len(), result.len() - 1);
        assert_eq!(live.frames.len(), MAX_FRAMES);
    }
}
