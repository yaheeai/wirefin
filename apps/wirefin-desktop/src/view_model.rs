//! Pure view-model helpers for formatting timestamps, logarithmic Gantt bars,
//! flow filtering/sorting, and Hex+ASCII rows.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use wirefin_core::{FlowChain, FlowFilter, FlowId, SortOrder, TimeDisplayMode};

/// Formats a packet timestamp according to the active display mode.
pub fn format_timestamp(
    timestamp_ns: u64,
    rel_ns: u64,
    delta_prev_ns: u64,
    mode: TimeDisplayMode,
) -> String {
    match mode {
        TimeDisplayMode::RelativeToFlow => format!("+{}", format_duration_ns(rel_ns)),
        TimeDisplayMode::DeltaPrevPacket => format!("Δ{}", format_duration_ns(delta_prev_ns)),
        TimeDisplayMode::AbsoluteWallClock => {
            let total_ms = timestamp_ns / 1_000_000;
            let ms = total_ms % 1_000;
            let total_sec = total_ms / 1_000;
            let sec = total_sec % 60;
            let min = (total_sec / 60) % 60;
            let hour = (total_sec / 3_600) % 24;
            format!("{hour:02}:{min:02}:{sec:02}.{ms:03}")
        }
    }
}

/// Formats a duration in nanoseconds as compact `ms` or `s`.
pub fn format_duration_ns(ns: u64) -> String {
    let ms = ns as f64 / 1_000_000.0;
    if ms >= 1_000.0 {
        format!("{:.2}s", ms / 1_000.0)
    } else if ms >= 100.0 {
        format!("{ms:.0}ms")
    } else {
        format!("{ms:.1}ms")
    }
}

/// Maps a packet's relative offset to `[0.0, 1.0]` using logarithmic scaling so
/// a single 1.8s timeout does not compress 1ms handshake steps into invisible pixels.
pub fn gantt_ratio(rel_ns: u64, total_ns: u64) -> f32 {
    if total_ns == 0 || rel_ns == 0 {
        return 0.0;
    }
    let num = (1.0 + (rel_ns as f64 / 100_000.0)).ln();
    let den = (1.0 + (total_ns as f64 / 100_000.0)).ln();
    if den <= 0.0 {
        0.0
    } else {
        (num / den).clamp(0.02, 1.0) as f32
    }
}

/// Filters and sorts flows while always keeping pinned flows at the top.
pub fn visible_flows<'a>(
    flows: &'a [FlowChain],
    filter: &FlowFilter,
    pinned: &BTreeSet<FlowId>,
    sort: SortOrder,
) -> Vec<&'a FlowChain> {
    let mut out: Vec<&FlowChain> = flows.iter().filter(|f| filter.matches(f)).collect();
    out.sort_by(|a, b| {
        let pa = if pinned.contains(&a.id) { 0 } else { 1 };
        let pb = if pinned.contains(&b.id) { 0 } else { 1 };
        if pa != pb {
            return pa.cmp(&pb);
        }
        match sort {
            SortOrder::Time => a.start_ns.cmp(&b.start_ns),
            SortOrder::Severity => a
                .severity
                .cmp(&b.severity)
                .then_with(|| a.start_ns.cmp(&b.start_ns)),
            SortOrder::Group => a
                .group_key()
                .cmp(b.group_key())
                .then_with(|| a.start_ns.cmp(&b.start_ns)),
        }
    });
    out
}

/// Returns the next time-display mode in the toolbar cycle.
pub fn next_time_mode(mode: TimeDisplayMode) -> TimeDisplayMode {
    match mode {
        TimeDisplayMode::RelativeToFlow => TimeDisplayMode::DeltaPrevPacket,
        TimeDisplayMode::DeltaPrevPacket => TimeDisplayMode::AbsoluteWallClock,
        TimeDisplayMode::AbsoluteWallClock => TimeDisplayMode::RelativeToFlow,
    }
}

/// Short label for the active time-display mode button.
pub fn time_mode_label(mode: TimeDisplayMode) -> &'static str {
    match mode {
        TimeDisplayMode::RelativeToFlow => "+ms",
        TimeDisplayMode::DeltaPrevPacket => "Δms",
        TimeDisplayMode::AbsoluteWallClock => "HH:mm:ss",
    }
}

/// Short label for the active sort order.
pub fn sort_order_label(order: SortOrder) -> &'static str {
    match order {
        SortOrder::Time => "按时间",
        SortOrder::Severity => "按异常",
        SortOrder::Group => "按应用",
    }
}

pub fn next_sort_order(order: SortOrder) -> SortOrder {
    match order {
        SortOrder::Time => SortOrder::Severity,
        SortOrder::Severity => SortOrder::Group,
        SortOrder::Group => SortOrder::Time,
    }
}

/// One 16-byte row in the monospace Hex + ASCII dock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HexRow {
    pub base_offset: usize,
    pub bytes: Vec<(usize, u8)>,
}

/// Splits raw frame bytes into 16-byte rows for Hex + ASCII rendering.
pub fn build_hex_rows(data: &[u8]) -> Vec<HexRow> {
    data.chunks(16)
        .enumerate()
        .map(|(row_idx, chunk)| {
            let base = row_idx * 16;
            let bytes = chunk
                .iter()
                .enumerate()
                .map(|(i, &b)| (base + i, b))
                .collect();
            HexRow {
                base_offset: base,
                bytes,
            }
        })
        .collect()
}

/// Formats one byte as a printable ASCII char or `.`.
pub fn ascii_glyph(byte: u8) -> char {
    if (32..=126).contains(&byte) {
        byte as char
    } else {
        '.'
    }
}

#[allow(dead_code)]
fn _cmp_flow_id(a: FlowId, b: FlowId) -> Ordering {
    a.0.cmp(&b.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gantt_log_scale_keeps_fast_packets_visible() {
        let fast = gantt_ratio(1_000_000, 1_800_000_000); // 1ms inside 1.8s flow
        let mid = gantt_ratio(100_000_000, 1_800_000_000);
        assert!(
            fast > 0.15,
            "fast packet ratio should remain visible: {fast}"
        );
        assert!(mid > fast);
        assert_eq!(gantt_ratio(0, 1_800_000_000), 0.0);
    }

    #[test]
    fn hex_rows_split_on_16_bytes() {
        let data: Vec<u8> = (0u8..34).collect();
        let rows = build_hex_rows(&data);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].base_offset, 0);
        assert_eq!(rows[0].bytes.len(), 16);
        assert_eq!(rows[2].base_offset, 32);
        assert_eq!(rows[2].bytes.len(), 2);
        assert_eq!(ascii_glyph(b'A'), 'A');
        assert_eq!(ascii_glyph(0x00), '.');
    }

    #[test]
    fn timestamp_formats_all_three_modes() {
        assert_eq!(
            format_timestamp(0, 12_500_000, 3_000_000, TimeDisplayMode::RelativeToFlow),
            "+12.5ms"
        );
        assert_eq!(
            format_timestamp(0, 12_500_000, 3_000_000, TimeDisplayMode::DeltaPrevPacket),
            "Δ3.0ms"
        );
        let wall = format_timestamp(
            (1 * 3600 + 2 * 60 + 3) * 1_000_000_000 + 45_000_000,
            0,
            0,
            TimeDisplayMode::AbsoluteWallClock,
        );
        assert_eq!(wall, "01:02:03.045");
    }
}
