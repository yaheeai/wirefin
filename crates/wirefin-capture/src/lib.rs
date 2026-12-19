//! Cross-platform packet capture abstraction, replay source, and UI batch coalescing.

pub mod platform;
pub mod replay;
pub mod source;

pub use platform::{InterfaceInfo, PermissionState, check_capture_permission, default_interfaces};
pub use replay::ReplaySource;
pub use source::{
    BatchAccumulator, CaptureConfig, CaptureStatus, DEFAULT_FLUSH_INTERVAL, DEFAULT_MAX_BATCH_SIZE,
    PacketSource,
};

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use wirefin_core::{LinkType, PacketId, RawPacket};

    use super::*;

    fn dummy_packet(id: u64) -> RawPacket {
        RawPacket {
            id: PacketId(id),
            timestamp_ns: 1_000_000 * id,
            link_type: LinkType::Ethernet,
            wire_len: 60,
            data: Arc::from([0u8; 60]),
            process: None,
            iface: Some("en0".to_string()),
        }
    }

    #[test]
    fn replay_source_delivers_bounded_batches_and_rewinds() {
        let mut src = ReplaySource::new(
            "demo",
            vec![dummy_packet(1), dummy_packet(2), dummy_packet(3)],
        );
        assert_eq!(src.status(), &CaptureStatus::Idle);
        assert!(src.poll_batch(10).is_empty());

        src.start().expect("start should succeed");
        let b1 = src.poll_batch(2);
        assert_eq!(b1.len(), 2);
        assert_eq!(src.remaining(), 1);

        let b2 = src.poll_batch(2);
        assert_eq!(b2.len(), 1);
        assert!(src.is_exhausted());
        assert_eq!(src.status(), &CaptureStatus::Stopped);

        src.rewind();
        assert_eq!(src.remaining(), 3);
    }

    #[test]
    fn batch_accumulator_flushes_on_size_or_interval() {
        let start = Instant::now();
        let mut acc = BatchAccumulator::new(Duration::from_millis(70), 2);
        assert!(acc.flush_if_due(start).is_none());

        acc.push(dummy_packet(1));
        assert!(acc.flush_if_due(start + Duration::from_millis(20)).is_none());

        let flushed = acc
            .flush_if_due(start + Duration::from_millis(80))
            .expect("should flush after interval");
        assert_eq!(flushed.len(), 1);

        acc.push(dummy_packet(2));
        acc.push(dummy_packet(3));
        let full = acc
            .flush_if_due(start + Duration::from_millis(81))
            .expect("should flush when hitting max batch size");
        assert_eq!(full.len(), 2);
    }

    #[test]
    fn permission_probe_returns_valid_state_without_panicking() {
        let state = check_capture_permission();
        if !state.is_ready() {
            assert!(state.hint().is_some());
        }
        assert!(!default_interfaces().is_empty());
    }
}
