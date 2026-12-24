//! Cross-platform packet capture abstraction, native live backends, replay source, and batch coalescing.

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod macos;
pub mod platform;
#[cfg(target_os = "macos")]
pub mod proc_macos;
pub mod replay;
pub mod source;
#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use macos::{LibpcapSource, list_live_interfaces};
#[cfg(target_os = "macos")]
pub use platform::request_bpf_permission_persistent;
pub use platform::{InterfaceInfo, PermissionState, check_capture_permission, default_interfaces};
#[cfg(target_os = "macos")]
pub use proc_macos::ProcessIndex;
pub use replay::ReplaySource;
pub use source::{
    BatchAccumulator, CaptureConfig, CaptureStatus, DEFAULT_FLUSH_INTERVAL, DEFAULT_MAX_BATCH_SIZE,
    PacketSource,
};
#[cfg(target_os = "windows")]
pub use windows::{LibpcapSource, is_npcap_available, list_live_interfaces};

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
        assert!(
            acc.flush_if_due(start + Duration::from_millis(20))
                .is_none()
        );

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

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn libpcap_lists_interfaces_or_reports_error_cleanly() {
        match list_live_interfaces() {
            Ok(ifaces) => {
                // On macOS lo0/en0 usually appear unless sandbox hides BPF devices.
                for i in &ifaces {
                    assert!(!i.name.is_empty());
                }
            }
            Err(err) => {
                assert!(!err.to_string().is_empty());
            }
        }
        let src = LibpcapSource::new(CaptureConfig::default());
        assert_eq!(src.status(), &CaptureStatus::Idle);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn libproc_resolves_bound_udp_socket_to_current_pid() {
        let sock = match std::net::UdpSocket::bind("127.0.0.1:0") {
            Ok(s) => s,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(err) => panic!("bind ephemeral udp port: {err}"),
        };
        let port = sock.local_addr().expect("local addr").port();
        let mut idx = ProcessIndex::default();
        idx.refresh();
        let hit = idx
            .lookup(17, port, 53)
            .expect("libproc should attribute bound UDP socket to current process");
        assert_eq!(hit.pid, std::process::id());
        assert!(!hit.name.is_empty());
    }
}
