//! Cross-platform packet capture abstraction, native live backends, replay source, and batch coalescing.
//!
//! When built with `default-features = false`, this crate compiles with `#![forbid(unsafe_code)]`,
//! exposing only the transport-agnostic remote SSH capture engine (`RemoteExecTransport` /
//! `RemotePacketSource`), streaming PCAP/PCAPNG reader, replay source, and batching utilities.

#![cfg_attr(not(feature = "local-pcap"), forbid(unsafe_code))]

#[cfg(feature = "ebpf-remote")]
pub mod ebpf_remote;
#[cfg(all(
    feature = "local-pcap",
    any(target_os = "macos", target_os = "linux", target_os = "windows")
))]
pub mod local;
#[cfg(all(feature = "local-pcap", any(target_os = "macos", target_os = "linux")))]
pub mod macos;
pub mod pcap_stream;
pub mod platform;
pub mod probe_remote;
#[cfg(all(feature = "local-pcap", target_os = "macos"))]
pub mod proc_macos;
pub mod remote;
pub mod replay;
pub mod routes;
pub mod source;
#[cfg(feature = "ssh-cli")]
pub mod ssh_cli;
#[cfg(all(feature = "local-pcap", target_os = "windows"))]
pub mod windows;

#[cfg(feature = "ebpf-remote")]
pub use ebpf_remote::{
    EbpfEngineKind, EbpfTlsStack, RemoteEbpfCapability, RemoteEbpfConfig, StderrKeylogRouter,
    default_local_ebpf_probe_hint, discover_local_ebpf_probe,
};
#[cfg(all(feature = "local-pcap", any(target_os = "macos", target_os = "linux")))]
pub use macos::{LibpcapSource, list_live_interfaces};
pub use pcap_stream::StreamingPcapReader;
#[cfg(all(feature = "local-pcap", target_os = "macos"))]
pub use platform::request_bpf_permission_persistent;
pub use platform::{
    DefaultRouteHint, InterfaceInfo, PermissionState, check_capture_permission, default_interfaces,
    detect_default_route_hint, pick_default_interface, pick_default_interface_with_hint,
    sort_interfaces_for_display, sort_interfaces_with_hint,
};
pub use probe_remote::{
    LaunchedEdgeProbeSession, REMOTE_EDGE_PROBE_INSTALL_PATH, REMOTE_EDGE_PROBE_USER_REL_PATH,
    RemoteEdgeProbeCapability, RemoteEdgeProbeConfig, build_remote_edge_probe_command,
    discover_local_edge_probe, install_remote_edge_probe, probe_remote_edge_support,
    start_remote_edge_probe_duplex, start_remote_edge_probe_duplex_with_stage,
    uninstall_remote_edge_probe, upload_edge_probe_to_shm,
};
#[cfg(all(feature = "local-pcap", target_os = "macos"))]
pub use proc_macos::ProcessIndex;
pub use remote::{
    RemoteCaptureConfig, RemoteCaptureStream, RemoteDuplexStream, RemoteExecTransport,
    RemotePacketSource, RemotePrivilegeMode, RemoteProbeResult, SshJumpConfig, SshRuntimeAuth,
    SshTargetConfig, build_remote_capture_command, build_remote_container_catalog_command,
    build_remote_probe_command, fetch_remote_container_catalog,
    parse_docker_inspect_catalog_output, parse_remote_iface_list, parse_remote_probe_output,
    probe_remote_host,
};
pub use replay::ReplaySource;
pub use source::{
    BatchAccumulator, CaptureConfig, CaptureStatus, DEFAULT_FLUSH_INTERVAL, DEFAULT_MAX_BATCH_SIZE,
    PacketSource,
};
#[cfg(feature = "ssh-cli")]
pub use ssh_cli::OpenSshCliTransport;
#[cfg(all(feature = "local-pcap", target_os = "windows"))]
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
            capture_node: None,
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

    #[cfg(all(
        feature = "local-pcap",
        any(target_os = "macos", target_os = "linux", target_os = "windows")
    ))]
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

    #[cfg(all(feature = "local-pcap", target_os = "macos"))]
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

    #[test]
    fn wireshark_style_interface_labels_and_plist_parser() {
        let xml = r#"
<plist version="1.0"><dict><key>Interfaces</key><array>
  <dict>
    <key>BSD Name</key>
    <string>en0</string>
    <key>SCNetworkInterfaceInfo</key>
    <dict>
      <key>UserDefinedName</key>
      <string>Wi-Fi</string>
    </dict>
  </dict>
  <dict>
    <key>BSD Name</key>
    <string>en3</string>
    <key>SCNetworkInterfaceInfo</key>
    <dict>
      <key>UserDefinedName</key>
      <string>Ethernet Adapter (en3)</string>
    </dict>
  </dict>
  <dict>
    <key>BSD Name</key>
    <string>en9</string>
    <key>SCNetworkInterfaceInfo</key>
    <dict>
      <key>UserDefinedName</key>
      <string>USB 10/100/1000 LAN</string>
    </dict>
  </dict>
</array></dict></plist>
"#;
        let hw = platform::parse_macos_network_interfaces_plist(xml);
        assert_eq!(
            platform::friendly_unix_interface_label("en0", "", &hw, false),
            "Wi-Fi: en0"
        );
        assert_eq!(
            platform::friendly_unix_interface_label("en3", "", &hw, false),
            "Ethernet Adapter: en3"
        );
        assert_eq!(
            platform::friendly_unix_interface_label("en9", "", &hw, false),
            "USB 10/100/1000 LAN: en9"
        );
        assert_eq!(
            platform::friendly_unix_interface_label("utun4", "", &hw, false),
            "Tunnel (System Services, VPN): utun4"
        );
        assert_eq!(
            platform::friendly_unix_interface_label("awdl0", "", &hw, false),
            "Apple Wireless Direct Link: awdl0"
        );
        assert_eq!(
            platform::friendly_unix_interface_label("llw0", "", &hw, false),
            "Low-Latency WLAN: llw0"
        );
        assert_eq!(
            platform::friendly_unix_interface_label("anpi1", "", &hw, false),
            "Apple Network Peer Injection: anpi1"
        );
        assert_eq!(
            platform::friendly_unix_interface_label("lo0", "", &hw, true),
            "Loopback: lo0"
        );
        assert_eq!(
            platform::format_windows_interface_label(
                "\\Device\\NPF_{1234}",
                Some("WLAN"),
                "Intel(R) Wi-Fi 6E AX211",
                false
            ),
            "WLAN: Intel(R) Wi-Fi 6E AX211"
        );
    }
}
