//! Native Unix (`macOS` / `Linux`) `libpcap` live packet capture backend (no external `tcpdump` subprocess).

use std::ffi::{CStr, CString, c_char, c_int, c_long, c_uchar, c_uint, c_void};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::sync::Arc;

use wirefin_core::{CoreError, LinkType, PacketId, RawPacket};

use crate::platform::{InterfaceInfo, check_capture_permission, friendly_unix_interface_label};
#[cfg(target_os = "macos")]
use crate::proc_macos::ProcessIndex;
use crate::source::{CaptureConfig, CaptureStatus, PacketSource};

const PCAP_ERRBUF_SIZE: usize = 256;
const PCAP_IF_LOOPBACK: c_uint = 0x0000_0001;
const PCAP_IF_UP: c_uint = 0x0000_0002;
const PCAP_IF_RUNNING: c_uint = 0x0000_0004;
const PCAP_NETMASK_UNKNOWN: c_uint = 0xffff_ffff;
const READ_TIMEOUT_MS: c_int = 50;

#[repr(C)]
struct PcapT {
    _private: [u8; 0],
}

#[repr(C)]
struct PcapAddr {
    next: *mut PcapAddr,
    addr: *mut u8,
    netmask: *mut c_void,
    broadaddr: *mut c_void,
    dstaddr: *mut c_void,
}

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut PcapAddr,
    flags: c_uint,
}

#[repr(C)]
struct TimeVal {
    tv_sec: c_long,
    #[cfg(target_os = "macos")]
    tv_usec: c_int,
    #[cfg(target_os = "linux")]
    tv_usec: c_long,
}

#[repr(C)]
struct PcapPkthdr {
    ts: TimeVal,
    caplen: c_uint,
    len: c_uint,
}

#[repr(C)]
struct BpfProgram {
    bf_len: c_uint,
    bf_insns: *mut std::ffi::c_void,
}

#[link(name = "pcap")]
unsafe extern "C" {
    fn pcap_findalldevs(alldevsp: *mut *mut PcapIf, errbuf: *mut c_char) -> c_int;
    fn pcap_freealldevs(alldevs: *mut PcapIf);
    fn pcap_create(device: *const c_char, errbuf: *mut c_char) -> *mut PcapT;
    fn pcap_set_snaplen(p: *mut PcapT, len: c_int) -> c_int;
    fn pcap_set_promisc(p: *mut PcapT, on: c_int) -> c_int;
    fn pcap_set_timeout(p: *mut PcapT, ms: c_int) -> c_int;
    fn pcap_set_buffer_size(p: *mut PcapT, size: c_int) -> c_int;
    fn pcap_activate(p: *mut PcapT) -> c_int;
    fn pcap_stats(p: *mut PcapT, stats: *mut c_uint) -> c_int;
    fn pcap_setnonblock(p: *mut PcapT, nonblock: c_int, errbuf: *mut c_char) -> c_int;
    fn pcap_datalink(p: *mut PcapT) -> c_int;
    fn pcap_compile(
        p: *mut PcapT,
        fp: *mut BpfProgram,
        str: *const c_char,
        optimize: c_int,
        netmask: c_uint,
    ) -> c_int;
    fn pcap_setfilter(p: *mut PcapT, fp: *mut BpfProgram) -> c_int;
    fn pcap_freecode(fp: *mut BpfProgram);
    fn pcap_next_ex(
        p: *mut PcapT,
        pkt_header: *mut *mut PcapPkthdr,
        pkt_data: *mut *const c_uchar,
    ) -> c_int;
    fn pcap_geterr(p: *mut PcapT) -> *mut c_char;
    fn pcap_close(p: *mut PcapT);
}

fn cstr_from_buf(buf: &[c_char]) -> String {
    // SAFETY: `libpcap` writes a NUL-terminated error string into `errbuf`.
    unsafe { CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned() }
}

unsafe fn extract_pcap_addresses(mut addr_ptr: *mut PcapAddr) -> Vec<String> {
    #[cfg(target_os = "macos")]
    const AF_INET_VAL: u16 = 2;
    #[cfg(target_os = "macos")]
    const AF_INET6_VAL: u16 = 30;
    #[cfg(target_os = "linux")]
    const AF_INET_VAL: u16 = 2;
    #[cfg(target_os = "linux")]
    const AF_INET6_VAL: u16 = 10;

    let mut ipv4s = Vec::new();
    let mut ipv6s = Vec::new();

    while !addr_ptr.is_null() {
        let entry = unsafe { &*addr_ptr };
        if !entry.addr.is_null() {
            #[cfg(target_os = "macos")]
            let family = unsafe { *entry.addr.add(1) as u16 };
            #[cfg(target_os = "linux")]
            let family = unsafe { u16::from_ne_bytes([*entry.addr, *entry.addr.add(1)]) };

            if family == AF_INET_VAL {
                let octets = unsafe {
                    [
                        *entry.addr.add(4),
                        *entry.addr.add(5),
                        *entry.addr.add(6),
                        *entry.addr.add(7),
                    ]
                };
                let ip = Ipv4Addr::from(octets).to_string();
                if !ipv4s.contains(&ip) {
                    ipv4s.push(ip);
                }
            } else if family == AF_INET6_VAL {
                let mut octets = [0u8; 16];
                for (i, slot) in octets.iter_mut().enumerate() {
                    *slot = unsafe { *entry.addr.add(8 + i) };
                }
                let ip = Ipv6Addr::from(octets).to_string();
                if !ipv6s.contains(&ip) {
                    ipv6s.push(ip);
                }
            }
        }
        addr_ptr = entry.next;
    }

    ipv4s.extend(ipv6s);
    ipv4s
}

/// Enumerates live capture interfaces directly via `libpcap::pcap_findalldevs`.
pub fn list_live_interfaces() -> Result<Vec<InterfaceInfo>, CoreError> {
    let mut alldevs: *mut PcapIf = ptr::null_mut();
    let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
    // SAFETY: `alldevs` and `errbuf` are valid writable pointers owned by this function.
    let rc = unsafe { pcap_findalldevs(&mut alldevs, errbuf.as_mut_ptr()) };
    if rc != 0 {
        return Err(CoreError::Io(std::io::Error::other(format!(
            "pcap_findalldevs failed: {}",
            cstr_from_buf(&errbuf)
        ))));
    }

    #[cfg(target_os = "macos")]
    let hw_map = crate::platform::load_macos_hardware_port_map();
    #[cfg(not(target_os = "macos"))]
    let hw_map = std::collections::HashMap::new();

    let mut out = Vec::new();
    let mut cur = alldevs;
    // SAFETY: `pcap_findalldevs` returns a linked list valid until `pcap_freealldevs`.
    unsafe {
        while !cur.is_null() {
            let dev = &*cur;
            if !dev.name.is_null() {
                let name = CStr::from_ptr(dev.name).to_string_lossy().into_owned();
                let is_loopback = (dev.flags & PCAP_IF_LOOPBACK) != 0;
                let is_up = (dev.flags & PCAP_IF_UP) != 0;
                let is_running = (dev.flags & PCAP_IF_RUNNING) != 0;
                let addresses = extract_pcap_addresses(dev.addresses);
                let has_address = !addresses.is_empty();
                let desc = if !dev.description.is_null() {
                    CStr::from_ptr(dev.description)
                        .to_string_lossy()
                        .into_owned()
                } else {
                    String::new()
                };
                let label = friendly_unix_interface_label(&name, &desc, &hw_map, is_loopback);
                out.push(InterfaceInfo {
                    name,
                    label,
                    is_loopback,
                    is_up,
                    is_running,
                    has_address,
                    addresses,
                });
            }
            cur = dev.next;
        }
        pcap_freealldevs(alldevs);
    }
    crate::platform::sort_interfaces_for_display(&mut out);
    Ok(out)
}

/// Native `libpcap` live packet source implementing [`PacketSource`].
pub struct LibpcapSource {
    config: CaptureConfig,
    status: CaptureStatus,
    handle: *mut PcapT,
    link_type: LinkType,
    next_id: u64,
    #[cfg(target_os = "macos")]
    proc_index: Option<ProcessIndex>,
}

// SAFETY: `pcap_t` is only accessed through `&mut self` (never shared across threads concurrently).
unsafe impl Send for LibpcapSource {}

impl LibpcapSource {
    pub fn new(config: CaptureConfig) -> Self {
        Self {
            config,
            status: CaptureStatus::Idle,
            handle: ptr::null_mut(),
            link_type: LinkType::Ethernet,
            next_id: 1,
            #[cfg(target_os = "macos")]
            proc_index: Some(ProcessIndex::default()),
        }
    }

    /// The desktop analysis worker owns attribution, keeping process scans off the reader.
    #[cfg(target_os = "macos")]
    pub fn defer_attribution(&mut self) {
        self.proc_index = None;
    }

    pub fn kernel_drops(&self) -> Option<u32> {
        if self.handle.is_null() {
            return None;
        }
        // SAFETY: Unix pcap_stat contains three unsigned ints. The live handle is owned
        // by this thread and remains open until after the call.
        let mut stats = [0 as c_uint; 3];
        (unsafe { pcap_stats(self.handle, stats.as_mut_ptr()) } == 0).then_some(stats[1])
    }

    pub fn config(&self) -> &CaptureConfig {
        &self.config
    }

    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn apply_bpf_filter(&mut self, filter: &str) -> Result<(), CoreError> {
        let trimmed = filter.trim();
        if trimmed.is_empty() || self.handle.is_null() {
            return Ok(());
        }
        let c_filter = CString::new(trimmed).map_err(|_| {
            CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "BPF filter contains NUL byte",
            ))
        })?;
        let mut prog = BpfProgram {
            bf_len: 0,
            bf_insns: ptr::null_mut(),
        };
        // SAFETY: `self.handle` is an open `pcap_t`; `c_filter` is NUL-terminated.
        unsafe {
            if pcap_compile(
                self.handle,
                &mut prog,
                c_filter.as_ptr(),
                1,
                PCAP_NETMASK_UNKNOWN,
            ) != 0
            {
                let msg = CStr::from_ptr(pcap_geterr(self.handle))
                    .to_string_lossy()
                    .into_owned();
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid BPF filter '{trimmed}': {msg}"),
                )));
            }
            let set_rc = pcap_setfilter(self.handle, &mut prog);
            pcap_freecode(&mut prog);
            if set_rc != 0 {
                let msg = CStr::from_ptr(pcap_geterr(self.handle))
                    .to_string_lossy()
                    .into_owned();
                return Err(CoreError::Io(std::io::Error::other(format!(
                    "pcap_setfilter failed: {msg}"
                ))));
            }
        }
        Ok(())
    }
}

impl PacketSource for LibpcapSource {
    fn name(&self) -> &str {
        &self.config.iface
    }

    fn start(&mut self) -> Result<(), CoreError> {
        if !self.handle.is_null() {
            self.status = CaptureStatus::Running;
            return Ok(());
        }

        let c_iface = CString::new(self.config.iface.as_str()).map_err(|_| {
            CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "interface name contains NUL byte",
            ))
        })?;
        let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
        let snaplen = self.config.snaplen.min(i32::MAX as u32) as c_int;
        let promisc = if self.config.promisc { 1 } else { 0 };

        let mut handle = ptr::null_mut();
        let mut msg = String::new();
        // Ask for more headroom without changing the host's BPF limit.
        for size in [8 * 1024 * 1024, 0] {
            // SAFETY: valid C string and error buffer, one fresh inactive handle per
            // attempt. Close failed handles here and transfer ownership only on success.
            unsafe {
                handle = pcap_create(c_iface.as_ptr(), errbuf.as_mut_ptr());
                if handle.is_null() {
                    msg = cstr_from_buf(&errbuf);
                    break;
                }
                if pcap_set_snaplen(handle, snaplen) == 0
                    && pcap_set_promisc(handle, promisc) == 0
                    && pcap_set_timeout(handle, READ_TIMEOUT_MS) == 0
                    && (size == 0 || pcap_set_buffer_size(handle, size) == 0)
                    && pcap_activate(handle) >= 0
                {
                    break;
                }
                let err = pcap_geterr(handle);
                if !err.is_null() {
                    msg = CStr::from_ptr(err).to_string_lossy().into_owned();
                }
                pcap_close(handle);
                handle = ptr::null_mut();
            }
        }
        if handle.is_null() {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("permission")
                || lower.contains("/dev/bpf")
                || lower.contains("cap_net_raw")
                || lower.contains("operation not permitted")
                || lower.contains("denied")
            {
                let fallback_hint = if cfg!(target_os = "linux") {
                    "Grant CAP_NET_RAW (`sudo setcap cap_net_raw,cap_net_admin=eip /path/to/wirefin`) or run as root to capture."
                } else {
                    "Grant read access to /dev/bpf* (e.g. ChmodBPF) to capture without sudo."
                };
                let hint = check_capture_permission()
                    .hint()
                    .unwrap_or(fallback_hint)
                    .to_string();
                self.status = CaptureStatus::PermissionRequired { hint: hint.clone() };
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("{msg} ({hint})"),
                )));
            }
            return Err(CoreError::Io(std::io::Error::other(format!(
                "pcap_create({}) failed: {msg}",
                self.config.iface
            ))));
        }

        // SAFETY: `handle` was just returned non-null by `pcap_create`.
        unsafe {
            if pcap_setnonblock(handle, 1, errbuf.as_mut_ptr()) != 0 {
                pcap_close(handle);
                return Err(CoreError::Io(std::io::Error::other(cstr_from_buf(&errbuf))));
            }
            let dlt = pcap_datalink(handle);
            self.link_type = LinkType::from_dlt(dlt.max(0) as u32);
        }
        self.handle = handle;

        if let Err(err) = self.apply_bpf_filter(&self.config.bpf_filter.clone()) {
            self.stop();
            return Err(err);
        }

        self.status = CaptureStatus::Running;
        Ok(())
    }

    fn stop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` is valid and nulled out immediately after closing.
            unsafe {
                pcap_close(self.handle);
            }
            self.handle = ptr::null_mut();
        }
        self.status = CaptureStatus::Stopped;
    }

    fn status(&self) -> &CaptureStatus {
        &self.status
    }

    fn poll_batch(&mut self, max_packets: usize) -> Vec<RawPacket> {
        if self.handle.is_null() || self.status != CaptureStatus::Running || max_packets == 0 {
            return Vec::new();
        }

        #[cfg(target_os = "macos")]
        if let Some(index) = &mut self.proc_index {
            index.refresh_if_stale();
        }
        let mut batch = Vec::new();
        while batch.len() < max_packets {
            let mut hdr_ptr: *mut PcapPkthdr = ptr::null_mut();
            let mut data_ptr: *const c_uchar = ptr::null();
            // SAFETY: `self.handle` is open in non-blocking mode.
            let rc = unsafe { pcap_next_ex(self.handle, &mut hdr_ptr, &mut data_ptr) };
            match rc {
                1 => {
                    if hdr_ptr.is_null() || data_ptr.is_null() {
                        break;
                    }
                    // SAFETY: When `pcap_next_ex` returns 1, `hdr_ptr` and `data_ptr` are valid
                    // for `caplen` bytes until the next `pcap_*` call.
                    let (ts_ns, wire_len, bytes) = unsafe {
                        let hdr = &*hdr_ptr;
                        let sec = hdr.ts.tv_sec.max(0) as u64;
                        let usec = hdr.ts.tv_usec.max(0) as u64;
                        let ts_ns = sec
                            .saturating_mul(1_000_000_000)
                            .saturating_add(usec.saturating_mul(1_000));
                        let caplen = hdr.caplen as usize;
                        let slice = std::slice::from_raw_parts(data_ptr, caplen);
                        (ts_ns, hdr.len, Arc::<[u8]>::from(slice))
                    };
                    let id = PacketId(self.next_id);
                    self.next_id += 1;
                    #[cfg(target_os = "macos")]
                    let process = self
                        .proc_index
                        .as_ref()
                        .and_then(|index| index.lookup_for_frame(&bytes, self.link_type));
                    #[cfg(not(target_os = "macos"))]
                    let process = None;
                    batch.push(RawPacket {
                        id,
                        timestamp_ns: ts_ns,
                        link_type: self.link_type,
                        wire_len,
                        data: bytes,
                        process,
                        iface: Some(self.config.iface.clone()),
                        capture_node: None,
                    });
                }
                0 => break, // No packet ready right now (non-blocking timeout).
                -2 => {
                    self.stop();
                    break;
                }
                _ => {
                    let err_msg = if !self.handle.is_null() {
                        // SAFETY: `self.handle` is valid before `self.stop()`.
                        let ptr = unsafe { pcap_geterr(self.handle) };
                        if !ptr.is_null() {
                            // SAFETY: `pcap_geterr` returns a NUL-terminated error string.
                            unsafe { CStr::from_ptr(ptr).to_string_lossy().into_owned() }
                        } else {
                            "pcap_next_ex failed".to_string()
                        }
                    } else {
                        "pcap_next_ex failed".to_string()
                    };
                    self.stop();
                    self.status = CaptureStatus::Error(err_msg);
                    break;
                }
            }
        }
        batch
    }
}

impl Drop for LibpcapSource {
    fn drop(&mut self) {
        self.stop();
    }
}
