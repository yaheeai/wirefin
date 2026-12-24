//! Native Windows Npcap / WinPcap (`wpcap.dll`) live packet capture backend.
//!
//! Dynamically loads `wpcap.dll` at runtime (`<System32>\Npcap\wpcap.dll`, falling back to
//! `wpcap.dll`) so Wirefin compiles without requiring the Npcap SDK at build time and degrades
//! gracefully to offline `.pcap`/`.pcapng` inspection when Npcap is not installed.

use std::ffi::{CStr, CString, c_char, c_int, c_long, c_uchar, c_uint, c_void};
use std::mem::transmute;
use std::ptr;
use std::sync::{Arc, OnceLock};

use wirefin_core::{CoreError, LinkType, PacketId, RawPacket};

use crate::platform::{InterfaceInfo, check_capture_permission};
use crate::source::{CaptureConfig, CaptureStatus, PacketSource};

const PCAP_ERRBUF_SIZE: usize = 256;
const PCAP_IF_LOOPBACK: c_uint = 0x0000_0001;
const PCAP_IF_UP: c_uint = 0x0000_0002;
const PCAP_IF_RUNNING: c_uint = 0x0000_0004;
const PCAP_NETMASK_UNKNOWN: c_uint = 0xffff_ffff;
const READ_TIMEOUT_MS: c_int = 50;
const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;

#[repr(C)]
struct PcapT {
    _private: [u8; 0],
}

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut c_void,
    flags: c_uint,
}

#[repr(C)]
struct TimeVal {
    tv_sec: c_long,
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
    bf_insns: *mut c_void,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(
        lp_lib_file_name: *const u16,
        h_file: *mut c_void,
        dw_flags: u32,
    ) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
    fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
}

type FnPcapFindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type FnPcapFreeAllDevs = unsafe extern "C" fn(*mut PcapIf);
type FnPcapOpenLive =
    unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut PcapT;
type FnPcapSetNonblock = unsafe extern "C" fn(*mut PcapT, c_int, *mut c_char) -> c_int;
type FnPcapDatalink = unsafe extern "C" fn(*mut PcapT) -> c_int;
type FnPcapCompile =
    unsafe extern "C" fn(*mut PcapT, *mut BpfProgram, *const c_char, c_int, c_uint) -> c_int;
type FnPcapSetFilter = unsafe extern "C" fn(*mut PcapT, *mut BpfProgram) -> c_int;
type FnPcapFreeCode = unsafe extern "C" fn(*mut BpfProgram);
type FnPcapNextEx =
    unsafe extern "C" fn(*mut PcapT, *mut *mut PcapPkthdr, *mut *const c_uchar) -> c_int;
type FnPcapGetErr = unsafe extern "C" fn(*mut PcapT) -> *mut c_char;
type FnPcapClose = unsafe extern "C" fn(*mut PcapT);

struct WpcapApi {
    pcap_findalldevs: FnPcapFindAllDevs,
    pcap_freealldevs: FnPcapFreeAllDevs,
    pcap_open_live: FnPcapOpenLive,
    pcap_setnonblock: FnPcapSetNonblock,
    pcap_datalink: FnPcapDatalink,
    pcap_compile: FnPcapCompile,
    pcap_setfilter: FnPcapSetFilter,
    pcap_freecode: FnPcapFreeCode,
    pcap_next_ex: FnPcapNextEx,
    pcap_geterr: FnPcapGetErr,
    pcap_close: FnPcapClose,
}

// SAFETY: Loaded `wpcap.dll` stays mapped for the lifetime of the process; function pointers
// themselves are immutable and safe to share across threads.
unsafe impl Send for WpcapApi {}
unsafe impl Sync for WpcapApi {}

static WPCAP_API: OnceLock<WpcapApi> = OnceLock::new();

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn system_directory() -> Option<String> {
    let mut buf = vec![0u16; 512];
    // SAFETY: `buf` is valid writable storage of `buf.len()` UTF-16 code units.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 || (len as usize) >= buf.len() {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

unsafe fn load_raw_symbol(module: *mut c_void, name: &[u8]) -> Result<*mut c_void, String> {
    debug_assert!(name.ends_with(b"\0"));
    let sym = unsafe { GetProcAddress(module, name.as_ptr() as *const c_char) };
    if sym.is_null() {
        let label = CStr::from_bytes_with_nul(name)
            .map(|c| c.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "unknown".to_string());
        return Err(format!("wpcap.dll missing symbol '{label}'"));
    }
    Ok(sym)
}

macro_rules! load_wpcap_fn {
    ($module:expr, $name:literal, $ty:ty) => {
        transmute::<*mut c_void, $ty>(load_raw_symbol($module, $name)?)
    };
}

fn load_wpcap_api() -> Result<&'static WpcapApi, String> {
    if let Some(api) = WPCAP_API.get() {
        return Ok(api);
    }

    let mut module: *mut c_void = ptr::null_mut();
    if let Some(sys_dir) = system_directory() {
        let npcap_dll = format!("{sys_dir}\\Npcap\\wpcap.dll");
        let wide = to_wide_nul(&npcap_dll);
        // SAFETY: `wide` is NUL-terminated UTF-16; `LOAD_WITH_ALTERED_SEARCH_PATH` lets Windows
        // resolve sibling `Packet.dll` inside `<System32>\Npcap\` without mutating process state.
        module = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                ptr::null_mut(),
                LOAD_WITH_ALTERED_SEARCH_PATH,
            )
        };
    }
    if module.is_null() {
        let fallback = to_wide_nul("wpcap.dll");
        // SAFETY: `fallback` is NUL-terminated UTF-16.
        module = unsafe { LoadLibraryExW(fallback.as_ptr(), ptr::null_mut(), 0) };
    }
    if module.is_null() {
        return Err(
            "Npcap (wpcap.dll) is not installed; install Npcap from https://npcap.com/#download"
                .to_string(),
        );
    }

    // SAFETY: `module` is a valid loaded `wpcap.dll` HMODULE; all symbol names are NUL-terminated
    // and match Npcap's C ABI signatures.
    let api = unsafe {
        WpcapApi {
            pcap_findalldevs: load_wpcap_fn!(module, b"pcap_findalldevs\0", FnPcapFindAllDevs),
            pcap_freealldevs: load_wpcap_fn!(module, b"pcap_freealldevs\0", FnPcapFreeAllDevs),
            pcap_open_live: load_wpcap_fn!(module, b"pcap_open_live\0", FnPcapOpenLive),
            pcap_setnonblock: load_wpcap_fn!(module, b"pcap_setnonblock\0", FnPcapSetNonblock),
            pcap_datalink: load_wpcap_fn!(module, b"pcap_datalink\0", FnPcapDatalink),
            pcap_compile: load_wpcap_fn!(module, b"pcap_compile\0", FnPcapCompile),
            pcap_setfilter: load_wpcap_fn!(module, b"pcap_setfilter\0", FnPcapSetFilter),
            pcap_freecode: load_wpcap_fn!(module, b"pcap_freecode\0", FnPcapFreeCode),
            pcap_next_ex: load_wpcap_fn!(module, b"pcap_next_ex\0", FnPcapNextEx),
            pcap_geterr: load_wpcap_fn!(module, b"pcap_geterr\0", FnPcapGetErr),
            pcap_close: load_wpcap_fn!(module, b"pcap_close\0", FnPcapClose),
        }
    };

    Ok(WPCAP_API.get_or_init(|| api))
}

/// Returns `true` if Npcap / WinPcap (`wpcap.dll`) is installed and loadable on this Windows host.
pub fn is_npcap_available() -> bool {
    load_wpcap_api().is_ok()
}

fn cstr_from_buf(buf: &[c_char]) -> String {
    // SAFETY: `wpcap.dll` writes a NUL-terminated error string into `errbuf`.
    unsafe { CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned() }
}

/// Enumerates live capture interfaces via Npcap's `pcap_findalldevs`.
pub fn list_live_interfaces() -> Result<Vec<InterfaceInfo>, CoreError> {
    let api = load_wpcap_api()
        .map_err(|msg| CoreError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, msg)))?;

    let mut alldevs: *mut PcapIf = ptr::null_mut();
    let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
    // SAFETY: `alldevs` and `errbuf` are valid writable pointers owned by this function.
    let rc = unsafe { (api.pcap_findalldevs)(&mut alldevs, errbuf.as_mut_ptr()) };
    if rc != 0 {
        return Err(CoreError::Io(std::io::Error::other(format!(
            "pcap_findalldevs failed: {}",
            cstr_from_buf(&errbuf)
        ))));
    }

    let mut out = Vec::new();
    let mut cur = alldevs;
    // SAFETY: `pcap_findalldevs` returns a linked list valid until `pcap_freealldevs`.
    unsafe {
        while !cur.is_null() {
            let dev = &*cur;
            if !dev.name.is_null() {
                let name = CStr::from_ptr(dev.name).to_string_lossy().into_owned();
                let is_loopback = (dev.flags & PCAP_IF_LOOPBACK) != 0
                    || name.to_ascii_lowercase().contains("loopback");
                let has_address = !dev.addresses.is_null();
                let mut is_up = (dev.flags & PCAP_IF_UP) != 0;
                let mut is_running = (dev.flags & PCAP_IF_RUNNING) != 0;
                // Legacy WinPcap or some Npcap adapters omit UP/RUNNING flags even when bound.
                if !is_up && (has_address || is_loopback) {
                    is_up = true;
                    is_running = true;
                }
                let desc = if !dev.description.is_null() {
                    CStr::from_ptr(dev.description)
                        .to_string_lossy()
                        .trim()
                        .to_string()
                } else {
                    String::new()
                };
                let label = if !desc.is_empty() {
                    desc
                } else if is_loopback {
                    "Loopback (Npcap)".to_string()
                } else {
                    name.clone()
                };
                out.push(InterfaceInfo {
                    name,
                    label,
                    is_loopback,
                    is_up,
                    is_running,
                    has_address,
                });
            }
            cur = dev.next;
        }
        (api.pcap_freealldevs)(alldevs);
    }

    // Sort active physical/VPN adapters first, then virtual/miniport, then loopback, then down.
    out.sort_by_key(|i| {
        let lower = i.label.to_ascii_lowercase();
        let is_miniport = lower.contains("miniport") || lower.contains("bluetooth");
        if i.is_active() && !is_miniport {
            (0u8, 0u8)
        } else if i.is_active() {
            (1u8, 0u8)
        } else if i.is_loopback {
            (2u8, 0u8)
        } else if i.is_up && i.is_running {
            (3u8, 0u8)
        } else {
            (4u8, 0u8)
        }
    });
    Ok(out)
}

/// Native Windows Npcap (`wpcap.dll`) live packet source implementing [`PacketSource`].
pub struct LibpcapSource {
    config: CaptureConfig,
    status: CaptureStatus,
    api: Option<&'static WpcapApi>,
    handle: *mut PcapT,
    link_type: LinkType,
    next_id: u64,
}

// SAFETY: `pcap_t` is only accessed through `&mut self` (never shared across threads concurrently).
unsafe impl Send for LibpcapSource {}

impl LibpcapSource {
    pub fn new(config: CaptureConfig) -> Self {
        Self {
            config,
            status: CaptureStatus::Idle,
            api: None,
            handle: ptr::null_mut(),
            link_type: LinkType::Ethernet,
            next_id: 1,
        }
    }

    pub fn config(&self) -> &CaptureConfig {
        &self.config
    }

    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn apply_bpf_filter(&mut self, filter: &str) -> Result<(), CoreError> {
        let trimmed = filter.trim();
        let Some(api) = self.api else {
            return Ok(());
        };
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
            if (api.pcap_compile)(
                self.handle,
                &mut prog,
                c_filter.as_ptr(),
                1,
                PCAP_NETMASK_UNKNOWN,
            ) != 0
            {
                let msg = CStr::from_ptr((api.pcap_geterr)(self.handle))
                    .to_string_lossy()
                    .into_owned();
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid BPF filter '{trimmed}': {msg}"),
                )));
            }
            let set_rc = (api.pcap_setfilter)(self.handle, &mut prog);
            (api.pcap_freecode)(&mut prog);
            if set_rc != 0 {
                let msg = CStr::from_ptr((api.pcap_geterr)(self.handle))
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

        let api = match load_wpcap_api() {
            Ok(api) => api,
            Err(msg) => {
                let hint = check_capture_permission()
                    .hint()
                    .unwrap_or(&msg)
                    .to_string();
                self.status = CaptureStatus::PermissionRequired { hint: hint.clone() };
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    hint,
                )));
            }
        };

        let c_iface = CString::new(self.config.iface.as_str()).map_err(|_| {
            CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "interface name contains NUL byte",
            ))
        })?;
        let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
        let snaplen = self.config.snaplen.min(i32::MAX as u32) as c_int;
        let promisc = if self.config.promisc { 1 } else { 0 };

        // SAFETY: `c_iface` is NUL-terminated and `errbuf` has `PCAP_ERRBUF_SIZE` bytes.
        let handle = unsafe {
            (api.pcap_open_live)(
                c_iface.as_ptr(),
                snaplen,
                promisc,
                READ_TIMEOUT_MS,
                errbuf.as_mut_ptr(),
            )
        };
        if handle.is_null() {
            let msg = cstr_from_buf(&errbuf);
            let lower = msg.to_ascii_lowercase();
            if lower.contains("permission")
                || lower.contains("access is denied")
                || lower.contains("denied")
                || lower.contains("npcap")
            {
                let hint = check_capture_permission()
                    .hint()
                    .unwrap_or("请安装 Npcap 并启用非管理员抓包模式（或以管理员身份运行 Wirefin）")
                    .to_string();
                self.status = CaptureStatus::PermissionRequired { hint: hint.clone() };
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("{msg} ({hint})"),
                )));
            }
            return Err(CoreError::Io(std::io::Error::other(format!(
                "pcap_open_live({}) failed: {msg}",
                self.config.iface
            ))));
        }

        // SAFETY: `handle` was just returned non-null by `pcap_open_live`.
        unsafe {
            let _ = (api.pcap_setnonblock)(handle, 1, errbuf.as_mut_ptr());
            let dlt = (api.pcap_datalink)(handle);
            self.link_type = LinkType::from_dlt(dlt.max(0) as u32);
        }
        self.api = Some(api);
        self.handle = handle;

        if let Err(err) = self.apply_bpf_filter(&self.config.bpf_filter.clone()) {
            self.stop();
            return Err(err);
        }

        self.status = CaptureStatus::Running;
        Ok(())
    }

    fn stop(&mut self) {
        if !self.handle.is_null()
            && let Some(api) = self.api
        {
            // SAFETY: `self.handle` is valid and nulled out immediately after closing.
            unsafe {
                (api.pcap_close)(self.handle);
            }
            self.handle = ptr::null_mut();
        }
        self.status = CaptureStatus::Stopped;
    }

    fn status(&self) -> &CaptureStatus {
        &self.status
    }

    fn poll_batch(&mut self, max_packets: usize) -> Vec<RawPacket> {
        let Some(api) = self.api else {
            return Vec::new();
        };
        if self.handle.is_null() || self.status != CaptureStatus::Running || max_packets == 0 {
            return Vec::new();
        }

        let mut batch = Vec::new();
        while batch.len() < max_packets {
            let mut hdr_ptr: *mut PcapPkthdr = ptr::null_mut();
            let mut data_ptr: *const c_uchar = ptr::null();
            // SAFETY: `self.handle` is open in non-blocking mode.
            let rc = unsafe { (api.pcap_next_ex)(self.handle, &mut hdr_ptr, &mut data_ptr) };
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
                    batch.push(RawPacket {
                        id,
                        timestamp_ns: ts_ns,
                        link_type: self.link_type,
                        wire_len,
                        data: bytes,
                        process: None,
                        iface: Some(self.config.iface.clone()),
                    });
                }
                0 => break, // No packet ready right now.
                -2 => {
                    self.stop();
                    break;
                }
                _ => {
                    self.stop();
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
