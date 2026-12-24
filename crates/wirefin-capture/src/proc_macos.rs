//! Native macOS `libproc` socket-to-process attribution (zero external `lsof` subprocess).

use std::collections::HashMap;
use std::ffi::{CStr, c_int, c_void};
use std::time::{Duration, Instant};

use wirefin_core::{LinkType, ProcessInfo};

const PROC_PIDLISTFDS: c_int = 1;
const PROC_PIDFDSOCKETINFO: c_int = 3;
const PROX_FDTYPE_SOCKET: u32 = 2;
const SOCKINFO_IN: i32 = 1;
const SOCKINFO_TCP: i32 = 2;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

// Verified against MacOSX.sdk <sys/proc_info.h> on arm64.
const SIZEOF_SOCKET_FDINFO: usize = 792;
const OFF_SOI_PROTOCOL: usize = 180;
const OFF_SOI_KIND: usize = 256;
const OFF_SOI_PROTO: usize = 264;
const OFF_IN_FPORT: usize = 0;
const OFF_IN_LPORT: usize = 4;

const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
const PROC_NAME_BUF_SIZE: usize = 256;

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcFdInfo {
    proc_fd: c_int,
    proc_fdtype: u32,
}

unsafe extern "C" {
    fn proc_listallpids(buffer: *mut c_void, buffersize: c_int) -> c_int;
    fn proc_pidinfo(
        pid: c_int,
        flavor: c_int,
        arg: u64,
        buffer: *mut c_void,
        buffersize: c_int,
    ) -> c_int;
    fn proc_pidfdinfo(
        pid: c_int,
        fd: c_int,
        flavor: c_int,
        buffer: *mut c_void,
        buffersize: c_int,
    ) -> c_int;
    fn proc_name(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
    fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
}

/// Snapshot mapping `(ip_proto, local_port)` and `(ip_proto, local_port, remote_port)` to process metadata.
#[derive(Debug)]
pub struct ProcessIndex {
    exact: HashMap<(u8, u16, u16), ProcessInfo>,
    by_local: HashMap<(u8, u16), ProcessInfo>,
    last_refresh: Option<Instant>,
    refresh_interval: Duration,
}

impl Default for ProcessIndex {
    fn default() -> Self {
        Self::new(Duration::from_millis(500))
    }
}

impl ProcessIndex {
    pub fn new(refresh_interval: Duration) -> Self {
        Self {
            exact: HashMap::new(),
            by_local: HashMap::new(),
            last_refresh: None,
            refresh_interval,
        }
    }

    /// Number of indexed local socket bindings.
    pub fn len(&self) -> usize {
        self.by_local.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_local.is_empty()
    }

    /// Refreshes the socket-to-process snapshot if the cache interval has elapsed.
    pub fn refresh_if_stale(&mut self) {
        let now = Instant::now();
        let due = self
            .last_refresh
            .map(|t| now.duration_since(t) >= self.refresh_interval)
            .unwrap_or(true);
        if due {
            self.refresh();
            self.last_refresh = Some(now);
        }
    }

    /// Forces an immediate scan of all accessible PIDs and their INET TCP/UDP sockets.
    pub fn refresh(&mut self) {
        let mut exact = HashMap::new();
        let mut by_local = HashMap::new();

        for pid in list_pids() {
            if pid <= 0 {
                continue;
            }
            let sockets = list_pid_sockets(pid);
            if sockets.is_empty() {
                continue;
            }
            let Some(info) = read_process_info(pid) else {
                continue;
            };
            for (proto, lport, fport) in sockets {
                if lport == 0 {
                    continue;
                }
                if fport != 0 {
                    exact
                        .entry((proto, lport, fport))
                        .or_insert_with(|| info.clone());
                }
                by_local
                    .entry((proto, lport))
                    .or_insert_with(|| info.clone());
            }
        }

        self.exact = exact;
        self.by_local = by_local;
    }

    /// Looks up the owning process for a `(proto, src_port, dst_port)` tuple in either direction.
    pub fn lookup(&self, proto: u8, src_port: u16, dst_port: u16) -> Option<ProcessInfo> {
        if let Some(p) = self.exact.get(&(proto, src_port, dst_port)) {
            return Some(p.clone());
        }
        if let Some(p) = self.exact.get(&(proto, dst_port, src_port)) {
            return Some(p.clone());
        }
        if let Some(p) = self.by_local.get(&(proto, src_port)) {
            return Some(p.clone());
        }
        self.by_local.get(&(proto, dst_port)).cloned()
    }

    /// Extracts L3/L4 protocol and ports from a raw captured frame and resolves its owning process.
    pub fn lookup_for_frame(&self, frame: &[u8], link_type: LinkType) -> Option<ProcessInfo> {
        let (proto, sport, dport) = extract_ports(frame, link_type)?;
        self.lookup(proto, sport, dport)
    }
}

fn list_pids() -> Vec<c_int> {
    // SAFETY: Passing NULL queries the current PID buffer size requirement.
    let needed = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return Vec::new();
    }
    let cap = (needed as usize).saturating_add(64);
    let mut pids = vec![0 as c_int; cap];
    let bytes = (cap * std::mem::size_of::<c_int>()) as c_int;
    // SAFETY: `pids` is a valid writable allocation of `bytes` size.
    let written = unsafe { proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), bytes) };
    if written <= 0 {
        return Vec::new();
    }
    let count = (written as usize).min(pids.len());
    pids.truncate(count);
    pids
}

fn list_pid_sockets(pid: c_int) -> Vec<(u8, u16, u16)> {
    // SAFETY: Passing NULL queries the FD list buffer size for `pid`.
    let needed = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return Vec::new();
    }
    let fd_size = std::mem::size_of::<ProcFdInfo>();
    let cap = (needed as usize / fd_size).saturating_add(16);
    let mut fds = vec![
        ProcFdInfo {
            proc_fd: 0,
            proc_fdtype: 0,
        };
        cap
    ];
    let buf_bytes = (cap * fd_size) as c_int;
    // SAFETY: `fds` is a valid writable buffer of `buf_bytes` size.
    let written = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast::<c_void>(),
            buf_bytes,
        )
    };
    if written <= 0 {
        return Vec::new();
    }
    let count = (written as usize / fd_size).min(fds.len());

    let mut out = Vec::new();
    let mut sock_buf = [0u8; SIZEOF_SOCKET_FDINFO];
    for fd in &fds[..count] {
        if fd.proc_fdtype != PROX_FDTYPE_SOCKET {
            continue;
        }
        // SAFETY: `sock_buf` matches `sizeof(struct socket_fdinfo)` on macOS arm64.
        let n = unsafe {
            proc_pidfdinfo(
                pid,
                fd.proc_fd,
                PROC_PIDFDSOCKETINFO,
                sock_buf.as_mut_ptr().cast::<c_void>(),
                SIZEOF_SOCKET_FDINFO as c_int,
            )
        };
        if n <= 0 || (n as usize) < SIZEOF_SOCKET_FDINFO {
            continue;
        }
        let kind = read_i32_ne(&sock_buf, OFF_SOI_KIND);
        if kind != SOCKINFO_IN && kind != SOCKINFO_TCP {
            continue;
        }
        let proto_raw = read_i32_ne(&sock_buf, OFF_SOI_PROTOCOL);
        let proto = match proto_raw {
            6 => IPPROTO_TCP,
            17 => IPPROTO_UDP,
            _ => continue,
        };
        let fport_raw = read_i32_ne(&sock_buf, OFF_SOI_PROTO + OFF_IN_FPORT) as u16;
        let lport_raw = read_i32_ne(&sock_buf, OFF_SOI_PROTO + OFF_IN_LPORT) as u16;
        out.push((proto, u16::from_be(lport_raw), u16::from_be(fport_raw)));
    }
    out
}

fn read_process_info(pid: c_int) -> Option<ProcessInfo> {
    let mut name_buf = [0u8; PROC_NAME_BUF_SIZE];
    // SAFETY: `name_buf` is valid writable storage.
    let n = unsafe {
        proc_name(
            pid,
            name_buf.as_mut_ptr().cast::<c_void>(),
            name_buf.len() as u32,
        )
    };
    let name = if n > 0 {
        let end = name_buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_buf.len());
        CStr::from_bytes_with_nul(&name_buf[..=end.min(name_buf.len() - 1)])
            .ok()
            .map(|c| c.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        String::new()
    };

    let mut path_buf = [0u8; PROC_PIDPATHINFO_MAXSIZE];
    // SAFETY: `path_buf` is valid writable storage of `PROC_PIDPATHINFO_MAXSIZE` bytes.
    let pn = unsafe {
        proc_pidpath(
            pid,
            path_buf.as_mut_ptr().cast::<c_void>(),
            path_buf.len() as u32,
        )
    };
    let exe_path = if pn > 0 {
        let end = path_buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(path_buf.len());
        let s = String::from_utf8_lossy(&path_buf[..end]).into_owned();
        if s.is_empty() { None } else { Some(s) }
    } else {
        None
    };

    let final_name = if !name.is_empty() {
        name
    } else if let Some(ref p) = exe_path {
        p.rsplit('/').next().unwrap_or(p).to_string()
    } else {
        return None;
    };

    Some(ProcessInfo {
        pid: pid as u32,
        name: final_name,
        exe_path,
    })
}

fn read_i32_ne(buf: &[u8], offset: usize) -> i32 {
    let bytes: [u8; 4] = buf[offset..offset + 4].try_into().unwrap_or([0; 4]);
    i32::from_ne_bytes(bytes)
}

/// Lightweight L2/L3/L4 port extractor for process attribution during live capture.
fn extract_ports(frame: &[u8], link_type: LinkType) -> Option<(u8, u16, u16)> {
    let (l3_offset, is_v6_hint) = match link_type {
        LinkType::Ethernet => {
            if frame.len() < 14 {
                return None;
            }
            let mut offset = 14usize;
            let mut eth_type = u16::from_be_bytes([frame[12], frame[13]]);
            let mut vlan_depth = 0;
            while matches!(eth_type, 0x8100 | 0x88A8) && vlan_depth < 4 {
                if frame.len() < offset + 4 {
                    return None;
                }
                eth_type = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
                offset += 4;
                vlan_depth += 1;
            }
            match eth_type {
                0x0800 => (offset, false),
                0x86dd => (offset, true),
                _ => return None,
            }
        }
        LinkType::NullLoopback => {
            if frame.len() < 4 {
                return None;
            }
            let af_le = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
            let af_be = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
            if af_le == 2 || af_be == 2 {
                (4, false)
            } else if matches!(af_le, 10 | 23 | 24 | 28 | 30)
                || matches!(af_be, 10 | 23 | 24 | 28 | 30)
            {
                (4, true)
            } else {
                return None;
            }
        }
        LinkType::Loop => {
            if frame.len() < 4 {
                return None;
            }
            let af_be = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
            match af_be {
                2 => (4, false),
                24 | 28 | 30 => (4, true),
                _ => return None,
            }
        }
        LinkType::LinuxSll => {
            if frame.len() < 16 {
                return None;
            }
            let mut offset = 16usize;
            let mut eth_type = u16::from_be_bytes([frame[14], frame[15]]);
            let mut vlan_depth = 0;
            while matches!(eth_type, 0x8100 | 0x88A8) && vlan_depth < 4 {
                if frame.len() < offset + 4 {
                    return None;
                }
                eth_type = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
                offset += 4;
                vlan_depth += 1;
            }
            match eth_type {
                0x0800 => (offset, false),
                0x86dd => (offset, true),
                _ => return None,
            }
        }
        LinkType::LinuxSll2 => {
            if frame.len() < 20 {
                return None;
            }
            let mut offset = 20usize;
            let mut eth_type = u16::from_be_bytes([frame[0], frame[1]]);
            let mut vlan_depth = 0;
            while matches!(eth_type, 0x8100 | 0x88A8) && vlan_depth < 4 {
                if frame.len() < offset + 4 {
                    return None;
                }
                eth_type = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
                offset += 4;
                vlan_depth += 1;
            }
            match eth_type {
                0x0800 => (offset, false),
                0x86dd => (offset, true),
                _ => return None,
            }
        }
        LinkType::RawIp => {
            let v = frame.first()? >> 4;
            match v {
                4 => (0, false),
                6 => (0, true),
                _ => return None,
            }
        }
        LinkType::Unknown(_) => return None,
    };

    let l3 = frame.get(l3_offset..)?;
    let (proto, l4) = if !is_v6_hint {
        if l3.len() < 20 {
            return None;
        }
        let ihl = ((l3[0] & 0x0f) as usize) * 4;
        if ihl < 20 || l3.len() < ihl {
            return None;
        }
        (l3[9], &l3[ihl..])
    } else {
        if l3.len() < 40 {
            return None;
        }
        (l3[6], &l3[40..])
    };

    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) || l4.len() < 4 {
        return None;
    }
    let sport = u16::from_be_bytes([l4[0], l4[1]]);
    let dport = u16::from_be_bytes([l4[2], l4[3]]);
    Some((proto, sport, dport))
}
