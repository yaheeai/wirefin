//! Native macOS `libproc` socket-to-process attribution (zero external `lsof` subprocess).

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, c_int, c_void};
use std::net::{IpAddr, SocketAddr};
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

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
struct Socket {
    protocol: u8,
    local: SocketAddr,
    peer: SocketAddr,
}

impl Socket {
    fn reverse(self) -> Self {
        Self {
            local: self.peer,
            peer: self.local,
            ..self
        }
    }
}

/// Local socket owners, keyed by protocol and both endpoints for connected sockets.
#[derive(Debug)]
pub struct ProcessIndex {
    connected: HashMap<Socket, Option<ProcessInfo>>,
    listeners: HashSet<SocketAddr>,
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
            connected: HashMap::new(),
            listeners: HashSet::new(),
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
        self.refresh_after(self.refresh_interval);
    }

    /// Allows the desktop worker to trade attribution freshness for less background work.
    pub fn refresh_after(&mut self, interval: Duration) {
        let now = Instant::now();
        let due = self
            .last_refresh
            .map(|t| now.duration_since(t) >= interval)
            .unwrap_or(true);
        if due {
            self.refresh();
            self.last_refresh = Some(now);
        }
    }

    /// Forces an immediate scan of all accessible PIDs and their INET TCP/UDP sockets.
    pub fn refresh(&mut self) {
        let mut connected = HashMap::new();
        let mut listeners = HashSet::new();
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
            for socket in sockets {
                let proto = socket.protocol;
                let lport = socket.local.port();
                if lport == 0 {
                    continue;
                }
                if socket.peer.port() != 0 {
                    let owner = connected
                        .entry(socket)
                        .or_insert_with(|| Some(info.clone()));
                    if owner.as_ref().is_some_and(|p| p.pid != info.pid) {
                        *owner = None;
                    }
                } else if proto == IPPROTO_TCP {
                    listeners.insert(socket.local);
                }
                by_local
                    .entry((proto, lport))
                    .or_insert_with(|| info.clone());
            }
        }

        self.connected = connected;
        self.listeners = listeners;
        self.by_local = by_local;
    }

    /// Looks up the owning process for a `(proto, src_port, dst_port)` tuple in either direction.
    pub fn lookup(&self, proto: u8, src_port: u16, dst_port: u16) -> Option<ProcessInfo> {
        for (local, peer) in [(src_port, dst_port), (dst_port, src_port)] {
            let mut candidates = self.connected.iter().filter(|(s, _)| {
                s.protocol == proto && s.local.port() == local && s.peer.port() == peer
            });
            if let Some((_, owner)) = candidates.next() {
                return if candidates.all(|(_, p)| p == owner) {
                    owner.clone()
                } else {
                    None
                };
            }
        }
        if proto == IPPROTO_TCP {
            return None;
        }
        if let Some(p) = self.by_local.get(&(proto, src_port)) {
            return Some(p.clone());
        }
        self.by_local.get(&(proto, dst_port)).cloned()
    }

    /// Extracts L3/L4 protocol and ports from a raw captured frame and resolves its owning process.
    pub fn lookup_for_frame(&self, frame: &[u8], link_type: LinkType) -> Option<ProcessInfo> {
        let (socket, _) = frame_socket(frame, link_type)?;
        let reverse = socket.reverse();
        // On loopback both ends are local. The listening side is not the requesting app.
        if socket.protocol == IPPROTO_TCP
            && (socket.local.ip() == socket.peer.ip()
                || (socket.local.ip().is_loopback() && socket.peer.ip().is_loopback()))
        {
            let listening = |addr: SocketAddr| {
                self.listeners.contains(&addr)
                    // A dual-stack `[::]` listener also accepts IPv4 peers.
                    || self.listeners.contains(&SocketAddr::new(
                        std::net::Ipv6Addr::UNSPECIFIED.into(),
                        addr.port(),
                    ))
                    || self.listeners.contains(&SocketAddr::new(
                        if addr.is_ipv4() {
                            std::net::Ipv4Addr::UNSPECIFIED.into()
                        } else {
                            std::net::Ipv6Addr::UNSPECIFIED.into()
                        },
                        addr.port(),
                    ))
            };
            if listening(socket.peer) {
                return self.connected.get(&socket).cloned().flatten();
            }
            if listening(socket.local) {
                return self.connected.get(&reverse).cloned().flatten();
            }
        }
        if let Some(owner) = self
            .connected
            .get(&socket)
            .or_else(|| self.connected.get(&reverse))
        {
            return owner.clone();
        }
        if socket.protocol == IPPROTO_UDP {
            return self
                .by_local
                .get(&(IPPROTO_UDP, socket.local.port()))
                .or_else(|| self.by_local.get(&(IPPROTO_UDP, socket.peer.port())))
                .cloned();
        }
        None
    }

    pub fn has_syn(packets: &[wirefin_core::RawPacket]) -> bool {
        packets
            .iter()
            .any(|p| frame_socket(&p.data, p.link_type).is_some_and(|(_, syn)| syn))
    }

    /// Refresh on new TCP handshakes, with a cap on expensive libproc scans.
    pub fn refresh_for_batch(&mut self, packets: &[wirefin_core::RawPacket], interval: Duration) {
        let min_interval = if interval > Duration::from_secs(1) {
            Duration::from_millis(500)
        } else {
            Duration::from_millis(100)
        };
        if self
            .last_refresh
            .is_some_and(|last| last.elapsed() < min_interval)
        {
            return;
        }
        let has_syn = Self::has_syn(packets);
        self.refresh_after(if has_syn { min_interval } else { interval });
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

fn list_pid_sockets(pid: c_int) -> Vec<Socket> {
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
        // in_sockinfo: vflag at 24, foreign/local address unions at 32/48.
        // IPv4 occupies the last four bytes of each in4in6_addr.
        let inet = &sock_buf[OFF_SOI_PROTO..];
        let addr = |offset: usize| -> IpAddr {
            // INI_IPV4 = 0x1, INI_IPV6 = 0x2. A dual-stack AF_INET6 socket sets both and
            // stores 16-byte addresses (v4-mapped for IPv4 peers), so only a pure
            // INI_IPV4 socket uses the 4-byte slot.
            if inet[24] & 0x3 == 0x1 {
                IpAddr::from(<[u8; 4]>::try_from(&inet[offset + 12..offset + 16]).unwrap())
            } else {
                IpAddr::from(<[u8; 16]>::try_from(&inet[offset..offset + 16]).unwrap())
                    .to_canonical()
            }
        };
        out.push(Socket {
            protocol: proto,
            local: SocketAddr::new(addr(48), u16::from_be(lport_raw)),
            peer: SocketAddr::new(addr(32), u16::from_be(fport_raw)),
        });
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
fn frame_socket(frame: &[u8], link_type: LinkType) -> Option<(Socket, bool)> {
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
    let (proto, l4, src, dst) = if !is_v6_hint {
        if l3.len() < 20 {
            return None;
        }
        let ihl = ((l3[0] & 0x0f) as usize) * 4;
        if ihl < 20 || l3.len() < ihl {
            return None;
        }
        if u16::from_be_bytes([l3[6], l3[7]]) & 0x1fff != 0 {
            return None;
        }
        (
            l3[9],
            &l3[ihl..],
            IpAddr::from(<[u8; 4]>::try_from(&l3[12..16]).ok()?),
            IpAddr::from(<[u8; 4]>::try_from(&l3[16..20]).ok()?),
        )
    } else {
        if l3.len() < 40 {
            return None;
        }
        (
            l3[6],
            &l3[40..],
            IpAddr::from(<[u8; 16]>::try_from(&l3[8..24]).ok()?),
            IpAddr::from(<[u8; 16]>::try_from(&l3[24..40]).ok()?),
        )
    };

    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) || l4.len() < 4 {
        return None;
    }
    let sport = u16::from_be_bytes([l4[0], l4[1]]);
    let dport = u16::from_be_bytes([l4[2], l4[3]]);
    let syn = proto == IPPROTO_TCP && l4.get(13).is_some_and(|flags| flags & 0x12 == 0x02);
    Some((
        Socket {
            protocol: proto,
            local: SocketAddr::new(src, sport),
            peer: SocketAddr::new(dst, dport),
        },
        syn,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(pid: u32) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: format!("process{pid}"),
            exe_path: None,
        }
    }

    fn frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut bytes = vec![0u8; 40];
        bytes[0] = 0x45;
        bytes[9] = IPPROTO_TCP;
        bytes[12..16].copy_from_slice(&src);
        bytes[16..20].copy_from_slice(&dst);
        bytes[20..22].copy_from_slice(&sport.to_be_bytes());
        bytes[22..24].copy_from_slice(&dport.to_be_bytes());
        bytes
    }

    #[test]
    fn connected_tcp_requires_both_ips_and_ports() {
        let mut idx = ProcessIndex::default();
        let local = [10, 0, 0, 2];
        let a = [192, 0, 2, 1];
        let b = [192, 0, 2, 2];
        for (peer, pid) in [(a, 1), (b, 2)] {
            let (socket, _) =
                frame_socket(&frame(local, peer, 51515, 443), LinkType::RawIp).unwrap();
            idx.connected.insert(socket, Some(owner(pid)));
        }
        assert_eq!(
            idx.lookup_for_frame(&frame(a, local, 443, 51515), LinkType::RawIp),
            Some(owner(1))
        );
        assert_eq!(
            idx.lookup_for_frame(&frame(local, b, 51515, 443), LinkType::RawIp),
            Some(owner(2))
        );
        assert_eq!(
            idx.lookup_for_frame(&frame(local, [192, 0, 2, 3], 51515, 443), LinkType::RawIp),
            None
        );
        assert!(idx.lookup(IPPROTO_TCP, 51515, 443).is_none());
    }

    #[test]
    fn loopback_never_falls_back_to_listener() {
        let mut idx = ProcessIndex::default();
        let ip = [127, 0, 0, 1];
        let outgoing = frame(ip, ip, 51515, 8080);
        let incoming = frame(ip, ip, 8080, 51515);
        let (socket, _) = frame_socket(&outgoing, LinkType::RawIp).unwrap();
        idx.listeners.insert(socket.peer);
        idx.connected.insert(socket.reverse(), Some(owner(2)));
        assert!(idx.lookup_for_frame(&outgoing, LinkType::RawIp).is_none());
        idx.connected.insert(socket, Some(owner(1)));
        for bytes in [incoming, outgoing] {
            assert_eq!(
                idx.lookup_for_frame(&bytes, LinkType::RawIp),
                Some(owner(1))
            );
        }
    }
}
