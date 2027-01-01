//! One private, byte-bounded circular file across capture sessions. Logical byte
//! offsets only increase. Each record carries its length at both ends so paging
//! in either direction needs no in-memory packet index.
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use wirefin_analyzer::{analyze_packets, write_pcapng};
use wirefin_core::{FlowChain, LinkType, PacketId, ProcessInfo, RawPacket};

pub const MB: u64 = 1024 * 1024;
const HEADER: u64 = 32;
// High bit on both lengths separates sessions even when the same endpoints recur.
const SESSION: u32 = 1 << 31;
// Old records retain their exact layout. Only tagged records carry a length-prefixed
// capture node after the interface name, before the raw packet bytes.
const HAS_NODE: u32 = 1 << 30;
fn length(b: &[u8]) -> usize {
    (number(b) & !(SESSION | HAS_NODE)) as usize
}
const MIN: usize = 32;
const PAGE: usize = 2 * 1024 * 1024;
const MAGIC: &[u8; 8] = b"WFHIST01";
pub type Store = Arc<Mutex<Archive>>;
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid or expired history record",
    )
}
fn number(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}
fn encode(p: &RawPacket, out: &mut Vec<u8>) -> io::Result<()> {
    let iface = p.iface.as_deref().unwrap_or_default().as_bytes();
    let (pid, name) = p
        .process
        .as_ref()
        .map(|p| (p.pid, p.name.as_bytes()))
        .unwrap_or_default();
    let node = p.capture_node.as_deref().unwrap_or_default().as_bytes();
    let node_len = u16::try_from(node.len()).map_err(|_| invalid())?;
    let extra = if node.is_empty() { 0 } else { 2 + node.len() };
    let n = MIN + name.len() + iface.len() + extra + p.data.len();
    if n > PAGE || iface.len() > 65535 || name.len() > 65535 {
        return Err(invalid());
    }
    let marker = n as u32 | if node.is_empty() { 0 } else { HAS_NODE };
    out.extend(marker.to_le_bytes());
    out.extend(p.timestamp_ns.to_le_bytes());
    out.extend(p.wire_len.to_le_bytes());
    out.extend(p.link_type.to_dlt().to_le_bytes());
    out.extend(pid.to_le_bytes());
    out.extend((name.len() as u16).to_le_bytes());
    out.extend((iface.len() as u16).to_le_bytes());
    out.extend(name);
    out.extend(iface);
    if !node.is_empty() {
        out.extend(node_len.to_le_bytes());
        out.extend_from_slice(node);
    }
    out.extend_from_slice(&p.data);
    out.extend(marker.to_le_bytes());
    Ok(())
}
fn decode(b: &[u8], offset: u64) -> io::Result<RawPacket> {
    if b.len() < MIN || length(b) != b.len() || number(&b[b.len() - 4..]) != number(b) {
        return Err(invalid());
    }
    let names = number(&b[24..]);
    let i = 28 + (names & 65535) as usize;
    let j = i + (names >> 16) as usize;
    if j > b.len() - 4 {
        return Err(invalid());
    }
    let mut payload = &b[j..b.len() - 4];
    let capture_node = if number(b) & HAS_NODE != 0 {
        let (len, rest) = payload.split_at_checked(2).ok_or_else(invalid)?;
        let size = u16::from_le_bytes([len[0], len[1]]) as usize;
        let (node, rest) = rest.split_at_checked(size).ok_or_else(invalid)?;
        payload = rest;
        Some(std::str::from_utf8(node).map_err(|_| invalid())?.to_owned())
    } else {
        None
    };
    let pid = number(&b[20..]);
    Ok(RawPacket {
        id: PacketId(offset + 1),
        timestamp_ns: u64::from_le_bytes(b[4..12].try_into().unwrap()),
        wire_len: number(&b[12..]),
        link_type: LinkType::from_dlt(number(&b[16..])),
        process: (i > 28 || pid != 0).then(|| ProcessInfo {
            pid,
            name: String::from_utf8_lossy(&b[28..i]).into_owned(),
            exe_path: None,
        }),
        iface: (j > i).then(|| String::from_utf8_lossy(&b[i..j]).into_owned()),
        capture_node,
        data: Arc::from(payload),
    })
}

pub struct Archive {
    path: PathBuf,
    file: File,
    cap: u64,
    first: u64,
    end: u64,
    // Cache a small run of oldest lengths to amortize eviction reads.
    sizes: std::collections::VecDeque<u64>,
}
impl Archive {
    pub fn local(mb: u32) -> io::Result<Store> {
        let dir = dirs::data_local_dir()
            .ok_or_else(invalid)?
            .join("wirefin")
            .join("history");
        let mut opts = std::fs::DirBuilder::new();
        opts.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            opts.mode(0o700);
        }
        opts.create(&dir)?;
        Self::open(dir.join("frames.wfr"), mb.clamp(1, 2048) as u64 * MB)
    }
    pub fn open(path: PathBuf, limit: u64) -> io::Result<Store> {
        let mut opts = File::options();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        file.try_lock()?;
        let len = file.metadata()?.len();
        let (cap, first, end) = if len == 0 {
            (limit - HEADER, 0, 0)
        } else {
            let mut h = [0; 32];
            file.read_exact(&mut h)?;
            let field = |i| u64::from_le_bytes(h[i..i + 8].try_into().unwrap());
            let (cap, first, end) = (field(8), field(16), field(24));
            if &h[..8] != MAGIC
                || cap < MIN as u64
                || cap > 2048 * MB - HEADER
                || end < first
                || end - first > cap
                || len < HEADER + end.min(cap)
                || len > HEADER + cap
            {
                return Err(invalid());
            }
            // A killed writer may have extended the file before committing its new tail.
            if len > HEADER + end.min(cap) {
                file.set_len(HEADER + end.min(cap))?
            }
            (cap, first, end)
        };
        let mut a = Self {
            path,
            file,
            cap,
            first,
            end,
            sizes: Default::default(),
        };
        if len == 0 {
            a.commit()?
        } else if cap != limit - HEADER {
            a.resize(limit)?
        }
        Ok(Arc::new(Mutex::new(a)))
    }
    fn commit(&mut self) -> io::Result<()> {
        self.file.rewind()?;
        let mut h = [0; 32];
        h[..8].copy_from_slice(MAGIC);
        h[8..16].copy_from_slice(&self.cap.to_le_bytes());
        h[16..24].copy_from_slice(&self.first.to_le_bytes());
        h[24..].copy_from_slice(&self.end.to_le_bytes());
        self.file.write_all(&h)
    }
    fn read(&mut self, pos: u64, len: usize) -> io::Result<Vec<u8>> {
        let at = pos % self.cap;
        let n = len.min((self.cap - at) as usize);
        let mut b = vec![0; len];
        self.file.seek(SeekFrom::Start(HEADER + at))?;
        self.file.read_exact(&mut b[..n])?;
        if n < len {
            self.file.seek(SeekFrom::Start(HEADER))?;
            self.file.read_exact(&mut b[n..])?
        }
        Ok(b)
    }
    fn evict(&mut self) -> io::Result<()> {
        if self.sizes.is_empty() {
            let b = self.read(self.first, (self.end - self.first).min(65536) as usize)?;
            let mut i = 0;
            while i + 4 <= b.len() {
                let n = length(&b[i..]);
                if !(MIN..=PAGE).contains(&n) || (i + n) as u64 > self.end - self.first {
                    return Err(invalid());
                }
                self.sizes.push_back(n as u64);
                i += n;
            }
        }
        self.first += self.sizes.pop_front().ok_or_else(invalid)?;
        Ok(())
    }
    #[cfg(test)]
    pub fn append(
        &mut self,
        packets: &[RawPacket],
        session_start: bool,
    ) -> io::Result<(usize, bool)> {
        self.append_buffered(packets, session_start, &mut Vec::new())
            .map(|(bytes, rotated, _)| (bytes, rotated))
    }
    pub fn append_buffered(
        &mut self,
        packets: &[RawPacket],
        session_start: bool,
        b: &mut Vec<u8>,
    ) -> io::Result<(usize, bool, u64)> {
        b.clear();
        b.reserve(packets.iter().map(|p| p.data.len() + MIN + 16).sum());
        for p in packets {
            encode(p, b)?
        }
        let mut start = 0;
        let mut trimmed = 0;
        while b.len() - start > self.cap as usize {
            trimmed += 1;
            start += length(&b[start..])
        }
        if session_start && start < b.len() {
            let n = length(&b[start..]);
            let marked = (number(&b[start..]) | SESSION).to_le_bytes();
            b[start..start + 4].copy_from_slice(&marked);
            b[start + n - 4..start + n].copy_from_slice(&marked);
        }
        let b = &b[start..];
        let next = self.end.checked_add(b.len() as u64).ok_or_else(invalid)?;
        let old = self.first;
        while next - self.first > self.cap || (start > 0 && self.first < self.end) {
            self.evict()?
        }
        // Retire overwritten records before reusing their bytes.
        if old != self.first {
            self.commit()?
        }
        let at = self.end % self.cap;
        let n = b.len().min((self.cap - at) as usize);
        self.file.seek(SeekFrom::Start(HEADER + at))?;
        self.file.write_all(&b[..n])?;
        if n < b.len() {
            self.file.seek(SeekFrom::Start(HEADER))?;
            self.file.write_all(&b[n..])?
        }
        self.end = next;
        self.commit()?;
        Ok((
            (self.end - self.first) as usize,
            self.first > 0 || start > 0,
            trimmed,
        ))
    }
    // Rewrite once on explicit resize, keeping the newest complete records.
    pub fn resize(&mut self, limit: u64) -> io::Result<()> {
        if self.cap + HEADER == limit {
            return Ok(());
        }
        let first = self.first;
        let result = self.rewrite(limit, false);
        if result.is_err() {
            self.first = first;
            self.sizes.clear()
        }
        result
    }
    pub fn used_mb(&self) -> usize {
        ((self.end - self.first) / MB) as usize
    }
    pub fn clear(&mut self) -> io::Result<()> {
        let first = self.first;
        let result = self.rewrite(self.cap + HEADER, true);
        if result.is_err() {
            self.first = first
        }
        result
    }
    fn rewrite(&mut self, limit: u64, clear: bool) -> io::Result<()> {
        let cap = limit - HEADER;
        let temp = tempfile::NamedTempFile::new_in(self.path.parent().ok_or_else(invalid)?)?;
        temp.as_file().try_lock()?;
        if clear {
            self.first = self.end
        }
        while self.end - self.first > cap {
            self.evict()?
        }
        let mut dest = Self {
            file: temp.as_file().try_clone()?,
            path: self.path.clone(),
            cap,
            first: 0,
            end: self.end - self.first,
            sizes: Default::default(),
        };
        dest.commit()?;
        let mut i = self.first;
        while i < self.end {
            let b = self.read(i, (self.end - i).min(PAGE as u64) as usize)?;
            dest.file.write_all(&b)?;
            i += b.len() as u64
        }
        dest.file.sync_all()?;
        temp.persist(&self.path).map_err(|e| e.error)?;
        *self = dest;
        Ok(())
    }
    fn page(&mut self, cursor: u64, bound: u64, older: bool) -> io::Result<(u64, Vec<RawPacket>)> {
        if cursor < self.first
            || cursor > self.end
            || bound > self.end
            || bound < self.first
            || (older && cursor < bound)
            || (!older && cursor > bound)
        {
            return Err(invalid());
        }
        let len = cursor.abs_diff(bound).min(PAGE as u64) as usize;
        let base = if older { cursor - len as u64 } else { cursor };
        let b = self.read(base, len)?;
        let mut used = 0;
        let mut packets = Vec::new();
        while used + 4 <= len && packets.len() < 512 {
            let prefix = &b[if older { len - used - 4 } else { used }..];
            let session = number(prefix) & SESSION != 0;
            if !older && used > 0 && session {
                break;
            }
            let n = length(prefix);
            if !(MIN..=PAGE).contains(&n) {
                return Err(invalid());
            }
            if used + n > len {
                break;
            }
            let i = if older { len - used - n } else { used };
            packets.push(decode(&b[i..i + n], base + i as u64)?);
            used += n;
            if older && session {
                break;
            }
        }
        if used == 0 && len > 0 {
            return Err(invalid());
        }
        let next = if older {
            packets.reverse();
            cursor - used as u64
        } else {
            cursor + used as u64
        };
        Ok((next, packets))
    }
}
pub struct Page {
    pub start: u64,
    pub end: u64,
    pub flows: Vec<FlowChain>,
}
pub fn scan(
    store: &Store,
    from: Option<u64>,
    older: bool,
    target: Option<&Path>,
    matches: impl Fn(&FlowChain) -> bool,
    filtered: bool,
) -> io::Result<Option<Page>> {
    let (first, end) = {
        let a = store.lock().unwrap();
        (a.first, a.end)
    };
    let mut cursor = from.unwrap_or(if older { end } else { first });
    let bound = if older { first } else { end };
    let mut output = target
        .map(|p| tempfile::NamedTempFile::new_in(p.parent().ok_or_else(invalid)?))
        .transpose()?;
    let mut count = 0;
    while cursor != bound {
        let (next, mut packets) = store.lock().unwrap().page(cursor, bound, older)?;
        let flows = if filtered || output.is_none() {
            analyze_packets(&packets)
                .into_iter()
                .filter(&matches)
                .collect::<Vec<_>>()
        } else {
            vec![]
        };
        if let Some(out) = &mut output {
            if filtered {
                let ids = flows
                    .iter()
                    .flat_map(|f| &f.stages)
                    .flat_map(|s| &s.packets)
                    .map(|p| p.id)
                    .collect::<std::collections::HashSet<_>>();
                packets.retain(|p| ids.contains(&p.id));
            }
            if !packets.is_empty() {
                out.write_all(&write_pcapng(&packets))?;
                count += packets.len();
            }
        } else if !flows.is_empty() {
            return Ok(Some(Page {
                start: cursor.min(next),
                end: cursor.max(next),
                flows,
            }));
        }
        cursor = next;
    }
    if let (Some(out), Some(path)) = (output, target) {
        if count == 0 {
            return Err(io::ErrorKind::NotFound.into());
        }
        if path == store.lock().unwrap().path {
            return Err(invalid());
        }
        out.persist(path).map_err(|e| e.error)?;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wirefin_analyzer::{build_demo_packets, engine::LiveAnalyzer, read_capture};
    #[test]
    #[ignore = "writes 128 MiB of synthetic traffic"]
    fn default_capacity_stress() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ring");
        let store = Archive::open(path.clone(), 100 * MB).unwrap();
        let mut p = build_demo_packets().remove(0);
        p.data = vec![7; 1024].into();
        p.wire_len = 1024;
        let mut sizes = vec![];
        encode(&p, &mut sizes).unwrap();
        let mut batch = vec![p; 256];
        for i in 0..512 {
            for (j, p) in batch.iter_mut().enumerate() {
                p.timestamp_ns = i * 256 + j as u64
            }
            store.lock().unwrap().append(&batch, i == 0).unwrap();
        }
        drop(store);
        assert_eq!(path.metadata().unwrap().len(), 100 * MB);
        let store = Archive::open(path, 100 * MB).unwrap();
        let mut a = store.lock().unwrap();
        let mut pos = a.first;
        let end = a.end;
        let mut expected = 512 * 256 - (100 * MB - HEADER) / sizes.len() as u64;
        eprintln!(
            "oldest retained frame {expected}, bytes {}",
            a.end - a.first
        );
        while pos != end {
            let (next, packets) = a.page(pos, end, false).unwrap();
            for p in packets {
                assert_eq!(p.timestamp_ns, expected);
                expected += 1
            }
            pos = next;
        }
        assert_eq!(expected, 512 * 256);
    }
    #[test]
    fn session_boundaries_and_oversized_batches() {
        let dir = tempfile::tempdir().unwrap();
        let mut p = build_demo_packets().remove(0);
        let mut record = vec![];
        encode(&p, &mut record).unwrap();
        let n = record.len() as u64;
        let store = Archive::open(dir.path().join("frames"), HEADER + 3 * n).unwrap();
        let mut a = store.lock().unwrap();
        a.append(&[p.clone()], true).unwrap();
        a.append(&[p.clone()], true).unwrap();
        assert_eq!(a.page(2 * n, 0, true).unwrap().1.len(), 1);
        assert_eq!(a.page(0, 2 * n, false).unwrap().1.len(), 1);
        let batch = (1..=8)
            .map(|i| {
                p.timestamp_ns = i;
                p.clone()
            })
            .collect::<Vec<_>>();
        a.append(&batch, false).unwrap();
        let first = a.first;
        let end = a.end;
        assert_eq!(
            a.page(first, end, false)
                .unwrap()
                .1
                .iter()
                .map(|p| p.timestamp_ns)
                .collect::<Vec<_>>(),
            [6, 7, 8]
        );
        assert!(a.page(0, end, false).is_err());
    }
    #[test]
    fn mixed_legacy_and_tagged_records_survive_batch_eviction() {
        let mut legacy = build_demo_packets().remove(0);
        legacy.capture_node = None;
        legacy.process = None;
        legacy.iface = None;
        let mut remote = legacy.clone();
        remote.capture_node = Some("gateway".into());
        let mut records = vec![];
        encode(&legacy, &mut records).unwrap();
        assert_eq!(number(&records) as usize, MIN + legacy.data.len());
        encode(&remote, &mut records).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("frames");
        let limit = HEADER + records.len() as u64;
        let store = Archive::open(path.clone(), limit).unwrap();
        store
            .lock()
            .unwrap()
            .append(&[remote.clone(), legacy.clone(), remote.clone()], true)
            .unwrap();
        drop(store);
        let store = Archive::open(path, limit).unwrap();
        let mut archive = store.lock().unwrap();
        let end = archive.end;
        let (_, page) = archive.page(0, end, false).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].capture_node, None);
        assert_eq!(page[1].capture_node, remote.capture_node);
        assert_eq!(page[1].data, remote.data);

        let start = length(&records);
        records[start + 28..start + 30].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(decode(&records[start..], 0).is_err());
    }
    #[test]
    fn ring_wrap_reopen_shrink_and_clear() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("history");
        let mut p = build_demo_packets().remove(0);
        p.iface = Some("utun3".into());
        p.capture_node = Some("edge".into());
        let mut record = vec![];
        encode(&p, &mut record).unwrap();
        let n = record.len() as u64;
        let limit = HEADER + 3 * n + 7;
        let store = Archive::open(path.clone(), limit).unwrap();
        for i in 0..30 {
            p.timestamp_ns = i;
            store.lock().unwrap().append(&[p.clone()], false).unwrap();
            assert!(path.metadata().unwrap().len() <= limit)
        }
        drop(store);
        let store = Archive::open(path.clone(), limit).unwrap();
        let mut a = store.lock().unwrap();
        let end = a.end;
        let first = a.first;
        for (cursor, bound, older) in [(first, end, false), (end, first, true)] {
            let (next, page) = a.page(cursor, bound, older).unwrap();
            assert_eq!(next, bound);
            assert_eq!(
                page.iter().map(|p| p.timestamp_ns).collect::<Vec<_>>(),
                [27, 28, 29]
            );
            assert_eq!(page[0].iface, p.iface);
            assert_eq!(page[0].capture_node, p.capture_node);
        }
        a.resize(HEADER + 2 * n).unwrap();
        assert_eq!(a.end, 2 * n);
        assert_eq!(a.page(0, 2 * n, false).unwrap().1[0].timestamp_ns, 28);
        a.resize(2048 * MB).unwrap();
        assert_eq!(path.metadata().unwrap().len(), HEADER + 2 * n);
        a.clear().unwrap();
        assert_eq!(path.metadata().unwrap().len(), HEADER);
    }
    #[test]
    fn identical_tuples_are_isolated_in_live_history_and_export() {
        let mut pkt = build_demo_packets().remove(0);
        pkt.iface = Some("en1".into());
        pkt.capture_node = Some("edge-a".into());
        let mut tun = pkt.clone();
        tun.iface = Some("utun3".into());
        tun.id = PacketId(2);
        let mut remote = tun.clone();
        remote.id = PacketId(3);
        remote.capture_node = Some("edge-b".into());
        let pair = [pkt, tun, remote];
        let mut live = LiveAnalyzer::default();
        for (i, p) in pair.iter().enumerate() {
            live.push(p, i as u64 + 1)
        }
        assert_eq!(live.changes().updated.len(), 3);
        let decoded = read_capture(&write_pcapng(&pair)).unwrap();
        assert_eq!(analyze_packets(&decoded).len(), 3);
        let d = tempfile::tempdir().unwrap();
        let store = Archive::open(d.path().join("frames"), MB).unwrap();
        for i in 0..520 {
            store.lock().unwrap().append(&pair, i == 0).unwrap();
        }
        let page = scan(&store, None, true, None, |_| true, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            page.flows.iter().map(|f| f.packet_count()).sum::<usize>(),
            512
        );
        let prior = scan(&store, Some(page.start), true, None, |_| true, false)
            .unwrap()
            .unwrap();
        assert_eq!(prior.end, page.start);
        let path = d.path().join("export.pcapng");
        scan(
            &store,
            None,
            false,
            Some(&path),
            |f| f.iface.as_deref() == Some("utun3") && f.capture_node.as_deref() == Some("edge-a"),
            true,
        )
        .unwrap();
        let out = read_capture(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(out.len(), 520);
        assert!(out.iter().all(|p| p.iface == pair[1].iface
            && p.capture_node == pair[1].capture_node
            && p.data == pair[1].data));
    }
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires local TUN, traffic and BPF permission"]
    fn routed_pair_smoke() {
        let ifaces = wirefin_capture::list_live_interfaces().unwrap();
        let routes = crate::routes::Routes::probe();
        let (tun, wan) = routes
            .pair(&ifaces)
            .expect("requires an active routed tunnel and uplink");
        eprintln!("{} / {tun} + {wan}", routes.summary("Clash/Mihomo running"));
        capture_pair(tun, wan);
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires a routed uplink, traffic and BPF permission"]
    fn loopback_pair_smoke() {
        let ifaces = wirefin_capture::list_live_interfaces().unwrap();
        let wan = crate::routes::Routes::probe().recommend(&ifaces);
        let sender = std::thread::spawn(|| {
            let socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
            for _ in 0..6 {
                std::thread::sleep(std::time::Duration::from_millis(500));
                socket
                    .send_to(b"test", socket.local_addr().unwrap())
                    .unwrap();
            }
        });
        capture_pair("lo0".into(), wan);
        sender.join().unwrap();
    }

    #[cfg(target_os = "macos")]
    fn capture_pair(first: String, wan: String) {
        let d = tempfile::tempdir().unwrap();
        let store = Archive::open(d.path().join("history"), 100 * MB).unwrap();
        let (mut live, mut feed) = crate::live::Live::start(true, Some(store.clone()));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = stop.clone();
        let timer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(6));
            flag.store(true, std::sync::atomic::Ordering::Relaxed)
        });
        crate::live::read_local(
            vec![first.clone(), wan.clone()],
            "not port 5353".into(),
            &stop,
            &mut feed,
        )
        .unwrap();
        drop(feed);
        timer.join().unwrap();
        let updates = live.drain();
        let stats = &updates.last().unwrap().metrics;
        assert!(!stats.disk_error);
        let mut a = store.lock().unwrap();
        let mut pos = a.first;
        let end = a.end;
        let mut counts = [0, 0];
        while pos != end {
            let (next, packets) = a.page(pos, end, false).unwrap();
            pos = next;
            for p in packets {
                let iface = p.iface.as_ref().expect("missing interface");
                assert!(iface == &first || iface == &wan);
                counts[usize::from(iface == &wan)] += 1
            }
        }
        eprintln!(
            "{first} {} / {wan} {} / drops {}",
            counts[0],
            counts[1],
            stats.drops()
        );
        assert!(counts.iter().all(|n| *n > 0));
        assert_eq!(counts.iter().sum::<u64>(), stats.total);
    }
}
