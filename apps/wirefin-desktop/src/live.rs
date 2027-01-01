//! Reader -> bounded archive queue -> rolling history -> latest live window -> UI deltas.
//! Only a saturated reader retries, once. No synchronous disk, dissection or UI calls.
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
        mpsc::{self, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
use wirefin_analyzer::engine::{FlowChanges, LiveAnalyzer};
use wirefin_core::RawPacket;

const MIB: usize = 1024 * 1024;
const QUEUE_BYTES: usize = 32 * MIB;
use crate::history::Store;
#[derive(Default)]
struct Shared {
    background: AtomicBool,
    eco: AtomicBool,
    kernel: AtomicU64,
    kernel_known: AtomicBool,
    captured_bytes: AtomicU64,
    queue_bytes: AtomicUsize,
    lost: AtomicU64,
    pending: Mutex<Vec<Update>>,
}

#[derive(Default, Clone)]
pub struct Metrics {
    pub total: u64,
    pub kernel: Option<u64>,
    pub queue: u64,
    pub skipped: u64,
    pub archived: u64,
    pub unarchived: u64,
    pub cpu: f32,
    pub rss: u64,
    pub disk: usize,
    pub disk_error: bool,
    pub rotated: bool,
}

impl Metrics {
    pub fn drops(&self) -> u64 {
        self.kernel.unwrap_or(0) + self.queue
    }
    pub fn loss_percent(&self) -> f64 {
        100. * self.drops() as f64 / (self.total + self.drops()).max(1) as f64
    }
}

pub struct Update {
    pub metrics: Metrics,
    pub changes: FlowChanges,
}

/// Sample on the existing UI timer even when idle analysis publishes less often.
/// The counter and its window follow the session across capture rollback.
#[derive(Default)]
pub struct Traffic {
    samples: VecDeque<(Instant, u64)>,
    pub total: u64,
    pub bytes_per_sec: f64,
}

impl Traffic {
    fn observe(&mut self, now: Instant, total: u64, running: bool) {
        self.total = total;
        if !running {
            self.bytes_per_sec = 0.;
            self.samples.clear();
            return;
        }
        self.samples.push_back((now, total));
        while self.samples.len() > 2
            && now.saturating_duration_since(self.samples[1].0) >= Duration::from_secs(2)
        {
            self.samples.pop_front();
        }
        let (start, previous) = self.samples[0];
        let dt = now.saturating_duration_since(start).as_secs_f64();
        self.bytes_per_sec = if dt >= 0.05 {
            total.saturating_sub(previous) as f64 / dt
        } else {
            0.
        };
    }
}

#[derive(Default)]
pub struct Live {
    shared: Arc<Shared>,
    pub traffic: Traffic,
    pub metrics: Metrics,
    pub diagnostics: std::collections::HashMap<wirefin_core::FlowId, (usize, usize, usize)>,
}

struct Batch {
    packets: Vec<RawPacket>,
    bytes: usize,
}

pub struct Feed {
    local: bool,
    shared: Arc<Shared>,
    sender: Option<SyncSender<Batch>>,
    worker: Option<thread::JoinHandle<()>>,
    kernel: u64,
}

impl Live {
    pub fn start(local: bool, archive: Option<Store>) -> (Self, Feed) {
        let mut live = Self::default();
        live.sample_traffic(true);
        let shared = live.shared.clone();
        let output = shared.clone();
        let (sender, rx) = mpsc::sync_channel(4096);
        let worker = thread::spawn(move || run(rx, output, archive, local));
        (
            live,
            Feed {
                local,
                shared,
                sender: Some(sender),
                worker: Some(worker),
                kernel: 0,
            },
        )
    }

    pub fn sample_traffic(&mut self, running: bool) {
        self.traffic.observe(
            Instant::now(),
            self.shared.captured_bytes.load(Relaxed),
            running,
        );
    }
    pub fn set_eco(&self, enabled: bool) {
        self.shared.eco.store(enabled, Relaxed);
    }
    pub fn set_background(&self, background: bool) {
        self.shared.background.store(background, Relaxed);
    }
    pub fn drain(&mut self) -> Vec<Update> {
        let mut pending = self.shared.pending.lock().unwrap();
        std::mem::take(&mut *pending)
    }
}

impl Feed {
    // The SSH stream also contains capture headers and framing.
    pub fn set_remote_bytes(&self, total: u64) {
        self.shared.captured_bytes.store(total, Relaxed);
    }

    pub fn send(&mut self, packets: Vec<RawPacket>, drops: Option<u32>) {
        if let Some(n) = drops {
            self.kernel += n.wrapping_sub(self.kernel as u32) as u64;
            self.shared.kernel.store(self.kernel, Relaxed);
            self.shared.kernel_known.store(true, Relaxed);
        }
        let n = packets.len();
        let captured: usize = packets.iter().map(|p| p.data.len()).sum();
        let bytes = captured + n * std::mem::size_of::<RawPacket>();
        // Local capture counts captured bytes before any queue loss, including
        // both interfaces. Remote readers supply their own stream counter.
        if self.local {
            self.shared
                .captured_bytes
                .fetch_add(captured as u64, Relaxed);
        }
        let batch = Batch { packets, bytes };
        match self.try_queue(batch) {
            Ok(()) => return,
            Err(mpsc::TrySendError::Disconnected(_)) => {}
            Err(mpsc::TrySendError::Full(batch)) => {
                // Let the writer catch up during transient bursts. Never wait for
                // capacity indefinitely or stall a remote UI producer.
                if self.local && bytes <= QUEUE_BYTES {
                    #[cfg(target_os = "macos")]
                    thread::sleep(Duration::from_micros(250));
                    #[cfg(not(target_os = "macos"))]
                    thread::yield_now();
                    if self.try_queue(batch).is_ok() {
                        return;
                    }
                }
            }
        }
        self.shared.lost.fetch_add(n as u64, Relaxed);
    }

    fn try_queue(&self, batch: Batch) -> Result<(), mpsc::TrySendError<Batch>> {
        let bytes = batch.bytes;
        let prev = self.shared.queue_bytes.fetch_add(bytes, Relaxed);
        let result = if prev + bytes > QUEUE_BYTES {
            Err(mpsc::TrySendError::Full(batch))
        } else {
            self.sender.as_ref().unwrap().try_send(batch)
        };
        if result.is_err() {
            self.shared.queue_bytes.fetch_sub(bytes, Relaxed);
        }
        result
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

// Coalesce small libpcap reads before taking the file lock and updating the
// ring header. A normal stop or quit drains the final partial batch.
struct DiskBatch {
    packets: Vec<RawPacket>,
    bytes: usize,
    since: Instant,
    written: bool,
}
impl Default for DiskBatch {
    fn default() -> Self {
        Self {
            packets: vec![],
            bytes: 0,
            since: Instant::now(),
            written: false,
        }
    }
}
impl DiskBatch {
    fn ready(&self, end: bool, coalesce: bool) -> bool {
        let (limit, delay) = if coalesce {
            (2 * MIB, 1500)
        } else {
            (MIB / 2, 500)
        };
        !self.packets.is_empty()
            && (end || self.bytes >= limit || self.since.elapsed() >= Duration::from_millis(delay))
    }
    fn reset(&mut self) {
        self.packets.clear();
        self.bytes = 0;
        self.written = true;
        self.since = Instant::now();
    }
}
// Only the pending preview can shed packets. History has already consumed them.
#[derive(Default)]
struct Preview {
    packets: VecDeque<RawPacket>,
    bytes: usize,
    metrics: Metrics,
}

impl Preview {
    fn publish(&mut self, batch: &mut DiskBatch, stats: &mut Metrics, eco: bool) {
        let frames = if eco { 4096 } else { 8192 };
        let limit = if eco { 8 * MIB } else { 16 * MIB };
        for pkt in batch.packets.drain(..) {
            self.bytes += pkt.data.len();
            self.packets.push_back(pkt);
            while self.packets.len() > frames || self.bytes > limit {
                self.bytes -= self.packets.pop_front().unwrap().data.len();
                stats.skipped += 1;
            }
        }
        self.metrics = stats.clone();
    }
}

#[cfg(target_os = "macos")]
mod attribution;

fn run(rx: mpsc::Receiver<Batch>, shared: Arc<Shared>, mut archive: Option<Store>, local: bool) {
    let preview = Arc::new(Mutex::new(Preview::default()));
    let (done, finished) = mpsc::channel::<()>();
    let analyzer = {
        let output = shared.clone();
        let inbox = preview.clone();
        thread::spawn(move || analyze(inbox, output, finished))
    };
    let mut stats = Metrics::default();
    let mut disk = DiskBatch::default();
    let mut scratch = Vec::new();
    #[cfg(target_os = "macos")]
    let mut processes = local.then(attribution::Snapshots::new);
    #[cfg(not(target_os = "macos"))]
    let _ = local;
    let mut high_until = Instant::now();
    loop {
        let end = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(mut batch) => {
                let queued = shared.queue_bytes.fetch_sub(batch.bytes, Relaxed);
                if queued > MIB
                    || (disk.bytes + batch.bytes >= MIB / 2
                        && disk.since.elapsed() < Duration::from_millis(100))
                {
                    high_until = Instant::now() + Duration::from_secs(1);
                }
                #[cfg(target_os = "macos")]
                if let Some(processes) = &mut processes {
                    processes.request(
                        &batch.packets,
                        shared.background.load(Relaxed),
                        shared.eco.load(Relaxed),
                    );
                }
                for pkt in &mut batch.packets {
                    stats.total += 1;
                    pkt.id = wirefin_core::PacketId(stats.total);
                }
                disk.bytes += batch.bytes;
                disk.packets.append(&mut batch.packets);
                false
            }
            Err(mpsc::RecvTimeoutError::Timeout) => false,
            Err(mpsc::RecvTimeoutError::Disconnected) => true,
        };
        let eco = shared.eco.load(Relaxed);
        // Publish the initial view promptly. A background refresh spans several writes.
        let coalesce =
            eco || Instant::now() < high_until || (disk.written && shared.background.load(Relaxed));
        if disk.ready(end, coalesce) {
            #[cfg(target_os = "macos")]
            if let Some(processes) = &mut processes {
                processes.attribute(&mut disk.packets, end);
            }
            let n = disk.packets.len() as u64;
            if let Some(store) = &archive {
                let result = store.lock().unwrap().append_buffered(
                    &disk.packets,
                    !disk.written,
                    &mut scratch,
                );
                match result {
                    Ok((bytes, rotated, trimmed)) => {
                        // A batch larger than the entire ring can evict its own prefix.
                        stats.archived += n - trimmed;
                        stats.unarchived += trimmed;
                        stats.disk = bytes / MIB;
                        stats.rotated |= rotated;
                    }
                    Err(_) => {
                        stats.disk_error = true;
                        archive = None;
                    }
                }
            }
            if archive.is_none() && stats.disk_error {
                stats.unarchived += n;
            }
            preview.lock().unwrap().publish(&mut disk, &mut stats, eco);
            disk.reset();
        }
        if end {
            break;
        }
    }
    drop(done);
    analyzer.join().expect("live analysis worker");
}

// A single consumer parses only frames still visible at refresh time. Never hold
// the writer's lock during dissection, process discovery, or flow finalization.
fn analyze(preview: Arc<Mutex<Preview>>, shared: Arc<Shared>, finished: mpsc::Receiver<()>) {
    let mut analyzer = LiveAnalyzer::default();
    let mut system = System::new();
    let pid = sysinfo::Pid::from_u32(std::process::id());
    let mut resource_time = Instant::now() - Duration::from_secs(2);
    let mut usage = (0., 0);
    let mut was_background = false;
    let mut last = Instant::now();
    let mut interval = Duration::from_millis(400);
    let mut recent = 0;
    let mut skipped = 0;
    loop {
        let end = matches!(
            finished.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
        let background = shared.background.load(Relaxed);
        let eco = shared.eco.load(Relaxed);
        if !end && !(was_background && !background) && last.elapsed() < interval {
            continue;
        }
        if !end && !shared.pending.lock().unwrap().is_empty() {
            continue;
        }
        let (packets, mut stats) = {
            let mut inbox = preview.lock().unwrap();
            if !end && inbox.metrics.total == 0 {
                continue;
            }
            inbox.bytes = 0;
            (std::mem::take(&mut inbox.packets), inbox.metrics.clone())
        };
        if stats.skipped != skipped {
            // Do not join a request to a response across a missing time range.
            analyzer.discard_window();
            skipped = stats.skipped;
        }
        for p in packets {
            analyzer.push(&p, p.id.0);
        }
        let rate = (stats.total - recent) as f64 / last.elapsed().as_secs_f64();
        recent = stats.total;
        last = Instant::now();
        was_background = background;
        interval = Duration::from_millis(if background {
            if eco { 12000 } else { 8000 }
        } else if eco || rate > 8000. {
            2000
        } else if rate > 1500. {
            1200
        } else {
            800
        });
        if resource_time.elapsed() >= Duration::from_secs(2) {
            system.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[pid]),
                ProcessRefreshKind::new().with_cpu().with_memory(),
            );
            if let Some(p) = system.process(pid) {
                usage = (p.cpu_usage(), p.memory() / MIB as u64);
            }
            resource_time = Instant::now();
        }
        (stats.cpu, stats.rss) = usage;
        stats.kernel = shared
            .kernel_known
            .load(Relaxed)
            .then(|| shared.kernel.load(Relaxed));
        stats.queue = shared.lost.load(Relaxed);
        let update = Update {
            metrics: stats,
            changes: analyzer.changes(),
        };
        shared.pending.lock().unwrap().push(update);
        if end {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn throughput_tracks_two_seconds_and_keeps_final_total() {
        let mut traffic = Traffic::default();
        let start = Instant::now();
        for (secs, bytes, rate) in [
            (0, 0, 0.),
            (1, 1024, 1024.),
            (2, 4096, 2048.),
            (3, 4096, 1536.),
            (5, 4096, 0.),
        ] {
            traffic.observe(start + Duration::from_secs(secs), bytes, true);
            assert_eq!(traffic.bytes_per_sec, rate);
        }
        traffic.observe(start + Duration::from_secs(6), 8192, false);
        assert_eq!(traffic.total, 8192);
        assert_eq!(traffic.bytes_per_sec, 0.);
        assert!(traffic.samples.is_empty());
    }

    #[test]
    fn saturated_reader_counts_drops_once_and_releases_retry_bytes() {
        let (sender, rx) = mpsc::sync_channel(1);
        let shared = Arc::new(Shared::default());
        let mut feed = Feed {
            local: true,
            shared: shared.clone(),
            sender: Some(sender),
            worker: None,
            kernel: 0,
        };
        let packets = wirefin_analyzer::build_demo_packets();
        feed.send(packets.clone(), Some(u32::MAX));
        let queued = shared.queue_bytes.load(Relaxed);
        feed.send(packets.clone(), Some(2));
        assert_eq!(
            shared.captured_bytes.load(Relaxed),
            2 * packets.iter().map(|p| p.data.len() as u64).sum::<u64>()
        );
        assert_eq!(shared.kernel.load(Relaxed), u32::MAX as u64 + 3);
        assert_eq!(feed.kernel, u32::MAX as u64 + 3);
        assert_eq!(shared.lost.load(Relaxed), packets.len() as u64);
        assert_eq!(shared.queue_bytes.load(Relaxed), queued);
        let first = rx.try_recv().unwrap();
        assert_eq!(first.packets.len(), packets.len());
        shared.queue_bytes.fetch_sub(first.bytes, Relaxed);
        drop(rx);
        feed.send(packets.clone(), None);
        assert_eq!(shared.lost.load(Relaxed), 2 * packets.len() as u64);
        assert_eq!(shared.queue_bytes.load(Relaxed), 0);
    }

    #[test]
    fn shared_feed_separates_nodes_and_assigns_session_packet_ids() {
        let (mut live, mut feed) = Live::start(false, None);
        let mut packets = wirefin_analyzer::build_demo_packets();
        for node in ["gateway", "backend"] {
            for pkt in &mut packets {
                pkt.capture_node = Some(node.to_string());
                pkt.iface = Some("eth0".into());
            }
            feed.send(packets.clone(), None);
        }
        drop(feed);
        let updates = live.drain();
        let mut nodes = std::collections::HashSet::new();
        let mut ids = std::collections::HashSet::new();
        for flow in updates.iter().flat_map(|u| &u.changes.updated) {
            nodes.insert(flow.capture_node.as_deref().unwrap());
            for pkt in flow.stages.iter().flat_map(|s| &s.packets) {
                assert!(ids.insert(pkt.id));
            }
        }
        assert_eq!(nodes.len(), 2);
        assert!(!ids.is_empty());
        assert_eq!(
            updates.last().unwrap().metrics.total,
            packets.len() as u64 * 2
        );
    }

    #[test]
    fn disk_batch_flushes_on_limit_deadline_and_stop() {
        let mut buf = DiskBatch::default();
        assert!(!buf.ready(true, false));
        buf.packets = wirefin_analyzer::build_demo_packets();
        buf.since = Instant::now();
        assert!(!buf.ready(false, false));
        assert!(buf.ready(true, false));
        buf.bytes = 512 * 1024;
        assert!(buf.ready(false, false));
        assert!(!buf.ready(false, true));
        buf.bytes = 2 * MIB;
        assert!(buf.ready(false, true));
        buf.bytes = 1;
        buf.since -= Duration::from_millis(501);
        assert!(buf.ready(false, false));
        assert!(!buf.ready(false, true));
        buf.since -= Duration::from_millis(1000);
        assert!(buf.ready(false, true));
        buf.reset();
        assert!(!buf.ready(true, false));
        assert!(buf.written);
    }

    #[test]
    fn preview_pressure_preserves_export_and_accounts_for_missing_store() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            crate::history::Archive::open(dir.path().join("frames"), 8 * MIB as u64).unwrap();
        let demo = wirefin_analyzer::build_demo_packets();
        let (mut live, mut feed) = Live::start(false, Some(store.clone()));
        live.set_eco(true);
        // Block refresh like a stalled UI, then drain on disconnect.
        live.shared.pending.lock().unwrap().push(Update {
            metrics: Metrics::default(),
            changes: FlowChanges::default(),
        });
        feed.send(demo.iter().cycle().take(9000).cloned().collect(), Some(0));
        drop(feed);
        let m = live.drain().pop().unwrap().metrics;
        assert_eq!(
            (m.total, m.archived, m.unarchived, m.skipped, m.drops()),
            (9000, 9000, 0, 9000 - 4096, 0)
        );
        let out = dir.path().join("export.pcapng");
        crate::history::scan(&store, None, false, Some(&out), |_| true, false).unwrap();
        assert_eq!(
            wirefin_analyzer::read_capture(&std::fs::read(out).unwrap())
                .unwrap()
                .len(),
            9000
        );
        let (mut live, mut feed) = Live::start(false, None);
        feed.send(demo.clone(), None);
        drop(feed);
        let m = live.drain().pop().unwrap().metrics;
        assert!(!m.disk_error);
        assert_eq!(m.total, demo.len() as u64);
        assert_eq!((m.unarchived, m.archived), (0, 0));
    }

    #[test]
    fn final_drain_and_private_multisection_archive() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::history::Archive::open(dir.path().join("frames"), 1048576).unwrap();
        let (mut live, mut feed) = Live::start(false, Some(store));
        let demo = wirefin_analyzer::build_demo_packets();
        live.set_background(true);
        feed.set_remote_bytes(123456);
        feed.send(demo.clone(), Some(3));
        feed.send(demo.clone(), Some(4));
        drop(feed);
        live.sample_traffic(false);
        assert_eq!(live.traffic.total, 123456);
        let updates = live.drain();
        let last = &updates.last().unwrap().metrics;
        assert_eq!(last.total, 2 * demo.len() as u64);
        assert_eq!(last.drops(), 4);
        drop(live);
        let path = dir.path().join("frames");
        let store = crate::history::Archive::open(path.clone(), 1048576).unwrap();
        let out = dir.path().join("dump.pcapng");
        crate::history::scan(&store, None, false, Some(&out), |_| true, false).unwrap();
        assert_eq!(
            wirefin_analyzer::read_capture(&std::fs::read(out).unwrap())
                .unwrap()
                .len(),
            demo.len() * 2
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub fn read_local(
    names: Vec<String>,
    filter: String,
    stop: &std::sync::atomic::AtomicBool,
    feed: &mut Feed,
) -> Result<(), String> {
    let mut group = wirefin_capture::local::LocalSources::start(
        names,
        filter,
        wirefin_capture::CaptureConfig::default().snaplen,
        true,
    )?;
    // Drain full queues without sleeping. Let the OS batch sparse traffic.
    let mut wait_ms = 16;
    while !stop.load(Relaxed) {
        let (batch, drops) = group.poll()?;
        if batch.is_empty() {
            thread::sleep(Duration::from_millis(wait_ms));
            wait_ms = (wait_ms * 2).min(64);
        } else {
            wait_ms = if batch.len() >= wirefin_capture::DEFAULT_MAX_BATCH_SIZE {
                2
            } else {
                24
            };
            feed.send(batch, drops)
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
#[test]
#[ignore = "opens lo0 via BPF and runs local curl and nc clients"]
fn local_client_attribution() {
    use std::net::TcpListener;
    use std::process::{Command, Stdio};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut sources = wirefin_capture::local::LocalSources::start(
        vec!["lo0".into()],
        format!("tcp port {port}"),
        256,
        true,
    )
    .unwrap();
    let (mut live, mut feed) = Live::start(true, None);
    let mut expected = Vec::new();
    let mut clients = Vec::new();
    for name in ["curl", "nc", "curl", "nc"] {
        let mut cmd = Command::new(format!("/usr/bin/{name}"));
        if name == "curl" {
            cmd.args([
                "-q",
                "--noproxy",
                "*",
                "--max-time",
                "6",
                &format!("http://127.0.0.1:{port}/"),
            ]);
        } else {
            cmd.args(["-w", "6", "127.0.0.1", &port.to_string()]);
        }
        let child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let (socket, peer) = loop {
            if let Ok(pair) = listener.accept() {
                break pair;
            }
            assert!(Instant::now() < deadline, "client failed to connect");
            thread::sleep(Duration::from_millis(5));
        };
        expected.push((peer.port(), name, child.id()));
        clients.push((child, socket));
        let until = Instant::now() + Duration::from_millis(220);
        while Instant::now() < until {
            let (batch, drops) = sources.poll().unwrap();
            if !batch.is_empty() {
                feed.send(batch, drops);
            }
            thread::sleep(Duration::from_millis(8));
        }
    }
    drop(feed);
    for (mut child, _) in clients {
        let _ = child.kill();
        child.wait().unwrap();
    }
    let updates = live.drain();
    let metrics = &updates.last().unwrap().metrics;
    eprintln!(
        "lo0 tcp port {port}: {} packets, {} drops",
        metrics.total,
        metrics.drops()
    );
    let mut hits = 0;
    for (local, name, pid) in expected {
        let process = updates
            .iter()
            .rev()
            .flat_map(|u| &u.changes.updated)
            .find(|f| [f.key.client.port, f.key.server.port].contains(&local))
            .and_then(|f| f.process.as_ref());
        eprintln!("port {local} expected {name}({pid}), got {process:?}");
        if process.is_some_and(|p| {
            p.pid == pid
                && p.name == name
                && p.exe_path.as_deref() == Some(&format!("/usr/bin/{name}"))
        }) {
            hits += 1;
        }
    }
    assert_eq!(hits, 4);
}

#[cfg(test)]
#[test]
#[ignore = "paced synthetic replay into a temporary archive"]
fn replay_pressure() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::history::Archive::open(dir.path().join("frames"), 100 * MIB as u64).unwrap();
    let (mut live, mut feed) = Live::start(true, Some(store.clone()));
    live.set_background(true);
    live.set_eco(std::env::var_os("WF_ECO").is_some());
    let demo = wirefin_analyzer::build_demo_packets();
    let n = std::env::var("WF_BATCH")
        .unwrap_or("192".into())
        .parse::<usize>()
        .unwrap();
    let start = Instant::now();
    let mut updates = 0;
    for i in 0..3000 {
        let batch = (0..n)
            .map(|j| {
                let mut p = demo[(i * n + j) % demo.len()].clone();
                p.timestamp_ns += i as u64 * 2_000_000;
                p.process = None;
                p.iface = Some("test".into());
                p
            })
            .collect();
        feed.send(batch, Some(0));
        if i % 200 == 0 {
            updates += live.drain().len();
        }
        thread::sleep(
            (start + Duration::from_millis(2 * (i as u64 + 1)))
                .saturating_duration_since(Instant::now()),
        );
    }
    drop(feed);
    let drained = start.elapsed();
    let delta = live.drain();
    let m = &delta.last().unwrap().metrics;
    eprintln!(
        "REPLAY input={} received={} lost={} elapsed={:?} updates={} disk={} MiB",
        3000 * n,
        m.total,
        m.drops(),
        drained,
        updates,
        m.disk
    );
    assert_eq!(3000 * n as u64, m.total + m.drops());
    eprintln!(
        "archived={} skipped={} unarchived={}",
        m.archived, m.skipped, m.unarchived
    );
    assert_eq!(m.archived, m.total);
    assert!(!m.disk_error);
}

#[cfg(all(test, target_os = "macos"))]
#[test]
#[ignore = "requires local BPF access and a loopback UDP generator"]
fn loopback_pressure() {
    let port = std::env::var("WF_TEST_PORT")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = crate::history::Archive::open(dir.path().join("frames"), 100 * MIB as u64).unwrap();
    let (mut live, mut feed) = Live::start(true, Some(store));
    live.set_background(true);
    let stop = Arc::new(AtomicBool::new(false));
    let done = stop.clone();
    let reader = thread::spawn(move || {
        read_local(
            vec!["lo0".into()],
            format!("udp dst port {port}"),
            &done,
            &mut feed,
        )
        .unwrap();
    });
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(400));
        live.drain();
    }
    stop.store(true, Relaxed);
    reader.join().unwrap();
    let m = live.drain().pop().unwrap().metrics;
    eprintln!(
        "LOOP total={} kernel={:?} queue={} disk={} MiB",
        m.total, m.kernel, m.queue, m.disk
    );
    eprintln!("archived={} skipped={}", m.archived, m.skipped);
    assert_eq!(m.archived, m.total);
    assert!(m.total > 0 && !m.disk_error);
}
