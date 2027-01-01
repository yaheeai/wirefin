//! Coalesce libproc scans without making capture wait for a process list.
use super::*;
use wirefin_capture::ProcessIndex;

pub(super) struct Snapshots {
    tx: Option<SyncSender<()>>,
    worker: Option<thread::JoinHandle<()>>,
    current: Arc<Mutex<Option<Arc<ProcessIndex>>>>,
    last: Option<Instant>,
}

impl Snapshots {
    pub(super) fn new() -> Self {
        let (tx, rx) = mpsc::sync_channel(1);
        let current = Arc::new(Mutex::new(None));
        let result = current.clone();
        let worker = thread::spawn(move || {
            while rx.recv().is_ok() {
                let mut index = ProcessIndex::default();
                index.refresh();
                let old = result.lock().unwrap().replace(Arc::new(index));
                drop(old);
            }
        });
        Self {
            tx: Some(tx),
            worker: Some(worker),
            current,
            last: None,
        }
    }

    pub(super) fn request(&mut self, packets: &[RawPacket], background: bool, eco: bool) {
        let interval = Duration::from_secs(if eco {
            8
        } else if background {
            4
        } else {
            1
        });
        let min = Duration::from_millis(if background || eco { 500 } else { 100 });
        if let Some(last) = self.last {
            let age = last.elapsed();
            if age < min || (age < interval && !ProcessIndex::has_syn(packets)) {
                return;
            }
        }
        if self.tx.as_ref().unwrap().try_send(()).is_ok() {
            self.last = Some(Instant::now());
        }
    }

    fn finish(&mut self) {
        self.tx.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }

    pub(super) fn attribute(&mut self, packets: &mut [RawPacket], end: bool) {
        if end {
            self.finish();
        }
        let snapshot = self.current.lock().unwrap().clone();
        if let Some(index) = snapshot {
            for p in packets {
                if p.process.is_none() {
                    p.process = index.lookup_for_frame(&p.data, p.link_type);
                }
            }
        }
    }
}
impl Drop for Snapshots {
    fn drop(&mut self) {
        self.finish();
    }
}
