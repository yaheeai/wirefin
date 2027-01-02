//! Socket-to-process attribution for local live capture.
//!
//! On macOS a `libproc` scan walks every process and can take tens of milliseconds.
//! The scan runs on its own thread and publishes immutable snapshots, so the capture
//! reader never waits for a process list. Other platforms compile to a no-op.

use wirefin_core::RawPacket;

#[cfg(target_os = "macos")]
mod imp {
    use super::RawPacket;
    use std::sync::mpsc::{self, SyncSender};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};
    use wirefin_capture::ProcessIndex;

    /// A new TCP handshake refreshes sooner than idle traffic.
    const MIN_INTERVAL: Duration = Duration::from_millis(100);
    const IDLE_INTERVAL: Duration = Duration::from_secs(1);

    pub struct Snapshots {
        tx: Option<SyncSender<()>>,
        worker: Option<thread::JoinHandle<()>>,
        current: Arc<Mutex<Option<Arc<ProcessIndex>>>>,
        last: Option<Instant>,
    }

    impl Snapshots {
        pub fn new() -> Self {
            let (tx, rx) = mpsc::sync_channel(1);
            let current = Arc::new(Mutex::new(None));
            let result = Arc::clone(&current);
            let worker = thread::spawn(move || {
                while rx.recv().is_ok() {
                    let mut index = ProcessIndex::default();
                    index.refresh();
                    if let Ok(mut slot) = result.lock() {
                        *slot = Some(Arc::new(index));
                    }
                }
            });
            Self {
                tx: Some(tx),
                worker: Some(worker),
                current,
                last: None,
            }
        }

        fn request(&mut self, packets: &[RawPacket]) {
            if let Some(last) = self.last {
                let age = last.elapsed();
                if age < MIN_INTERVAL || (age < IDLE_INTERVAL && !ProcessIndex::has_syn(packets)) {
                    return;
                }
            }
            if self.tx.as_ref().is_some_and(|tx| tx.try_send(()).is_ok()) {
                self.last = Some(Instant::now());
            }
        }

        /// Schedules a scan when the batch warrants one, then labels packets from the
        /// latest finished snapshot.
        pub fn attribute(&mut self, packets: &mut [RawPacket]) {
            self.request(packets);
            let snapshot = self.current.lock().ok().and_then(|slot| slot.clone());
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
            self.tx.take();
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::RawPacket;

    pub struct Snapshots;

    impl Snapshots {
        pub fn new() -> Self {
            Self
        }

        pub fn attribute(&mut self, _packets: &mut [RawPacket]) {}
    }
}

pub use imp::Snapshots;
