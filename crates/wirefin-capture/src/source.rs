//! Unified `PacketSource` trait and 60-80ms UI batch coalescer.

use std::time::{Duration, Instant};

use wirefin_core::{CoreError, RawPacket};

/// Default UI batch flush interval (70ms, inside the 60-80ms spec).
pub const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_millis(70);

/// Default maximum packets delivered in a single coalesced UI batch.
pub const DEFAULT_MAX_BATCH_SIZE: usize = 256;

/// Live or replay capture configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureConfig {
    pub iface: String,
    pub bpf_filter: String,
    pub snaplen: u32,
    pub promisc: bool,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            iface: "en0".to_string(),
            bpf_filter: "not port 5353".to_string(),
            snaplen: 65_535,
            promisc: false,
        }
    }
}

/// Runtime lifecycle state of a capture session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureStatus {
    Idle,
    Running,
    Paused,
    Stopped,
    PermissionRequired { hint: String },
    Error(String),
}

/// Common abstraction over live OS capture backends and deterministic replay sources.
pub trait PacketSource {
    fn name(&self) -> &str;
    fn start(&mut self) -> Result<(), CoreError>;
    fn stop(&mut self);
    fn status(&self) -> &CaptureStatus;
    /// Drains up to `max_packets` available packets without blocking the UI thread.
    fn poll_batch(&mut self, max_packets: usize) -> Vec<RawPacket>;
}

/// Coalesces high-rate packet arrivals so the GPUI layer refreshes at most every ~70ms.
#[derive(Debug)]
pub struct BatchAccumulator {
    flush_interval: Duration,
    max_batch_size: usize,
    buffer: Vec<RawPacket>,
    last_flush: Instant,
}

impl BatchAccumulator {
    pub fn new(flush_interval: Duration, max_batch_size: usize) -> Self {
        Self {
            flush_interval,
            max_batch_size: max_batch_size.max(1),
            buffer: Vec::new(),
            last_flush: Instant::now(),
        }
    }

    pub fn pending(&self) -> usize {
        self.buffer.len()
    }

    pub fn push(&mut self, packet: RawPacket) {
        self.buffer.push(packet);
    }

    /// Returns a drained batch if either the buffer reached `max_batch_size` or
    /// `flush_interval` has elapsed with pending packets.
    pub fn flush_if_due(&mut self, now: Instant) -> Option<Vec<RawPacket>> {
        if self.buffer.is_empty() {
            return None;
        }
        let full = self.buffer.len() >= self.max_batch_size;
        let elapsed = now.duration_since(self.last_flush) >= self.flush_interval;
        if full || elapsed {
            self.last_flush = now;
            Some(std::mem::take(&mut self.buffer))
        } else {
            None
        }
    }

    /// Immediately drains all remaining packets regardless of timer state.
    pub fn force_flush(&mut self) -> Option<Vec<RawPacket>> {
        if self.buffer.is_empty() {
            None
        } else {
            self.last_flush = Instant::now();
            Some(std::mem::take(&mut self.buffer))
        }
    }
}

impl Default for BatchAccumulator {
    fn default() -> Self {
        Self::new(DEFAULT_FLUSH_INTERVAL, DEFAULT_MAX_BATCH_SIZE)
    }
}
