//! Deterministic replay packet source for stress tests and permission-free demos.

use wirefin_core::{CoreError, RawPacket};

use crate::source::{CaptureStatus, PacketSource};

/// Replays a pre-loaded slice of `RawPacket` items in bounded batches.
#[derive(Debug)]
pub struct ReplaySource {
    name: String,
    packets: Vec<RawPacket>,
    cursor: usize,
    status: CaptureStatus,
}

impl ReplaySource {
    pub fn new(name: impl Into<String>, packets: Vec<RawPacket>) -> Self {
        Self {
            name: name.into(),
            packets,
            cursor: 0,
            status: CaptureStatus::Idle,
        }
    }

    pub fn remaining(&self) -> usize {
        self.packets.len().saturating_sub(self.cursor)
    }

    pub fn is_exhausted(&self) -> bool {
        self.cursor >= self.packets.len()
    }

    pub fn rewind(&mut self) {
        self.cursor = 0;
    }
}

impl PacketSource for ReplaySource {
    fn name(&self) -> &str {
        &self.name
    }

    fn start(&mut self) -> Result<(), CoreError> {
        self.status = CaptureStatus::Running;
        Ok(())
    }

    fn stop(&mut self) {
        self.status = CaptureStatus::Stopped;
    }

    fn status(&self) -> &CaptureStatus {
        &self.status
    }

    fn poll_batch(&mut self, max_packets: usize) -> Vec<RawPacket> {
        if self.status != CaptureStatus::Running || max_packets == 0 || self.is_exhausted() {
            return Vec::new();
        }
        let end = (self.cursor + max_packets).min(self.packets.len());
        let batch = self.packets[self.cursor..end].to_vec();
        self.cursor = end;
        if self.is_exhausted() {
            self.status = CaptureStatus::Stopped;
        }
        batch
    }
}
