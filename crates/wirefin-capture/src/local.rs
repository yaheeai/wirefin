use crate::{CaptureConfig, CaptureStatus, DEFAULT_MAX_BATCH_SIZE, LibpcapSource, PacketSource};
use wirefin_core::RawPacket;
/// Open both handles before publishing any packets. Dropping the group closes both.
pub struct LocalSources {
    sources: Vec<LibpcapSource>,
    id: u64,
}
impl LocalSources {
    pub fn start(
        names: Vec<String>,
        filter: String,
        snaplen: u32,
        deferred: bool,
    ) -> Result<Self, String> {
        if names.is_empty()
            || names.len() > 2
            || names.iter().any(String::is_empty)
            || (names.len() == 2 && names[0] == names[1])
        {
            return Err("Expected one or two distinct capture interfaces".into());
        }
        #[cfg(not(target_os = "macos"))]
        let _ = deferred;
        let mut sources = Vec::new();
        for iface in names {
            let mut src = LibpcapSource::new(CaptureConfig {
                iface: iface.clone(),
                bpf_filter: filter.clone(),
                snaplen,
                promisc: false,
            });
            #[cfg(target_os = "macos")]
            if deferred {
                src.defer_attribution();
            }
            src.start().map_err(|e| format!("{iface}: {e}"))?;
            sources.push(src);
        }
        Ok(Self { sources, id: 0 })
    }
    pub fn poll(&mut self) -> Result<(Vec<RawPacket>, Option<u32>), String> {
        let sources = &mut self.sources;
        let mut batch = Vec::new();
        for src in sources.iter_mut() {
            batch.extend(src.poll_batch(DEFAULT_MAX_BATCH_SIZE));
            match src.status() {
                CaptureStatus::Running | CaptureStatus::Paused => {}
                CaptureStatus::Error(msg) | CaptureStatus::PermissionRequired { hint: msg } => {
                    return Err(msg.clone());
                }
                _ => return Err("Capture stopped".into()),
            }
        }
        if batch.is_empty() {
            return Ok((batch, None));
        }
        if sources.len() > 1 {
            batch.sort_by_key(|p| p.timestamp_ns);
        }
        for p in &mut batch {
            self.id += 1;
            p.id = wirefin_core::PacketId(self.id);
        }
        #[cfg(unix)]
        let drops = sources
            .iter()
            .try_fold(0u32, |n, s| s.kernel_drops().map(|d| n.wrapping_add(d)));
        #[cfg(windows)]
        let drops = None;
        Ok((batch, drops))
    }
}
