//! Incremental, streaming PCAP and PCAPNG reader over any `std::io::Read`.
//!
//! Used by remote SSH capture (`tcpdump -U -w -` / `dumpcap -w -`) to decode
//! live packet streams without buffering the full capture in memory.

use std::io::{ErrorKind, Read};
use std::sync::Arc;

use wirefin_core::{CoreError, LinkType, PacketId, RawPacket};

/// Maximum accepted captured packet length for classic PCAP and PCAPNG EPB frames (1 MiB).
pub const MAX_PACKET_LEN: usize = 1_048_576;

/// Maximum accepted PCAPNG block total length (4 MiB).
pub const MAX_PCAPNG_BLOCK_LEN: usize = 4 * 1024 * 1024;

const PCAP_MAGIC_BE_USEC: [u8; 4] = [0xa1, 0xb2, 0xc3, 0xd4];
const PCAP_MAGIC_LE_USEC: [u8; 4] = [0xd4, 0xc3, 0xb2, 0xa1];
const PCAP_MAGIC_BE_NSEC: [u8; 4] = [0xa1, 0xb2, 0x3c, 0x4d];
const PCAP_MAGIC_LE_NSEC: [u8; 4] = [0x4d, 0x3c, 0xb2, 0xa1];

const PCAPNG_SHB_MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];
const PCAPNG_BOM_LE: [u8; 4] = [0x4d, 0x3c, 0x2b, 0x1a];
const PCAPNG_BOM_BE: [u8; 4] = [0x1a, 0x2b, 0x3c, 0x4d];

const BLOCK_TYPE_IDB: u32 = 0x0000_0001;
const BLOCK_TYPE_SPB: u32 = 0x0000_0003;
const BLOCK_TYPE_EPB: u32 = 0x0000_0006;
const BLOCK_TYPE_DSB: u32 = 0x0000_000a;
const BLOCK_TYPE_SHB: u32 = 0x0a0d_0d0a;

const DSB_SECRETS_TYPE_TLS_KEY_LOG: u32 = 0x544c_534b; // "TLSK"

const IDB_OPT_IF_NAME: u16 = 2;
const IDB_OPT_IF_TSRESOL: u16 = 9;

#[derive(Debug, Clone, Copy)]
enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    #[inline]
    fn read_u16(self, bytes: &[u8]) -> u16 {
        let arr: [u8; 2] = [bytes[0], bytes[1]];
        match self {
            Self::Little => u16::from_le_bytes(arr),
            Self::Big => u16::from_be_bytes(arr),
        }
    }

    #[inline]
    fn read_u32(self, bytes: &[u8]) -> u32 {
        let arr: [u8; 4] = [bytes[0], bytes[1], bytes[2], bytes[3]];
        match self {
            Self::Little => u32::from_le_bytes(arr),
            Self::Big => u32::from_be_bytes(arr),
        }
    }
}

/// Timestamp resolution descriptor parsed from PCAPNG `if_tsresol` (default `10^-6`).
#[derive(Debug, Clone, Copy)]
struct TsResol {
    base_is_2: bool,
    exponent: u8,
}

impl Default for TsResol {
    fn default() -> Self {
        Self {
            base_is_2: false,
            exponent: 6,
        }
    }
}

impl TsResol {
    fn from_option_byte(byte: u8) -> Self {
        if byte & 0x80 != 0 {
            Self {
                base_is_2: true,
                exponent: byte & 0x7f,
            }
        } else {
            Self {
                base_is_2: false,
                exponent: byte,
            }
        }
    }

    /// Converts a 64-bit interface timestamp counter to nanoseconds since Unix epoch.
    fn to_nanos(self, raw_ts: u64) -> u64 {
        let ts = u128::from(raw_ts);
        let ns = if self.base_is_2 {
            let denom = 1u128.checked_shl(u32::from(self.exponent));
            match denom {
                Some(d) if d > 0 => ts.saturating_mul(1_000_000_000) / d,
                _ => 0,
            }
        } else if self.exponent <= 9 {
            let scale = 10u128.pow(u32::from(9 - self.exponent));
            ts.saturating_mul(scale)
        } else {
            let div = 10u128.checked_pow(u32::from(self.exponent - 9));
            match div {
                Some(d) if d > 0 => ts / d,
                _ => 0,
            }
        };
        ns.min(u128::from(u64::MAX)) as u64
    }
}

#[derive(Debug)]
struct PcapngInterface {
    name: String,
    link_type: LinkType,
    ts_resol: TsResol,
}

#[derive(Debug)]
enum StreamFormat {
    Uninitialized,
    ClassicPcap {
        order: ByteOrder,
        nano: bool,
        link_type: LinkType,
    },
    Pcapng {
        order: ByteOrder,
        interfaces: Vec<PcapngInterface>,
    },
}

/// Incremental, streaming PCAP / PCAPNG packet reader over any `R: Read`.
pub struct StreamingPcapReader<R: Read> {
    reader: R,
    next_id: u64,
    iface_label: Option<String>,
    capture_node: Option<String>,
    format: StreamFormat,
    pending_keylogs: Vec<String>,
}

impl<R: Read> StreamingPcapReader<R> {
    /// Creates a new streaming reader starting packet IDs at `start_packet_id`.
    pub fn new(reader: R, start_packet_id: u64, iface_label: Option<String>) -> Self {
        Self {
            reader,
            next_id: start_packet_id,
            iface_label,
            capture_node: None,
            format: StreamFormat::Uninitialized,
            pending_keylogs: Vec::new(),
        }
    }

    /// Tags every emitted [`RawPacket`] with the given multi-node capture vantage label.
    pub fn with_capture_node(mut self, capture_node: Option<String>) -> Self {
        self.capture_node = capture_node;
        self
    }

    /// Drains any TLS keylog lines extracted from PCAPNG Decryption Secrets Blocks (DSB).
    pub fn drain_keylog_secrets(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending_keylogs)
    }

    /// Returns `true` once a valid PCAP or PCAPNG stream header has been parsed.
    pub fn has_header(&self) -> bool {
        !matches!(self.format, StreamFormat::Uninitialized)
    }

    /// Reads the next decoded `RawPacket` from the stream.
    ///
    /// Returns `Ok(None)` on a clean EOF at a packet or block boundary.
    pub fn next_packet(&mut self) -> Result<Option<RawPacket>, CoreError> {
        if matches!(self.format, StreamFormat::Uninitialized) {
            if !self.detect_format()? {
                return Ok(None);
            }
        }

        match &mut self.format {
            StreamFormat::Uninitialized => Ok(None),
            StreamFormat::ClassicPcap {
                order,
                nano,
                link_type,
            } => {
                let order = *order;
                let nano = *nano;
                let link_type = *link_type;
                self.read_classic_packet(order, nano, link_type)
            }
            StreamFormat::Pcapng { .. } => self.read_pcapng_packet(),
        }
    }

    fn detect_format(&mut self) -> Result<bool, CoreError> {
        let mut magic = [0u8; 4];
        if !read_exact_or_eof(&mut self.reader, &mut magic)? {
            return Ok(false);
        }

        if magic == PCAP_MAGIC_BE_USEC
            || magic == PCAP_MAGIC_LE_USEC
            || magic == PCAP_MAGIC_BE_NSEC
            || magic == PCAP_MAGIC_LE_NSEC
        {
            let (order, nano) = match magic {
                PCAP_MAGIC_BE_USEC => (ByteOrder::Big, false),
                PCAP_MAGIC_LE_USEC => (ByteOrder::Little, false),
                PCAP_MAGIC_BE_NSEC => (ByteOrder::Big, true),
                PCAP_MAGIC_LE_NSEC => (ByteOrder::Little, true),
                _ => unreachable!(),
            };
            let mut rest = [0u8; 20];
            read_exact_required(&mut self.reader, &mut rest)?;
            let dlt = order.read_u32(&rest[16..20]);
            self.format = StreamFormat::ClassicPcap {
                order,
                nano,
                link_type: LinkType::from_dlt(dlt),
            };
            return Ok(true);
        }

        if magic == PCAPNG_SHB_MAGIC {
            let order = self.consume_shb_after_magic()?;
            self.format = StreamFormat::Pcapng {
                order,
                interfaces: Vec::new(),
            };
            return Ok(true);
        }

        Err(CoreError::InvalidPacket(format!(
            "unrecognized PCAP/PCAPNG magic: {:02x} {:02x} {:02x} {:02x}",
            magic[0], magic[1], magic[2], magic[3]
        )))
    }

    fn consume_shb_after_magic(&mut self) -> Result<ByteOrder, CoreError> {
        let mut len_bytes = [0u8; 4];
        read_exact_required(&mut self.reader, &mut len_bytes)?;
        let mut bom = [0u8; 4];
        read_exact_required(&mut self.reader, &mut bom)?;

        let order = if bom == PCAPNG_BOM_LE {
            ByteOrder::Little
        } else if bom == PCAPNG_BOM_BE {
            ByteOrder::Big
        } else {
            return Err(CoreError::InvalidPacket(format!(
                "invalid PCAPNG SHB byte-order magic: {:02x} {:02x} {:02x} {:02x}",
                bom[0], bom[1], bom[2], bom[3]
            )));
        };

        let block_len = order.read_u32(&len_bytes) as usize;
        if !(28..=MAX_PCAPNG_BLOCK_LEN).contains(&block_len) {
            return Err(CoreError::InvalidPacket(format!(
                "invalid PCAPNG SHB block length: {block_len}"
            )));
        }

        skip_bytes(&mut self.reader, block_len - 12)?;
        Ok(order)
    }

    fn read_classic_packet(
        &mut self,
        order: ByteOrder,
        nano: bool,
        link_type: LinkType,
    ) -> Result<Option<RawPacket>, CoreError> {
        let mut hdr = [0u8; 16];
        if !read_exact_or_eof(&mut self.reader, &mut hdr)? {
            return Ok(None);
        }

        let ts_sec = u64::from(order.read_u32(&hdr[0..4]));
        let ts_sub = u64::from(order.read_u32(&hdr[4..8]));
        let incl_len = order.read_u32(&hdr[8..12]) as usize;
        let orig_len = order.read_u32(&hdr[12..16]);

        if incl_len > MAX_PACKET_LEN {
            return Err(CoreError::InvalidPacket(format!(
                "PCAP packet length {incl_len} exceeds max {MAX_PACKET_LEN}"
            )));
        }

        let mut payload = vec![0u8; incl_len];
        read_exact_required(&mut self.reader, &mut payload)?;

        let sub_ns = if nano {
            ts_sub
        } else {
            ts_sub.saturating_mul(1_000)
        };
        let timestamp_ns = ts_sec.saturating_mul(1_000_000_000).saturating_add(sub_ns);

        let id = PacketId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);

        Ok(Some(RawPacket {
            id,
            timestamp_ns,
            link_type,
            wire_len: orig_len,
            data: Arc::from(payload),
            process: None,
            iface: self
                .iface_label
                .as_deref()
                .and_then(|v| v.split(',').next())
                .map(str::to_owned),
            capture_node: self.capture_node.clone(),
        }))
    }

    fn pcapng_interface(&self, id: usize) -> Result<&PcapngInterface, CoreError> {
        match &self.format {
            StreamFormat::Pcapng { interfaces, .. } => interfaces.get(id).ok_or_else(|| {
                CoreError::InvalidPacket(format!("undefined PCAPNG interface {id}"))
            }),
            _ => unreachable!(),
        }
    }

    fn read_pcapng_packet(&mut self) -> Result<Option<RawPacket>, CoreError> {
        loop {
            let mut hdr = [0u8; 8];
            if !read_exact_or_eof(&mut self.reader, &mut hdr)? {
                return Ok(None);
            }

            // Concatenated PCAPNG section header can change endianness and reset interfaces.
            if hdr[0..4] == PCAPNG_SHB_MAGIC {
                let mut bom = [0u8; 4];
                read_exact_required(&mut self.reader, &mut bom)?;
                let order = if bom == PCAPNG_BOM_LE {
                    ByteOrder::Little
                } else if bom == PCAPNG_BOM_BE {
                    ByteOrder::Big
                } else {
                    return Err(CoreError::InvalidPacket(format!(
                        "invalid PCAPNG SHB byte-order magic: {:02x} {:02x} {:02x} {:02x}",
                        bom[0], bom[1], bom[2], bom[3]
                    )));
                };
                let block_len = order.read_u32(&hdr[4..8]) as usize;
                if !(28..=MAX_PCAPNG_BLOCK_LEN).contains(&block_len) {
                    return Err(CoreError::InvalidPacket(format!(
                        "invalid PCAPNG SHB block length: {block_len}"
                    )));
                }
                skip_bytes(&mut self.reader, block_len - 12)?;
                self.format = StreamFormat::Pcapng {
                    order,
                    interfaces: Vec::new(),
                };
                continue;
            }

            let order = match &self.format {
                StreamFormat::Pcapng { order, .. } => *order,
                _ => unreachable!(),
            };

            let block_type = order.read_u32(&hdr[0..4]);
            let block_len = order.read_u32(&hdr[4..8]) as usize;

            if block_type == BLOCK_TYPE_SHB {
                // Defensive branch in case endianness matched raw bytes.
                let mut bom = [0u8; 4];
                read_exact_required(&mut self.reader, &mut bom)?;
                let new_order = if bom == PCAPNG_BOM_LE {
                    ByteOrder::Little
                } else if bom == PCAPNG_BOM_BE {
                    ByteOrder::Big
                } else {
                    return Err(CoreError::InvalidPacket(
                        "invalid PCAPNG SHB byte-order magic".to_string(),
                    ));
                };
                if !(28..=MAX_PCAPNG_BLOCK_LEN).contains(&block_len) {
                    return Err(CoreError::InvalidPacket(format!(
                        "invalid PCAPNG SHB block length: {block_len}"
                    )));
                }
                skip_bytes(&mut self.reader, block_len - 12)?;
                self.format = StreamFormat::Pcapng {
                    order: new_order,
                    interfaces: Vec::new(),
                };
                continue;
            }

            if !(12..=MAX_PCAPNG_BLOCK_LEN).contains(&block_len) {
                return Err(CoreError::InvalidPacket(format!(
                    "invalid PCAPNG block length {block_len} for type 0x{block_type:08x}"
                )));
            }

            let body_len = block_len - 12;

            match block_type {
                BLOCK_TYPE_IDB => {
                    let mut body = vec![0u8; body_len];
                    read_exact_required(&mut self.reader, &mut body)?;
                    skip_bytes(&mut self.reader, 4)?; // trailing total length

                    if body.len() < 8 {
                        return Err(CoreError::InvalidPacket(format!(
                            "truncated PCAPNG IDB body: {} bytes",
                            body.len()
                        )));
                    }

                    let dlt = u32::from(order.read_u16(&body[0..2]));
                    let (ts_resol, name) = parse_idb_options(&body[8..], order);

                    if let StreamFormat::Pcapng { interfaces, .. } = &mut self.format {
                        // dumpcap emits IDBs in the same order as its -i flags. Keep
                        // those labels when if_name is absent, and never collapse
                        // additional anonymous interfaces onto the source label.
                        let index = interfaces.len();
                        let name = name
                            .or_else(|| {
                                self.iface_label
                                    .as_deref()?
                                    .split(',')
                                    .nth(index)
                                    .map(str::trim)
                                    .filter(|v| !v.is_empty())
                                    .map(str::to_owned)
                            })
                            .unwrap_or_else(|| format!("idb#{index}"));
                        interfaces.push(PcapngInterface {
                            name,
                            link_type: LinkType::from_dlt(dlt),
                            ts_resol,
                        });
                    }
                }
                BLOCK_TYPE_EPB => {
                    let mut body = vec![0u8; body_len];
                    read_exact_required(&mut self.reader, &mut body)?;
                    skip_bytes(&mut self.reader, 4)?; // trailing total length

                    if body.len() < 20 {
                        return Err(CoreError::InvalidPacket(format!(
                            "truncated PCAPNG EPB body: {} bytes",
                            body.len()
                        )));
                    }

                    let iface_id = order.read_u32(&body[0..4]) as usize;
                    let ts_high = u64::from(order.read_u32(&body[4..8]));
                    let ts_low = u64::from(order.read_u32(&body[8..12]));
                    let cap_len = order.read_u32(&body[12..16]) as usize;
                    let orig_len = order.read_u32(&body[16..20]);

                    if cap_len > MAX_PACKET_LEN {
                        return Err(CoreError::InvalidPacket(format!(
                            "PCAPNG EPB cap_len {cap_len} exceeds max {MAX_PACKET_LEN}"
                        )));
                    }
                    if 20 + cap_len > body.len() {
                        return Err(CoreError::InvalidPacket(format!(
                            "PCAPNG EPB cap_len {cap_len} exceeds body length {}",
                            body.len().saturating_sub(20)
                        )));
                    }

                    let iface = self.pcapng_interface(iface_id)?;
                    let raw_ts = (ts_high << 32) | ts_low;
                    let timestamp_ns = iface.ts_resol.to_nanos(raw_ts);
                    let payload: Arc<[u8]> = Arc::from(&body[20..20 + cap_len]);

                    let name = iface.name.clone();
                    let link_type = iface.link_type;
                    let id = PacketId(self.next_id);
                    self.next_id = self.next_id.saturating_add(1);

                    return Ok(Some(RawPacket {
                        id,
                        timestamp_ns,
                        link_type,
                        wire_len: orig_len,
                        data: payload,
                        process: None,
                        iface: Some(name),
                        capture_node: self.capture_node.clone(),
                    }));
                }
                BLOCK_TYPE_SPB => {
                    if block_len < 16 {
                        return Err(CoreError::InvalidPacket(format!(
                            "truncated PCAPNG SPB block length: {block_len}"
                        )));
                    }
                    let mut body = vec![0u8; body_len];
                    read_exact_required(&mut self.reader, &mut body)?;
                    skip_bytes(&mut self.reader, 4)?; // trailing total length

                    let orig_len = order.read_u32(&body[0..4]);
                    let available = block_len - 16;
                    let cap_len = (orig_len as usize).min(available).min(body.len() - 4);
                    if cap_len > MAX_PACKET_LEN {
                        return Err(CoreError::InvalidPacket(format!(
                            "PCAPNG SPB packet length {cap_len} exceeds max {MAX_PACKET_LEN}"
                        )));
                    }

                    let iface = self.pcapng_interface(0)?;
                    let payload: Arc<[u8]> = Arc::from(&body[4..4 + cap_len]);
                    let name = iface.name.clone();
                    let link_type = iface.link_type;
                    let id = PacketId(self.next_id);
                    self.next_id = self.next_id.saturating_add(1);

                    return Ok(Some(RawPacket {
                        id,
                        timestamp_ns: 0,
                        link_type,
                        wire_len: orig_len,
                        data: payload,
                        process: None,
                        iface: Some(name),
                        capture_node: self.capture_node.clone(),
                    }));
                }
                BLOCK_TYPE_DSB => {
                    let mut body = vec![0u8; body_len];
                    read_exact_required(&mut self.reader, &mut body)?;
                    skip_bytes(&mut self.reader, 4)?; // trailing total length

                    if body.len() >= 8 {
                        let secrets_type = order.read_u32(&body[0..4]);
                        let secrets_len = order.read_u32(&body[4..8]) as usize;
                        if secrets_type == DSB_SECRETS_TYPE_TLS_KEY_LOG
                            && 8 + secrets_len <= body.len()
                        {
                            let raw = String::from_utf8_lossy(&body[8..8 + secrets_len]);
                            for line in raw.lines() {
                                let trimmed = line.trim();
                                if !trimmed.is_empty()
                                    && !trimmed.starts_with('#')
                                    && trimmed.split_whitespace().count() >= 3
                                {
                                    self.pending_keylogs.push(trimmed.to_string());
                                }
                            }
                        }
                    }
                    continue;
                }
                _ => {
                    // ISB, NRB, custom blocks, etc.: cleanly skip body + trailing len.
                    skip_bytes(&mut self.reader, body_len + 4)?;
                }
            }
        }
    }
}

fn parse_idb_options(mut opts: &[u8], order: ByteOrder) -> (TsResol, Option<String>) {
    let mut resolution = TsResol::default();
    let mut name = None;
    while opts.len() >= 4 {
        let code = order.read_u16(&opts[0..2]);
        let len = order.read_u16(&opts[2..4]) as usize;
        opts = &opts[4..];
        if code == 0 {
            break;
        }
        let padded = (len + 3) & !3;
        if opts.len() < len {
            break;
        }
        if code == IDB_OPT_IF_TSRESOL && len == 1 {
            resolution = TsResol::from_option_byte(opts[0]);
        } else if code == IDB_OPT_IF_NAME && (1..=256).contains(&len) {
            name = std::str::from_utf8(&opts[..len])
                .ok()
                .map(str::trim)
                .filter(|v| !v.is_empty() && !v.chars().any(char::is_control))
                .map(str::to_owned);
        }
        if opts.len() < padded {
            break;
        }
        opts = &opts[padded..];
    }
    (resolution, name)
}

/// Reads exactly `buf.len()` bytes. Returns `Ok(false)` only when EOF occurs at byte 0.
fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool, CoreError> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        match reader.read(&mut buf[read_total..]) {
            Ok(0) => {
                if read_total == 0 {
                    return Ok(false);
                }
                return Err(CoreError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF mid-header",
                )));
            }
            Ok(n) => read_total += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == ErrorKind::UnexpectedEof && read_total == 0 => {
                return Ok(false);
            }
            Err(err) => return Err(CoreError::Io(err)),
        }
    }
    Ok(true)
}

fn read_exact_required<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), CoreError> {
    if !read_exact_or_eof(reader, buf)? {
        return Err(CoreError::Io(std::io::Error::new(
            ErrorKind::UnexpectedEof,
            "unexpected EOF while reading PCAP/PCAPNG record",
        )));
    }
    Ok(())
}

fn skip_bytes<R: Read>(reader: &mut R, mut remaining: usize) -> Result<(), CoreError> {
    let mut scratch = [0u8; 4096];
    while remaining > 0 {
        let to_read = remaining.min(scratch.len());
        read_exact_required(reader, &mut scratch[..to_read])?;
        remaining -= to_read;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn build_classic_pcap(
        le: bool,
        nano: bool,
        dlt: u32,
        packets: &[(u32, u32, &[u8])],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let magic = match (le, nano) {
            (true, false) => PCAP_MAGIC_LE_USEC,
            (false, false) => PCAP_MAGIC_BE_USEC,
            (true, true) => PCAP_MAGIC_LE_NSEC,
            (false, true) => PCAP_MAGIC_BE_NSEC,
        };
        let push_u16 = |buf: &mut Vec<u8>, v: u16| {
            if le {
                buf.extend_from_slice(&v.to_le_bytes());
            } else {
                buf.extend_from_slice(&v.to_be_bytes());
            }
        };
        let push_u32 = |buf: &mut Vec<u8>, v: u32| {
            if le {
                buf.extend_from_slice(&v.to_le_bytes());
            } else {
                buf.extend_from_slice(&v.to_be_bytes());
            }
        };

        out.extend_from_slice(&magic);
        push_u16(&mut out, 2); // version major
        push_u16(&mut out, 4); // version minor
        push_u32(&mut out, 0); // thiszone
        push_u32(&mut out, 0); // sigfigs
        push_u32(&mut out, 65535); // snaplen
        push_u32(&mut out, dlt);

        for (ts_sec, ts_sub, data) in packets {
            push_u32(&mut out, *ts_sec);
            push_u32(&mut out, *ts_sub);
            push_u32(&mut out, data.len() as u32);
            push_u32(&mut out, data.len() as u32 + 4); // wire_len slightly larger
            out.extend_from_slice(data);
        }
        out
    }

    fn push_block(out: &mut Vec<u8>, block_type: u32, body: &[u8]) {
        let total_len = (12 + body.len()) as u32;
        out.extend_from_slice(&block_type.to_le_bytes());
        out.extend_from_slice(&total_len.to_le_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(&total_len.to_le_bytes());
    }

    fn build_pcapng_sample() -> Vec<u8> {
        let mut out = Vec::new();

        // SHB (LE)
        let mut shb = Vec::new();
        shb.extend_from_slice(&PCAPNG_BOM_LE);
        shb.extend_from_slice(&1u16.to_le_bytes()); // major
        shb.extend_from_slice(&0u16.to_le_bytes()); // minor
        shb.extend_from_slice(&(-1i64).to_le_bytes()); // section length
        push_block(&mut out, BLOCK_TYPE_SHB, &shb);

        // IDB 0: Ethernet, default microsecond resolution
        let mut idb0 = Vec::new();
        idb0.extend_from_slice(&1u16.to_le_bytes()); // DLT_EN10MB
        idb0.extend_from_slice(&0u16.to_le_bytes());
        idb0.extend_from_slice(&65535u32.to_le_bytes());
        push_block(&mut out, BLOCK_TYPE_IDB, &idb0);

        // IDB 1: Linux SLL2, nanosecond resolution (if_tsresol = 9)
        let mut idb1 = Vec::new();
        idb1.extend_from_slice(&276u16.to_le_bytes()); // DLT_LINUX_SLL2
        idb1.extend_from_slice(&0u16.to_le_bytes());
        idb1.extend_from_slice(&65535u32.to_le_bytes());
        idb1.extend_from_slice(&IDB_OPT_IF_TSRESOL.to_le_bytes());
        idb1.extend_from_slice(&1u16.to_le_bytes());
        idb1.extend_from_slice(&[9u8, 0, 0, 0]);
        idb1.extend_from_slice(&IDB_OPT_IF_NAME.to_le_bytes());
        idb1.extend_from_slice(&3u16.to_le_bytes());
        idb1.extend_from_slice(b"br0\0");
        idb1.extend_from_slice(&0u32.to_le_bytes()); // opt_endofopt
        push_block(&mut out, BLOCK_TYPE_IDB, &idb1);

        // Unknown block (e.g. ISB 0x05) to verify skip logic
        let isb_body = [0u8; 12];
        push_block(&mut out, 0x0000_0005, &isb_body);

        // EPB on interface 0 (ts = 1_700_000_000_123_456 usec)
        let ts0: u64 = 1_700_000_000_123_456;
        let payload0 = b"hello";
        let mut epb0 = Vec::new();
        epb0.extend_from_slice(&0u32.to_le_bytes());
        epb0.extend_from_slice(&((ts0 >> 32) as u32).to_le_bytes());
        epb0.extend_from_slice(&(ts0 as u32).to_le_bytes());
        epb0.extend_from_slice(&(payload0.len() as u32).to_le_bytes());
        epb0.extend_from_slice(&(payload0.len() as u32).to_le_bytes());
        epb0.extend_from_slice(payload0);
        epb0.extend_from_slice(&[0u8; 3]); // pad to 4 bytes
        push_block(&mut out, BLOCK_TYPE_EPB, &epb0);

        // EPB on interface 1 (ts = 1_700_000_001_000_000_789 ns)
        let ts1: u64 = 1_700_000_001_000_000_789;
        let payload1 = b"world!";
        let mut epb1 = Vec::new();
        epb1.extend_from_slice(&1u32.to_le_bytes());
        epb1.extend_from_slice(&((ts1 >> 32) as u32).to_le_bytes());
        epb1.extend_from_slice(&(ts1 as u32).to_le_bytes());
        epb1.extend_from_slice(&(payload1.len() as u32).to_le_bytes());
        epb1.extend_from_slice(&(payload1.len() as u32 + 10).to_le_bytes());
        epb1.extend_from_slice(payload1);
        epb1.extend_from_slice(&[0u8; 2]); // pad to 4 bytes
        push_block(&mut out, BLOCK_TYPE_EPB, &epb1);

        // SPB using interface 0's LinkType
        let spb_payload = b"spb!";
        let mut spb = Vec::new();
        spb.extend_from_slice(&(spb_payload.len() as u32).to_le_bytes());
        spb.extend_from_slice(spb_payload);
        push_block(&mut out, BLOCK_TYPE_SPB, &spb);

        out
    }

    #[test]
    fn reads_classic_pcap_le_and_be_usec_and_nsec() {
        for (le, nano) in [(true, false), (false, false), (true, true), (false, true)] {
            let data = build_classic_pcap(le, nano, 1, &[(100, 250, b"abc"), (101, 500, b"defgh")]);
            let mut reader = StreamingPcapReader::new(Cursor::new(data), 10, Some("eth0".into()));

            let p1 = reader.next_packet().unwrap().unwrap();
            assert_eq!(p1.id, PacketId(10));
            assert_eq!(p1.link_type, LinkType::Ethernet);
            assert_eq!(p1.iface.as_deref(), Some("eth0"));
            assert_eq!(p1.data.as_ref(), b"abc");
            assert_eq!(p1.wire_len, 7);
            let expected_ts1 = if nano {
                100_000_000_250
            } else {
                100_000_250_000
            };
            assert_eq!(p1.timestamp_ns, expected_ts1);

            let p2 = reader.next_packet().unwrap().unwrap();
            assert_eq!(p2.id, PacketId(11));
            assert_eq!(p2.data.as_ref(), b"defgh");

            assert!(reader.next_packet().unwrap().is_none());
        }
    }

    #[test]
    fn reads_pcapng_with_multiple_idbs_epb_spb_and_unknown_blocks() {
        let data = build_pcapng_sample();
        let mut reader = StreamingPcapReader::new(Cursor::new(data), 1, Some("any".into()));

        let p1 = reader.next_packet().unwrap().unwrap();
        assert_eq!(p1.id, PacketId(1));
        assert_eq!(p1.link_type, LinkType::Ethernet);
        assert_eq!(p1.timestamp_ns, 1_700_000_000_123_456_000);
        assert_eq!(p1.data.as_ref(), b"hello");

        let p2 = reader.next_packet().unwrap().unwrap();
        assert_eq!(p2.id, PacketId(2));
        assert_eq!(p2.link_type, LinkType::LinuxSll2);
        assert_eq!(p2.timestamp_ns, 1_700_000_001_000_000_789);
        assert_eq!(p2.wire_len, 16);
        assert_eq!(p2.data.as_ref(), b"world!");

        let p3 = reader.next_packet().unwrap().unwrap();
        assert_eq!(p3.id, PacketId(3));
        assert_eq!(p3.link_type, LinkType::Ethernet);
        assert_eq!(p3.data.as_ref(), b"spb!");
        assert_eq!(p1.iface.as_deref(), Some("any"));
        assert_eq!(p2.iface.as_deref(), Some("br0"));
        assert_eq!(p3.iface, p1.iface);

        assert!(reader.next_packet().unwrap().is_none());
    }

    #[test]
    fn anonymous_idbs_stay_distinct_with_and_without_configured_names() {
        let mut data = build_pcapng_sample();
        let offset = data.windows(4).position(|w| w == b"br0\0").unwrap();
        data[offset - 4..offset - 2].copy_from_slice(&1u16.to_le_bytes()); // opt_comment
        for (label, left, right) in [
            (Some("eth0,eth1"), "eth0", "eth1"),
            (None, "idb#0", "idb#1"),
        ] {
            let mut reader =
                StreamingPcapReader::new(Cursor::new(&data), 1, label.map(str::to_owned))
                    .with_capture_node(Some("edge".into()));
            for expected in [left, right, left] {
                let pkt = reader.next_packet().unwrap().unwrap();
                assert_eq!(pkt.iface.as_deref(), Some(expected));
                assert_eq!(pkt.capture_node.as_deref(), Some("edge"));
            }
        }
    }

    #[test]
    fn rejects_invalid_magic_and_oversized_frames() {
        let mut bad = StreamingPcapReader::new(Cursor::new(vec![0xde, 0xad, 0xbe, 0xef]), 1, None);
        assert!(matches!(
            bad.next_packet(),
            Err(CoreError::InvalidPacket(_))
        ));

        let mut oversized = build_classic_pcap(true, false, 1, &[]);
        oversized.extend_from_slice(&0u32.to_le_bytes());
        oversized.extend_from_slice(&0u32.to_le_bytes());
        oversized.extend_from_slice(&((MAX_PACKET_LEN as u32) + 1).to_le_bytes());
        oversized.extend_from_slice(&((MAX_PACKET_LEN as u32) + 1).to_le_bytes());

        let mut reader = StreamingPcapReader::new(Cursor::new(oversized), 1, None);
        assert!(matches!(
            reader.next_packet(),
            Err(CoreError::InvalidPacket(_))
        ));
    }

    #[test]
    fn empty_stream_returns_clean_eof() {
        let mut reader = StreamingPcapReader::new(Cursor::new(Vec::<u8>::new()), 1, None);
        assert!(reader.next_packet().unwrap().is_none());
    }

    #[test]
    fn extracts_tls_keylogs_from_pcapng_dsb_block() {
        let mut out = Vec::new();

        // SHB (LE)
        let mut shb = Vec::new();
        shb.extend_from_slice(&PCAPNG_BOM_LE);
        shb.extend_from_slice(&1u16.to_le_bytes());
        shb.extend_from_slice(&0u16.to_le_bytes());
        shb.extend_from_slice(&(-1i64).to_le_bytes());
        push_block(&mut out, BLOCK_TYPE_SHB, &shb);

        // IDB 0: Ethernet
        let mut idb = Vec::new();
        idb.extend_from_slice(&1u16.to_le_bytes());
        idb.extend_from_slice(&0u16.to_le_bytes());
        idb.extend_from_slice(&65535u32.to_le_bytes());
        push_block(&mut out, BLOCK_TYPE_IDB, &idb);

        // DSB with TLSK secrets (includes comment and blank line that should be ignored)
        let keylog_text = b"# TLS keylog comment\n\nCLIENT_RANDOM aabb ccdd\nSERVER_HANDSHAKE_TRAFFIC_SECRET 1122 3344\n";
        let mut dsb = Vec::new();
        dsb.extend_from_slice(&DSB_SECRETS_TYPE_TLS_KEY_LOG.to_le_bytes());
        dsb.extend_from_slice(&(keylog_text.len() as u32).to_le_bytes());
        dsb.extend_from_slice(keylog_text);
        let pad = (4 - (keylog_text.len() % 4)) % 4;
        dsb.extend(std::iter::repeat_n(0u8, pad));
        push_block(&mut out, BLOCK_TYPE_DSB, &dsb);

        // EPB following DSB
        let payload = b"tls";
        let mut epb = Vec::new();
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&100u32.to_le_bytes());
        epb.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        epb.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        epb.extend_from_slice(payload);
        epb.push(0); // pad to 4 bytes
        push_block(&mut out, BLOCK_TYPE_EPB, &epb);

        let mut reader = StreamingPcapReader::new(Cursor::new(out), 1, Some("eth0".into()));
        let pkt = reader.next_packet().unwrap().unwrap();
        assert_eq!(pkt.id, PacketId(1));
        assert_eq!(pkt.data.as_ref(), b"tls");

        let secrets = reader.drain_keylog_secrets();
        assert_eq!(
            secrets,
            vec![
                "CLIENT_RANDOM aabb ccdd".to_string(),
                "SERVER_HANDSHAKE_TRAFFIC_SECRET 1122 3344".to_string()
            ]
        );
        assert!(reader.drain_keylog_secrets().is_empty());
        assert!(reader.next_packet().unwrap().is_none());
    }
}
