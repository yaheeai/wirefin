//! RTP (RFC 3550), RTCP (SR/RR/SDES/BYE/APP), and RFC 4571 `TCP/RTP/AVP` (GB/T 28181 PS) dissection.

use std::net::IpAddr;

use wirefin_core::{ByteRange, ByteSource, FieldSpan, LayerLevel, LayerNode};

/// Lightweight SDP media endpoint announcement collected from SIP signaling packets
/// to correlate subsequent RTP/RTCP media flows back to their originating SIP call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpMediaEndpoint {
    pub ip: Option<IpAddr>,
    pub port: u16,
    pub is_tcp: bool,
    pub media: String,
    pub direction: Option<String>,
    pub rtpmap: Vec<(u8, String)>,
    /// GB/T 28181 `y=` decimal SSRC identifier.
    pub gb_ssrc: Option<u32>,
    pub call_id: Option<String>,
}

/// Dissected RTP or RTCP packet header and payload metadata.
#[derive(Debug, Clone)]
pub struct RtpParsed {
    pub is_rtcp: bool,
    pub is_tcp_framed: bool,
    pub payload_type: u8,
    pub codec: String,
    pub seq: Option<u16>,
    pub timestamp: Option<u32>,
    pub ssrc: Option<u32>,
    pub marker: bool,
    pub payload_len: usize,
    pub summary: String,
    pub layer: LayerNode,
}

/// Quickly checks whether `payload` starts with a plausible UDP RTP v2 header.
/// Returns `(sequence_number, ssrc, payload_type)`.
pub fn is_valid_rtp_v2_header(payload: &[u8]) -> Option<(u16, u32, u8)> {
    if payload.len() < 12 {
        return None;
    }
    let v = payload[0] >> 6;
    if v != 2 {
        return None;
    }
    let pt_byte = payload[1];
    let pt = pt_byte & 0x7f;
    // Exclude RTCP packet types (PT 200..=204 => 72..=76 after masking marker bit).
    if (200..=204).contains(&pt_byte) {
        return None;
    }
    let cc = (payload[0] & 0x0f) as usize;
    if payload.len() < 12 + cc * 4 {
        return None;
    }
    let seq = u16::from_be_bytes([payload[2], payload[3]]);
    let ssrc = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
    Some((seq, ssrc, pt))
}

/// Resolves an RTP payload type using optional SDP `a=rtpmap` entries, then RFC 3551 static types.
pub fn resolve_rtp_codec(pt: u8, hint: Option<&SdpMediaEndpoint>) -> String {
    if let Some(ep) = hint
        && let Some((_, enc)) = ep.rtpmap.iter().find(|(p, _)| *p == pt)
    {
        return enc.clone();
    }
    if let Some(static_name) = rfc3551_static_codec_u8(pt) {
        return static_name.to_string();
    }
    format!("PT={pt}")
}

fn rfc3551_static_codec_u8(pt: u8) -> Option<&'static str> {
    match pt {
        0 => Some("PCMU/8000"),
        3 => Some("GSM/8000"),
        4 => Some("G723/8000"),
        5 => Some("DVI4/8000"),
        6 => Some("DVI4/16000"),
        7 => Some("LPC/8000"),
        8 => Some("PCMA/8000"),
        9 => Some("G722/8000"),
        10 => Some("L16/44100/2"),
        11 => Some("L16/44100"),
        12 => Some("QCELP/8000"),
        13 => Some("CN/8000"),
        14 => Some("MPA/90000"),
        15 => Some("G728/8000"),
        18 => Some("G729/8000"),
        25 => Some("CelB/90000"),
        26 => Some("JPEG/90000"),
        31 => Some("H261/90000"),
        32 => Some("MPV/90000"),
        33 => Some("MP2T/90000"),
        34 => Some("H263/90000"),
        _ => None,
    }
}

/// Dissects an RTP or RTCP packet over UDP or RFC 4571 length-prefixed `TCP/RTP/AVP`.
pub fn dissect_rtp_or_rtcp(
    payload: &[u8],
    base_offset: usize,
    is_tcp: bool,
    hint: Option<&SdpMediaEndpoint>,
) -> Option<RtpParsed> {
    if is_tcp {
        if payload.len() < 14 {
            return None;
        }
        let frame_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        if frame_len < 12 {
            return None;
        }
        let rtp_slice = &payload[2..payload.len().min(2 + frame_len)];
        let rtp_base = base_offset + 2;
        if (rtp_slice[0] >> 6) != 2 {
            return None;
        }
        if rtp_slice.len() >= 8 && (200..=204).contains(&rtp_slice[1]) {
            let mut parsed = dissect_rtcp(rtp_slice, rtp_base, true)?;
            parsed.layer.fields.insert(
                0,
                FieldSpan {
                    name: "RFC 4571 Frame Length".to_string(),
                    value: format!("{frame_len} B"),
                    byte_range: ByteRange::new(base_offset, base_offset + 2),
                    source: ByteSource::Frame,
                },
            );
            parsed.layer.byte_range.start = base_offset;
            return Some(parsed);
        }
        let mut parsed = dissect_rtp(rtp_slice, rtp_base, true, hint)?;
        parsed.layer.fields.insert(
            0,
            FieldSpan {
                name: "RFC 4571 Frame Length".to_string(),
                value: format!("{frame_len} B"),
                byte_range: ByteRange::new(base_offset, base_offset + 2),
                source: ByteSource::Frame,
            },
        );
        parsed.layer.byte_range.start = base_offset;
        Some(parsed)
    } else {
        if payload.len() >= 8 && (payload[0] >> 6) == 2 && (200..=204).contains(&payload[1]) {
            return dissect_rtcp(payload, base_offset, false);
        }
        if payload.len() >= 12 && (payload[0] >> 6) == 2 {
            return dissect_rtp(payload, base_offset, false, hint);
        }
        None
    }
}

fn dissect_rtp(
    buf: &[u8],
    base: usize,
    is_tcp_framed: bool,
    hint: Option<&SdpMediaEndpoint>,
) -> Option<RtpParsed> {
    if buf.len() < 12 || (buf[0] >> 6) != 2 {
        return None;
    }
    let version = buf[0] >> 6;
    let padding = (buf[0] & 0x20) != 0;
    let extension = (buf[0] & 0x10) != 0;
    let csrc_count = (buf[0] & 0x0f) as usize;
    let marker = (buf[1] & 0x80) != 0;
    let payload_type = buf[1] & 0x7f;
    let seq = u16::from_be_bytes([buf[2], buf[3]]);
    let timestamp = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let ssrc = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);

    let mut hdr_len = 12 + csrc_count * 4;
    if hdr_len > buf.len() {
        return None;
    }
    if extension {
        if hdr_len + 4 > buf.len() {
            return None;
        }
        let ext_words = u16::from_be_bytes([buf[hdr_len + 2], buf[hdr_len + 3]]) as usize;
        hdr_len = (hdr_len + 4 + ext_words * 4).min(buf.len());
    }

    let mut payload_end = buf.len();
    if padding && payload_end > hdr_len {
        let pad_len = buf[payload_end - 1] as usize;
        if pad_len > 0 && pad_len <= payload_end - hdr_len {
            payload_end -= pad_len;
        }
    }
    let media_payload = &buf[hdr_len..payload_end];
    let codec = resolve_rtp_codec(payload_type, hint);
    let sniff = sniff_media_payload(media_payload, &codec);

    let ssrc_display = if let Some(gb) = hint.and_then(|h| h.gb_ssrc)
        && gb == ssrc
    {
        format!("0x{ssrc:08x} (GB28181 {gb:010})")
    } else if let Some(gb) = hint.and_then(|h| h.gb_ssrc) {
        format!("0x{ssrc:08x} (SDP y={gb:010})")
    } else {
        format!("0x{ssrc:08x}")
    };

    let mut fields = vec![
        FieldSpan {
            name: "Version".to_string(),
            value: version.to_string(),
            byte_range: ByteRange::new(base, base + 1),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Padding".to_string(),
            value: if padding { "true" } else { "false" }.to_string(),
            byte_range: ByteRange::new(base, base + 1),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Extension".to_string(),
            value: if extension { "true" } else { "false" }.to_string(),
            byte_range: ByteRange::new(base, base + 1),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "CSRC Count".to_string(),
            value: csrc_count.to_string(),
            byte_range: ByteRange::new(base, base + 1),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Marker".to_string(),
            value: if marker { "true" } else { "false" }.to_string(),
            byte_range: ByteRange::new(base + 1, base + 2),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Payload Type".to_string(),
            value: format!("{payload_type} ({codec})"),
            byte_range: ByteRange::new(base + 1, base + 2),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Sequence Number".to_string(),
            value: seq.to_string(),
            byte_range: ByteRange::new(base + 2, base + 4),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Timestamp".to_string(),
            value: timestamp.to_string(),
            byte_range: ByteRange::new(base + 4, base + 8),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "SSRC".to_string(),
            value: ssrc_display,
            byte_range: ByteRange::new(base + 8, base + 12),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Payload Length".to_string(),
            value: format!("{} B", media_payload.len()),
            byte_range: ByteRange::new(base + hdr_len, base + payload_end),
            source: ByteSource::Frame,
        },
    ];

    if let Some(ref s) = sniff {
        fields.push(FieldSpan {
            name: "Media Payload".to_string(),
            value: s.clone(),
            byte_range: ByteRange::new(base + hdr_len, base + (hdr_len + 4).min(payload_end)),
            source: ByteSource::Frame,
        });
    }

    let framing = if is_tcp_framed { "TCP/RTP" } else { "RTP" };
    let mark = if marker { " [M]" } else { "" };
    let summary = if let Some(ref s) = sniff {
        format!("{framing} PT={payload_type} {codec} Seq={seq} TS={timestamp} {s}{mark}")
    } else {
        format!(
            "{framing} PT={payload_type} {codec} Seq={seq} TS={timestamp} SSRC=0x{ssrc:08x}{mark} ({}B)",
            media_payload.len()
        )
    };

    Some(RtpParsed {
        is_rtcp: false,
        is_tcp_framed,
        payload_type,
        codec,
        seq: Some(seq),
        timestamp: Some(timestamp),
        ssrc: Some(ssrc),
        marker,
        payload_len: media_payload.len(),
        summary,
        layer: LayerNode {
            level: LayerLevel::L7,
            title: format!("{} ({payload_type})", framing),
            byte_range: ByteRange::new(base, base + buf.len()),
            source: ByteSource::Frame,
            fields,
        },
    })
}

fn dissect_rtcp(buf: &[u8], base: usize, is_tcp_framed: bool) -> Option<RtpParsed> {
    if buf.len() < 8 || (buf[0] >> 6) != 2 {
        return None;
    }
    let version = buf[0] >> 6;
    let padding = (buf[0] & 0x20) != 0;
    let rc = buf[0] & 0x1f;
    let pt = buf[1];
    let pt_name = rtcp_type_name(pt);
    let len_words = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let pkt_bytes = ((len_words + 1) * 4).min(buf.len());
    let ssrc = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);

    let mut fields = vec![
        FieldSpan {
            name: "Version".to_string(),
            value: version.to_string(),
            byte_range: ByteRange::new(base, base + 1),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Padding".to_string(),
            value: if padding { "true" } else { "false" }.to_string(),
            byte_range: ByteRange::new(base, base + 1),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Report Count".to_string(),
            value: rc.to_string(),
            byte_range: ByteRange::new(base, base + 1),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Packet Type".to_string(),
            value: format!("{pt} ({pt_name})"),
            byte_range: ByteRange::new(base + 1, base + 2),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "Length".to_string(),
            value: format!("{pkt_bytes} B"),
            byte_range: ByteRange::new(base + 2, base + 4),
            source: ByteSource::Frame,
        },
        FieldSpan {
            name: "SSRC".to_string(),
            value: format!("0x{ssrc:08x}"),
            byte_range: ByteRange::new(base + 4, base + 8),
            source: ByteSource::Frame,
        },
    ];

    let mut extra_summary = String::new();
    match pt {
        200 => {
            // Sender Report (SR)
            if pkt_bytes >= 28 {
                let sender_pkts = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]);
                let sender_octets = u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]);
                fields.push(FieldSpan {
                    name: "Sender Packets".to_string(),
                    value: sender_pkts.to_string(),
                    byte_range: ByteRange::new(base + 20, base + 24),
                    source: ByteSource::Frame,
                });
                fields.push(FieldSpan {
                    name: "Sender Octets".to_string(),
                    value: sender_octets.to_string(),
                    byte_range: ByteRange::new(base + 24, base + 28),
                    source: ByteSource::Frame,
                });
                extra_summary = format!(" pkts={sender_pkts} bytes={sender_octets}");
            }
            if rc > 0 && pkt_bytes >= 52 {
                push_rtcp_report_block(buf, base, 28, &mut fields);
            }
        }
        201 => {
            // Receiver Report (RR)
            if rc > 0 && pkt_bytes >= 32 {
                let frac_lost = buf[12];
                let jitter = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]);
                push_rtcp_report_block(buf, base, 8, &mut fields);
                extra_summary = format!(
                    " loss={:.1}% jitter={jitter}",
                    (frac_lost as f64 / 256.0) * 100.0
                );
            }
        }
        _ => {}
    }

    // Check for compound RTCP packets following the first one.
    if pkt_bytes + 8 <= buf.len() {
        let mut off = pkt_bytes;
        let mut compound = vec![pt_name.to_string()];
        let mut guard = 0usize;
        while off + 4 <= buf.len() && (buf[off] >> 6) == 2 && guard < 8 {
            let next_pt = buf[off + 1];
            if !(200..=204).contains(&next_pt) {
                break;
            }
            compound.push(rtcp_type_name(next_pt).to_string());
            let nw = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
            let nlen = (nw + 1) * 4;
            if nlen == 0 || off + nlen > buf.len() {
                break;
            }
            off += nlen;
            guard += 1;
        }
        if compound.len() > 1 {
            fields.push(FieldSpan {
                name: "Compound Packets".to_string(),
                value: compound.join(" + "),
                byte_range: ByteRange::new(base, base + buf.len()),
                source: ByteSource::Frame,
            });
        }
    }

    let summary = format!("RTCP {pt_name} SSRC=0x{ssrc:08x}{extra_summary}");

    Some(RtpParsed {
        is_rtcp: true,
        is_tcp_framed,
        payload_type: pt,
        codec: pt_name.to_string(),
        seq: None,
        timestamp: None,
        ssrc: Some(ssrc),
        marker: false,
        payload_len: buf.len(),
        summary,
        layer: LayerNode {
            level: LayerLevel::L7,
            title: format!("RTCP ({pt_name})"),
            byte_range: ByteRange::new(base, base + buf.len()),
            source: ByteSource::Frame,
            fields,
        },
    })
}

fn push_rtcp_report_block(buf: &[u8], base: usize, off: usize, fields: &mut Vec<FieldSpan>) {
    if off + 24 > buf.len() {
        return;
    }
    let frac = buf[off + 4];
    let cum_lost =
        ((buf[off + 5] as u32) << 16) | ((buf[off + 6] as u32) << 8) | (buf[off + 7] as u32);
    let jitter = u32::from_be_bytes([buf[off + 12], buf[off + 13], buf[off + 14], buf[off + 15]]);
    fields.push(FieldSpan {
        name: "Fraction Lost".to_string(),
        value: format!("{frac}/256 ({:.1}%)", (frac as f64 / 256.0) * 100.0),
        byte_range: ByteRange::new(base + off + 4, base + off + 5),
        source: ByteSource::Frame,
    });
    fields.push(FieldSpan {
        name: "Cumulative Lost".to_string(),
        value: cum_lost.to_string(),
        byte_range: ByteRange::new(base + off + 5, base + off + 8),
        source: ByteSource::Frame,
    });
    fields.push(FieldSpan {
        name: "Interarrival Jitter".to_string(),
        value: jitter.to_string(),
        byte_range: ByteRange::new(base + off + 12, base + off + 16),
        source: ByteSource::Frame,
    });
}

fn rtcp_type_name(pt: u8) -> &'static str {
    match pt {
        200 => "SR",
        201 => "RR",
        202 => "SDES",
        203 => "BYE",
        204 => "APP",
        _ => "Unknown",
    }
}

/// Sniffs MPEG-PS (GB/T 28181), H.264, or H.265 signatures at the start of an RTP payload.
fn sniff_media_payload(payload: &[u8], codec: &str) -> Option<String> {
    if payload.len() >= 4 && payload[0] == 0x00 && payload[1] == 0x00 && payload[2] == 0x01 {
        let label = match payload[3] {
            0xBA => "MPEG-PS Pack",
            0xBB => "MPEG-PS System Header",
            0xBC => "MPEG-PS Program Map",
            0xE0..=0xEF => "MPEG-PS Video PES",
            0xC0..=0xDF => "MPEG-PS Audio PES",
            0xBD => "MPEG-PS Private Stream",
            _ => return None,
        };
        return Some(label.to_string());
    }

    if !payload.is_empty() {
        let codec_upper = codec.to_ascii_uppercase();
        if codec_upper.contains("H264") || codec_upper.contains("AVC") {
            let nal_type = payload[0] & 0x1f;
            let label = match nal_type {
                1 => "H.264 Slice",
                5 => "H.264 IDR",
                6 => "H.264 SEI",
                7 => "H.264 SPS",
                8 => "H.264 PPS",
                24 => "H.264 STAP-A",
                28 => "H.264 FU-A",
                _ => return None,
            };
            return Some(label.to_string());
        }
        if codec_upper.contains("H265") || codec_upper.contains("HEVC") {
            let nal_type = (payload[0] >> 1) & 0x3f;
            let label = match nal_type {
                19 | 20 => "H.265 IDR",
                32 => "H.265 VPS",
                33 => "H.265 SPS",
                34 => "H.265 PPS",
                49 => "H.265 FU",
                _ => return None,
            };
            return Some(label.to_string());
        }
    }

    None
}
