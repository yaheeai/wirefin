//! Schema-less recursive Protobuf Wire-Format decoder outputting structured JSON values.

use serde_json::{Map, Value};

use crate::payload::DecodedPayload;

/// Maximum nesting depth for recursive length-delimited message decoding.
const MAX_DEPTH: usize = 8;

/// Maximum number of fields decoded in a single message (guards against malformed input amplification).
const MAX_FIELDS: usize = 2048;

/// Maximum valid Protobuf field number (2^29 - 1).
const MAX_FIELD_NUMBER: u64 = 536_870_911;

/// Maximum raw bytes shown inline in a hex preview before truncation.
const MAX_HEX_PREVIEW_BYTES: usize = 64;

/// Attempts to decode raw Protobuf wire-format bytes into a schema-less JSON object.
///
/// Field numbers are emitted as stringified keys (`"1"`, `"2"`, ...) in wire order.
/// Repeated fields are automatically promoted to JSON arrays.
/// Returns `None` if `data` is empty or cannot be strictly parsed as valid Protobuf wire format.
pub fn decode_protobuf_to_json(data: &[u8]) -> Option<Value> {
    if data.is_empty() {
        return None;
    }
    decode_protobuf_strict(data, 0)
}

/// Decodes raw Protobuf bytes into a [`DecodedPayload`].
///
/// Falls back to [`DecodedPayload::Binary`] with `application/protobuf` when strict decoding fails.
pub fn decode_protobuf_payload(data: &[u8]) -> DecodedPayload {
    if let Some(value) = decode_protobuf_to_json(data) {
        let key_count = match &value {
            Value::Object(m) => m.len(),
            Value::Array(a) => a.len(),
            _ => 1,
        };
        let pretty = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
        DecodedPayload::Json {
            pretty,
            value,
            key_count,
        }
    } else {
        DecodedPayload::Binary {
            mime: "application/protobuf".to_string(),
            size: data.len(),
            magic_hint: Some("Protobuf".to_string()),
        }
    }
}

fn decode_protobuf_strict(data: &[u8], depth: usize) -> Option<Value> {
    let mut pos = 0usize;
    let mut fields_seen = 0usize;
    let mut map = Map::new();

    while pos < data.len() {
        if fields_seen >= MAX_FIELDS {
            return None;
        }
        let (tag, next_pos) = read_varint(data, pos)?;
        pos = next_pos;

        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        if field_number == 0 || field_number > MAX_FIELD_NUMBER {
            return None;
        }

        let value = match wire_type {
            // Wire type 0: Varint (LEB128 u64)
            0 => {
                let (v, next) = read_varint(data, pos)?;
                pos = next;
                Value::from(v)
            }
            // Wire type 1: 64-bit fixed
            1 => {
                let end = pos.checked_add(8)?;
                let slice = data.get(pos..end)?;
                let bytes: [u8; 8] = slice.try_into().ok()?;
                pos = end;
                Value::from(u64::from_le_bytes(bytes))
            }
            // Wire type 2: Length-delimited (string / nested message / bytes)
            2 => {
                let (len, next) = read_varint(data, pos)?;
                let len_usize = usize::try_from(len).ok()?;
                let end = next.checked_add(len_usize)?;
                let sub = data.get(next..end)?;
                pos = end;

                decode_length_delimited(sub, depth)
            }
            // Wire type 5: 32-bit fixed
            5 => {
                let end = pos.checked_add(4)?;
                let slice = data.get(pos..end)?;
                let bytes: [u8; 4] = slice.try_into().ok()?;
                pos = end;
                Value::from(u32::from_le_bytes(bytes))
            }
            // Deprecated/reserved wire types 3, 4, 6, 7 fail strict decoding.
            _ => return None,
        };

        insert_or_promote(&mut map, field_number.to_string(), value);
        fields_seen += 1;
    }

    if map.is_empty() {
        None
    } else {
        Some(Value::Object(map))
    }
}

fn decode_length_delimited(sub: &[u8], depth: usize) -> Value {
    if sub.is_empty() {
        return Value::String(String::new());
    }

    // Prefer clean printable UTF-8 strings first to avoid misclassifying short ASCII
    // strings (like "hello") as nested wire tags.
    if is_printable_utf8(sub)
        && let Ok(s) = std::str::from_utf8(sub)
    {
        return Value::String(s.to_string());
    }

    if depth < MAX_DEPTH
        && let Some(nested) = decode_protobuf_strict(sub, depth + 1)
    {
        return nested;
    }

    Value::String(format_hex_preview(sub))
}

fn is_printable_utf8(bytes: &[u8]) -> bool {
    if !bytes
        .iter()
        .all(|&b| b == b'\n' || b == b'\r' || b == b'\t' || b >= 0x20)
    {
        return false;
    }
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    !s.chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}

fn read_varint(data: &[u8], start: usize) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;

    for idx in 0..10 {
        let byte = *data.get(start.checked_add(idx)?)?;
        // On the 10th byte (shift == 63), only the lowest bit fits in u64.
        if idx == 9 && byte > 0x01 {
            return None;
        }
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Some((result, start + idx + 1));
        }
        shift += 7;
    }

    None
}

fn insert_or_promote(map: &mut Map<String, Value>, key: String, val: Value) {
    match map.get_mut(&key) {
        Some(Value::Array(arr)) => arr.push(val),
        Some(existing) => {
            let prev = std::mem::replace(existing, Value::Null);
            *existing = Value::Array(vec![prev, val]);
        }
        None => {
            map.insert(key, val);
        }
    }
}

fn format_hex_preview(bytes: &[u8]) -> String {
    let shown = bytes.len().min(MAX_HEX_PREVIEW_BYTES);
    let mut out = String::with_capacity(2 + shown * 2 + 20);
    out.push_str("0x");
    for b in &bytes[..shown] {
        out.push(hex_nibble(b >> 4));
        out.push(hex_nibble(b & 0x0f));
    }
    if bytes.len() > MAX_HEX_PREVIEW_BYTES {
        out.push_str(&format!("... ({} bytes)", bytes.len()));
    }
    out
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '?',
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if v == 0 {
                break;
            }
        }
    }

    fn encode_tag(field_number: u64, wire_type: u64, out: &mut Vec<u8>) {
        encode_varint((field_number << 3) | wire_type, out);
    }

    #[test]
    fn decodes_scalars_string_and_repeated_fields() {
        let mut msg = Vec::new();
        // field 1: varint 150
        encode_tag(1, 0, &mut msg);
        encode_varint(150, &mut msg);
        // field 2: string "hello"
        encode_tag(2, 2, &mut msg);
        encode_varint(5, &mut msg);
        msg.extend_from_slice(b"hello");
        // field 3: repeated varints [10, 20]
        encode_tag(3, 0, &mut msg);
        encode_varint(10, &mut msg);
        encode_tag(3, 0, &mut msg);
        encode_varint(20, &mut msg);
        // field 4: fixed64
        encode_tag(4, 1, &mut msg);
        msg.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        // field 5: fixed32
        encode_tag(5, 5, &mut msg);
        msg.extend_from_slice(&42u32.to_le_bytes());

        let val = decode_protobuf_to_json(&msg).expect("should decode");
        assert_eq!(val["1"], Value::from(150u64));
        assert_eq!(val["2"], Value::String("hello".to_string()));
        assert_eq!(val["3"], serde_json::json!([10, 20]));
        assert_eq!(val["4"], Value::from(0x0102_0304_0506_0708u64));
        assert_eq!(val["5"], Value::from(42u32));
    }

    #[test]
    fn decodes_nested_message_and_binary_fallback() {
        let mut inner = Vec::new();
        encode_tag(1, 0, &mut inner);
        encode_varint(7, &mut inner);
        encode_tag(2, 2, &mut inner);
        encode_varint(3, &mut inner);
        inner.extend_from_slice(b"abc");

        let mut outer = Vec::new();
        encode_tag(1, 2, &mut outer);
        encode_varint(inner.len() as u64, &mut outer);
        outer.extend_from_slice(&inner);

        let raw_bin: Vec<u8> = (0u8..80).collect();
        encode_tag(2, 2, &mut outer);
        encode_varint(raw_bin.len() as u64, &mut outer);
        outer.extend_from_slice(&raw_bin);

        let val = decode_protobuf_to_json(&outer).expect("should decode nested");
        assert_eq!(val["1"]["1"], Value::from(7u64));
        assert_eq!(val["1"]["2"], Value::String("abc".to_string()));
        let hex = val["2"].as_str().expect("binary should format as hex");
        assert!(hex.starts_with("0x000102"));
        assert!(hex.ends_with("... (80 bytes)"));
    }

    #[test]
    fn rejects_invalid_wire_types_and_returns_binary_payload() {
        // Field 0 is invalid.
        assert!(decode_protobuf_to_json(&[0x00, 0x01]).is_none());
        // Wire type 3 (deprecated start group) fails strict decode.
        assert!(decode_protobuf_to_json(&[0x0b]).is_none());
        // Truncated varint.
        assert!(decode_protobuf_to_json(&[0x08, 0x80]).is_none());
        // Empty input.
        assert!(decode_protobuf_to_json(&[]).is_none());

        let payload = decode_protobuf_payload(&[0x0b, 0xff]);
        assert!(matches!(
            payload,
            DecodedPayload::Binary {
                ref mime,
                size: 2,
                magic_hint: Some(ref hint)
            } if mime == "application/protobuf" && hint == "Protobuf"
        ));
    }
}
