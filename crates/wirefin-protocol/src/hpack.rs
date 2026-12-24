//! Pure-Rust, zero-unsafe RFC 7541 HPACK header compression decoder (plus Huffman encoder).

use std::collections::VecDeque;
use std::sync::OnceLock;

/// RFC 7541 Appendix A Static Table (61 entries, 1-indexed: index `i` maps to `STATIC_TABLE[i - 1]`).
pub const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// RFC 7541 Appendix B Huffman codes `(code, bit_len)` for byte symbols `0..=255`.
/// EOS (symbol 256) is `(0x3fff_ffff, 30)`.
pub const HUFFMAN_TABLE: [(u32, u8); 256] = [
    (0x1ff8, 13),     //   0
    (0x7fffd8, 23),   //   1
    (0xfffffe2, 28),  //   2
    (0xfffffe3, 28),  //   3
    (0xfffffe4, 28),  //   4
    (0xfffffe5, 28),  //   5
    (0xfffffe6, 28),  //   6
    (0xfffffe7, 28),  //   7
    (0xfffffe8, 28),  //   8
    (0xffffea, 24),   //   9
    (0x3ffffffc, 30), //  10
    (0xfffffe9, 28),  //  11
    (0xfffffea, 28),  //  12
    (0x3ffffffd, 30), //  13
    (0xfffffeb, 28),  //  14
    (0xfffffec, 28),  //  15
    (0xfffffed, 28),  //  16
    (0xfffffee, 28),  //  17
    (0xfffffef, 28),  //  18
    (0xffffff0, 28),  //  19
    (0xffffff1, 28),  //  20
    (0xffffff2, 28),  //  21
    (0x3ffffffe, 30), //  22
    (0xffffff3, 28),  //  23
    (0xffffff4, 28),  //  24
    (0xffffff5, 28),  //  25
    (0xffffff6, 28),  //  26
    (0xffffff7, 28),  //  27
    (0xffffff8, 28),  //  28
    (0xffffff9, 28),  //  29
    (0xffffffa, 28),  //  30
    (0xffffffb, 28),  //  31
    (0x14, 6),        //  32 ' '
    (0x3f8, 10),      //  33 '!'
    (0x3f9, 10),      //  34 '"'
    (0xffa, 12),      //  35 '#'
    (0x1ff9, 13),     //  36 '$'
    (0x15, 6),        //  37 '%'
    (0xf8, 8),        //  38 '&'
    (0x7fa, 11),      //  39 '\''
    (0x3fa, 10),      //  40 '('
    (0x3fb, 10),      //  41 ')'
    (0xf9, 8),        //  42 '*'
    (0x7fb, 11),      //  43 '+'
    (0xfa, 8),        //  44 ','
    (0x16, 6),        //  45 '-'
    (0x17, 6),        //  46 '.'
    (0x18, 6),        //  47 '/'
    (0x0, 5),         //  48 '0'
    (0x1, 5),         //  49 '1'
    (0x2, 5),         //  50 '2'
    (0x19, 6),        //  51 '3'
    (0x1a, 6),        //  52 '4'
    (0x1b, 6),        //  53 '5'
    (0x1c, 6),        //  54 '6'
    (0x1d, 6),        //  55 '7'
    (0x1e, 6),        //  56 '8'
    (0x1f, 6),        //  57 '9'
    (0x5c, 7),        //  58 ':'
    (0xfb, 8),        //  59 ';'
    (0x7ffc, 15),     //  60 '<'
    (0x20, 6),        //  61 '='
    (0xffb, 12),      //  62 '>'
    (0x3fc, 10),      //  63 '?'
    (0x1ffa, 13),     //  64 '@'
    (0x21, 6),        //  65 'A'
    (0x5d, 7),        //  66 'B'
    (0x5e, 7),        //  67 'C'
    (0x5f, 7),        //  68 'D'
    (0x60, 7),        //  69 'E'
    (0x61, 7),        //  70 'F'
    (0x62, 7),        //  71 'G'
    (0x63, 7),        //  72 'H'
    (0x64, 7),        //  73 'I'
    (0x65, 7),        //  74 'J'
    (0x66, 7),        //  75 'K'
    (0x67, 7),        //  76 'L'
    (0x68, 7),        //  77 'M'
    (0x69, 7),        //  78 'N'
    (0x6a, 7),        //  79 'O'
    (0x6b, 7),        //  80 'P'
    (0x6c, 7),        //  81 'Q'
    (0x6d, 7),        //  82 'R'
    (0x6e, 7),        //  83 'S'
    (0x6f, 7),        //  84 'T'
    (0x70, 7),        //  85 'U'
    (0x71, 7),        //  86 'V'
    (0x72, 7),        //  87 'W'
    (0xfc, 8),        //  88 'X'
    (0x73, 7),        //  89 'Y'
    (0xfd, 8),        //  90 'Z'
    (0x1ffb, 13),     //  91 '['
    (0x7fff0, 19),    //  92 '\\'
    (0x1ffc, 13),     //  93 ']'
    (0x3ffc, 14),     //  94 '^'
    (0x22, 6),        //  95 '_'
    (0x7ffd, 15),     //  96 '`'
    (0x3, 5),         //  97 'a'
    (0x23, 6),        //  98 'b'
    (0x4, 5),         //  99 'c'
    (0x24, 6),        // 100 'd'
    (0x5, 5),         // 101 'e'
    (0x25, 6),        // 102 'f'
    (0x26, 6),        // 103 'g'
    (0x27, 6),        // 104 'h'
    (0x6, 5),         // 105 'i'
    (0x74, 7),        // 106 'j'
    (0x75, 7),        // 107 'k'
    (0x28, 6),        // 108 'l'
    (0x29, 6),        // 109 'm'
    (0x2a, 6),        // 110 'n'
    (0x7, 5),         // 111 'o'
    (0x2b, 6),        // 112 'p'
    (0x76, 7),        // 113 'q'
    (0x2c, 6),        // 114 'r'
    (0x8, 5),         // 115 's'
    (0x9, 5),         // 116 't'
    (0x2d, 6),        // 117 'u'
    (0x77, 7),        // 118 'v'
    (0x78, 7),        // 119 'w'
    (0x79, 7),        // 120 'x'
    (0x7a, 7),        // 121 'y'
    (0x7b, 7),        // 122 'z'
    (0x7ffe, 15),     // 123 '{'
    (0x7fc, 11),      // 124 '|'
    (0x3ffd, 14),     // 125 '}'
    (0x1ffd, 13),     // 126 '~'
    (0xffffffc, 28),  // 127
    (0xfffe6, 20),    // 128
    (0x3fffd2, 22),   // 129
    (0xfffe7, 20),    // 130
    (0xfffe8, 20),    // 131
    (0x3fffd3, 22),   // 132
    (0x3fffd4, 22),   // 133
    (0x3fffd5, 22),   // 134
    (0x7fffd9, 23),   // 135
    (0x3fffd6, 22),   // 136
    (0x7fffda, 23),   // 137
    (0x7fffdb, 23),   // 138
    (0x7fffdc, 23),   // 139
    (0x7fffdd, 23),   // 140
    (0x7fffde, 23),   // 141
    (0xffffeb, 24),   // 142
    (0x7fffdf, 23),   // 143
    (0xffffec, 24),   // 144
    (0xffffed, 24),   // 145
    (0x3fffd7, 22),   // 146
    (0x7fffe0, 23),   // 147
    (0xffffee, 24),   // 148
    (0x7fffe1, 23),   // 149
    (0x7fffe2, 23),   // 150
    (0x7fffe3, 23),   // 151
    (0x7fffe4, 23),   // 152
    (0x1fffdc, 21),   // 153
    (0x3fffd8, 22),   // 154
    (0x7fffe5, 23),   // 155
    (0x3fffd9, 22),   // 156
    (0x7fffe6, 23),   // 157
    (0x7fffe7, 23),   // 158
    (0xffffef, 24),   // 159
    (0x3fffda, 22),   // 160
    (0x1fffdd, 21),   // 161
    (0xfffe9, 20),    // 162
    (0x3fffdb, 22),   // 163
    (0x3fffdc, 22),   // 164
    (0x7fffe8, 23),   // 165
    (0x7fffe9, 23),   // 166
    (0x1fffde, 21),   // 167
    (0x7fffea, 23),   // 168
    (0x3fffdd, 22),   // 169
    (0x3fffde, 22),   // 170
    (0xfffff0, 24),   // 171
    (0x1fffdf, 21),   // 172
    (0x3fffdf, 22),   // 173
    (0x7fffeb, 23),   // 174
    (0x7fffec, 23),   // 175
    (0x1fffe0, 21),   // 176
    (0x1fffe1, 21),   // 177
    (0x3fffe0, 22),   // 178
    (0x1fffe2, 21),   // 179
    (0x7fffed, 23),   // 180
    (0x3fffe1, 22),   // 181
    (0x7fffee, 23),   // 182
    (0x7fffef, 23),   // 183
    (0xfffea, 20),    // 184
    (0x3fffe2, 22),   // 185
    (0x3fffe3, 22),   // 186
    (0x3fffe4, 22),   // 187
    (0x7ffff0, 23),   // 188
    (0x3fffe5, 22),   // 189
    (0x3fffe6, 22),   // 190
    (0x7ffff1, 23),   // 191
    (0x3ffffe0, 26),  // 192
    (0x3ffffe1, 26),  // 193
    (0xfffeb, 20),    // 194
    (0x7fff1, 19),    // 195
    (0x3fffe7, 22),   // 196
    (0x7ffff2, 23),   // 197
    (0x3fffe8, 22),   // 198
    (0x1ffffec, 25),  // 199
    (0x3ffffe2, 26),  // 200
    (0x3ffffe3, 26),  // 201
    (0x3ffffe4, 26),  // 202
    (0x7ffffde, 27),  // 203
    (0x7ffffdf, 27),  // 204
    (0x3ffffe5, 26),  // 205
    (0xfffff1, 24),   // 206
    (0x1ffffed, 25),  // 207
    (0x7fff2, 19),    // 208
    (0x1fffe3, 21),   // 209
    (0x3ffffe6, 26),  // 210
    (0x7ffffe0, 27),  // 211
    (0x7ffffe1, 27),  // 212
    (0x3ffffe7, 26),  // 213
    (0x7ffffe2, 27),  // 214
    (0xfffff2, 24),   // 215
    (0x1fffe4, 21),   // 216
    (0x1fffe5, 21),   // 217
    (0x3ffffe8, 26),  // 218
    (0x3ffffe9, 26),  // 219
    (0xffffffd, 28),  // 220
    (0x7ffffe3, 27),  // 221
    (0x7ffffe4, 27),  // 222
    (0x7ffffe5, 27),  // 223
    (0xfffec, 20),    // 224
    (0xfffff3, 24),   // 225
    (0xfffed, 20),    // 226
    (0x1fffe6, 21),   // 227
    (0x3fffe9, 22),   // 228
    (0x1fffe7, 21),   // 229
    (0x1fffe8, 21),   // 230
    (0x7ffff3, 23),   // 231
    (0x3fffea, 22),   // 232
    (0x3fffeb, 22),   // 233
    (0x1ffffee, 25),  // 234
    (0x1ffffef, 25),  // 235
    (0xfffff4, 24),   // 236
    (0xfffff5, 24),   // 237
    (0x3ffffea, 26),  // 238
    (0x7ffff4, 23),   // 239
    (0x3ffffeb, 26),  // 240
    (0x7ffffe6, 27),  // 241
    (0x3ffffec, 26),  // 242
    (0x3ffffed, 26),  // 243
    (0x7ffffe7, 27),  // 244
    (0x7ffffe8, 27),  // 245
    (0x7ffffe9, 27),  // 246
    (0x7ffffea, 27),  // 247
    (0x7ffffeb, 27),  // 248
    (0xffffffe, 28),  // 249
    (0x7ffffec, 27),  // 250
    (0x7ffffed, 27),  // 251
    (0x7ffffee, 27),  // 252
    (0x7ffffef, 27),  // 253
    (0x7fffff0, 27),  // 254
    (0x3ffffee, 26),  // 255
];

const HUFFMAN_EOS: (u32, u8) = (0x3fff_ffff, 30);

#[derive(Clone, Copy)]
struct TrieNode {
    next: [u16; 2],
    symbol: Option<u16>,
}

impl TrieNode {
    const fn empty() -> Self {
        Self {
            next: [0; 2],
            symbol: None,
        }
    }
}

fn huffman_trie() -> &'static [TrieNode] {
    static TRIE: OnceLock<Vec<TrieNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![TrieNode::empty()];
        let insert = |nodes: &mut Vec<TrieNode>, code: u32, bit_len: u8, sym: u16| {
            let mut cur = 0usize;
            for shift in (0..bit_len).rev() {
                let bit = ((code >> shift) & 1) as usize;
                let mut nxt = nodes[cur].next[bit];
                if nxt == 0 {
                    nxt = u16::try_from(nodes.len()).expect("HPACK Huffman trie fits in u16");
                    nodes.push(TrieNode::empty());
                    nodes[cur].next[bit] = nxt;
                }
                cur = nxt as usize;
            }
            nodes[cur].symbol = Some(sym);
        };
        for (sym, &(code, bit_len)) in HUFFMAN_TABLE.iter().enumerate() {
            insert(&mut nodes, code, bit_len, sym as u16);
        }
        insert(&mut nodes, HUFFMAN_EOS.0, HUFFMAN_EOS.1, 256);
        nodes
    })
}

/// Decodes RFC 7541 Appendix B Huffman-encoded octets, validating EOS absence and padding.
pub fn huffman_decode(encoded: &[u8]) -> Result<Vec<u8>, String> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(encoded.len().saturating_mul(2));
    let mut cur = 0usize;
    let mut bits_since_emit = 0usize;
    let mut all_ones_since_emit = true;

    for &byte in encoded {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            bits_since_emit += 1;
            if bit == 0 {
                all_ones_since_emit = false;
            }
            let next = trie[cur].next[bit] as usize;
            if next == 0 {
                return Err("HPACK Huffman code not found in canonical tree".to_string());
            }
            cur = next;
            if let Some(sym) = trie[cur].symbol {
                if sym == 256 {
                    return Err("HPACK Huffman stream contains forbidden EOS symbol".to_string());
                }
                out.push(sym as u8);
                cur = 0;
                bits_since_emit = 0;
                all_ones_since_emit = true;
            }
        }
    }

    if cur != 0 {
        if bits_since_emit > 7 || !all_ones_since_emit {
            return Err(format!(
                "invalid HPACK Huffman padding (bits={bits_since_emit}, all_ones={all_ones_since_emit})"
            ));
        }
    }

    Ok(out)
}

/// Encodes arbitrary bytes using RFC 7541 Appendix B canonical Huffman coding with 1-bit EOS padding.
pub fn huffman_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut acc: u64 = 0;
    let mut acc_bits: u8 = 0;

    for &b in input {
        let (code, bit_len) = HUFFMAN_TABLE[b as usize];
        acc = (acc << bit_len) | u64::from(code);
        acc_bits += bit_len;
        while acc_bits >= 8 {
            acc_bits -= 8;
            out.push((acc >> acc_bits) as u8);
            acc &= (1u64 << acc_bits) - 1;
        }
    }

    if acc_bits > 0 {
        let pad = 8 - acc_bits;
        let padded = (acc << pad) | ((1u64 << pad) - 1);
        out.push(padded as u8);
    }

    out
}

/// RFC 7541 HPACK header block decoder with dynamic table management.
#[derive(Debug, Clone)]
pub struct HpackDecoder {
    dynamic_table: VecDeque<(String, String)>,
    dynamic_size: usize,
    max_table_size: usize,
    allowed_max_table_size: usize,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl HpackDecoder {
    /// Creates a new HPACK decoder with the given initial maximum dynamic table size (default `4096`).
    pub fn new(max_table_size: usize) -> Self {
        Self {
            dynamic_table: VecDeque::new(),
            dynamic_size: 0,
            max_table_size,
            allowed_max_table_size: max_table_size,
        }
    }

    /// Updates the peer-negotiated maximum dynamic table size (e.g. from `SETTINGS_HEADER_TABLE_SIZE`).
    pub fn set_max_table_size(&mut self, max_size: usize) {
        self.allowed_max_table_size = max_size;
        self.max_table_size = max_size;
        self.evict_to_limit();
    }

    /// Updates only the peer-negotiated upper bound without evicting live entries immediately.
    /// Per RFC 7541 §6.3, dynamic table eviction takes effect when signaled by the sender via
    /// a dynamic table size update prefix inside the next HPACK header block.
    pub fn set_allowed_max_table_size(&mut self, max_size: usize) {
        self.allowed_max_table_size = max_size;
    }

    /// Current effective maximum dynamic table size.
    pub fn max_table_size(&self) -> usize {
        self.max_table_size
    }

    /// Current byte size of the dynamic table (including the 32-byte RFC 7541 overhead per entry).
    pub fn dynamic_table_size(&self) -> usize {
        self.dynamic_size
    }

    /// Number of entries currently stored in the dynamic table.
    pub fn dynamic_table_len(&self) -> usize {
        self.dynamic_table.len()
    }

    /// Strictly decodes an RFC 7541 HPACK header block.
    pub fn decode(&mut self, block: &[u8]) -> Result<Vec<(String, String)>, String> {
        self.decode_inner(block, false)
    }

    /// Lossy decoder tailored for passive mid-stream packet captures.
    ///
    /// Out-of-range dynamic table indices yield placeholder names rather than aborting the block,
    /// and dynamic table size updates above `allowed_max_table_size` are accepted gracefully.
    pub fn decode_lossy(&mut self, block: &[u8]) -> Result<Vec<(String, String)>, String> {
        self.decode_inner(block, true)
    }

    fn decode_inner(&mut self, block: &[u8], lossy: bool) -> Result<Vec<(String, String)>, String> {
        let mut headers = Vec::new();
        let mut pos = 0usize;

        while pos < block.len() {
            let first = block[pos];

            if (first & 0x80) != 0 {
                // 6.1 Indexed Header Field Representation (1xxxxxxx, 7-bit prefix)
                let (index, next_pos) = decode_integer(&block[pos..], 7)?;
                pos += next_pos;
                match self.lookup_index(index) {
                    Some((k, v)) => headers.push((k, v)),
                    None if lossy && index > 0 => {
                        headers.push((format!(":unknown-index-{index}"), String::new()));
                    }
                    None => {
                        return Err(format!("HPACK indexed header out of range: {index}"));
                    }
                }
            } else if (first & 0x40) != 0 {
                // 6.2.1 Literal Header Field with Incremental Indexing (01xxxxxx, 6-bit prefix)
                let (name_index, next_pos) = decode_integer(&block[pos..], 6)?;
                pos += next_pos;
                let (name, value, consumed) =
                    self.read_literal(&block[pos..], name_index, lossy)?;
                pos += consumed;
                self.insert_dynamic(name.clone(), value.clone());
                headers.push((name, value));
            } else if (first & 0x20) != 0 {
                // 6.3 Dynamic Table Size Update (001xxxxx, 5-bit prefix)
                let (new_size, next_pos) = decode_integer(&block[pos..], 5)?;
                pos += next_pos;
                if !lossy && new_size > self.allowed_max_table_size {
                    return Err(format!(
                        "HPACK dynamic table size update {new_size} exceeds limit {}",
                        self.allowed_max_table_size
                    ));
                }
                if lossy && new_size > self.allowed_max_table_size {
                    self.allowed_max_table_size = new_size;
                }
                self.max_table_size = new_size;
                self.evict_to_limit();
            } else {
                // 6.2.2 Literal without Indexing (0000xxxx, 4-bit prefix)
                // 6.2.3 Literal Never Indexed (0001xxxx, 4-bit prefix)
                let (name_index, next_pos) = decode_integer(&block[pos..], 4)?;
                pos += next_pos;
                let (name, value, consumed) =
                    self.read_literal(&block[pos..], name_index, lossy)?;
                pos += consumed;
                headers.push((name, value));
            }
        }

        Ok(headers)
    }

    fn read_literal(
        &self,
        data: &[u8],
        name_index: usize,
        lossy: bool,
    ) -> Result<(String, String, usize), String> {
        let mut offset = 0usize;
        let name = if name_index == 0 {
            let (s, consumed) = decode_string(&data[offset..])?;
            offset += consumed;
            s
        } else {
            match self.lookup_index(name_index) {
                Some((k, _)) => k,
                None if lossy => format!("unknown-header-{name_index}"),
                None => {
                    return Err(format!(
                        "HPACK literal name index out of range: {name_index}"
                    ));
                }
            }
        };
        let (value, consumed) = decode_string(&data[offset..])?;
        offset += consumed;
        Ok((name, value, offset))
    }

    fn lookup_index(&self, index: usize) -> Option<(String, String)> {
        if index == 0 {
            return None;
        }
        if index <= STATIC_TABLE.len() {
            let (k, v) = STATIC_TABLE[index - 1];
            return Some((k.to_string(), v.to_string()));
        }
        let dyn_idx = index - STATIC_TABLE.len() - 1;
        self.dynamic_table.get(dyn_idx).cloned()
    }

    fn insert_dynamic(&mut self, name: String, value: String) {
        let entry_size = entry_size(&name, &value);
        if entry_size > self.max_table_size {
            self.dynamic_table.clear();
            self.dynamic_size = 0;
            return;
        }
        self.dynamic_table.push_front((name, value));
        self.dynamic_size = self.dynamic_size.saturating_add(entry_size);
        self.evict_to_limit();
    }

    fn evict_to_limit(&mut self) {
        while self.dynamic_size > self.max_table_size {
            let Some((k, v)) = self.dynamic_table.pop_back() else {
                self.dynamic_size = 0;
                break;
            };
            self.dynamic_size = self.dynamic_size.saturating_sub(entry_size(&k, &v));
        }
    }
}

#[inline]
fn entry_size(name: &str, value: &str) -> usize {
    name.len().saturating_add(value.len()).saturating_add(32)
}

/// Decodes an RFC 7541 §5.1 prefix integer starting at `data[0]` with `prefix_bits` in `1..=8`.
fn decode_integer(data: &[u8], prefix_bits: u8) -> Result<(usize, usize), String> {
    if data.is_empty() {
        return Err("truncated HPACK integer".to_string());
    }
    let mask = if prefix_bits == 8 {
        0xffu8
    } else {
        (1u8 << prefix_bits) - 1
    };
    let mut value = usize::from(data[0] & mask);
    let mut pos = 1usize;

    if value < usize::from(mask) {
        return Ok((value, pos));
    }

    let mut shift: u32 = 0;
    loop {
        if pos >= data.len() {
            return Err("truncated HPACK multi-byte integer".to_string());
        }
        let b = data[pos];
        pos += 1;

        if shift >= usize::BITS {
            return Err("HPACK integer overflow".to_string());
        }
        let add = usize::from(b & 0x7f)
            .checked_shl(shift)
            .ok_or_else(|| "HPACK integer shift overflow".to_string())?;
        value = value
            .checked_add(add)
            .ok_or_else(|| "HPACK integer addition overflow".to_string())?;
        shift += 7;

        if (b & 0x80) == 0 {
            return Ok((value, pos));
        }
    }
}

/// Decodes an RFC 7541 §5.2 string literal (plain or Huffman-encoded).
fn decode_string(data: &[u8]) -> Result<(String, usize), String> {
    if data.is_empty() {
        return Err("truncated HPACK string header".to_string());
    }
    let is_huffman = (data[0] & 0x80) != 0;
    let (len, prefix_consumed) = decode_integer(data, 7)?;
    let start = prefix_consumed;
    let end = start
        .checked_add(len)
        .ok_or_else(|| "HPACK string length overflow".to_string())?;
    if end > data.len() {
        return Err(format!(
            "truncated HPACK string payload (need {len} bytes, have {})",
            data.len().saturating_sub(start)
        ));
    }
    let raw = &data[start..end];
    let bytes = if is_huffman {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Ok((text, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn static_table_has_exact_rfc7541_entries() {
        assert_eq!(STATIC_TABLE.len(), 61);
        assert_eq!(STATIC_TABLE[0], (":authority", ""));
        assert_eq!(STATIC_TABLE[1], (":method", "GET"));
        assert_eq!(STATIC_TABLE[7], (":status", "200"));
        assert_eq!(STATIC_TABLE[15], ("accept-encoding", "gzip, deflate"));
        assert_eq!(STATIC_TABLE[30], ("content-type", ""));
        assert_eq!(STATIC_TABLE[37], ("host", ""));
        assert_eq!(STATIC_TABLE[60], ("www-authenticate", ""));
    }

    #[test]
    fn huffman_table_satisfies_canonical_kraft_invariants() {
        // Verify exact Kraft sum = 1.0 over 2^30 using u64 (no overflow).
        let mut kraft: u64 = 0;
        let mut entries: Vec<(u8, u32, u32)> = HUFFMAN_TABLE
            .iter()
            .enumerate()
            .map(|(sym, &(code, len))| (len, sym as u32, code))
            .collect();
        entries.push((HUFFMAN_EOS.1, 256, HUFFMAN_EOS.0));

        for &(len, _, _) in &entries {
            assert!((5..=30).contains(&len));
            kraft += 1u64 << (30 - len);
        }
        assert_eq!(kraft, 1u64 << 30, "Huffman Kraft sum must equal 2^30");

        // Verify strict canonical assignment ordered by (bit_len, symbol).
        entries.sort_by_key(|&(len, sym, _)| (len, sym));
        let mut expected_code: u32 = 0;
        let mut prev_len: u8 = entries[0].0;
        for (len, sym, code) in entries {
            if len > prev_len {
                expected_code <<= len - prev_len;
                prev_len = len;
            }
            assert_eq!(
                code, expected_code,
                "canonical mismatch for symbol {sym} (len {len})"
            );
            expected_code = expected_code.wrapping_add(1);
        }
    }

    #[test]
    fn huffman_round_trips_ascii_symbols_and_utf8() {
        let samples: &[&[u8]] = &[
            b"",
            b"www.example.com",
            b"no-cache",
            b"custom-key",
            b"custom-value",
            b"GET /api/v1/users?page=2&q=hello%20world HTTP/2",
            b"application/json; charset=utf-8",
            "你好，Wirefin! 🚀".as_bytes(),
            &(0u8..=255u8).collect::<Vec<u8>>(),
        ];
        for &sample in samples {
            let encoded = huffman_encode(sample);
            let decoded = huffman_decode(&encoded).expect("valid huffman");
            assert_eq!(decoded, sample);
        }
    }

    #[test]
    fn huffman_rejects_bad_padding_and_eos() {
        // 0-bit padding instead of 1-bits for "a" (00011 -> 00011_000 = 0x18).
        assert!(huffman_decode(&[0x18]).is_err());
        // Valid padding for "a" (00011_111 = 0x1f).
        assert_eq!(huffman_decode(&[0x1f]).unwrap(), b"a");
        // 8 bits of all-1s padding is forbidden (> 7 bits).
        assert!(huffman_decode(&[0x1f, 0xff]).is_err());
        // Explicit 30-bit EOS symbol (0x3fffffff << 2 | 0x3 = 0xffffffff).
        assert!(huffman_decode(&[0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn rfc7541_appendix_c2_1_literal_with_indexing() {
        // C.2.1: Literal Header Field with Indexing -> "custom-key": "custom-header"
        let block = hex_decode("400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572");
        let mut dec = HpackDecoder::new(4096);
        let hdrs = dec.decode(&block).unwrap();
        assert_eq!(
            hdrs,
            vec![("custom-key".to_string(), "custom-header".to_string())]
        );
        assert_eq!(dec.dynamic_table_len(), 1);
        assert_eq!(
            dec.dynamic_table_size(),
            "custom-key".len() + "custom-header".len() + 32
        );
    }

    #[test]
    fn rfc7541_appendix_c3_1_and_c3_2_dynamic_table_reuse() {
        let mut dec = HpackDecoder::new(4096);
        // C.3.1 First Request
        let req1 = hex_decode("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d");
        assert_eq!(
            dec.decode(&req1).unwrap(),
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "http".into()),
                (":path".into(), "/".into()),
                (":authority".into(), "www.example.com".into()),
            ]
        );
        assert_eq!(dec.dynamic_table_len(), 1);
        assert_eq!(dec.dynamic_table_size(), 57);

        // C.3.2 Second Request (reuses dynamic index 62 for :authority)
        let req2 = hex_decode("8286 84be 5808 6e6f 2d63 6163 6865");
        assert_eq!(
            dec.decode(&req2).unwrap(),
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "http".into()),
                (":path".into(), "/".into()),
                (":authority".into(), "www.example.com".into()),
                ("cache-control".into(), "no-cache".into()),
            ]
        );
        assert_eq!(dec.dynamic_table_len(), 2);
        assert_eq!(dec.dynamic_table_size(), 110);
    }

    #[test]
    fn rfc7541_appendix_c4_1_huffman_encoded_request() {
        let mut dec = HpackDecoder::new(4096);
        // C.4.1 First Request (Huffman-encoded www.example.com)
        let req1 = hex_decode("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff");
        assert_eq!(
            dec.decode(&req1).unwrap(),
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "http".into()),
                (":path".into(), "/".into()),
                (":authority".into(), "www.example.com".into()),
            ]
        );

        // C.4.2 Second Request (Huffman-encoded "no-cache")
        let req2 = hex_decode("8286 84be 5886 a8eb 1064 9cbf");
        assert_eq!(
            dec.decode(&req2).unwrap(),
            vec![
                (":method".into(), "GET".into()),
                (":scheme".into(), "http".into()),
                (":path".into(), "/".into()),
                (":authority".into(), "www.example.com".into()),
                ("cache-control".into(), "no-cache".into()),
            ]
        );
    }

    #[test]
    fn rfc7541_appendix_c6_1_huffman_encoded_response_with_eviction() {
        let mut dec = HpackDecoder::new(256);
        // C.6.1 First Response (max_size = 256)
        let resp1 = hex_decode(
            "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
        );
        assert_eq!(
            dec.decode(&resp1).unwrap(),
            vec![
                (":status".into(), "302".into()),
                ("cache-control".into(), "private".into()),
                ("date".into(), "Mon, 21 Oct 2013 20:13:21 GMT".into()),
                ("location".into(), "https://www.example.com".into()),
            ]
        );
        assert_eq!(dec.dynamic_table_len(), 4);
        assert_eq!(dec.dynamic_table_size(), 222);

        // C.6.2 Second Response (evicts location, keeps date/cache-control, inserts 307)
        let resp2 = hex_decode("4883 640e ffc1 c0bf");
        assert_eq!(
            dec.decode(&resp2).unwrap(),
            vec![
                (":status".into(), "307".into()),
                ("cache-control".into(), "private".into()),
                ("date".into(), "Mon, 21 Oct 2013 20:13:21 GMT".into()),
                ("location".into(), "https://www.example.com".into()),
            ]
        );
        assert_eq!(dec.dynamic_table_len(), 4);
        assert_eq!(dec.dynamic_table_size(), 222);

        // Dynamic table size update to 0 clears table (001_00000 = 0x20).
        let clear = [0x20u8];
        assert!(dec.decode(&clear).unwrap().is_empty());
        assert_eq!(dec.dynamic_table_len(), 0);
        assert_eq!(dec.dynamic_table_size(), 0);
        assert_eq!(dec.max_table_size(), 0);
    }

    #[test]
    fn lossy_mode_handles_unknown_dynamic_index_without_panicking() {
        let mut dec = HpackDecoder::new(4096);
        // Index 62 (0xbe = 1011_1110) before anything is inserted in dynamic table.
        assert!(dec.decode(&[0xbe]).is_err());
        let out = dec.decode_lossy(&[0xbe]).unwrap();
        assert_eq!(out, vec![(":unknown-index-62".to_string(), String::new())]);
    }

    #[test]
    fn prefix_integer_handles_multi_byte_and_rejects_overflow() {
        // RFC 7541 C.1.2: 1337 encoded on a 5-bit prefix => [0x1f, 0x9a, 0x0a].
        assert_eq!(decode_integer(&[0x1f, 0x9a, 0x0a], 5).unwrap(), (1337, 3));
        // Truncated continuation.
        assert!(decode_integer(&[0x1f, 0x9a], 5).is_err());
        // Overflowing continuation bytes.
        let mut evil = vec![0xff];
        evil.resize(20, 0xff);
        evil.push(0x01);
        assert!(decode_integer(&evil, 7).is_err());
    }
}
