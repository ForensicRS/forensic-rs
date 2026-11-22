use crate::err::{DataAccessError, ForensicError, ForensicResult};
use std::{cell::RefCell, cmp::Ordering, rc::Rc};

/// Decompresses LZ77+Huffman data ([MS-XCA] 2.1) into `out_buf`, using `out_buf`'s spare
/// capacity as the expected output size.
///
/// Prefer [`decompress_bounded`], which takes the output size explicitly: the capacity of a
/// `Vec` is only a lower bound of what was requested.
pub fn decompress(in_buf: &[u8], out_buf: &mut Vec<u8>) -> ForensicResult<()> {
    let output_size = out_buf.capacity().saturating_sub(out_buf.len());
    decompress_bounded(in_buf, out_buf, output_size).map(|_| ())
}

/// Decompresses LZ77+Huffman data ([MS-XCA] 2.1), appending at most `output_size` bytes to
/// `out_buf`, and returns how many bytes were appended.
///
/// The stream does not mark its own end, so decoding stops at `output_size` (the size the
/// container declares) or at the end of the input. A match never writes past `output_size`,
/// never refers to bytes before this call's output, and a code-length table that is not a
/// prefix code, a truncated stream or a chunk that makes no progress is an error, not a panic
/// or an endless loop.
///
/// Inspired by https://raw.githubusercontent.com/Velocidex/go-prefetch/master/lzxpress.go
pub fn decompress_bounded(
    in_buf: &[u8],
    out_buf: &mut Vec<u8>,
    output_size: usize,
) -> ForensicResult<usize> {
    let base = out_buf.len();
    let mut in_index = 0;
    let mut out_index = 0;
    while out_index < output_size && in_index < in_buf.len() {
        let chunk_size = (output_size - out_index).min(65536);
        let (new_in_index, new_out_index) = decompress_chunk(
            in_index,
            in_buf,
            out_buf,
            base,
            out_index,
            chunk_size,
            output_size,
        )?;
        if new_in_index <= in_index && new_out_index <= out_index {
            return ForensicError::compression_error(
                "xpress_huff",
                "No progress when decompressing a chunk",
            )
            .into();
        }
        (in_index, out_index) = (new_in_index, new_out_index);
    }
    Ok(out_buf.len() - base)
}

/// Decodes one chunk of at most `chunk_size` bytes. `out_index` and the returned output index
/// count from `base`, where this call's output starts in `out_buf`.
fn decompress_chunk(
    in_index: usize,
    in_buf: &[u8],
    out_buf: &mut Vec<u8>,
    base: usize,
    out_index: usize,
    chunk_size: usize,
    output_size: usize,
) -> ForensicResult<(usize, usize)> {
    // The 256-byte table of code lengths is followed by at least 4 bytes of bit stream.
    if in_index + 256 + 4 > in_buf.len() {
        return ForensicError::compression_error(
            "xpress_huff",
            "Not enough compressed data for the Huffman table",
        )
        .into();
    }
    let root = prefix_code_tree_rebuild(&in_buf[in_index..])?;
    let mut bstr = BitStream::new(in_buf, in_index + 256);
    let mut i = out_index;
    while i < out_index + chunk_size {
        let mut symbol = match prefix_code_tree_decode_symbol(&mut bstr, root.clone()) {
            Ok(v) => v,
            Err(ForensicError::DataAccess(DataAccessError::NoMoreData)) => {
                return Ok((bstr.index, i));
            }
            Err(e) => return Err(e),
        };
        if symbol < 256 {
            out_buf.push(symbol as u8);
            i += 1;
            continue;
        }
        symbol -= 256;
        let mut length = symbol & 15;
        symbol >>= 4;

        let mut offset = 0usize;
        if symbol != 0 {
            offset = bstr.lookup(symbol) as usize;
        }
        offset |= 1 << symbol;

        if length == 15 {
            let Some(&byte) = bstr.source.get(bstr.index) else {
                return Ok((bstr.index, i));
            };
            length = byte as u32 + 15;
            bstr.index += 1;
            if length == 270 {
                let Some(bytes) = bstr.source.get(bstr.index..bstr.index + 2) else {
                    return Ok((bstr.index, i));
                };
                length = u16::from_le_bytes([bytes[0], bytes[1]]) as u32;
                bstr.index += 2;
                // [MS-XCA] 2.2.4: a 16-bit length of 0 announces a 32-bit length.
                if length == 0 {
                    let Some(bytes) = bstr.source.get(bstr.index..bstr.index + 4) else {
                        return Ok((bstr.index, i));
                    };
                    length = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                    bstr.index += 4;
                }
                if length < 15 {
                    return ForensicError::compression_error("xpress_huff", "Invalid match length")
                        .into();
                }
            }
        }
        bstr.skip(symbol)?;

        if offset > i {
            return ForensicError::invalid_offset(
                "decompress_xpress_huff",
                i as i64 - offset as i64,
                chunk_size as _,
            )
            .into();
        }
        // A match may run past the end of the chunk but never past the output.
        let length = (length as usize).saturating_add(3).min(output_size - i);
        for _ in 0..length {
            out_buf.push(out_buf[base + i - offset]);
            i += 1;
        }
    }
    Ok((bstr.index, i))
}

struct BitStream<'a> {
    pub source: &'a [u8],
    pub index: usize,
    pub mask: u32,
    pub bits: u32,
}
impl<'a> BitStream<'a> {
    pub fn new(source: &'a [u8], in_pos: usize) -> Self {
        let mask = ((u16::from_le_bytes(source[in_pos..in_pos + 2].try_into().unwrap_or_default())
            as u32)
            << 16)
            + (u16::from_le_bytes(
                source[in_pos + 2..in_pos + 4]
                    .try_into()
                    .unwrap_or_default(),
            ) as u32);
        Self {
            source,
            index: in_pos + 4,
            bits: 32,
            mask,
        }
    }

    pub fn lookup(&self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.mask >> (32 - n)
    }
    pub fn skip(&mut self, n: u32) -> ForensicResult<()> {
        self.mask <<= n;
        self.bits = self.bits.saturating_sub(n);
        if self.bits < 16 {
            if (self.index + 2) > self.source.len() {
                return ForensicError::no_more_data().into();
            }
            self.mask += (u16::from_le_bytes(
                self.source[self.index..self.index + 2]
                    .try_into()
                    .unwrap_or_default(),
            ) as u32)
                << (16 - self.bits);
            self.index += 2;
            self.bits += 16;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
struct PrefixCodeNode {
    pub id: u32,
    pub symbol: u32,
    pub leaf: bool,
    pub child: [Option<Rc<RefCell<PrefixCodeNode>>>; 2],
}

#[derive(Clone, Debug, Default)]
struct PrefixCodeSymbol {
    pub id: u32,
    pub symbol: u32,
    pub length: u32,
}

impl Ord for PrefixCodeSymbol {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.length, &self.symbol).cmp(&(other.length, &other.symbol))
    }
}

impl PartialOrd for PrefixCodeSymbol {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for PrefixCodeSymbol {
    fn eq(&self, other: &Self) -> bool {
        (self.length, &self.symbol) == (other.length, &other.symbol)
    }
}

impl Eq for PrefixCodeSymbol {}

/// A table of code lengths that is not a valid prefix code can need more tree nodes than a
/// complete tree of 512 symbols has.
fn invalid_table() -> ForensicError {
    ForensicError::compression_error("xpress_huff", "Invalid Huffman table")
}

fn prefix_code_tree_add_leaf(
    tree_nodes: &[Rc<RefCell<PrefixCodeNode>>],
    leaf_index: usize,
    mask: u32,
    bits: u32,
) -> ForensicResult<u32> {
    let mut node = match tree_nodes.first() {
        Some(v) => v.clone(),
        None => {
            return ForensicError::compression_error(
                "express_huff",
                compact_str::CompactString::const_new("No valid PrefixCodeNode"),
            )
            .into();
        }
    };
    let mut i = leaf_index + 1;
    let mut child_index;
    let mut bits = bits;
    while bits > 1 {
        bits -= 1;
        child_index = (mask >> bits) & 1;
        let mut nt = node.borrow_mut();
        if nt.child[child_index as usize].is_none() {
            let new_node = tree_nodes.get(i).ok_or_else(invalid_table)?;
            nt.child[child_index as usize] = Some(new_node.clone());
            new_node.borrow_mut().leaf = false;
            i += 1;
        }
        let new_node = nt.child[child_index as usize].as_ref().unwrap().clone();
        drop(nt);
        node = new_node;
    }
    let mut nt = node.borrow_mut();
    nt.child[(mask & 1) as usize] = Some(
        tree_nodes
            .get(leaf_index)
            .ok_or_else(invalid_table)?
            .clone(),
    );
    Ok(i as u32)
}

fn prefix_code_tree_rebuild(input: &[u8]) -> ForensicResult<Rc<RefCell<PrefixCodeNode>>> {
    let mut tree_nodes: Vec<Rc<RefCell<PrefixCodeNode>>> = (0..1024)
        .map(|_| Rc::new(RefCell::new(PrefixCodeNode::default())))
        .collect();
    let mut symbol_info: Vec<PrefixCodeSymbol> =
        (0..512).map(|_| PrefixCodeSymbol::default()).collect();
    for i in 0..256 {
        let mut value = input[i] as usize;

        symbol_info[2 * i].id = (2 * i) as u32;
        symbol_info[2 * i].symbol = (2 * i) as u32;
        symbol_info[2 * i].length = (value & 0xf) as u32;

        value >>= 4;
        symbol_info[(2 * i) + 1].id = ((2 * i) + 1) as u32;
        symbol_info[(2 * i) + 1].symbol = ((2 * i) + 1) as u32;
        symbol_info[(2 * i) + 1].length = (value & 0xf) as u32;
    }
    symbol_info.sort_by(|a, b| {
        if a.length < b.length {
            return Ordering::Less;
        }
        if a.length > b.length {
            return Ordering::Greater;
        }

        if a.symbol < b.symbol {
            return Ordering::Less;
        }
        if a.symbol > b.symbol {
            return Ordering::Greater;
        }
        Ordering::Equal
    });
    let mut i = 0;
    while i < 512 && symbol_info[i].length == 0 {
        i += 1
    }
    let mut mask = 0;
    let mut bits = 1;

    let mut j = 1;
    for symbol in symbol_info.iter().take(512).skip(i) {
        let mut tree_node_j = tree_nodes.get(j).ok_or_else(invalid_table)?.borrow_mut();
        tree_node_j.id = j as u32;
        tree_node_j.symbol = symbol.symbol;
        tree_node_j.leaf = true;
        drop(tree_node_j);

        mask <<= symbol.length - bits;
        bits = symbol.length;
        j = prefix_code_tree_add_leaf(&tree_nodes, j, mask, bits)? as usize;
        mask += 1;
    }
    let root = tree_nodes.remove(0);
    Ok(root)
}

fn prefix_code_tree_decode_symbol(
    bstr: &mut BitStream,
    root: Rc<RefCell<PrefixCodeNode>>,
) -> ForensicResult<u32> {
    let mut node = root;
    loop {
        let bit = bstr.lookup(1);
        bstr.skip(1)?;
        let nt = node.borrow();
        let new_node = match &nt.child[bit as usize] {
            Some(v) => v.clone(),
            None => {
                return ForensicError::too_small(
                    "get_prefix_code_symbol",
                    bit as _,
                    bstr.bits as _,
                )
                .into();
            }
        };
        drop(nt);
        node = new_node;
        if node.borrow().leaf {
            break;
        }
    }
    let nt = node.borrow();
    Ok(nt.symbol)
}

#[test]
fn basic_huffman_decoding() {
    let uncompressed = b"abcdefghijklmnopqrstuvwxyz";
    let encoded: [u8; 276] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x50, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x45,
        0x44, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xd8, 0x52, 0x3e, 0xd7, 0x94, 0x11, 0x5b, 0xe9, 0x19, 0x5f, 0xf9, 0xd6, 0x7c, 0xdf,
        0x8d, 0x04, 0x00, 0x00, 0x00, 0x00,
    ];

    let mut decoded_value = Vec::with_capacity(uncompressed.len());
    decompress(&encoded, &mut decoded_value).unwrap();
    assert_eq!(uncompressed, &decoded_value[..]);
}

/// "abc" repeated 100 times.
#[cfg(test)]
const ABC_REPEATED: [u8; 263] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x30, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xa8, 0xdc, 0x00, 0x00, 0xff, 0x26, 0x01,
];

#[test]
fn basic_huffman_decoding2() {
    let uncompressed = b"abcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabc";
    let encoded = ABC_REPEATED;

    let mut decoded_value = Vec::with_capacity(uncompressed.len());
    decompress(&encoded, &mut decoded_value).unwrap();
    assert_eq!(uncompressed, &decoded_value[..]);
}

/// A stream whose code lengths give `'a'` (code `0`) and the match symbol 271 (length nibble
/// 15, no offset bits, so offset 1; code `1`) one bit each: the bits `0 1` decode `'a'` and one
/// match whose length follows the bit stream's first 4 bytes as `extra`.
#[cfg(test)]
fn literal_then_match(first_bits: u16, extra: &[u8]) -> Vec<u8> {
    let mut encoded = vec![0u8; 256];
    encoded[97 / 2] = 0x10; // 'a', an odd symbol: high nibble
    encoded[271 / 2] = 0x10; // 271, odd: high nibble
    encoded.extend_from_slice(&first_bits.to_le_bytes());
    encoded.extend_from_slice(&[0, 0]);
    encoded.extend_from_slice(extra);
    encoded
}

#[test]
fn reads_the_32_bit_match_length() {
    // [MS-XCA] 2.2.4: 0xFF, then a 16-bit length of 0, then the 32-bit length (70000, longer
    // than any 16-bit length). Read as the 16-bit 0 it was, the match was 3 bytes long.
    let mut extra = vec![0xff, 0x00, 0x00];
    extra.extend_from_slice(&70_000u32.to_le_bytes());
    let encoded = literal_then_match(0x4000, &extra);
    let mut out = Vec::new();
    assert_eq!(
        decompress_bounded(&encoded, &mut out, 70_004).unwrap(),
        70_004
    );
    assert!(out.iter().all(|&b| b == b'a'));
}

#[test]
fn matches_stop_at_the_output_size() {
    let mut extra = vec![0xff, 0x00, 0x00];
    extra.extend_from_slice(&u32::MAX.to_le_bytes());
    let encoded = literal_then_match(0x4000, &extra);
    let mut out = Vec::new();
    assert_eq!(decompress_bounded(&encoded, &mut out, 100).unwrap(), 100);

    let uncompressed = b"abcabcabcabc";
    let mut out = Vec::new();
    decompress_bounded(&ABC_REPEATED, &mut out, uncompressed.len()).unwrap();
    assert_eq!(uncompressed, &out[..]);
}

#[test]
fn a_match_before_any_output_is_an_error() {
    // First bit 1: the match symbol, with offset 1 and nothing written yet.
    let encoded = literal_then_match(0x8000, &[0x00]);
    let mut out = vec![0x41];
    assert!(decompress_bounded(&encoded, &mut out, 64).is_err());
}

#[test]
fn invalid_huffman_table_is_an_error() {
    // Every symbol has a 15-bit code: not a prefix code, and more tree nodes than a complete
    // code of 512 symbols has.
    let mut encoded = vec![0xffu8; 256];
    encoded.extend_from_slice(&[0u8; 16]);
    assert!(decompress_bounded(&encoded, &mut Vec::new(), 1024).is_err());
}

#[test]
fn truncated_huffman_table_is_an_error() {
    // Used to return "no progress" as success and loop forever.
    for len in [1, 200, 256, 259] {
        assert!(decompress_bounded(&ABC_REPEATED[..len], &mut Vec::new(), 300).is_err());
    }
}

#[test]
fn never_panics_on_damaged_input() {
    for len in 0..ABC_REPEATED.len() {
        let _ = decompress_bounded(&ABC_REPEATED[..len], &mut Vec::new(), 300);
    }
    for pos in 0..ABC_REPEATED.len() {
        for value in [0x00, 0x0f, 0x7f, 0x80, 0xf0, 0xff] {
            let mut damaged = ABC_REPEATED;
            damaged[pos] = value;
            let mut out = Vec::new();
            let _ = decompress_bounded(&damaged, &mut out, 300);
            assert!(out.len() <= 300);
        }
    }
}
