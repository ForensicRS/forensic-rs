use crate::err::{ForensicError, ForensicResult};

/// Decompresses plain LZ77 data ([MS-XCA] 2.4) into `out_buf`, until the input ends.
pub fn decompress(in_buf: &[u8], out_buf: &mut Vec<u8>) -> ForensicResult<()> {
    decompress_bounded(in_buf, out_buf, usize::MAX).map(|_| ())
}

/// Decompresses plain LZ77 data ([MS-XCA] 2.4), appending at most `output_size` bytes to
/// `out_buf`, and returns how many bytes were appended.
///
/// The stream does not mark its own end, so decoding stops at `output_size` (the size the
/// container declares) or at the end of the input. A match never writes past `output_size` or
/// refers to bytes before this call's output, and a structure that runs past the input is an
/// error, not a panic.
pub fn decompress_bounded(
    in_buf: &[u8],
    out_buf: &mut Vec<u8>,
    output_size: usize,
) -> ForensicResult<usize> {
    let truncated = || ForensicError::compression_error("lz77", "Truncated input");
    let byte_at = |pos: usize| in_buf.get(pos).copied().ok_or_else(truncated);
    let u16_at = |pos: usize| -> ForensicResult<u32> {
        Ok(u16::from_le_bytes([byte_at(pos)?, byte_at(pos + 1)?]) as u32)
    };
    let base = out_buf.len();
    let produced = |out_buf: &Vec<u8>| out_buf.len() - base;
    let mut buffered_flags = 0u32;
    let mut buffered_flag_count = 0;
    let mut input_position = 0;
    let mut last_length_half_byte = 0;
    while produced(out_buf) < output_size {
        if buffered_flag_count == 0 {
            if input_position == in_buf.len() {
                break;
            }
            // Leftover bytes too short for a flags word are a truncated stream.
            let Some(flags) = in_buf.get(input_position..input_position + 4) else {
                return Err(truncated());
            };
            buffered_flags = u32::from_le_bytes([flags[0], flags[1], flags[2], flags[3]]);
            input_position += 4;
            buffered_flag_count = 32;
        }
        buffered_flag_count -= 1;
        if input_position == in_buf.len() {
            break;
        }
        if (buffered_flags & (1 << buffered_flag_count)) == 0 {
            out_buf.push(in_buf[input_position]);
            input_position += 1;
            continue;
        }
        let match_bytes = u16_at(input_position)?;
        input_position += 2;
        let mut match_length = match_bytes % 8;
        let match_offset = (match_bytes / 8) as usize + 1;
        if match_length == 7 {
            if last_length_half_byte == 0 {
                match_length = (byte_at(input_position)? as u32) % 16;
                last_length_half_byte = input_position;
                input_position += 1;
            } else {
                match_length = (byte_at(last_length_half_byte)? as u32) / 16;
                last_length_half_byte = 0;
            }
            if match_length == 15 {
                match_length = byte_at(input_position)? as u32;
                input_position += 1;
                if match_length == 255 {
                    match_length = u16_at(input_position)?;
                    input_position += 2;
                    if match_length == 0 {
                        match_length =
                            u16_at(input_position)? | (u16_at(input_position + 2)? << 16);
                        input_position += 4;
                    }
                    if match_length < 22 {
                        return ForensicError::too_small("decompress_lz77", match_length as _, 22)
                            .into();
                    }
                    match_length -= 22;
                }
                match_length += 15;
            }
            match_length += 7;
        }
        if match_offset > produced(out_buf) {
            return ForensicError::invalid_offset(
                "decompress_lz77",
                produced(out_buf) as i64 - match_offset as i64,
                in_buf.len() as _,
            )
            .into();
        }
        let match_length = (match_length as usize)
            .saturating_add(3)
            .min(output_size - produced(out_buf));
        for _ in 0..match_length {
            out_buf.push(out_buf[out_buf.len() - match_offset]);
        }
    }
    Ok(produced(out_buf))
}

#[test]
fn basic_lz77_decompression() {
    let uncompressed = b"abcdefghijklmnopqrstuvwxyz";
    let encoded: [u8; 30] = [
        0x3f, 0x00, 0x00, 0x00, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b,
        0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a,
    ];

    let mut decoded_value = Vec::with_capacity(1024);
    decompress(&encoded, &mut decoded_value).unwrap();
    assert_eq!(uncompressed, &decoded_value[..]);
}

#[test]
fn basic_lz77_decompression_2() {
    let uncompressed = b"abcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabcabc";
    let encoded: [u8; 13] = [
        0xff, 0xff, 0xff, 0x1f, 0x61, 0x62, 0x63, 0x17, 0x00, 0x0f, 0xff, 0x26, 0x01,
    ];

    let mut decoded_value = Vec::with_capacity(1024);
    decompress(&encoded, &mut decoded_value).unwrap();
    assert_eq!(uncompressed, &decoded_value[..]);
}

#[test]
fn damaged_lz77_input_is_an_error() {
    // A match before any output.
    let mut decoded_value = Vec::new();
    assert!(
        decompress_bounded(
            &[0x00, 0x00, 0x00, 0x80, 0x00, 0x00],
            &mut decoded_value,
            64
        )
        .is_err()
    );
    // A match length that runs past the input.
    let mut decoded_value = Vec::new();
    assert!(
        decompress_bounded(
            &[0x00, 0x00, 0x00, 0x40, 0x61, 0x07, 0x00],
            &mut decoded_value,
            64
        )
        .is_err()
    );
}

#[test]
fn lz77_output_stops_at_the_output_size() {
    let encoded: [u8; 13] = [
        0xff, 0xff, 0xff, 0x1f, 0x61, 0x62, 0x63, 0x17, 0x00, 0x0f, 0xff, 0x26, 0x01,
    ];
    let mut decoded_value = Vec::new();
    assert_eq!(
        decompress_bounded(&encoded, &mut decoded_value, 10).unwrap(),
        10
    );
    assert_eq!(b"abcabcabca", &decoded_value[..]);
}

#[test]
fn lz77_matches_do_not_reach_into_earlier_output() {
    // A match of offset 1 as the first token: the byte before it belongs to the caller.
    let mut decoded_value = vec![0x41];
    assert!(
        decompress_bounded(
            &[0x00, 0x00, 0x00, 0x80, 0x00, 0x00],
            &mut decoded_value,
            64
        )
        .is_err()
    );
    assert_eq!(decoded_value, [0x41]);
}

#[test]
fn lz77_never_panics_on_damaged_input() {
    let encoded: [u8; 13] = [
        0xff, 0xff, 0xff, 0x1f, 0x61, 0x62, 0x63, 0x17, 0x00, 0x0f, 0xff, 0x26, 0x01,
    ];
    for len in 0..encoded.len() {
        let _ = decompress_bounded(&encoded[..len], &mut Vec::new(), 1024);
    }
    for pos in 0..encoded.len() {
        for value in [0x00, 0x07, 0x7f, 0x80, 0xff] {
            let mut damaged = encoded;
            damaged[pos] = value;
            let mut out = Vec::new();
            let _ = decompress_bounded(&damaged, &mut out, 1024);
            assert!(out.len() <= 1024);
        }
    }
}
