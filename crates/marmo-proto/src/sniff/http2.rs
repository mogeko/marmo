//! Plaintext HTTP/2 frame and `:authority` detection.

use super::hpack::{HPACK_MAX_STRING, HpackTable, huffman_decode};
use super::{SNIFF_MAX, SniffError, normalize_host};

/// Result of comparing the input with the HTTP/2 client preface.
pub(super) enum Prefix {
    NeedMore,
    Matched,
    Mismatched,
}

pub(super) const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Compares the input prefix with the HTTP/2 client preface.
pub(super) fn http2_prefix(input: &[u8]) -> Prefix {
    let length = input.len().min(H2_PREFACE.len());
    if input[..length] != H2_PREFACE[..length] {
        return Prefix::Mismatched;
    }
    if length < H2_PREFACE.len() {
        Prefix::NeedMore
    } else {
        Prefix::Matched
    }
}

/// Returns `:authority` from the first HTTP/2 request headers.
pub(super) fn http2_authority(input: &[u8]) -> Result<Option<String>, SniffError> {
    let mut position = H2_PREFACE.len();
    let mut table = HpackTable::new();
    let mut block = Vec::new();
    let mut in_headers = false;

    loop {
        if input.len() < position + 9 {
            return Err(SniffError::NeedMore);
        }
        let header = &input[position..position + 9];
        let length =
            usize::from(header[0]) << 16 | usize::from(header[1]) << 8 | usize::from(header[2]);
        let kind = header[3];
        let flags = header[4];
        if length > SNIFF_MAX {
            return Ok(None);
        }
        let start = position + 9;
        let end = start.saturating_add(length);
        if input.len() < end {
            return Err(SniffError::NeedMore);
        }
        let payload = &input[start..end];
        position = end;

        match kind {
            0x01 => {
                let Some(data) = headers_fragment(payload, flags) else {
                    return Ok(None);
                };
                block.clear();
                if block.len() + data.len() > SNIFF_MAX {
                    return Ok(None);
                }
                block.extend_from_slice(data);
                if flags & 0x04 != 0 {
                    return decode_authority(&block, &mut table);
                }
                in_headers = true;
            }
            0x09 => {
                if !in_headers || block.len() + payload.len() > SNIFF_MAX {
                    return Ok(None);
                }
                block.extend_from_slice(payload);
                if flags & 0x04 != 0 {
                    return decode_authority(&block, &mut table);
                }
            }
            _ => {}
        }
    }
}

fn headers_fragment(payload: &[u8], flags: u8) -> Option<&[u8]> {
    let mut start = 0;
    let mut end = payload.len();
    if flags & 0x08 != 0 {
        let padding = usize::from(*payload.first()?);
        start += 1;
        end = end.checked_sub(padding)?;
    }
    if flags & 0x20 != 0 {
        start += 5;
    }
    if start > end {
        return None;
    }
    Some(&payload[start..end])
}

/// Decodes an HPACK header block and returns the authority, if present.
pub(super) fn decode_authority(
    block: &[u8], table: &mut HpackTable,
) -> Result<Option<String>, SniffError> {
    let mut position = 0;
    while position < block.len() {
        let first = block[position];
        let (name, value) = if first & 0x80 != 0 {
            let index = decode_integer(block, &mut position, 7)?;
            table.get(index)?
        } else if first & 0x40 != 0 {
            let index = decode_integer(block, &mut position, 6)?;
            let name = if index == 0 {
                decode_string(block, &mut position)?
            } else {
                table.get(index)?.0
            };
            let value = decode_string(block, &mut position)?;
            table.insert(name.clone(), value.clone());
            (name, value)
        } else if first & 0x20 != 0 {
            let size = decode_integer(block, &mut position, 5)?;
            table.resize(size);
            continue;
        } else {
            let index = decode_integer(block, &mut position, 4)?;
            let name = if index == 0 {
                decode_string(block, &mut position)?
            } else {
                table.get(index)?.0
            };
            let value = decode_string(block, &mut position)?;
            (name, value)
        };

        if name == ":authority" || name == "host" {
            return Ok(normalize_host(&value));
        }
    }
    Ok(None)
}

fn decode_integer(input: &[u8], position: &mut usize, prefix: u8) -> Result<usize, SniffError> {
    let first = *input.get(*position).ok_or(SniffError::NeedMore)?;
    *position += 1;
    let mask = (1_usize << prefix) - 1;
    let mut value = usize::from(first) & mask;
    if value < mask {
        return Ok(value);
    }
    let mut shift = 0;
    loop {
        let byte = *input.get(*position).ok_or(SniffError::NeedMore)?;
        *position += 1;
        if shift > 28 {
            return Err(SniffError::NeedMore);
        }
        let part = usize::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or(SniffError::NeedMore)?;
        value = value.checked_add(part).ok_or(SniffError::NeedMore)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}

fn decode_string(input: &[u8], position: &mut usize) -> Result<String, SniffError> {
    let first = *input.get(*position).ok_or(SniffError::NeedMore)?;
    let huffman = first & 0x80 != 0;
    let length = decode_integer(input, position, 7)?;
    if length > HPACK_MAX_STRING {
        return Err(SniffError::NeedMore);
    }
    let end = position.saturating_add(length);
    let bytes = input.get(*position..end).ok_or(SniffError::NeedMore)?;
    *position = end;
    let decoded = if huffman {
        huffman_decode(bytes)?
    } else {
        bytes.to_vec()
    };
    String::from_utf8(decoded).map_err(|_| SniffError::NeedMore)
}
