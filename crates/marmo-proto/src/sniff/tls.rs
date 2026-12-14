//! TLS ClientHello server-name extension parsing.

use super::{SniffError, normalize_host};

/// Returns the SNI from a complete TLS `ClientHello`.
pub(super) fn tls_server_name(input: &[u8]) -> Result<Option<String>, SniffError> {
    if input.len() < 5 {
        return Err(SniffError::NeedMore);
    }
    if input[0] != 0x16 || input[1] != 0x03 {
        return Ok(None);
    }
    let record_len = usize::from(u16::from_be_bytes([input[3], input[4]]));
    let record_end = 5 + record_len;
    if input.len() < record_end {
        return Err(SniffError::NeedMore);
    }
    let record = &input[5..record_end];
    if record.len() < 4 || record[0] != 0x01 {
        return Ok(None);
    }
    let hello_len =
        usize::from(record[1]) << 16 | usize::from(record[2]) << 8 | usize::from(record[3]);
    if record.len() < 4 + hello_len {
        return Ok(None);
    }
    let hello = &record[4..4 + hello_len];
    if hello.len() < 34 {
        return Ok(None);
    }

    let mut position = 34;
    position = skip_vector(hello, position, 1)?;
    position = skip_vector(hello, position, 2)?;
    position = skip_vector(hello, position, 1)?;
    if position == hello.len() {
        return Ok(None);
    }
    if position + 2 > hello.len() {
        return Ok(None);
    }
    let extensions_len = usize::from(u16::from_be_bytes([hello[position], hello[position + 1]]));
    position += 2;
    let extensions_end = position.saturating_add(extensions_len);
    if extensions_end > hello.len() {
        return Ok(None);
    }

    while position + 4 <= extensions_end {
        let kind = u16::from_be_bytes([hello[position], hello[position + 1]]);
        let length = usize::from(u16::from_be_bytes([
            hello[position + 2],
            hello[position + 3],
        ]));
        position += 4;
        let data_end = position.saturating_add(length);
        if data_end > extensions_end {
            return Ok(None);
        }
        if kind == 0 {
            return Ok(server_name_extension(&hello[position..data_end]));
        }
        position = data_end;
    }
    Ok(None)
}

fn skip_vector(input: &[u8], position: usize, length_bytes: usize) -> Result<usize, SniffError> {
    if position + length_bytes > input.len() {
        return Ok(input.len());
    }
    let length = match length_bytes {
        1 => usize::from(input[position]),
        2 => usize::from(u16::from_be_bytes([input[position], input[position + 1]])),
        _ => return Ok(input.len()),
    };
    Ok(position + length_bytes + length)
}

fn server_name_extension(input: &[u8]) -> Option<String> {
    if input.len() < 2 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([input[0], input[1]]));
    let list_end = (2 + list_len).min(input.len());
    let mut position = 2;
    while position + 3 <= list_end {
        let kind = input[position];
        let length = usize::from(u16::from_be_bytes([
            input[position + 1],
            input[position + 2],
        ]));
        position += 3;
        let end = position.saturating_add(length);
        if end > list_end {
            return None;
        }
        if kind == 0 {
            return std::str::from_utf8(&input[position..end])
                .ok()
                .and_then(normalize_host);
        }
        position = end;
    }
    None
}
