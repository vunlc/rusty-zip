//! Port of the CAdcDecoder class of 7z2606-src/CPP/7zip/Archive/DmgHandler.cpp
//! (Apple Data Compression, used by UDCO images).

use sz_core::{Result, SzError};

/// Output window size used by 7-Zip (`m_OutWindowStream.Create(1 << 18)`).
const WINDOW_SIZE: usize = 1 << 18;

fn data_err() -> SzError {
    SzError::Data(String::new())
}

/// Decodes an ADC block. `input` is the packed data that is available (at most `pack_size`
/// bytes), `out_size` the exact unpacked size. Output is appended to `out` (partial output is
/// left in `out` on error, as 7-Zip's coder releaser flushes it).
pub fn adc_decode(input: &[u8], pack_size: u64, out: &mut Vec<u8>, out_size: u64) -> Result<()> {
    let base = out.len();
    out.reserve(out_size.min(1 << 30) as usize);
    let mut ip = 0usize;
    let mut pos = 0u64;
    let read = |ip: &mut usize| -> Result<u8> {
        let b = *input.get(*ip).ok_or_else(data_err)?;
        *ip += 1;
        Ok(b)
    };
    while pos < out_size {
        let b = read(&mut ip)?;
        let rem = out_size - pos;
        if b & 0x80 != 0 {
            let num = (b as usize) - 0x80 + 1;
            if num as u64 > rem {
                return Err(data_err());
            }
            pos += num as u64;
            // literals: copy what is available, then fail if input ended
            let avail = (input.len() - ip).min(num);
            out.extend_from_slice(&input[ip..ip + avail]);
            ip += avail;
            if avail != num {
                return Err(data_err());
            }
            continue;
        }
        let b1 = read(&mut ip)? as u32;
        let (len, dist) = if b & 0x40 != 0 {
            let b2 = read(&mut ip)? as u32;
            ((b as u32) - 0x40 + 4, (b1 << 8) + b2)
        } else {
            (((b as u32) >> 2) + 3, (((b as u32) & 3) << 8) + b1)
        };
        if len as u64 > rem {
            return Err(data_err());
        }
        // CLzOutWindow::CopyBlock(dist, len): source is (dist + 1) bytes back
        let have = out.len() - base;
        let d = dist as usize;
        if d >= have || d >= WINDOW_SIZE {
            return Err(data_err());
        }
        let start = out.len() - d - 1;
        for src in start..start + len as usize {
            let c = out[src];
            out.push(c);
        }
        pos += len as u64;
    }
    if pack_size != ip as u64 {
        return Err(data_err());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn literals_and_match() {
        // 3 literals "abc", then short match len 4 (b>>2 = 1), dist 2 (copy from 3 back)
        let input = [0x82, b'a', b'b', b'c', 0x04, 0x02];
        let mut out = Vec::new();
        adc_decode(&input, input.len() as u64, &mut out, 7).unwrap();
        assert_eq!(out, b"abcabca");
        let mut out = Vec::new();
        assert!(adc_decode(&input, 7, &mut out, 7).is_err());
    }
}
