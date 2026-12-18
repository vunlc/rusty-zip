//! Port of `LzoDecode` from 7z2606-src/CPP/7zip/Archive/SquashfsHandler.cpp (7-Zip's own
//! LZO1X decoder used for SquashFS blocks).

/// Decodes an LZO1X block. Returns `(dest_len, src_len)` on success (the end marker was found),
/// or `None` for corrupt / truncated data (S_FALSE).
pub fn lzo_decode(dest: &mut [u8], src: &[u8]) -> Option<(usize, usize)> {
    let mut dest_rem = dest.len();
    let mut src_rem = src.len();
    let mut d = 0usize; // dest position
    let mut s = 0usize; // src position
    let mut mode: u32;

    if src_rem == 0 {
        return None;
    }
    mode = 0;
    {
        let mut b = src[s] as u32;
        if b > 17 {
            s += 1;
            src_rem -= 1;
            b -= 17;
            mode = if b < 4 { 1 } else { 4 };
            let n = b as usize;
            if n > src_rem || n > dest_rem {
                return None;
            }
            src_rem -= n;
            dest_rem -= n;
            dest[d..d + n].copy_from_slice(&src[s..s + n]);
            d += n;
            s += n;
        }
    }

    loop {
        if src_rem < 3 {
            return None;
        }
        let mut b = src[s] as u32;
        s += 1;
        src_rem -= 1;
        let mut len: u32;
        let mut back: u32;

        if b >= 64 {
            src_rem -= 1;
            back = ((b >> 2) & 7) + ((src[s] as u32) << 3);
            s += 1;
            len = (b >> 5) + 1;
        } else if b < 16 {
            if mode == 0 {
                if b == 0 {
                    b = 15;
                    loop {
                        if src_rem == 0 {
                            return None;
                        }
                        let b2 = src[s] as u32;
                        s += 1;
                        src_rem -= 1;
                        if b2 != 0 {
                            b += b2;
                            break;
                        }
                        b += 255;
                    }
                }
                b += 3;
                let n = b as usize;
                if n > src_rem || n > dest_rem {
                    return None;
                }
                src_rem -= n;
                dest_rem -= n;
                mode = 4;
                dest[d..d + n].copy_from_slice(&src[s..s + n]);
                d += n;
                s += n;
                continue;
            }
            src_rem -= 1;
            back = (b >> 2) + ((src[s] as u32) << 2);
            s += 1;
            len = 2;
            if mode == 4 {
                back += 1 << 11;
                len = 3;
            }
        } else {
            let b_old = b;
            b = if b < 32 { 7 } else { 31 };
            len = b_old & b;
            if len == 0 {
                len = b;
                loop {
                    if src_rem == 0 {
                        return None;
                    }
                    let b2 = src[s] as u32;
                    s += 1;
                    src_rem -= 1;
                    if b2 != 0 {
                        len += b2;
                        break;
                    }
                    len += 255;
                }
            }
            len += 2;
            if src_rem < 2 {
                return None;
            }
            b = src[s] as u32;
            back = (b >> 2) + ((src[s + 1] as u32) << 6);
            s += 2;
            src_rem -= 2;
            if b_old < 32 {
                back += (b_old & 8) << 11;
                if back == 0 {
                    return Some((d, s));
                }
                back += (1 << 14) - 1;
            }
        }

        back += 1;
        let n = len as usize;
        let bk = back as usize;
        if n > dest_rem || d < bk {
            return None;
        }
        dest_rem -= n;
        // Overlapping forward copy (byte by byte semantics).
        let from = d - bk;
        if bk >= n {
            dest.copy_within(from..from + n, d);
        } else {
            for i in 0..n {
                dest[d + i] = dest[from + i];
            }
        }
        d += n;

        b &= 3;
        mode = b;
        if b == 0 {
            continue;
        }
        let n = b as usize;
        if n > src_rem || n > dest_rem {
            return None;
        }
        src_rem -= n;
        dest_rem -= n;
        dest[d..d + n].copy_from_slice(&src[s..s + n]);
        d += n;
        s += n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_run_and_end() {
        // first byte 17+5 => 5 literal bytes, then end marker 0x11 0x00 0x00
        let src = [22u8, b'h', b'e', b'l', b'l', b'o', 0x11, 0, 0];
        let mut dest = [0u8; 16];
        let (dl, sl) = lzo_decode(&mut dest, &src).unwrap();
        assert_eq!(&dest[..dl], b"hello");
        assert_eq!(sl, src.len());
    }

    #[test]
    fn truncated() {
        let mut dest = [0u8; 16];
        assert!(lzo_decode(&mut dest, &[]).is_none());
        assert!(lzo_decode(&mut dest, &[22, b'h']).is_none());
    }
}
