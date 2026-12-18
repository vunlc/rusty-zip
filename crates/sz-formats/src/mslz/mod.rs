//! Port of 7z2606-src/CPP/7zip/Archive/MslzHandler.cpp (MS-DOS / Windows `COMPRESS.EXE` "SZDD"
//! files: a modified LZSS of Haruhiko Okumura).

use std::io::Write;

use sz_core::archive::{AskMode, ExtractCallback, InArchive, OpenCallback};
use sz_core::error::error_flags;
use sz_core::util::get_u32;
use sz_core::{ArcInfo, InStreamRef, OpResult, PropId, PropValue, Result, SzError};

/// Windows LZ expand functions have a limit of (1 << 31) for the maximum supported size.
const UNPACK_SIZE_MAX: u32 = 1 << 31;

const SIGNATURE_SIZE: usize = 9;
const HEADER_SIZE: usize = SIGNATURE_SIZE + 1 + 4;
const SIGNATURE: [u8; SIGNATURE_SIZE] = [0x53, 0x5A, 0x44, 0x44, 0x88, 0xF0, 0x27, 0x33, 0x41];

/// Extensions whose last character the compressor replaced with '_' (only 3-char extensions;
/// "inf" / "ini" collide and are not listed).
const EXTS: &[&[u8; 3]] = &[b"bin", b"dll", b"dsp", b"eng", b"exe", b"hlp", b"kmd", b"msg", b"ocx", b"olb", b"pdf", b"sys", b"txt", b"vxd"];

/// MSLZ handler (read-only).
#[derive(Default)]
pub struct MslzHandler {
    is_arc: bool,
    data_after_end: bool,
    need_more_input: bool,
    stream: Option<InStreamRef>,
    pack_size_defined: bool,
    unpack_size_defined: bool,
    unpack_size: u32,
    pack_size: u64,
    original_file_size: u64,
    name: String,
}

const PROPS: &[PropId] = &[PropId::Path, PropId::Size, PropId::PackSize];

/// ParseName: the item name is the archive name without the trailing '_', with the last
/// character restored from the header byte (or guessed from the extension list).
fn parse_name(arc_name: Option<String>, mut replace_byte: u8) -> String {
    let Some(mut name) = arc_name else { return String::new() };
    if !name.ends_with('_') {
        return String::new();
    }
    name.pop();
    if replace_byte == 0 {
        let chars: Vec<char> = name.chars().collect();
        let n = chars.len();
        if n < 3 || chars[n - 3] != '.' {
            return name;
        }
        let (c0, c1) = (chars[n - 2] as u32, chars[n - 1] as u32);
        let (low0, low1) = (c0 | 0x20, c1 | 0x20);
        for ext in EXTS {
            if low0 == ext[0] as u32 && low1 == ext[1] as u32 {
                // we use lower/upper case of previous character:
                replace_byte = (ext[2] as u32).wrapping_sub(low1.wrapping_sub(c1)) as u8;
                break;
            }
        }
    }
    if replace_byte != 0 {
        if replace_byte <= 0x20
            || replace_byte >= 0x80
            || matches!(replace_byte, b'/' | b'\\' | b':' | b'*' | b'?' | b'<' | b'>' | b'|' | b'"' | b'.')
        {
            name.push('_');
            name.push_str(&replace_byte.to_string());
        } else {
            name.push(replace_byte as char);
        }
    }
    name
}

/// CMslzDecoder.
struct MslzDecoder {
    is_arc: bool,
    need_more_data: bool,
    unpack_size: u32,
    in_processed: u64,
}

const WIN_SIZE: usize = 1 << 12;
const IN_BUF_SIZE: usize = 1 << 15;
const CHUNK_SIZE: usize = 1 << 16;
const EXTRA: usize = 256;
const OFFSET: usize = 16; // 16 for MS code, 18 in Okumura's code.

/// Input side of the decoder: a buffered positional reader.
struct Input<'a> {
    stream: &'a InStreamRef,
    buf: Vec<u8>,
    pos: usize,
    lim: usize,
    file_pos: u64,
    consumed_before: u64,
}

impl Input<'_> {
    #[cold]
    fn refill(&mut self) -> Result<bool> {
        self.consumed_before += self.lim as u64;
        self.pos = 0;
        self.lim = self.stream.read_full_at(self.file_pos, &mut self.buf)?;
        self.file_pos += self.lim as u64;
        Ok(self.lim != 0)
    }
    #[inline(always)]
    fn byte(&mut self) -> Result<Option<u8>> {
        if self.pos == self.lim && !self.refill()? {
            return Ok(None);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(Some(b))
    }
    fn processed(&self) -> u64 {
        self.consumed_before + self.pos as u64
    }
}

enum DecodeEnd {
    Ok,
    /// S_FALSE
    False,
}

/// LZ copy of `len` (3..=18) bytes from `from` to `to` (`from < to`), byte-sequential so that
/// overlapping copies repeat the pattern.
#[inline(always)]
fn copy_match(ob: &mut [u8], from: usize, to: usize, len: usize) {
    assert!(from < to && to + 24 <= ob.len());
    let dist = to - from;
    if dist >= 8 {
        // 8-byte steps as in the original (may write up to 7 bytes past `to + len`; the buffer
        // has EXTRA spare bytes and they are overwritten later).
        let mut i = 0;
        while i < len {
            let mut t = [0u8; 8];
            t.copy_from_slice(&ob[from + i..from + i + 8]);
            ob[to + i..to + i + 8].copy_from_slice(&t);
            i += 8;
        }
    } else {
        for i in 0..len {
            ob[to + i] = ob[from + i];
        }
    }
}

impl MslzDecoder {
    fn decode(
        &mut self,
        stream: &InStreamRef,
        mut out: Option<&mut (dyn Write + Send + 'static)>,
        cb: &dyn ExtractCallback,
    ) -> Result<DecodeEnd> {
        let mut header = [0u8; HEADER_SIZE];
        let n = stream.read_full_at(0, &mut header)?;
        if n < HEADER_SIZE || header[..SIGNATURE_SIZE] != SIGNATURE {
            return Ok(DecodeEnd::False);
        }
        let unpack_size = get_u32(&header, 10);
        if unpack_size > UNPACK_SIZE_MAX {
            return Ok(DecodeEnd::False);
        }
        self.is_arc = true;
        self.unpack_size = unpack_size;
        cb.set_total(unpack_size as u64);

        let mut inp = Input {
            stream,
            buf: vec![0u8; IN_BUF_SIZE],
            pos: 0,
            lim: 0,
            file_pos: HEADER_SIZE as u64,
            consumed_before: HEADER_SIZE as u64,
        };
        // Output buffer: [window (WIN_SIZE)][chunk (CHUNK_SIZE)][extra].
        let mut ob = vec![b' '; WIN_SIZE + CHUNK_SIZE + EXTRA];
        ob[..OFFSET].fill(0);
        let start_offset = (WIN_SIZE - OFFSET) as u32;
        let mut unpack_pos: u32 = start_offset;
        let unpack_end: u32 = unpack_size + start_offset;
        let mut out_pos = WIN_SIZE;
        let mut mask: u32 = 0;
        let mut res = DecodeEnd::Ok;

        'main: {
            while unpack_pos < unpack_end {
                if mask <= 1 {
                    if out_pos >= WIN_SIZE + CHUNK_SIZE {
                        out_pos -= CHUNK_SIZE;
                        let unpack_pos2 = unpack_pos - start_offset;
                        if unpack_pos2 & ((1u32 << 24) - CHUNK_SIZE as u32) == 0 {
                            cb.set_completed(unpack_pos2 as u64)?;
                        }
                        // As in 7-Zip, the window is only moved when there is an output stream
                        // (in test mode the data is not checked, so stale window content is fine).
                        if let Some(w) = out.as_deref_mut() {
                            w.write_all(&ob[WIN_SIZE..WIN_SIZE + CHUNK_SIZE])?;
                            ob.copy_within(CHUNK_SIZE..CHUNK_SIZE + out_pos, 0);
                        }
                    }
                    // Fast path: a whole group (1 flag byte + up to 8 two-byte codes) is buffered
                    // and cannot overrun the declared size.
                    if inp.lim - inp.pos > 8 * 2 && unpack_end - unpack_pos >= 8 * 18 {
                        let src = &inp.buf[inp.pos..inp.lim];
                        let flags = src[0] as u32;
                        let mut sp = 1usize;
                        for bit in 0..8 {
                            let b = src[sp] as u32;
                            sp += 1;
                            if flags >> bit & 1 != 0 {
                                ob[out_pos] = b as u8;
                                out_pos += 1;
                                unpack_pos += 1;
                            } else {
                                let b1 = src[sp] as u32;
                                sp += 1;
                                let len = (b1 as usize & 0xF) + 3;
                                let src_index = ((b1 & 0xF0) << 4) | b;
                                let from = out_pos - WIN_SIZE + (src_index.wrapping_sub(unpack_pos) as usize & (WIN_SIZE - 1));
                                unpack_pos += len as u32;
                                copy_match(&mut ob, from, out_pos, len);
                                out_pos += len;
                            }
                        }
                        inp.pos += sp;
                        mask = 1;
                        continue;
                    }
                    let Some(b) = inp.byte()? else {
                        self.need_more_data = true;
                        res = DecodeEnd::False;
                        break 'main;
                    };
                    mask = b as u32 | 0x100;
                }
                let Some(b) = inp.byte()? else {
                    self.need_more_data = true;
                    res = DecodeEnd::False;
                    break 'main;
                };
                if mask & 1 != 0 {
                    mask >>= 1;
                    ob[out_pos] = b;
                    out_pos += 1;
                    unpack_pos += 1;
                } else {
                    mask >>= 1;
                    let Some(b1) = inp.byte()? else {
                        self.need_more_data = true;
                        res = DecodeEnd::False;
                        break 'main;
                    };
                    let len = (b1 as usize & 0xF) + 3;
                    let src_index = ((b1 as u32 & 0xF0) << 4) | b as u32;
                    let from = out_pos - WIN_SIZE + (src_index.wrapping_sub(unpack_pos) as usize & (WIN_SIZE - 1));
                    unpack_pos += len as u32;
                    if unpack_pos > unpack_end {
                        res = DecodeEnd::False;
                        break 'main;
                    }
                    copy_match(&mut ob, from, out_pos, len);
                    out_pos += len;
                }
            }
            if mask & mask.wrapping_sub(1) != 0 {
                res = DecodeEnd::False;
            }
        }
        self.in_processed = inp.processed();
        if let Some(w) = out.as_mut() {
            w.write_all(&ob[WIN_SIZE..out_pos])?;
        }
        if let DecodeEnd::Ok = res {
            cb.set_completed((unpack_pos - start_offset) as u64)?;
        }
        Ok(res)
    }
}

impl MslzHandler {
    pub fn new() -> Self {
        Self::default()
    }
}

impl InArchive for MslzHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let mut buffer = [0u8; HEADER_SIZE];
        stream.read_exact_at(0, &mut buffer).map_err(|_| SzError::NotArchive)?;
        if buffer[..SIGNATURE_SIZE] != SIGNATURE {
            return Err(SzError::NotArchive);
        }
        self.unpack_size = get_u32(&buffer, 10);
        if self.unpack_size > UNPACK_SIZE_MAX {
            return Err(SzError::NotArchive);
        }
        self.original_file_size = stream.size()?;
        self.pack_size = self.original_file_size;
        self.name = parse_name(cb.archive_name(), buffer[SIGNATURE_SIZE]);
        self.is_arc = true;
        self.unpack_size_defined = true;
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        *self = Self::default();
    }

    fn num_items(&self) -> u32 {
        1
    }

    fn item_property(&self, _index: u32, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::Path if !self.name.is_empty() => PropValue::Str(self.name.clone()),
            PropId::Size if self.unpack_size_defined => PropValue::U32(self.unpack_size),
            PropId::PackSize if self.pack_size_defined || self.stream.is_some() => PropValue::U64(self.pack_size),
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::IsNotArcType => PropValue::Bool(true),
            PropId::PhySize if self.pack_size_defined => PropValue::U64(self.pack_size),
            PropId::ErrorFlags => {
                let mut v = 0;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if self.need_more_input {
                    v |= error_flags::UNEXPECTED_END;
                }
                if self.data_after_end {
                    v |= error_flags::DATA_AFTER_END;
                }
                if v != 0 { PropValue::U32(v) } else { PropValue::Empty }
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &[]
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        if let Some(ind) = indices {
            if ind.is_empty() {
                return Ok(());
            }
            if ind != [0] {
                return Err(SzError::InvalidArg("index".into()));
            }
        }
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut out = cb.get_stream(0, ask_mode)?;
        if !test && out.is_none() {
            return Ok(());
        }
        cb.prepare(0, ask_mode)?;
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let mut dec = MslzDecoder { is_arc: false, need_more_data: false, unpack_size: 0, in_processed: 0 };
        let mut op_res;
        match dec.decode(&stream, out.as_deref_mut(), cb)? {
            DecodeEnd::Ok => {
                op_res = OpResult::Ok;
                self.data_after_end = false;
                if dec.in_processed < self.original_file_size {
                    self.data_after_end = true;
                    op_res = OpResult::DataAfterEnd;
                }
                if dec.in_processed > self.original_file_size {
                    op_res = OpResult::DataError;
                }
                self.pack_size = dec.in_processed;
                self.pack_size_defined = true;
            }
            DecodeEnd::False => {
                self.pack_size_defined = false;
                self.data_after_end = false;
                op_res = OpResult::DataError;
            }
        }
        if let Some(w) = out.as_mut() {
            w.flush()?;
        }
        drop(out);
        self.need_more_input = dec.need_more_data;
        if self.need_more_input {
            op_res = OpResult::UnexpectedEnd;
        }
        self.is_arc = dec.is_arc;
        if self.is_arc {
            self.unpack_size = dec.unpack_size;
            self.unpack_size_defined = true;
        } else {
            op_res = OpResult::IsNotArc;
        }
        cb.set_operation_result(0, op_res, false)
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(MslzHandler::new())
}

/// REGISTER_ARC_I("MsLZ", "mslz", NULL, 0xD5, kSignature, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "MsLZ",
        ext: "mslz",
        add_ext: "",
        id: 0xD5,
        signatures: &[&SIGNATURE],
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names() {
        assert_eq!(parse_name(Some("SETUP.EX_".into()), 0), "SETUP.EXE");
        assert_eq!(parse_name(Some("setup.ex_".into()), 0), "setup.exe");
        assert_eq!(parse_name(Some("a.in_".into()), 0), "a.in");
        assert_eq!(parse_name(Some("a.in_".into()), b'f'), "a.inf");
        assert_eq!(parse_name(Some("a.in_".into()), b'*'), "a.in_42");
        assert_eq!(parse_name(Some("a.inf".into()), b'f'), "");
        assert_eq!(parse_name(None, 0), "");
    }
}
