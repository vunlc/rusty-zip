//! Port of 7z2606-src/CPP/7zip/Archive/Rar/Rar5Handler.cpp (RAR 5 handler: open, properties,
//! extraction with solid streams, copy links, split items, BLAKE2sp / CRC32 checks, encrypted
//! headers).

use std::cmp::Ordering as CmpOrdering;
use std::io::{BufReader, Read, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use sz_core::archive::{AskMode, ExtractCallback, InArchive, OpenCallback};
use sz_core::codec::{Filter, FilterReader};
use sz_core::error::error_flags;
use sz_core::stream::LimitedReader;
use sz_core::time::{TICKS_PER_SEC, UNIX_EPOCH_TICKS, prec};
use sz_core::{CoderProgress, Decoder, FileTime, InStreamRef, OpResult, PropId, PropValue, Result, SzError};
use sz_crypto::Rar5AesDecoder;
use sz_hash::{Blake2sp, crc32_update};
use sz_rar::Rar5Decoder;

use super::rar5_item::*;
use super::vol::VolumeName;
use super::{
    DecodeFail, ItemProgress, PasswordCache, PosReader, RAR5_MARKER, add_opt_spaced, classify_decode_error, copy_coder,
    find_signature_in_stream, flags_to_string, num_workers, password_utf8, read_stream, read_zero_tail,
};
use crate::common::item_name_utils::replace_to_os_slashes_remove_tail_slash;

const K_MARKER_SIZE: usize = 8;
/// Comment length is limited to 256 KB in the rar encoder.
const K_COMMENT_SIZE_MAX: u64 = 1 << 18;
const AES_BLOCK_SIZE: usize = 16;
const K_LZ_METHOD_MAX: u32 = 5;

static HOST_OS: [&str; 2] = ["Windows", "Unix"];
static ARC_FLAGS: [&str; 5] = ["Volume", "VolumeField", "Solid", "Recovery", "Lock"];
static FILE_FLAGS: [&str; 4] = ["Dir", "UnixTime", "CRC", "UnknownSize"];

type PasswordFn<'a> = &'a dyn Fn() -> Result<Option<String>>;

fn s_false() -> SzError {
    SzError::Data(String::new())
}

fn e_notimpl() -> SzError {
    SzError::Unsupported(String::new())
}

/// `CHash`.
struct Hash {
    calc_crc: bool,
    crc: u32,
    blake_offset: Option<usize>,
    blake: Option<Box<Blake2sp>>,
}

impl Hash {
    fn new() -> Self {
        Hash { calc_crc: false, crc: 0, blake_offset: None, blake: None }
    }
    fn init_no_calc(&mut self) {
        self.calc_crc = false;
        self.crc = 0;
        self.blake_offset = None;
    }
    fn init(&mut self, item: &Item) {
        self.crc = 0;
        self.calc_crc = item.has_crc();
        self.blake_offset = item.find_extra_blake();
        if self.blake_offset.is_some() {
            match self.blake.as_mut() {
                Some(b) => b.reset(),
                None => self.blake = Some(Box::new(Blake2sp::new())),
            }
        }
    }
    fn update(&mut self, data: &[u8]) {
        if self.calc_crc {
            self.crc = crc32_update(self.crc, data);
        }
        if self.blake_offset.is_some() {
            self.blake.as_mut().unwrap().update(data);
        }
    }
    fn check(&mut self, item: &Item, crypto: Option<&Rar5AesDecoder>) -> bool {
        if self.calc_crc {
            let mut crc = self.crc;
            if let Some(c) = crypto {
                crc = c.hmac_convert_crc32(crc);
            }
            if crc != item.crc {
                return false;
            }
        }
        if let Some(off) = self.blake_offset {
            let mut digest = [0u8; BLAKE2S_DIGEST_SIZE];
            self.blake.as_mut().unwrap().finalize_into(&mut digest);
            if let Some(c) = crypto {
                c.hmac_convert_32bytes(&mut digest);
            }
            if digest[..] != item.extra[off..off + BLAKE2S_DIGEST_SIZE] {
                return false;
            }
        }
        true
    }
}

/// `COutStreamWithHash`.
struct HashOut<'a, 'b> {
    stream: Option<&'a mut (dyn Write + Send + 'b)>,
    size_defined: bool,
    size: u64,
    pos: u64,
    dest: Option<&'a mut Vec<u8>>,
    hash: &'a mut Hash,
}

impl Write for HashOut<'_, '_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let mut size = data.len();
        if self.size_defined {
            let rem = self.size - self.pos;
            if size as u64 > rem {
                size = rem as usize;
            }
        }
        let data = &data[..size];
        if let Some(s) = self.stream.as_mut() {
            s.write_all(data)?;
        }
        if let Some(d) = self.dest.as_mut() {
            d.extend_from_slice(data);
        }
        self.hash.update(data);
        self.pos += size as u64;
        Ok(size)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Result of a decoding operation kept for copy links (`CLinkFile::Res`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hr {
    Ok,
    False,
    NotImpl,
}

/// `CLinkFile`.
struct LinkFile {
    index: usize,
    num_links: u32,
    data: Vec<u8>,
    res: Hr,
    crc_ok: bool,
}

/// `CUnpacker`.
struct Unpacker {
    lz_coders: [Option<Box<Rar5Decoder>>; 2],
    solid_allowed: bool,
    need_crc: bool,
    crypto: Option<Rar5AesDecoder>,
    hash: Hash,
    copy_buf: Vec<u8>,
}

impl Unpacker {
    fn new(need_crc: bool) -> Self {
        Unpacker { lz_coders: [None, None], solid_allowed: false, need_crc, crypto: None, hash: Hash::new(), copy_buf: Vec::new() }
    }

    /// `CUnpacker::Create`: returns `(result, wrong_password)`.
    fn create(&mut self, item: &Item, is_solid: bool, password: PasswordFn<'_>) -> (Result<()>, bool) {
        let mut wrong_password = false;
        if item.get_algo_version_raw_bits() > 1 {
            return (Err(e_notimpl()), false);
        }
        let method = item.get_method();
        if method != 0 {
            if method > K_LZ_METHOD_MAX {
                return (Err(e_notimpl()), false);
            }
            let lz_index = if item.is_service() { 1 } else { 0 };
            let coder = self.lz_coders[lz_index].get_or_insert_with(|| Box::new(Rar5Decoder::new()));
            let ver = item.get_algo_version_huff_rev();
            if ver > 1 {
                return (Err(e_notimpl()), false);
            }
            let props =
                [item.get_dict_size_main() as u8, ((item.get_dict_size_frac() << 3) + (ver << 1) + if is_solid { 1 } else { 0 }) as u8];
            if let Err(e) = coder.set_decoder_props(&props) {
                return (Err(e), false);
            }
        }
        if let Some((off, size)) = item.find_extra(extra_id::CRYPTO) {
            let crypto = self.crypto.get_or_insert_with(Rar5AesDecoder::new);
            if let Err(e) = crypto.set_decoder_props_rar5(&item.extra[off..off + size], true, item.is_service()) {
                return (Err(e), false);
            }
            let pw = match password() {
                Ok(Some(p)) => p,
                Ok(None) => return (Err(e_notimpl()), true),
                Err(e) => return (Err(e), false),
            };
            crypto.set_password_bytes(&password_utf8(&pw));
            if !crypto.calc_key_and_check_password() {
                wrong_password = true;
            }
        }
        (Ok(()), wrong_password)
    }

    /// `CUnpacker::Code`: returns `(result, crc_ok)`.
    #[allow(clippy::too_many_arguments)]
    fn code(
        &mut self,
        item: &Item,
        last_item: &Item,
        pack_size: u64,
        vols: &mut dyn Read,
        real_out: Option<&mut (dyn Write + Send + '_)>,
        progress: Option<&dyn CoderProgress>,
        mut link_file: Option<&mut LinkFile>,
    ) -> (Result<()>, bool) {
        let mut is_crc_ok = true;
        let method = item.get_method();
        if method > K_LZ_METHOD_MAX {
            return (Err(e_notimpl()), is_crc_ok);
        }
        let need_buf = matches!(link_file.as_ref(), Some(lf) if lf.num_links != 0);
        let mut dest_buf: Vec<u8> = Vec::new();
        if need_buf && !last_item.is_unknown_size() {
            let data_size = last_item.size as usize;
            if data_size as u64 != last_item.size {
                return (Err(e_notimpl()), is_crc_ok);
            }
            dest_buf.reserve(data_size);
        }

        let Unpacker { lz_coders, solid_allowed, need_crc, crypto, hash, copy_buf } = self;
        let mut res: Result<()> = Ok(());
        let processed_size;
        {
            if *need_crc {
                hash.init(last_item);
            } else {
                hash.init_no_calc();
            }
            let mut out = HashOut {
                stream: real_out,
                size_defined: !last_item.is_unknown_size(),
                size: if last_item.is_unknown_size() { 0 } else { last_item.size },
                pos: 0,
                dest: if need_buf { Some(&mut dest_buf) } else { None },
                hash,
            };
            if pack_size != 0 || last_item.is_unknown_size() || last_item.size != 0 {
                let out_size = if last_item.is_unknown_size() { None } else { Some(last_item.size) };
                let mut filter_holder;
                let input: &mut dyn Read = if item.is_encrypted() {
                    let c = crypto.as_mut().expect("crypto decoder");
                    if let Err(e) = c.init() {
                        return (Err(e), is_crc_ok);
                    }
                    filter_holder = FilterReader::new(vols, CryptoRef(c));
                    &mut filter_holder
                } else {
                    vols
                };
                res = if method == 0 {
                    copy_coder(input, &mut out, out_size, progress, copy_buf)
                } else {
                    let coder = lz_coders[if item.is_service() { 1 } else { 0 }].as_mut().expect("lz coder");
                    let mut br = BufReader::with_capacity(1 << 12, input);
                    coder.decode(&mut br, &mut out, out_size, progress)
                };
                if !item.is_service() {
                    *solid_allowed = true;
                }
            }
            processed_size = out.pos;
        }

        if res.is_ok() && !last_item.is_unknown_size() && processed_size != last_item.size {
            // rar_v7.13-: linux archive contains symLink with (packSize == 0 && lastItem.Size != 0)
            if pack_size != 0 || method != 0 || last_item.host_os != HOST_UNIX || !lin_s_islnk(last_item.attrib) {
                res = Err(s_false());
            }
        }

        {
            let mut use_crypto: Option<&Rar5AesDecoder> = None;
            if let Some((off, size)) = last_item.find_extra(extra_id::CRYPTO) {
                let mut ci = CryptoInfo::default();
                if ci.parse(&last_item.extra[off..off + size]) && ci.use_mac() {
                    use_crypto = crypto.as_ref();
                }
            }
            if *need_crc {
                is_crc_ok = hash.check(last_item, use_crypto);
            }
        }

        if let Some(lf) = link_file.as_mut() {
            lf.res = match &res {
                Ok(()) => Hr::Ok,
                Err(SzError::Unsupported(_)) => Hr::NotImpl,
                Err(_) => Hr::False,
            };
            lf.crc_ok = is_crc_ok;
            if need_buf {
                lf.data = dest_buf;
            }
        }
        (res, is_crc_ok)
    }

    /// `CUnpacker::DecodeToBuf`.
    fn decode_to_buf(&mut self, item: &Item, pack_size: u64, input: &mut dyn Read, password: PasswordFn<'_>) -> Result<Vec<u8>> {
        if item.is_solid() {
            return Err(e_notimpl());
        }
        let (res, wrong_password) = self.create(item, item.is_solid(), password);
        res?;
        if wrong_password {
            return Err(s_false());
        }
        let mut limited = LimitedReader::new(input, pack_size);
        let mut buf = BufCapOut { buf: Vec::new(), cap: item.size as usize };
        let (res, crc_ok) = {
            let out: &mut (dyn Write + Send) = &mut buf;
            self.code(item, item, pack_size, &mut limited, Some(out), None, None)
        };
        res?;
        if !crc_ok || buf.buf.len() as u64 != item.size {
            return Err(s_false());
        }
        Ok(buf.buf)
    }
}

/// `CBufPtrSeqOutStream` over a growable buffer limited to `cap` bytes.
struct BufCapOut {
    buf: Vec<u8>,
    cap: usize,
}

impl Write for BufCapOut {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let n = data.len().min(self.cap - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The RAR5 AES filter borrowed from the unpacker (keeps its derived-key cache).
struct CryptoRef<'a>(&'a mut Rar5AesDecoder);

impl Filter for CryptoRef<'_> {
    fn filter(&mut self, data: &mut [u8]) -> usize {
        self.0.filter(data)
    }
}

/// `CTempBuf` (ACL decoding across split parts).
struct TempBuf {
    buf: Vec<u8>,
    offset: usize,
    is_ok: bool,
}

impl TempBuf {
    fn new() -> Self {
        TempBuf { buf: Vec::new(), offset: 0, is_ok: true }
    }
    fn clear(&mut self) {
        self.offset = 0;
        self.is_ok = true;
    }

    /// `CTempBuf::Decode`.
    fn decode(
        &mut self,
        item: &Item,
        input: &mut dyn Read,
        unpacker: &mut Unpacker,
        dest_buf: &mut Vec<u8>,
        password: PasswordFn<'_>,
    ) -> Result<()> {
        const K_PACK_SIZE_MAX: usize = 1 << 24;
        if item.size > (1 << 24) || item.size == 0 || item.pack_size >= K_PACK_SIZE_MAX as u64 {
            self.clear();
            return Ok(());
        }
        if item.is_split() {
            let pack_size = item.pack_size as usize;
            if pack_size > K_PACK_SIZE_MAX - self.offset {
                return Ok(());
            }
            let new_size = self.offset + pack_size;
            if new_size > self.buf.len() {
                self.buf.resize(new_size, 0);
            }
            let off = self.offset;
            if read_stream(input, &mut self.buf[off..new_size])? != pack_size {
                return Err(s_false());
            }
            self.offset += pack_size;
            if item.is_split_after() {
                let mut hash = Hash::new();
                hash.init(item);
                hash.update(&self.buf[off..new_size]);
                self.is_ok = hash.check(item, None); // RAR5 doesn't use HMAC for packed part
            }
        }
        if self.is_ok && !item.is_split_after() {
            if self.offset == 0 {
                *dest_buf = unpacker.decode_to_buf(item, item.pack_size, input, password)?;
            } else {
                let data = self.buf[..self.offset].to_vec();
                let mut r: &[u8] = &data;
                *dest_buf = unpacker.decode_to_buf(item, self.offset as u64, &mut r, password)?;
            }
        }
        Ok(())
    }
}

/// `CInArchive::CHeader`.
#[derive(Debug, Clone, Copy, Default)]
struct Header {
    htype: u64,
    flags: u64,
    extra_size: usize,
    data_size: u64,
}

/// `CInArchive` (Rar5Handler.cpp).
struct InArc5 {
    buf: Vec<u8>,
    buf_size: usize,
    buf_pos: usize,
    stream: Option<InStreamRef>,
    read_pos: u64,
    crypto: Option<Rar5AesDecoder>,
    crypto_mode: bool,
    wrong_password: bool,
    is_arc: bool,
    unexpected_end: bool,
    stream_start_position: u64,
    position: u64,
}

impl InArc5 {
    fn new() -> Self {
        InArc5 {
            buf: Vec::new(),
            buf_size: 0,
            buf_pos: 0,
            stream: None,
            read_pos: 0,
            crypto: None,
            crypto_mode: false,
            wrong_password: false,
            is_arc: false,
            unexpected_end: false,
            stream_start_position: 0,
            position: 0,
        }
    }

    fn remain(&self) -> usize {
        self.buf_size - self.buf_pos
    }
    fn is_buf_finished(&self) -> bool {
        self.buf_pos == self.buf_size
    }
    fn data(&self) -> &[u8] {
        &self.buf[self.buf_pos..self.buf_size]
    }

    fn read_var(&mut self) -> Option<u64> {
        let (n, v) = read_var_int(&self.buf[self.buf_pos..self.buf_size]);
        self.buf_pos += n;
        if n == 0 { None } else { Some(v) }
    }

    fn read_raw(&mut self, data: &mut [u8]) -> Result<usize> {
        let s = self.stream.as_ref().expect("stream");
        let mut r = PosReader { stream: s, pos: self.read_pos };
        let n = read_stream(&mut r, data)?;
        self.read_pos = r.pos;
        Ok(n)
    }

    /// `ReadStream_Check`: `Ok(false)` is S_FALSE (unexpected end).
    fn read_stream_check(&mut self, from: usize, to: usize) -> Result<bool> {
        let mut b = std::mem::take(&mut self.buf);
        let r = self.read_raw(&mut b[from..to]);
        self.buf = b;
        if r? == to - from {
            return Ok(true);
        }
        self.unexpected_end = true;
        Ok(false)
    }

    fn alloc_at_least(&mut self, n: usize) {
        if self.buf.len() < n {
            self.buf.resize(n, 0);
        }
    }

    /// `ReadBlockHeader`: `Ok(None)` is S_FALSE.
    fn read_block_header(&mut self) -> Result<Option<Header>> {
        let mut h = Header::default();
        let mut buf = [0u8; AES_BLOCK_SIZE];

        let filled = if self.crypto_mode {
            self.alloc_at_least(1 << 12);
            if !self.read_stream_check(0, AES_BLOCK_SIZE * 2)? {
                return Ok(None);
            }
            let c = self.crypto.as_mut().expect("crypto");
            c.iv.copy_from_slice(&self.buf[..AES_BLOCK_SIZE]);
            c.init()?;
            if c.filter(&mut self.buf[AES_BLOCK_SIZE..AES_BLOCK_SIZE * 2]) != AES_BLOCK_SIZE {
                return Err(SzError::Other("E_FAIL".into()));
            }
            buf.copy_from_slice(&self.buf[AES_BLOCK_SIZE..AES_BLOCK_SIZE * 2]);
            AES_BLOCK_SIZE
        } else {
            const K_START_SIZE: usize = 4 + 3;
            if self.read_raw(&mut buf[..K_START_SIZE])? != K_START_SIZE {
                self.unexpected_end = true;
                return Ok(None);
            }
            K_START_SIZE
        };

        {
            let (offset, val) = read_var_int(&buf[4..7]);
            if offset == 0 {
                return Ok(None);
            }
            let mut size = val as usize;
            if size < 2 {
                return Ok(None);
            }
            let offset = offset + 4;
            self.buf_pos = offset;
            size += offset;
            self.buf_size = size;
            if self.crypto_mode {
                size = (size + AES_BLOCK_SIZE - 1) & !(AES_BLOCK_SIZE - 1);
            }
            self.alloc_at_least(size);
            self.buf[..filled].copy_from_slice(&buf[..filled]);
            let rem = size - filled;
            self.position += (size + if self.crypto_mode { AES_BLOCK_SIZE } else { 0 }) as u64;
            if !self.read_stream_check(filled, size)? {
                return Ok(None);
            }
            if self.crypto_mode {
                let c = self.crypto.as_mut().expect("crypto");
                if c.filter(&mut self.buf[filled..filled + rem]) != rem {
                    return Err(SzError::Other("E_FAIL".into()));
                }
                // optional 7zip-unrar check: remainder must contain zeros.
                if self.buf[self.buf_size..size].iter().any(|&b| b != 0) {
                    return Ok(None);
                }
            }
        }

        if crc32_update(0, &self.buf[4..self.buf_size]) != u32::from_le_bytes(buf[..4].try_into().unwrap()) {
            return Ok(None);
        }
        let Some(t) = self.read_var() else { return Ok(None) };
        h.htype = t;
        let Some(f) = self.read_var() else { return Ok(None) };
        h.flags = f;
        if h.flags & header_flags::EXTRA != 0 {
            let Some(extra_size) = self.read_var() else { return Ok(None) };
            if extra_size >= (1 << 21) {
                return Ok(None);
            }
            h.extra_size = extra_size as usize;
        }
        if h.flags & header_flags::DATA != 0 {
            let Some(d) = self.read_var() else { return Ok(None) };
            h.data_size = d;
        }
        if h.extra_size > self.remain() {
            return Ok(None);
        }
        Ok(Some(h))
    }

    /// `CInArchive::Open`: `Ok(false)` is S_FALSE.
    fn open(
        &mut self,
        stream: InStreamRef,
        search_header_size_limit: Option<u64>,
        password: PasswordFn<'_>,
        info: &mut InArcInfo,
    ) -> Result<bool> {
        self.crypto_mode = false;
        self.wrong_password = false;
        self.is_arc = false;
        self.unexpected_end = false;
        self.position = self.stream_start_position;
        self.stream = Some(stream);
        self.read_pos = self.position;

        let mut arc_start_pos = self.stream_start_position;
        {
            let mut marker = [0u8; K_MARKER_SIZE];
            if self.read_raw(&mut marker)? != K_MARKER_SIZE {
                return Ok(false);
            }
            if marker == RAR5_MARKER {
                self.position += K_MARKER_SIZE as u64;
            } else {
                if search_header_size_limit == Some(0) {
                    return Ok(false);
                }
                let s = self.stream.clone().unwrap();
                match find_signature_in_stream(&s, self.stream_start_position, &RAR5_MARKER, search_header_size_limit)? {
                    Some(p) => arc_start_pos = p + self.stream_start_position,
                    None => return Ok(false),
                }
                self.position = arc_start_pos + K_MARKER_SIZE as u64;
                self.read_pos = self.position;
            }
        }
        info.start_pos = arc_start_pos;

        let Some(mut h) = self.read_block_header()? else { return Ok(false) };
        info.is_encrypted = false;

        if h.htype == header_type::ARC_ENCRYPT {
            info.is_encrypted = true;
            self.is_arc = true;
            let pw = match password()? {
                Some(p) => p,
                None => return Err(e_notimpl()),
            };
            self.crypto_mode = true;
            let data = self.data().to_vec();
            let c = self.crypto.get_or_insert_with(Rar5AesDecoder::new);
            c.set_decoder_props_rar5(&data, false, false)?;
            c.set_password_bytes(&password_utf8(&pw));
            if !c.calc_key_and_check_password() {
                self.wrong_password = true;
                return Ok(false);
            }
            match self.read_block_header()? {
                Some(h2) => h = h2,
                None => return Ok(false),
            }
        }

        if h.htype != header_type::ARC {
            return Ok(false);
        }
        self.is_arc = true;
        info.vol_number = 0;
        let Some(f) = self.read_var() else { return Ok(false) };
        info.flags = f;
        if info.flags & arc_flags::VOL_NUMBER != 0 {
            let Some(v) = self.read_var() else { return Ok(false) };
            info.vol_number = v;
        }
        if h.extra_size != self.remain() {
            return Ok(false);
        }
        if h.extra_size != 0 {
            let d = self.data()[..h.extra_size].to_vec();
            if !info.parse_extra(&d) {
                info.extra_error = true;
            }
        }
        Ok(true)
    }

    /// `ReadFileHeader`.
    fn read_file_header(&mut self, header: &Header, item: &mut Item) -> bool {
        item.common_flags = header.flags as u32;
        item.pack_size = header.data_size;
        item.unix_mtime = 0;
        item.crc = 0;
        let Some(f) = self.read_var() else { return false };
        item.flags = f as u32;
        let Some(s) = self.read_var() else { return false };
        item.size = s;
        let Some(a) = self.read_var() else { return false };
        item.attrib = a as u32;
        if item.has_unix_mtime() {
            if self.remain() < 4 {
                return false;
            }
            item.unix_mtime = u32::from_le_bytes(self.data()[..4].try_into().unwrap());
            self.buf_pos += 4;
        }
        if item.has_crc() {
            if self.remain() < 4 {
                return false;
            }
            item.crc = u32::from_le_bytes(self.data()[..4].try_into().unwrap());
            self.buf_pos += 4;
        }
        let Some(m) = self.read_var() else { return false };
        item.method = m as u32;
        let Some(h) = self.read_var() else { return false };
        item.host_os = h;
        {
            let Some(len) = self.read_var() else { return false };
            if len > self.remain() as u64 {
                return false;
            }
            let raw = &self.data()[..len as usize];
            item.name = raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())].to_vec();
            self.buf_pos += len as usize;
        }
        item.extra.clear();
        let extra_size = header.extra_size;
        if extra_size != 0 {
            if self.remain() < extra_size {
                return false;
            }
            item.extra = self.data()[..extra_size].to_vec();
            self.buf_pos += extra_size;
        }
        self.is_buf_finished()
    }
}

/// `CRefItem`.
#[derive(Debug, Clone, Copy)]
struct RefItem {
    item: usize,
    last: usize,
    parent: i32,
    link: i32,
}

/// `CArc`.
struct ArcVol {
    stream: InStreamRef,
    info: InArcInfo,
}

static K_PROPS: [PropId; 21] = [
    PropId::Path,
    PropId::IsDir,
    PropId::Size,
    PropId::PackSize,
    PropId::MTime,
    PropId::CTime,
    PropId::ATime,
    PropId::Attrib,
    PropId::IsAltStream,
    PropId::Encrypted,
    PropId::Solid,
    PropId::SplitBefore,
    PropId::SplitAfter,
    PropId::Crc,
    PropId::HostOS,
    PropId::Method,
    PropId::Characts,
    PropId::SymLink,
    PropId::HardLink,
    PropId::CopyLink,
    PropId::VolumeIndex,
];

static K_ARC_PROPS: [PropId; 12] = [
    PropId::TotalPhySize,
    PropId::Characts,
    PropId::Encrypted,
    PropId::Solid,
    PropId::NumBlocks,
    PropId::Method,
    PropId::IsVolume,
    PropId::VolumeIndex,
    PropId::NumVolumes,
    PropId::Name,
    PropId::CTime,
    PropId::Comment,
];

/// `PrintDictSize`.
fn print_dict_size(mut w: u64) -> String {
    let mut c = 'K';
    w >>= 10;
    if w & ((1 << 10) - 1) == 0 {
        c = 'M';
        w >>= 10;
        if w & ((1 << 10) - 1) == 0 {
            c = 'G';
            w >>= 10;
        }
    }
    format!("{w}{c}")
}

fn unix_time_to_ft64(t: u64) -> u64 {
    t.wrapping_mul(TICKS_PER_SEC).wrapping_add(UNIX_EPOCH_TICKS)
}

/// `TimeRecordToProp`.
fn time_record_to_prop(item: &Item, stamp_index: u32) -> PropValue {
    let Some((offset, mut size)) = item.find_extra(extra_id::TIME) else { return PropValue::Empty };
    let mut p = &item.extra[offset..offset + size];
    let (num, flags) = read_var_int(p);
    if num == 0 {
        return PropValue::Empty;
    }
    p = &p[num..];
    size -= num;
    if (flags as u32) & ((time_record::MTIME as u32) << stamp_index) == 0 {
        return PropValue::Empty;
    }
    let mut num_stamps = 0usize;
    let mut cur_stamp = 0usize;
    for i in 0..3 {
        if (flags as u32) & ((time_record::MTIME as u32) << i) != 0 {
            if i == stamp_index {
                cur_stamp = num_stamps;
            }
            num_stamps += 1;
        }
    }
    let mut time_prec = 0u8;
    let mut ns100 = 0u8;

    let ticks = if flags & time_record::UNIX_TIME != 0 {
        cur_stamp *= 4;
        if cur_stamp + 4 > size {
            return PropValue::Empty;
        }
        let q = &p[cur_stamp..];
        let mut val = unix_time_to_ft64(u32::from_le_bytes(q[..4].try_into().unwrap()) as u64);
        num_stamps *= 4;
        time_prec = prec::UNIX;
        if flags & time_record::UNIX_NS != 0 && num_stamps * 2 <= size {
            let ns = u32::from_le_bytes(q[num_stamps..num_stamps + 4].try_into().unwrap()) & 0x3FFF_FFFF;
            if ns < 1_000_000_000 {
                val += (ns / 100) as u64;
                ns100 = (ns % 100) as u8;
                time_prec = prec::NS;
            }
        }
        val
    } else {
        cur_stamp *= 8;
        if cur_stamp + 8 > size {
            return PropValue::Empty;
        }
        u64::from_le_bytes(p[cur_stamp..cur_stamp + 8].try_into().unwrap())
    };
    PropValue::Time(FileTime { ticks, prec: time_prec, ns100 })
}

/// ConvertUTF8ToUnicode (invalid bytes become U+EF00 + byte).
fn utf8_to_string(b: &[u8]) -> String {
    crate::common::utf_convert::utf8_to_unicode(b)
}

/// RAR 5 handler (`NArchive::NRar5::CHandler`).
pub struct Rar5Handler {
    is_arc: bool,
    need_checksum_check: bool,
    mem_usage_was_set: bool,
    comment_was_used_in_arc: bool,
    acl_used: bool,
    error_in_acl: bool,
    split_error: bool,
    refs: Vec<RefItem>,
    items: Vec<Item>,
    arcs: Vec<ArcVol>,
    acls: Vec<Vec<u8>>,
    error_flags: u32,
    num_blocks: u32,
    rar5_compat_mask: u32,
    method_masks: [u32; 2],
    algo_mask: u64,
    dict_max_sizes: [u64; 2],
    comment: Vec<u8>,
    missing_vol_name: String,
    mem_usage_decompress: u64,
}

impl Default for Rar5Handler {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar5Handler {
    pub fn new() -> Self {
        Rar5Handler {
            is_arc: false,
            need_checksum_check: true,
            mem_usage_was_set: false,
            comment_was_used_in_arc: false,
            acl_used: false,
            error_in_acl: false,
            split_error: false,
            refs: Vec::new(),
            items: Vec::new(),
            arcs: Vec::new(),
            acls: Vec::new(),
            error_flags: 0,
            num_blocks: 0,
            rar5_compat_mask: 0,
            method_masks: [0; 2],
            algo_mask: 0,
            dict_max_sizes: [0; 2],
            comment: Vec::new(),
            missing_vol_name: String::new(),
            mem_usage_decompress: 1 << 32,
        }
    }

    /// Raw ACL (kpidNtSecure) of item `index`, if present.
    pub fn nt_secure(&self, index: u32) -> Option<&[u8]> {
        let item = &self.items[self.refs.get(index as usize)?.item];
        if item.acl >= 0 {
            return Some(&self.acls[item.acl as usize]);
        }
        None
    }

    /// BLAKE2sp checksum (kpidChecksum raw property) of item `index`, if present.
    pub fn checksum(&self, index: u32) -> Option<&[u8]> {
        let item = &self.items[self.refs.get(index as usize)?.item];
        let off = item.find_extra_blake()?;
        Some(&item.extra[off..off + BLAKE2S_DIGEST_SIZE])
    }

    /// `GetParent`: the main item of an alternate stream.
    pub fn parent(&self, index: u32) -> Option<u32> {
        let r = self.refs.get(index as usize)?;
        if self.items[r.item].is_stm() && r.parent >= 0 {
            return Some(r.parent as u32);
        }
        None
    }

    fn get_pack_size(&self, ref_index: usize) -> u64 {
        let mut size = 0u64;
        let mut index = self.refs[ref_index].item;
        loop {
            let item = &self.items[index];
            size = size.wrapping_add(item.pack_size);
            if item.next_item < 0 {
                return size;
            }
            index = item.next_item as usize;
        }
    }

    // ---------- Copy Links ----------

    fn compare_items_paths(&self, p1: usize, p2: usize, name1: Option<&[u8]>) -> CmpOrdering {
        let item1 = &self.items[self.refs[p1].item];
        let item2 = &self.items[self.refs[p2].item];
        if item1.version_defined {
            if !item2.version_defined {
                return CmpOrdering::Less;
            }
            let r = item1.version.cmp(&item2.version);
            if r != CmpOrdering::Equal {
                return r;
            }
        } else if item2.version_defined {
            return CmpOrdering::Greater;
        }
        let n1 = name1.unwrap_or(&item1.name);
        n1.cmp(&item2.name[..])
    }

    fn compare_items_paths2(&self, p1: usize, p2: usize, name1: Option<&[u8]>) -> CmpOrdering {
        let r = self.compare_items_paths(p1, p2, name1);
        if r != CmpOrdering::Equal {
            return r;
        }
        p1.cmp(&p2)
    }

    fn find_link(&self, sorted: &[usize], s: &[u8], index: usize) -> i32 {
        let (mut left, mut right) = (0usize, sorted.len());
        loop {
            if left == right {
                if left > 0 {
                    let ri = sorted[left - 1];
                    if self.compare_items_paths(index, ri, Some(s)) == CmpOrdering::Equal {
                        return ri as i32;
                    }
                }
                if right < sorted.len() {
                    let ri = sorted[right];
                    if self.compare_items_paths(index, ri, Some(s)) == CmpOrdering::Equal {
                        return ri as i32;
                    }
                }
                return -1;
            }
            let mid = (left + right) / 2;
            let ri = sorted[mid];
            match self.compare_items_paths2(index, ri, Some(s)) {
                CmpOrdering::Equal => return ri as i32,
                CmpOrdering::Less => right = mid,
                CmpOrdering::Greater => left = mid + 1,
            }
        }
    }

    /// `CHandler::FillLinks`.
    fn fill_links(&mut self) {
        let mut need_fill_links = false;
        for i in 0..self.refs.len() {
            let item = &self.items[self.refs[i].item];
            if !item.is_dir() && !item.is_service() && item.need_use_as_copy_link() {
                need_fill_links = true;
            }
            if !item.is_solid() {
                self.num_blocks += 1;
            }
            let algo = item.get_algo_version_raw_bits();
            self.algo_mask |= 1u64 << algo;
            self.rar5_compat_mask |= 1u32 << item.get_rar5_compat_bit();
            if !item.is_dir() && (algo as usize) < self.method_masks.len() {
                self.method_masks[algo as usize] |= 1u32 << item.get_method();
                let d = (32u64 + item.get_dict_size_frac() as u64) << (12 + item.get_dict_size_main());
                if self.dict_max_sizes[algo as usize] < d {
                    self.dict_max_sizes[algo as usize] = d;
                }
            }
        }
        if !need_fill_links {
            return;
        }
        let mut sorted: Vec<usize> = (0..self.refs.len())
            .filter(|&i| {
                let item = &self.items[self.refs[i].item];
                !item.is_dir() && !item.is_service()
            })
            .collect();
        if sorted.is_empty() {
            return;
        }
        sorted.sort_by(|&a, &b| self.compare_items_paths2(a, b, None));
        for i in 0..self.refs.len() {
            let item = &self.items[self.refs[i].item];
            if item.is_dir() || item.is_service() || item.pack_size != 0 {
                continue;
            }
            let Some(li) = item.find_extra_link() else { continue };
            if li.link_type != link_type::FILE_COPY {
                continue;
            }
            let raw = &item.extra[li.name_offset..li.name_offset + li.name_len];
            let link: Vec<u8> = raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())].to_vec();
            let link_index = self.find_link(&sorted, &link, i);
            if link_index < 0 {
                continue;
            }
            if link_index as usize >= i {
                continue; // we don't support forward links that can lead to loops
            }
            let link_ref = self.refs[link_index as usize];
            let link_item = &self.items[link_ref.item];
            if link_item.size == item.size {
                if link_ref.link >= 0 {
                    self.refs[i].link = link_ref.link;
                } else if !link_item.need_use_as_copy_link() {
                    self.refs[i].link = link_index;
                }
            }
        }
    }

    fn open2(&mut self, stream: InStreamRef, max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        let mut seq_name = VolumeName::new();
        let mut temp_buf = TempBuf::new();
        let mut unpacker = Unpacker::new(true);
        let password = || -> Result<Option<String>> {
            match cb.password() {
                Ok(p) => Ok(Some(p)),
                Err(SzError::WrongPassword) => Ok(None),
                Err(e) => Err(e),
            }
        };
        let mut arch = InArc5::new();
        let mut prev_split_file: i32 = -1;
        let mut prev_main_file: i32 = -1;
        let mut total_bytes = 0u64;
        let mut cur_bytes = 0u64;
        let mut next_vol_is_required = false;

        loop {
            let in_stream: InStreamRef = if self.arcs.is_empty() {
                stream.clone()
            } else {
                if self.arcs.len() == 1 {
                    let Some(base_name) = cb.archive_name() else { break };
                    if !seq_name.init_name(&base_name, true) {
                        break;
                    }
                }
                let vol_name = seq_name.get_next_name();
                match cb.volume_stream(&vol_name) {
                    Some(s) => s,
                    None => {
                        if next_vol_is_required {
                            self.missing_vol_name = vol_name;
                        }
                        break;
                    }
                }
            };

            arch.stream_start_position = 0;
            let end_pos = in_stream.size()?;
            total_bytes += end_pos;
            cb.open_set_total(None, Some(total_bytes));

            let mut arc_info_open = InArcInfo::default();
            {
                let res = arch.open(in_stream.clone(), max_check_start, &password, &mut arc_info_open);
                if arch.is_arc && arch.unexpected_end {
                    self.error_flags |= error_flags::UNEXPECTED_END;
                }
                if self.arcs.is_empty() {
                    self.is_arc = arch.is_arc;
                }
                match res {
                    Ok(true) => {}
                    Ok(false) => {
                        if self.arcs.is_empty() {
                            return Err(SzError::NotArchive);
                        }
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }

            self.arcs.push(ArcVol { stream: in_stream.clone(), info: arc_info_open });
            let arc_index = self.arcs.len() - 1;
            let mut item = Item::default();

            loop {
                item.clear();
                self.arcs[arc_index].info.end_pos = arch.position;
                if arch.position > end_pos {
                    self.error_flags |= error_flags::UNEXPECTED_END;
                    break;
                }
                arch.read_pos = arch.position;
                {
                    let h = match arch.read_block_header()? {
                        Some(h) => h,
                        None => {
                            let info = &mut self.arcs[arc_index].info;
                            if arch.unexpected_end {
                                self.error_flags |= error_flags::UNEXPECTED_END;
                                if info.end_pos < arch.position {
                                    info.end_pos = arch.position;
                                }
                                if info.end_pos < end_pos {
                                    info.end_pos = end_pos;
                                }
                            } else {
                                self.error_flags |= error_flags::HEADERS_ERROR;
                            }
                            break;
                        }
                    };

                    if h.htype == header_type::END_OF_ARC {
                        let info = &mut self.arcs[arc_index].info;
                        info.end_pos = arch.position;
                        info.end_of_archive_was_read = true;
                        match arch.read_var() {
                            Some(v) => info.end_flags = v,
                            None => self.error_flags |= error_flags::HEADERS_ERROR,
                        }
                        if !arch.is_buf_finished() || h.extra_size != 0 || h.data_size != 0 {
                            info.unsupported_feature = true;
                        }
                        if info.is_volume() {
                            // for multivolume archives RAR can add ZERO bytes at the end for alignment.
                            const MAX_SIZE: u64 = 1 << 12;
                            let (non_zeros, num_zeros) = read_zero_tail(&in_stream, info.end_pos, MAX_SIZE)?;
                            if !non_zeros && num_zeros != 0 && num_zeros <= MAX_SIZE {
                                info.end_pos += num_zeros;
                            }
                        }
                        break;
                    }

                    if h.htype != header_type::FILE && h.htype != header_type::SERVICE {
                        self.error_flags |= error_flags::UNSUPPORTED_FEATURE;
                        break;
                    }

                    item.record_type = h.htype as u8;
                    if !arch.read_file_header(&h, &mut item) {
                        self.error_flags |= error_flags::HEADERS_ERROR;
                        break;
                    }
                    item.data_pos = arch.position;
                }

                let mut is_ok_pack_size = true;
                {
                    let info = &mut self.arcs[arc_index].info;
                    info.end_pos = arch.position;
                    match arch.position.checked_add(item.pack_size) {
                        None => {
                            is_ok_pack_size = false;
                            self.error_flags |= error_flags::HEADERS_ERROR;
                            if info.end_pos < end_pos {
                                info.end_pos = end_pos;
                            }
                        }
                        Some(p) => {
                            arch.position = p; // Position points to next header
                            info.end_pos = arch.position;
                        }
                    }
                }

                let mut need_add = true;

                if !self.comment_was_used_in_arc && self.comment.is_empty() && item.is_cmt() {
                    self.comment_was_used_in_arc = true;
                    if item.pack_size <= K_COMMENT_SIZE_MAX
                        && item.pack_size == item.size
                        && item.pack_size != 0
                        && item.get_method() == 0
                        && !item.is_split()
                    {
                        let mut r = PosReader { stream: &in_stream, pos: item.data_pos };
                        self.comment = match unpacker.decode_to_buf(&item, item.pack_size, &mut r, &password) {
                            Ok(c) => c,
                            Err(e) => {
                                return Err(match classify_decode_error(e)? {
                                    DecodeFail::False => SzError::NotArchive,
                                    DecodeFail::NotImpl => e_notimpl(),
                                });
                            }
                        };
                        need_add = false;
                    }
                }

                let mut r = RefItem { item: self.items.len(), last: self.items.len(), parent: -1, link: -1 };

                if need_add {
                    if item.is_service() {
                        if item.is_stm() {
                            if prev_main_file >= 0 {
                                r.parent = prev_main_file;
                            }
                        } else {
                            need_add = false;
                            if item.is_acl() {
                                self.acl_used = true;
                                if (item.is_encrypted() && !arch.crypto_mode)
                                    || item.is_solid()
                                    || prev_main_file < 0
                                    || item.size >= (1 << 24)
                                    || item.size == 0
                                {
                                    self.error_in_acl = true;
                                }
                                if prev_main_file >= 0 && item.size < (1 << 24) && item.size != 0 {
                                    let main_index = self.refs[prev_main_file as usize].item;
                                    if self.items[main_index].acl < 0 {
                                        let mut acl = Vec::new();
                                        let mut rd = PosReader { stream: &in_stream, pos: item.data_pos };
                                        let res = temp_buf.decode(&item, &mut rd, &mut unpacker, &mut acl, &password);
                                        if !item.is_split_after() {
                                            temp_buf.clear();
                                        }
                                        match res {
                                            Err(e) => {
                                                temp_buf.clear();
                                                classify_decode_error(e)?;
                                                self.error_in_acl = true;
                                            }
                                            Ok(()) => {
                                                if !acl.is_empty() {
                                                    if self.acls.last() != Some(&acl) {
                                                        self.acls.push(acl);
                                                    }
                                                    self.items[main_index].acl = self.acls.len() as i32 - 1;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if need_add && item.is_split_before() {
                        if prev_split_file >= 0 {
                            let last = self.refs[prev_split_file as usize].last;
                            if item.is_next_for_item(&self.items[last]) {
                                let new_last = self.items.len();
                                self.refs[prev_split_file as usize].last = new_last;
                                self.items[last].next_item = new_last as i32;
                                need_add = false;
                            }
                        } else {
                            self.split_error = true;
                        }
                    }

                    if need_add {
                        if item.is_split_after() {
                            prev_split_file = self.refs.len() as i32;
                        }
                        if !item.is_service() {
                            prev_main_file = self.refs.len() as i32;
                        }
                    }
                }

                if let Some(v) = item.find_extra_version() {
                    item.version_defined = true;
                    item.version = v;
                }

                item.vol_index = arc_index as u32;
                let data_pos = item.data_pos;
                self.items.push(item.clone());
                if need_add {
                    self.refs.push(r);
                }
                if self.items.len() & 0xFF == 0 {
                    cb.open_set_completed(Some(self.refs.len() as u64), Some(cur_bytes + data_pos))?;
                }
                if !is_ok_pack_size {
                    break;
                }
            }

            cur_bytes += end_pos;
            next_vol_is_required = false;
            let info = &self.arcs[arc_index].info;
            if !info.is_volume() {
                break;
            }
            if info.end_of_archive_was_read {
                if !info.are_more_volumes() {
                    break;
                }
                next_vol_is_required = true;
            }
        }

        self.fill_links();
        Ok(())
    }

    // ---------- Extract ----------

    fn extract_impl(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let all: Vec<u32>;
        let indices: &[u32] = match indices {
            Some(i) => i,
            None => {
                all = (0..self.refs.len() as u32).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        for &i in indices {
            if i as usize >= self.refs.len() {
                return Err(SzError::InvalidArg("index".into()));
            }
        }

        let mut extract_statuses = vec![0u8; self.refs.len()];
        // we don't want to use temp buffer for big link files.
        let k_copy_link_file_max_size: u64 = 1u64 << (28 + std::mem::size_of::<usize>() / 2);

        let mut link_files: Vec<LinkFile> = Vec::new();
        {
            let mut total = 0u64;
            let mut is_there_undefined_size = false;
            let mut there_are_links = false;
            {
                let mut solid_limit = 0usize;
                for &index in indices {
                    let index = index as usize;
                    let r = self.refs[index];
                    let item = &self.items[r.item];
                    let last_item = &self.items[r.last];
                    extract_statuses[index] |= STATUS_EXTRACT;
                    if !last_item.is_unknown_size() {
                        total = total.wrapping_add(last_item.size);
                    } else {
                        is_there_undefined_size = true;
                    }
                    if r.link >= 0 {
                        if (r.link as usize) < index {
                            let link_ref = self.refs[r.link as usize];
                            let link_item = &self.items[link_ref.item];
                            if link_item.is_solid() && (test || link_item.size <= k_copy_link_file_max_size) {
                                if extract_statuses[r.link as usize] == 0 {
                                    let last_link_item = &self.items[link_ref.last];
                                    if !last_link_item.is_unknown_size() {
                                        total = total.wrapping_add(last_link_item.size);
                                    } else {
                                        is_there_undefined_size = true;
                                    }
                                }
                                extract_statuses[r.link as usize] |= STATUS_LINK;
                                there_are_links = true;
                            }
                        }
                        continue;
                    }
                    if item.is_service() {
                        continue;
                    }
                    if item.is_solid() {
                        let mut j = index;
                        while j > solid_limit {
                            j -= 1;
                            let r2 = self.refs[j];
                            let item2 = &self.items[r2.item];
                            if !item2.is_service() {
                                if extract_statuses[j] == 0 {
                                    let last2 = &self.items[r2.last];
                                    if !last2.is_unknown_size() {
                                        total = total.wrapping_add(last2.size);
                                    } else {
                                        is_there_undefined_size = true;
                                    }
                                }
                                extract_statuses[j] |= STATUS_SKIP;
                                if !item2.is_solid() {
                                    break;
                                }
                            }
                        }
                    }
                    solid_limit = index + 1;
                }
            }

            if there_are_links {
                let mut solid_limit = 0usize;
                for i in 0..self.refs.len() {
                    if extract_statuses[i] & STATUS_LINK == 0 {
                        continue;
                    }
                    link_files.push(LinkFile { index: i, num_links: 0, data: Vec::new(), res: Hr::Ok, crc_ok: true });
                    let item = &self.items[self.refs[i].item];
                    if item.is_solid() {
                        let mut j = i;
                        while j > solid_limit {
                            j -= 1;
                            let r2 = self.refs[j];
                            let item2 = &self.items[r2.item];
                            if !item2.is_service() {
                                if extract_statuses[j] != 0 {
                                    break;
                                }
                                extract_statuses[j] = STATUS_SKIP;
                                let last2 = &self.items[r2.last];
                                if !last2.is_unknown_size() {
                                    total = total.wrapping_add(last2.size);
                                } else {
                                    is_there_undefined_size = true;
                                }
                                if !item2.is_solid() {
                                    break;
                                }
                            }
                        }
                    }
                    solid_limit = i + 1;
                }
                if !test {
                    for &index in indices {
                        let index = index as usize;
                        let link_index = self.refs[index].link;
                        if link_index < 0 || link_index as usize >= index {
                            continue;
                        }
                        let link_item = &self.items[self.refs[link_index as usize].item];
                        if !link_item.is_solid() || link_item.size > k_copy_link_file_max_size {
                            continue;
                        }
                        let Some(b) = find_link_buf(&link_files, link_index as usize) else {
                            return Err(SzError::Other("E_FAIL".into()));
                        };
                        link_files[b].num_links += 1;
                    }
                }
            }

            if total != 0 || !is_there_undefined_size {
                cb.set_total(total);
            }
        }

        // ---------- MEMORY REQUEST ----------
        let mut dict_max_size = 0u64;
        for i in 0..self.refs.len() {
            if extract_statuses[i] == 0 {
                continue;
            }
            let item = &self.items[self.refs[i].item];
            let algo = item.get_algo_version_raw_bits();
            if !item.is_dir() && (algo as usize) < self.method_masks.len() {
                dict_max_size = dict_max_size.max(item.get_dict_size64());
            }
        }
        // There is no IArchiveRequestMemoryUseCallback: an explicit limit (memx) is enforced.
        if self.mem_usage_was_set && dict_max_size > self.mem_usage_decompress {
            return Err(SzError::OutOfMemory);
        }

        let password = PasswordCache::new(cb);

        // Archives without solid items: items are independent, extract them in parallel.
        let any_solid = (0..self.refs.len())
            .any(|i| extract_statuses[i] != 0 && !self.items[self.refs[i].item].is_service() && self.items[self.refs[i].item].is_solid());
        let todo: Vec<usize> = (0..self.refs.len()).filter(|&i| extract_statuses[i] != 0).collect();
        let mut workers = num_workers(todo.len());
        // every worker owns a window of the dictionary size
        let budget = crate::common::sys::ram_size().unwrap_or(1 << 32) / 4;
        if let Some(n) = budget.checked_div(dict_max_size) {
            workers = workers.min(n.max(1) as usize);
        }
        if !any_solid && link_files.is_empty() && workers > 1 && cb.allow_parallel() {
            return self.extract_parallel(&todo, &extract_statuses, test, cb, &password, workers);
        }

        let mut unpacker = Unpacker::new(self.need_checksum_check);
        let mut total_unpacked = 0u64;
        let num = self.refs.len();
        let mut i = 0usize;
        loop {
            cb.set_completed(total_unpacked)?;
            while i < num && extract_statuses[i] == 0 {
                i += 1;
            }
            if i >= num {
                break;
            }
            let progress = ItemProgress::new(cb, false, total_unpacked);
            let cur = self.extract_one(&mut unpacker, i, &extract_statuses, &mut link_files, test, cb, &password, &progress)?;
            total_unpacked = total_unpacked.wrapping_add(cur);
            i += 1;
        }
        if link_files.iter().any(|l| l.num_links != 0) {
            return Err(SzError::Other("E_FAIL".into()));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_parallel(
        &self,
        todo: &[usize],
        statuses: &[u8],
        test: bool,
        cb: &dyn ExtractCallback,
        password: &PasswordCache<'_>,
        workers: usize,
    ) -> Result<()> {
        let next = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let first_error: Mutex<Option<SzError>> = Mutex::new(None);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut unpacker = Unpacker::new(self.need_checksum_check);
                    let mut no_links: Vec<LinkFile> = Vec::new();
                    loop {
                        if abort.load(Ordering::Relaxed) {
                            return;
                        }
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        if k >= todo.len() {
                            return;
                        }
                        let index = todo[k];
                        let progress = ItemProgress::new(cb, true, 0);
                        let r = self
                            .extract_one(&mut unpacker, index, statuses, &mut no_links, test, cb, password, &progress)
                            .and_then(|size| progress.finish(size));
                        if let Err(e) = r {
                            abort.store(true, Ordering::Relaxed);
                            let mut fe = first_error.lock().unwrap_or_else(|e| e.into_inner());
                            if fe.is_none() {
                                *fe = Some(e);
                            }
                            return;
                        }
                    }
                });
            }
        });
        match first_error.into_inner().unwrap_or_else(|e| e.into_inner()) {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// One iteration of the UNPACK loop of `CHandler::Extract`. Returns `curUnpackSize`.
    #[allow(clippy::too_many_arguments)]
    fn extract_one(
        &self,
        unpacker: &mut Unpacker,
        i: usize,
        extract_statuses: &[u8],
        link_files: &mut [LinkFile],
        test: bool,
        cb: &dyn ExtractCallback,
        password: &PasswordCache<'_>,
        progress: &ItemProgress<'_>,
    ) -> Result<u64> {
        let e_fail = || SzError::Other("E_FAIL".into());
        let is_extract = extract_statuses[i] & STATUS_EXTRACT != 0;
        let mut ask_mode = if is_extract { if test { AskMode::Test } else { AskMode::Extract } } else { AskMode::Skip };

        let mut link_file_index: Option<usize> = None;
        if extract_statuses[i] & STATUS_LINK != 0 {
            link_file_index = Some(find_link_buf(link_files, i).ok_or_else(e_fail)?);
        }

        let index = i;
        let mut r = self.refs[index];
        let mut item = &self.items[r.item];
        let orig_encrypted = item.is_encrypted();
        let last_item = &self.items[r.last];
        let mut cur_unpack_size = if !last_item.is_unknown_size() { last_item.size } else { 0 };
        let mut cur_pack_size = self.get_pack_size(index);

        let mut is_solid = false;
        if !item.is_service() {
            if item.is_solid() {
                is_solid = unpacker.solid_allowed;
            }
            unpacker.solid_allowed = is_solid;
        }

        let mut real_out = cb.get_stream(index as u32, ask_mode)?;

        if item.is_dir() {
            cb.prepare(index as u32, ask_mode)?;
            drop(real_out);
            cb.set_operation_result(index as u32, OpResult::Ok, orig_encrypted)?;
            return Ok(cur_unpack_size);
        }

        let index2 = r.link;
        let mut buf_index: Option<usize> = None;
        if index2 >= 0 {
            let r2 = self.refs[index2 as usize];
            let item2 = &self.items[r2.item];
            let last2 = &self.items[r2.last];
            if !item2.is_solid() {
                item = item2;
                r = r2;
                cur_unpack_size = if !last2.is_unknown_size() { last2.size } else { 0 };
                cur_pack_size = self.get_pack_size(index2 as usize);
            } else if (index2 as usize) < index {
                buf_index = find_link_buf(link_files, index2 as usize);
            }
        }

        let mut need_callback = true;
        if real_out.is_none() {
            if test {
                if item.need_use_as_copy_link_or_hard_link() {
                    let mut op = OpResult::Ok;
                    if let Some(b) = buf_index {
                        op = decoder_res_to_op_res(link_files[b].res, link_files[b].crc_ok);
                    }
                    cb.prepare(index as u32, ask_mode)?;
                    cb.set_operation_result(index as u32, op, orig_encrypted)?;
                    return Ok(cur_unpack_size);
                }
            } else {
                if item.is_service() {
                    return Ok(cur_unpack_size);
                }
                need_callback = false;
                if !item.need_use_as_hard_link() && index2 < 0 {
                    for n in i + 1..self.refs.len() {
                        let next_item = &self.items[self.refs[n].item];
                        if next_item.is_service() {
                            continue;
                        }
                        if !next_item.is_solid() {
                            break;
                        }
                        // (7-Zip checks extractStatuses[i] here)
                        if extract_statuses[i] != 0 {
                            need_callback = true;
                            break;
                        }
                    }
                }
                ask_mode = AskMode::Skip;
            }
        }

        if need_callback {
            cb.prepare(index as u32, ask_mode)?;
        }

        if let Some(b) = buf_index {
            let lf = &mut link_files[b];
            if is_extract {
                if lf.num_links == 0 {
                    return Err(e_fail());
                }
                if need_callback && let Some(o) = real_out.as_mut() {
                    copy_data_with_progress(&lf.data, o.as_mut(), progress)?;
                }
                lf.num_links -= 1;
                if lf.num_links == 0 {
                    lf.data = Vec::new();
                }
            }
            if need_callback {
                if let Some(o) = real_out.as_mut() {
                    o.flush()?;
                }
                drop(real_out);
                cb.set_operation_result(index as u32, decoder_res_to_op_res(lf.res, lf.crc_ok), orig_encrypted)?;
            }
            return Ok(cur_unpack_size);
        }

        if !need_callback {
            return Ok(cur_unpack_size);
        }

        if item.need_use_as_copy_link() {
            let op = if real_out.is_some() { OpResult::UnsupportedMethod } else { OpResult::Ok };
            drop(real_out);
            cb.set_operation_result(index as u32, op, orig_encrypted)?;
            return Ok(cur_unpack_size);
        }

        let mut vols = VolsReader5::new(&self.arcs, &self.items, r.item);
        let pack_size = cur_pack_size;
        let pw = || password.get();
        let (res, wrong_password) = unpacker.create(item, is_solid, &pw);
        if wrong_password {
            drop(real_out);
            // a fatal error (e.g. Aborted) from the password callback still aborts
            if let Err(e) = res {
                classify_decode_error(e)?;
            }
            cb.set_operation_result(index as u32, OpResult::WrongPassword, orig_encrypted)?;
            return Ok(cur_unpack_size);
        }
        let mut crc_ok = true;
        let mut res = res;
        if res.is_ok() {
            let lf = link_file_index.map(|k| &mut link_files[k]);
            let out = real_out.as_deref_mut().map(|o| o as &mut (dyn Write + Send));
            let (r2, c) = unpacker.code(item, &self.items[r.last], pack_size, &mut vols, out, Some(progress), lf);
            res = r2;
            crc_ok = c;
        }
        if let Some(o) = real_out.as_mut() {
            o.flush()?;
        }
        drop(real_out);
        if !vols.crc_is_ok {
            crc_ok = false;
        }
        let mut op = if crc_ok { OpResult::Ok } else { OpResult::CrcError };
        if let Err(e) = res {
            op = match classify_decode_error(e)? {
                DecodeFail::False => OpResult::DataError,
                DecodeFail::NotImpl => OpResult::UnsupportedMethod,
            };
        }
        cb.set_operation_result(index as u32, op, orig_encrypted)?;
        Ok(cur_unpack_size)
    }
}

const STATUS_EXTRACT: u8 = 1 << 0;
const STATUS_SKIP: u8 = 1 << 1;
const STATUS_LINK: u8 = 1 << 2;

fn find_link_buf(link_files: &[LinkFile], index: usize) -> Option<usize> {
    link_files.binary_search_by(|l| l.index.cmp(&index)).ok()
}

/// `DecoderRes_to_OpRes`.
fn decoder_res_to_op_res(res: Hr, crc_ok: bool) -> OpResult {
    match res {
        Hr::NotImpl => OpResult::UnsupportedMethod,
        Hr::False => OpResult::DataError,
        Hr::Ok => {
            if crc_ok {
                OpResult::Ok
            } else {
                OpResult::CrcError
            }
        }
    }
}

/// `CopyData_with_Progress`.
fn copy_data_with_progress(data: &[u8], out: &mut (dyn Write + Send), progress: &dyn CoderProgress) -> Result<()> {
    let mut pos = 0u64;
    for chunk in data.chunks(1 << 24) {
        out.write_all(chunk)?;
        pos += chunk.len() as u64;
        progress.progress(pos, pos)?;
    }
    Ok(())
}

/// `CVolsInStream` (RAR5): follows `NextItem` through the volumes; checks the hash of every
/// split part.
struct VolsReader5<'a> {
    arcs: &'a [ArcVol],
    items: &'a [Item],
    item_index: i32,
    active: bool,
    pos: u64,
    rem: u64,
    crc_is_ok: bool,
    hash: Hash,
}

impl<'a> VolsReader5<'a> {
    fn new(arcs: &'a [ArcVol], items: &'a [Item], item_index: usize) -> Self {
        VolsReader5 { arcs, items, item_index: item_index as i32, active: false, pos: 0, rem: 0, crc_is_ok: true, hash: Hash::new() }
    }
}

impl Read for VolsReader5<'_> {
    fn read(&mut self, data: &mut [u8]) -> std::io::Result<usize> {
        let mut size = data.len();
        let mut done = 0usize;
        while size != 0 {
            if !self.active {
                if self.item_index < 0 {
                    break;
                }
                let item = &self.items[self.item_index as usize];
                self.pos = item.get_data_position();
                self.active = true;
                if self.crc_is_ok && item.is_split_after() {
                    self.hash.init(item);
                } else {
                    self.hash.init_no_calc();
                }
                self.rem = item.pack_size;
            }
            let mut cur = size;
            if cur as u64 > self.rem {
                cur = self.rem as usize;
            }
            let num = cur;
            let item = &self.items[self.item_index as usize];
            let res = self.arcs[item.vol_index as usize].stream.read_at(self.pos, &mut data[done..done + cur]);
            let cur = match &res {
                Ok(n) => *n,
                Err(_) => 0,
            };
            self.hash.update(&data[done..done + cur]);
            self.pos += cur as u64;
            done += cur;
            size -= cur;
            self.rem -= cur as u64;
            if self.rem == 0 {
                self.item_index = item.next_item;
                if !self.hash.check(item, None) {
                    self.crc_is_ok = false;
                }
                self.active = false;
            }
            res?;
            if done != 0 {
                return Ok(done);
            }
            if cur == 0 && num != 0 {
                return Ok(done);
            }
        }
        Ok(done)
    }
}

impl InArchive for Rar5Handler {
    fn open(&mut self, stream: InStreamRef, max_check_start: Option<u64>, cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        self.open2(stream, max_check_start, cb)
    }

    fn close(&mut self) {
        self.missing_vol_name.clear();
        self.error_flags = 0;
        self.is_arc = false;
        self.comment_was_used_in_arc = false;
        self.acl_used = false;
        self.error_in_acl = false;
        self.split_error = false;
        self.num_blocks = 0;
        self.rar5_compat_mask = 0;
        self.algo_mask = 0;
        self.method_masks = [0; 2];
        self.dict_max_sizes = [0; 2];
        self.refs.clear();
        self.items.clear();
        self.arcs.clear();
        self.acls.clear();
        self.comment.clear();
    }

    fn num_items(&self) -> u32 {
        self.refs.len() as u32
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        let r = *self.refs.get(index as usize).ok_or_else(|| SzError::InvalidArg("index".into()))?;
        let item = &self.items[r.item];
        let last_item = &self.items[r.last];
        Ok(match prop {
            // raw properties (GetRawProp): the BLAKE2sp hash and the NT ACL
            PropId::Checksum => self.checksum(index).map_or(PropValue::Empty, |c| PropValue::Bytes(c.to_vec())),
            PropId::NtSecure => self.nt_secure(index).map_or(PropValue::Empty, |a| PropValue::Bytes(a.to_vec())),
            PropId::Path => {
                let mut name;
                if item.is_stm() {
                    let mut s: Vec<u8> = Vec::new();
                    if r.parent >= 0 {
                        s = self.items[self.refs[r.parent as usize].item].name.clone();
                    }
                    let alt = item.get_alt_stream_name().unwrap_or_default();
                    if alt.first() != Some(&b':') {
                        s.push(b':');
                    }
                    s.extend_from_slice(&alt);
                    name = utf8_to_string(&s);
                } else {
                    name = utf8_to_string(&item.name);
                    if item.version_defined {
                        name = format!("[VER]/{}/{}", item.version, name);
                    }
                }
                replace_to_os_slashes_remove_tail_slash(&mut name, false);
                PropValue::Str(name)
            }
            PropId::IsDir => PropValue::Bool(item.is_dir()),
            PropId::Size => {
                if !last_item.is_unknown_size() {
                    PropValue::U64(last_item.size)
                } else {
                    PropValue::Empty
                }
            }
            PropId::PackSize => PropValue::U64(self.get_pack_size(index as usize)),
            PropId::MTime => {
                let mut p = time_record_to_prop(item, time_record::INDEX_MTIME);
                if p.is_empty() && item.has_unix_mtime() {
                    p = PropValue::Time(FileTime::from_unix_secs(item.unix_mtime as i64));
                }
                if p.is_empty() && r.parent >= 0 {
                    let base = &self.items[self.refs[r.parent as usize].item];
                    p = time_record_to_prop(base, time_record::INDEX_MTIME);
                    if p.is_empty() && base.has_unix_mtime() {
                        p = PropValue::Time(FileTime::from_unix_secs(base.unix_mtime as i64));
                    }
                }
                p
            }
            PropId::CTime => time_record_to_prop(item, time_record::INDEX_CTIME),
            PropId::ATime => time_record_to_prop(item, time_record::INDEX_ATIME),
            PropId::Name => {
                if item.is_stm() {
                    let alt = item.get_alt_stream_name().unwrap_or_default();
                    if alt.first() == Some(&b':') { PropValue::Str(utf8_to_string(&alt[1..])) } else { PropValue::Empty }
                } else {
                    PropValue::Empty
                }
            }
            PropId::IsAltStream => PropValue::Bool(item.is_stm()),
            PropId::SymLink => item.link_to_prop(link_type::UNIX_SYM_LINK).map(PropValue::Str).unwrap_or(PropValue::Empty),
            PropId::HardLink => item.link_to_prop(link_type::HARD_LINK).map(PropValue::Str).unwrap_or(PropValue::Empty),
            PropId::CopyLink => item.link_to_prop(link_type::FILE_COPY).map(PropValue::Str).unwrap_or(PropValue::Empty),
            PropId::Attrib => PropValue::U32(item.get_win_attrib()),
            PropId::PosixAttrib => {
                if item.host_os == HOST_UNIX {
                    PropValue::U32(item.attrib)
                } else {
                    PropValue::Empty
                }
            }
            PropId::Encrypted => PropValue::Bool(item.is_encrypted()),
            PropId::Solid => PropValue::Bool(item.is_solid()),
            PropId::SplitBefore => PropValue::Bool(item.is_split_before()),
            PropId::SplitAfter => PropValue::Bool(last_item.is_split_after()),
            PropId::VolumeIndex => {
                if (item.vol_index as usize) < self.arcs.len() {
                    let ai = &self.arcs[item.vol_index as usize].info;
                    if ai.is_volume() { PropValue::U64(ai.get_vol_index()) } else { PropValue::Empty }
                } else {
                    PropValue::Empty
                }
            }
            PropId::Crc => {
                let item2 = if last_item.is_split_after() { item } else { last_item };
                // crc of encrypted files is also encrypted
                if item2.has_crc() && !item2.is_encrypted() { PropValue::U32(item2.crc) } else { PropValue::Empty }
            }
            PropId::Method => {
                let algo = item.get_algo_version_raw_bits();
                let mut s = format!("v{}", algo + 6);
                if item.is_rar5_compat() {
                    s.push('c');
                }
                s.push(':');
                let m = item.get_method();
                s.push('m');
                s.push((b'0' + m as u8) as char);
                if !item.is_dir() {
                    s.push(':');
                    let dict_main = item.get_dict_size_main();
                    let frac = item.get_dict_size_frac();
                    s.push_str(&print_dict_size((32u64 + frac as u64) << (12 + dict_main)));
                    if item.is_rar5_compat() {
                        s.push_str(":c");
                    }
                }
                if let Some((off, size)) = item.find_extra(extra_id::CRYPTO) {
                    s.push(' ');
                    let mut ci = CryptoInfo::default();
                    let is_ok = ci.parse(&item.extra[off..off + size]);
                    if ci.algo == 0 {
                        s.push_str("AES");
                    } else {
                        s.push_str(&format!("Crypto_{}", ci.algo));
                    }
                    if is_ok {
                        s.push_str(&format!(":{}:{}", ci.cnt, ci.flags));
                    }
                }
                PropValue::Str(s)
            }
            PropId::Characts => {
                let mut s = String::new();
                if item.acl >= 0 {
                    add_opt_spaced(&mut s, "ACL");
                }
                if item.flags != 0 {
                    let s2 = flags_to_string(&FILE_FLAGS, item.flags);
                    if !s2.is_empty() {
                        add_opt_spaced(&mut s, &s2);
                    }
                }
                item.print_info(&mut s);
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::HostOS => {
                if item.host_os < HOST_OS.len() as u64 {
                    PropValue::Str(HOST_OS[item.host_os as usize].to_string())
                } else {
                    PropValue::U64(item.host_os)
                }
            }
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        let ai = self.arcs.first().map(|a| &a.info);
        Ok(match prop {
            PropId::VolumeIndex => match ai {
                Some(a) if a.is_volume() => PropValue::U64(a.get_vol_index()),
                _ => PropValue::Empty,
            },
            PropId::Solid => ai.map(|a| PropValue::Bool(a.is_solid())).unwrap_or(PropValue::Empty),
            PropId::Characts => {
                let mut s = String::new();
                if let Some(a) = ai {
                    s = flags_to_string(&ARC_FLAGS, a.flags as u32);
                    if a.extra_error {
                        add_opt_spaced(&mut s, "Extra-ERROR");
                    }
                    if a.unsupported_feature {
                        add_opt_spaced(&mut s, "unsupported-feature");
                    }
                    if a.metadata_defined {
                        add_opt_spaced(&mut s, "Metadata");
                        if a.metadata_error {
                            s.push_str("-ERROR");
                        } else {
                            if a.metadata.flags & metadata_flags::ARC_NAME != 0 {
                                add_opt_spaced(&mut s, "arc-name");
                            }
                            if a.metadata.flags & metadata_flags::CTIME != 0 {
                                add_opt_spaced(&mut s, "ctime-");
                                s.push_str(if a.metadata.flags & metadata_flags::UNIX_TIME != 0 {
                                    if a.metadata.flags & metadata_flags::NANO_SEC != 0 { "1ns" } else { "1s" }
                                } else {
                                    "win"
                                });
                            }
                        }
                    }
                    if a.locator_defined {
                        add_opt_spaced(&mut s, "Locator");
                        if a.locator_error {
                            s.push_str("-ERROR");
                        } else {
                            if a.locator.is_quick_open() {
                                add_opt_spaced(&mut s, "QuickOpen:");
                                s.push_str(&a.locator.quick_open.to_string());
                            }
                            if a.locator.is_recovery() {
                                add_opt_spaced(&mut s, "Recovery:");
                                s.push_str(&a.locator.recovery.to_string());
                            }
                        }
                    }
                    if a.unknown_extra_record {
                        add_opt_spaced(&mut s, "Unknown-Extra-Record");
                    }
                }
                if self.comment_was_used_in_arc {
                    add_opt_spaced(&mut s, "Comment");
                }
                if !self.acls.is_empty() {
                    add_opt_spaced(&mut s, "ACL");
                }
                if s.is_empty() { PropValue::Empty } else { PropValue::Str(s) }
            }
            PropId::Encrypted => ai.map(|a| PropValue::Bool(a.is_encrypted)).unwrap_or(PropValue::Empty),
            PropId::IsVolume => ai.map(|a| PropValue::Bool(a.is_volume())).unwrap_or(PropValue::Empty),
            PropId::NumVolumes => PropValue::U32(self.arcs.len() as u32),
            PropId::Offset => match ai {
                Some(a) if a.start_pos != 0 => PropValue::U64(a.start_pos),
                _ => PropValue::Empty,
            },
            PropId::TotalPhySize => {
                if self.arcs.len() > 1 {
                    PropValue::U64(self.arcs.iter().map(|a| a.info.get_phy_size()).sum())
                } else {
                    PropValue::Empty
                }
            }
            PropId::PhySize => ai.map(|a| PropValue::U64(a.get_phy_size())).unwrap_or(PropValue::Empty),
            PropId::Name => match ai {
                Some(a) if !a.metadata_error && !a.metadata.arc_name.is_empty() => {
                    // ConvertUTF8ToUnicode always succeeds
                    PropValue::Str(crate::common::utf_convert::utf8_to_unicode(&a.metadata.arc_name))
                }
                _ => PropValue::Empty,
            },
            PropId::CTime => match ai {
                Some(a) if !a.metadata_error && a.metadata.flags & metadata_flags::CTIME != 0 => {
                    let ct = a.metadata.ctime;
                    if a.metadata.flags & metadata_flags::UNIX_TIME != 0 {
                        if a.metadata.flags & metadata_flags::NANO_SEC != 0 {
                            let sec = ct / 1_000_000_000;
                            let ns = ct % 1_000_000_000;
                            let wt = unix_time_to_ft64(sec) + ns / 100;
                            PropValue::Time(FileTime { ticks: wt, prec: prec::NS, ns100: (ns % 100) as u8 })
                        } else {
                            PropValue::Time(FileTime::with_prec(unix_time_to_ft64(ct), prec::UNIX))
                        }
                    } else {
                        PropValue::Time(FileTime::with_prec(ct, prec::HUNDRED_NS))
                    }
                }
                _ => PropValue::Empty,
            },
            PropId::Comment => {
                if !self.comment.is_empty() {
                    let raw = &self.comment;
                    let raw = &raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())];
                    PropValue::Str(utf8_to_string(raw))
                } else {
                    PropValue::Empty
                }
            }
            PropId::NumBlocks => PropValue::U32(self.num_blocks),
            PropId::Method => {
                let mut s = String::new();
                let mut algo = self.algo_mask;
                let mut v = 0usize;
                while algo != 0 {
                    if algo & 1 != 0 {
                        add_opt_spaced(&mut s, "v");
                        s.push_str(&(v + 6).to_string());
                        if v < self.method_masks.len() {
                            let dict = self.dict_max_sizes[v];
                            if dict != 0 {
                                s.push(':');
                                s.push_str(&print_dict_size(dict));
                            }
                            let mut method = self.method_masks[v];
                            let mut m = 0;
                            while method != 0 {
                                if method & 1 != 0 {
                                    s.push_str(&format!(":m{m}"));
                                }
                                m += 1;
                                method >>= 1;
                            }
                        }
                    }
                    v += 1;
                    algo >>= 1;
                }
                if self.rar5_compat_mask & 2 != 0 {
                    s.push_str(":c");
                    if self.rar5_compat_mask & 1 != 0 {
                        s.push('n');
                    }
                }
                PropValue::Str(s)
            }
            PropId::Error => {
                if !self.missing_vol_name.is_empty() {
                    PropValue::Str(format!("Missing volume : {}", self.missing_vol_name))
                } else {
                    PropValue::Empty
                }
            }
            PropId::ErrorFlags => {
                let mut v = self.error_flags;
                if !self.is_arc {
                    v |= error_flags::IS_NOT_ARC;
                }
                if self.error_in_acl || self.split_error {
                    v |= error_flags::HEADERS_ERROR;
                }
                PropValue::U32(v)
            }
            PropId::Extension => match ai {
                Some(a) if self.arcs.len() == 1 && a.is_volume() => {
                    let v = a.get_vol_index() as u32 + 1;
                    PropValue::Str(format!("part{}{}.rar", if v < 10 { "0" } else { "" }, v))
                }
                _ => PropValue::Empty,
            },
            PropId::IsAltStream => PropValue::Bool(true),
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        &K_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        &K_ARC_PROPS
    }

    fn item_parent(&self, index: u32) -> Option<(u32, bool)> {
        self.parent(index).map(|p| (p, true))
    }

    /// kRawProps.
    fn raw_prop_ids(&self) -> &[PropId] {
        &[PropId::Checksum, PropId::NtSecure]
    }

    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        self.extract_impl(indices, test, cb)
    }

    /// `CHandler::SetProperties`: `mt` (ignored), `memx`, `crc`.
    fn set_open_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.need_checksum_check = true;
        self.mem_usage_was_set = false;
        self.mem_usage_decompress = 1 << 32;
        for (name, prop) in props {
            let name = name.to_ascii_lowercase();
            if name.is_empty() {
                return Err(SzError::InvalidArg(String::new()));
            }
            if name.starts_with("mt") {
            } else if let Some(rest) = name.strip_prefix("memx") {
                let mem_avail = crate::common::sys::ram_size().unwrap_or((std::mem::size_of::<usize>() as u64) << 28);
                let v = crate::common::handler_out::parse_size_string(rest, prop, mem_avail)
                    .ok_or_else(|| SzError::InvalidArg(name.clone()))?;
                self.mem_usage_decompress = v;
                self.mem_usage_was_set = true;
            } else if let Some(rest) = name.strip_prefix("crc") {
                let mut crc_size = 1u32;
                crate::common::method_props::parse_prop_to_u32(rest, prop, &mut crc_size)?;
                self.need_checksum_check = crc_size != 0;
            } else {
                return Err(SzError::InvalidArg(name));
            }
        }
        Ok(())
    }
}
