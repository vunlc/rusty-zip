//! Port of 7z2606-src/CPP/7zip/Archive/RpmHandler.cpp (with the CHandlerCont extraction logic of
//! CPP/7zip/Archive/HandlerCont.cpp): an RPM package exposes its payload (usually
//! `cpio.gz` / `cpio.xz` ...) as a single item.

use std::io::Write;
use std::sync::Arc;

use sz_core::stream::SubInStream;
use sz_core::{
    ArcInfo, AskMode, ExtractCallback, FileTime, InArchive, InStreamRef, OpResult, OpenCallback, PropId, PropValue,
    Result, SzError,
};

const K_NAME_SIZE: usize = 66;
const K_LEAD_SIZE: usize = K_NAME_SIZE + 30;
const K_HEADER_SIG_SIZE: usize = 16;
const K_ENTRY_SIZE: usize = 16;

const RPMSIG_NONE: u16 = 0;
const RPMSIG_PGP262_1024: u16 = 1;
const RPMSIG_HEADERSIG: u16 = 5;

const K_RPM_TYPE_BIN: u16 = 0;
const K_RPM_TYPE_SRC: u16 = 1;

const RPMSIGTAG_SIZE: u32 = 1000;

const RPMTAG_NAME: u32 = 1000;
const RPMTAG_VERSION: u32 = 1001;
const RPMTAG_RELEASE: u32 = 1002;
const RPMTAG_BUILDTIME: u32 = 1006;
const RPMTAG_OS: u32 = 1021;
const RPMTAG_ARCH: u32 = 1022;
const RPMTAG_PAYLOADFORMAT: u32 = 1124;
const RPMTAG_PAYLOADCOMPRESSOR: u32 = 1125;

const K_ENTRY_TYPE_INT32: u32 = 4;
const K_ENTRY_TYPE_STRING: u32 = 6;

const K_CPUS: &[&str] = &[
    "noarch",
    "i386",
    "alpha",
    "sparc",
    "mips",
    "ppc",
    "m68k",
    "sgi",
    "rs6000",
    "ia64",
    "sparc64",
    "mipsel",
    "arm",
    "m68kmint",
    "s390",
    "s390x",
    "ppc64",
    "sh",
    "xtensa",
    "aarch64",
    "mipsr6",
    "mips64r6",
    "riscv64",
    "loongarch64",
];

const K_OS: &[&str] = &[
    "0",
    "Linux",
    "Irix",
    "solaris",
    "SunOS",
    "AmigaOS",
    "HP-UX",
    "osf",
    "FreeBSD",
    "SCO_SV",
    "Irix64",
    "NextStep",
    "bsdi",
    "machten",
    "cygwin32-NT",
    "cygwin32-95",
    "MP_RAS",
    "MiNT",
    "OS/390",
    "VM/ESA",
    "Linux/390",
    "Darwin",
];

#[inline]
fn get16(p: &[u8]) -> u16 {
    u16::from_be_bytes([p[0], p[1]])
}
#[inline]
fn get32(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}

/// CLead.
#[derive(Debug, Clone, Default)]
struct Lead {
    major: u8,
    type_: u16,
    cpu: u16,
    os: u16,
    signature_type: u16,
    name: Vec<u8>,
}

impl Lead {
    fn parse(p: &[u8]) -> Lead {
        Lead {
            major: p[4],
            type_: get16(&p[6..]),
            cpu: get16(&p[8..]),
            name: p[10..10 + K_NAME_SIZE].to_vec(),
            os: get16(&p[10 + K_NAME_SIZE..]),
            signature_type: get16(&p[10 + K_NAME_SIZE + 2..]),
        }
    }
    fn is_supported(&self) -> bool {
        self.major >= 3 && self.type_ <= 1
    }
}

/// NArchive::NRpm::CHandler.
#[derive(Default)]
pub struct RpmHandler {
    stream: Option<InStreamRef>,
    headers_size: u64,
    payload_size: u64,
    size: u64,
    phy_size: u64,
    header_plus_payload_size: u32,
    build_time: u32,

    payload_size_defined: bool,
    phy_size_defined: bool,
    header_plus_payload_size_defined: bool,
    time_defined: bool,

    payload_sig: [u8; 6],

    name: Vec<u8>,
    version: Vec<u8>,
    release: Vec<u8>,
    arch: Vec<u8>,
    os: Vec<u8>,
    format: Vec<u8>,
    compressor: Vec<u8>,

    lead: Lead,
}

const K_ARC_PROPS: &[PropId] = &[PropId::HeadersSize, PropId::Cpu, PropId::HostOS, PropId::CTime];
const K_PROPS: &[PropId] = &[PropId::Path, PropId::Size, PropId::CTime];

/// SetStringProp: UTF-8 if valid, else the "ANSI" conversion (Latin-1 here).
fn string_prop(s: &[u8]) -> PropValue {
    let us = match std::str::from_utf8(s) {
        Ok(v) => v.to_string(),
        Err(_) => s.iter().map(|&c| c as char).collect(),
    };
    if us.is_empty() {
        PropValue::Empty
    } else {
        PropValue::Str(us)
    }
}

/// Sequential reader over an InStream that tracks its position.
struct SeqReader<'a> {
    stream: &'a InStreamRef,
    pos: u64,
}

impl SeqReader<'_> {
    /// ReadStream_FALSE: exact read, S_FALSE (not an archive) on short read.
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        let n = self.stream.read_full_at(self.pos, buf)?;
        self.pos += n as u64;
        if n != buf.len() {
            return Err(SzError::NotArchive);
        }
        Ok(())
    }
}

impl RpmHandler {
    pub fn new() -> Self {
        Self::default()
    }

    fn set_time(&self) -> PropValue {
        if self.time_defined && self.build_time != 0 {
            PropValue::Time(FileTime::from_unix_secs(self.build_time as i64))
        } else {
            PropValue::Empty
        }
    }

    fn add_cpu(&self, s: &mut Vec<u8>) {
        if !self.arch.is_empty() {
            s.extend_from_slice(&self.arch);
        } else if self.lead.type_ == K_RPM_TYPE_BIN {
            if (self.lead.cpu as usize) < K_CPUS.len() {
                s.extend_from_slice(K_CPUS[self.lead.cpu as usize].as_bytes());
            } else {
                s.extend_from_slice(self.lead.cpu.to_string().as_bytes());
            }
        }
    }

    fn get_base_name(&self) -> Vec<u8> {
        let mut s = Vec::new();
        if !self.name.is_empty() {
            s.extend_from_slice(&self.name);
            if !self.version.is_empty() {
                s.push(b'-');
                s.extend_from_slice(&self.version);
            }
            if !self.release.is_empty() {
                s.push(b'-');
                s.extend_from_slice(&self.release);
            }
        } else {
            // SetFrom_CalcLen
            let n = self.lead.name.iter().position(|&c| c == 0).unwrap_or(self.lead.name.len());
            s.extend_from_slice(&self.lead.name[..n]);
        }
        s.push(b'.');
        if self.lead.type_ == K_RPM_TYPE_SRC {
            s.extend_from_slice(b"src");
        } else {
            self.add_cpu(&mut s);
        }
        s
    }

    fn add_sub_file_extension(&self, res: &mut Vec<u8>) {
        if !self.format.is_empty() {
            res.extend_from_slice(&self.format);
        } else {
            res.extend_from_slice(b"cpio");
        }
        res.push(b'.');
        let s: &[u8] = if !self.compressor.is_empty() {
            match self.compressor.as_slice() {
                b"bzip2" => b"bz2",
                b"gzip" => b"gz",
                b"zstd" => b"zst",
                c => c,
            }
        } else {
            let p = &self.payload_sig;
            if p[0] == 0x1F && p[1] == 0x8B && p[2] == 8 {
                b"gz"
            } else if p[0] == 0xFD && p[1] == b'7' && p[2] == b'z' && p[3] == b'X' && p[4] == b'Z' && p[5] == 0 {
                b"xz"
            } else if p[0] == b'B' && p[1] == b'Z' && p[2] == b'h' && (b'1'..=b'9').contains(&p[3]) {
                b"bz2"
            } else if p[0] == 0x28 && p[1] == 0xb5 && p[2] == 0x2f && p[3] == 0xfd {
                b"zst"
            } else {
                b"lzma"
            }
        };
        res.extend_from_slice(s);
    }

    fn read_header(&mut self, rd: &mut SeqReader<'_>, is_main_header: bool) -> Result<()> {
        let num_entries;
        let data_len;
        {
            let mut buf = [0u8; K_HEADER_SIG_SIZE];
            rd.read_exact(&mut buf)?;
            if get32(&buf) != 0x8EAD_E801 {
                return Err(SzError::NotArchive);
            }
            num_entries = get32(&buf[8..]);
            data_len = get32(&buf[12..]);
            if num_entries >= 1 << 24 {
                return Err(SzError::NotArchive);
            }
        }
        let index_size = num_entries as usize * K_ENTRY_SIZE;
        let mut header_size = index_size + data_len as usize;
        // ReadStream_FALSE would fail anyway: avoid allocating for truncated / corrupt headers.
        if rd.pos + header_size as u64 > rd.stream.size()? {
            return Err(SzError::NotArchive);
        }
        let mut buffer = vec![0u8; header_size];
        rd.read_exact(&mut buffer)?;

        for i in 0..num_entries as usize {
            let e = &buffer[i * K_ENTRY_SIZE..];
            let tag = get32(e);
            let type_ = get32(&e[4..]);
            let offset = get32(&e[8..]);
            let count = get32(&e[12..]);
            if offset > data_len {
                return Err(SzError::NotArchive);
            }
            let p = &buffer[index_size + offset as usize..];
            let rem = (data_len - offset) as usize;

            if !is_main_header {
                if tag == RPMSIGTAG_SIZE && type_ == K_ENTRY_TYPE_INT32 {
                    if rem < 4 || count != 1 {
                        return Err(SzError::NotArchive);
                    }
                    self.header_plus_payload_size = get32(p);
                    self.header_plus_payload_size_defined = true;
                }
            } else if type_ == K_ENTRY_TYPE_STRING {
                if count != 1 {
                    return Err(SzError::NotArchive);
                }
                let j = p[..rem].iter().position(|&c| c == 0).ok_or(SzError::NotArchive)?;
                let s = p[..j].to_vec();
                match tag {
                    RPMTAG_NAME => self.name = s,
                    RPMTAG_VERSION => self.version = s,
                    RPMTAG_RELEASE => self.release = s,
                    RPMTAG_ARCH => self.arch = s,
                    RPMTAG_OS => self.os = s,
                    RPMTAG_PAYLOADFORMAT => self.format = s,
                    RPMTAG_PAYLOADCOMPRESSOR => self.compressor = s,
                    _ => {}
                }
            } else if type_ == K_ENTRY_TYPE_INT32 {
                if ((rem / 4) as u64) < count as u64 {
                    return Err(SzError::NotArchive);
                }
                if tag == RPMTAG_BUILDTIME {
                    if count != 1 {
                        return Err(SzError::NotArchive);
                    }
                    self.build_time = get32(p);
                    self.time_defined = true;
                }
            }
        }

        header_size += K_HEADER_SIG_SIZE;
        self.headers_size += header_size as u64;
        if is_main_header && self.header_plus_payload_size_defined {
            if (self.header_plus_payload_size as usize) < header_size {
                return Err(SzError::NotArchive);
            }
            self.payload_size = self.header_plus_payload_size as u64 - header_size as u64;
            self.size = self.payload_size;
            self.phy_size = self.headers_size + self.payload_size;
            self.payload_size_defined = true;
            self.phy_size_defined = true;
        }
        Ok(())
    }

    fn open2(&mut self, rd: &mut SeqReader<'_>) -> Result<()> {
        {
            let mut buf = [0u8; K_LEAD_SIZE];
            rd.read_exact(&mut buf)?;
            if get32(&buf) != 0xEDAB_EEDB {
                return Err(SzError::NotArchive);
            }
            self.lead = Lead::parse(&buf);
            if !self.lead.is_supported() {
                return Err(SzError::NotArchive);
            }
        }
        self.headers_size = K_LEAD_SIZE as u64;
        match self.lead.signature_type {
            RPMSIG_NONE => {}
            RPMSIG_PGP262_1024 => {
                let mut temp = [0u8; 256];
                rd.read_exact(&mut temp)?;
            }
            RPMSIG_HEADERSIG => {
                self.read_header(rd, false)?;
                let pos = (self.headers_size & 7) as usize;
                if pos != 0 {
                    let mut temp = [0u8; 8];
                    let num = 8 - pos;
                    rd.read_exact(&mut temp[..num])?;
                    self.headers_size += num as u64;
                }
            }
            _ => return Err(SzError::NotArchive),
        }
        self.read_header(rd, true)
    }

    /// GetItem_ExtractInfo.
    fn extract_info(&self) -> (u64, u64) {
        (self.headers_size, self.size)
    }
}

impl InArchive for RpmHandler {
    fn open(&mut self, stream: InStreamRef, _max_check_start: Option<u64>, _cb: &dyn OpenCallback) -> Result<()> {
        self.close();
        let mut rd = SeqReader { stream: &stream, pos: 0 };
        if let Err(e) = self.open2(&mut rd) {
            self.close();
            return Err(e);
        }
        // start of payload is allowed to be unaligned
        let mut sig = [0u8; 6];
        if let Err(e) = rd.read_exact(&mut sig) {
            self.close();
            return Err(e);
        }
        self.payload_sig = sig;
        if !self.payload_size_defined {
            let end_pos = stream.size()?;
            self.size = end_pos.wrapping_sub(self.headers_size);
        }
        self.stream = Some(stream);
        Ok(())
    }

    fn close(&mut self) {
        *self = RpmHandler::default();
    }

    fn num_items(&self) -> u32 {
        if self.stream.is_some() { 1 } else { 0 }
    }

    fn item_property(&self, index: u32, prop: PropId) -> Result<PropValue> {
        if index != 0 {
            return Ok(PropValue::Empty);
        }
        Ok(match prop {
            PropId::Size | PropId::PackSize => PropValue::U64(self.size),
            PropId::MTime | PropId::CTime => self.set_time(),
            PropId::Path => {
                let mut s = self.get_base_name();
                s.push(b'.');
                self.add_sub_file_extension(&mut s);
                string_prop(&s)
            }
            _ => PropValue::Empty,
        })
    }

    fn archive_property(&self, prop: PropId) -> Result<PropValue> {
        Ok(match prop {
            PropId::MainSubfile => PropValue::U32(0),
            PropId::HeadersSize => PropValue::U64(self.headers_size),
            PropId::PhySize if self.phy_size_defined => PropValue::U64(self.phy_size),
            PropId::MTime | PropId::CTime => self.set_time(),
            PropId::Cpu => {
                let mut s = Vec::new();
                self.add_cpu(&mut s);
                string_prop(&s)
            }
            PropId::HostOS => {
                if !self.os.is_empty() {
                    string_prop(&self.os)
                } else {
                    // TYPE_TO_PROP
                    let v = self.lead.os as usize;
                    PropValue::Str(if v < K_OS.len() { K_OS[v].to_string() } else { v.to_string() })
                }
            }
            PropId::Name => {
                let mut s = self.get_base_name();
                s.extend_from_slice(b".rpm");
                string_prop(&s)
            }
            _ => PropValue::Empty,
        })
    }

    fn item_prop_ids(&self) -> &[PropId] {
        K_PROPS
    }

    fn archive_prop_ids(&self) -> &[PropId] {
        K_ARC_PROPS
    }

    /// CHandlerCont::Extract.
    fn extract(&mut self, indices: Option<&[u32]>, test: bool, cb: &dyn ExtractCallback) -> Result<()> {
        let n = self.num_items();
        let all: Vec<u32>;
        let indices = match indices {
            Some(i) => i,
            None => {
                all = (0..n).collect();
                &all
            }
        };
        if indices.is_empty() {
            return Ok(());
        }
        let (pos, size) = self.extract_info();
        cb.set_total(size.wrapping_mul(indices.len() as u64));
        let stream = self.stream.clone().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
        let ask_mode = if test { AskMode::Test } else { AskMode::Extract };
        let mut completed = 0u64;
        let mut buf = vec![0u8; (size.min(1 << 20) as usize).max(1)];
        for &index in indices {
            cb.set_completed(completed)?;
            let mut out = cb.get_stream(index, ask_mode)?;
            if !test && out.is_none() {
                completed += size;
                continue;
            }
            cb.prepare(index, ask_mode)?;
            // CCopyCoderBase::Code with size limit
            let mut total = 0u64;
            let mut p = pos;
            while total < size {
                let want = ((size - total) as usize).min(buf.len());
                let got = stream.read_at(p, &mut buf[..want])?;
                if got == 0 {
                    break;
                }
                if let Some(w) = out.as_mut() {
                    w.write_all(&buf[..got])?;
                }
                total += got as u64;
                p += got as u64;
                cb.set_completed(completed + total)?;
            }
            let op_res = if total != size {
                if total < size { OpResult::UnexpectedEnd } else { OpResult::DataError }
            } else {
                OpResult::Ok
            };
            if let Some(w) = out.as_mut() {
                w.flush()?;
            }
            drop(out);
            completed += size;
            cb.set_operation_result(index, op_res, false)?;
        }
        cb.set_completed(completed)?;
        Ok(())
    }

    /// CHandlerCont::GetStream.
    fn item_stream(&mut self, index: u32) -> Result<Option<InStreamRef>> {
        if index != 0 {
            return Ok(None);
        }
        let Some(stream) = &self.stream else { return Ok(None) };
        let (pos, size) = self.extract_info();
        Ok(Some(Arc::new(SubInStream::new(stream.clone(), pos, size))))
    }
}

fn create() -> Box<dyn InArchive> {
    Box::new(RpmHandler::new())
}

const SIGNATURE: &[u8] = &[0xED, 0xAB, 0xEE, 0xDB];

/// REGISTER_ARC_I("Rpm", "rpm", NULL, 0xEB, k_Signature, 0, 0, NULL).
pub fn arc_info() -> ArcInfo {
    ArcInfo {
        name: "Rpm",
        ext: "rpm",
        add_ext: "",
        id: 0xEB,
        signatures: &[SIGNATURE],
        signature_offset: 0,
        flags: 0,
        time_flags: 0,
        create,
        can_update: false,
        is_arc: None,
    }
}
