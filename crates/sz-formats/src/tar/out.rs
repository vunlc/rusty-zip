//! Port of 7z2606-src/CPP/7zip/Archive/Tar/TarOut.{h,cpp}: COutArchive (ustar / GNU long
//! name / pax header writer).

use super::item::header::{self, link_flag as lf, NAME_SIZE, PREFIX_SIZE, RECORD_SIZE};
use super::item::{Item, PaxTime, PaxTimeRemoveZeroMode, TimeOptions};
use crate::common::crc::crc32;
use std::io::SeekFrom;
use sz_core::{Result, WriteSeek};

/// Path prefix assigned by 7-Zip to show that file path was cut.
const PREFIX_PATH_CUT: &str = "@PathCut";

const OCT7_VAL_MAX: u32 = (1 << (7 * 3)) - 1;

/// NEW_GNU_TAR / 7-Zip 21.07: name may fill all kNameSize characters.
const NAME_SIZE_MAX: usize = NAME_SIZE;

fn fits(name: &[u8]) -> bool {
    name.len() <= NAME_SIZE_MAX
}

fn write_octal_8(s: &mut [u8], mut val: u32) {
    const N: usize = 8 - 1;
    if val >= 1 << (N * 3) {
        val = 0;
    }
    for i in 0..N {
        s[N - 1 - i] = b'0' + (val & 7) as u8;
        val >>= 3;
    }
}

fn write_bin_64bit(s: &mut [u8], val: u64) {
    s[..8].copy_from_slice(&val.to_be_bytes());
}

fn write_octal_12(s: &mut [u8], mut val: u64) {
    const N: usize = 12 - 1;
    if val >= 1u64 << (N * 3) {
        // GNU extension
        s[0] = 0x80;
        s[1] = 0;
        s[2] = 0;
        s[3] = 0;
        write_bin_64bit(&mut s[4..], val);
        return;
    }
    for i in 0..N {
        s[N - 1 - i] = b'0' + (val & 7) as u8;
        val >>= 3;
    }
}

fn write_octal_12_signed(s: &mut [u8], val: i64) {
    if val >= 0 {
        write_octal_12(s, val as u64);
        return;
    }
    s[..4].fill(0xFF);
    write_bin_64bit(&mut s[4..], val as u64);
}

fn copy_string(dest: &mut [u8], src: &[u8], max_size: usize) {
    let len = src.len().min(max_size);
    dest[..len].copy_from_slice(&src[..len]);
}

/// AddPaxLine.
fn add_pax_line(s: &mut Vec<u8>, name: &str, val: &[u8]) {
    let len = 3 + name.len() + val.len();
    let mut n;
    let mut num_digits = 1;
    loop {
        n = (num_digits + len).to_string();
        if num_digits == n.len() {
            break;
        }
        num_digits += 1;
    }
    s.extend_from_slice(n.as_bytes());
    s.push(b' ');
    s.extend_from_slice(name.as_bytes());
    s.push(b'=');
    s.extend_from_slice(val);
    s.push(b'\n');
}

/// AddPaxTime (pt is defined).
fn add_pax_time(s: &mut Vec<u8>, name: &str, pt: &PaxTime, options: &TimeOptions) {
    let num_digits = (pt.num_digits as u32).min(options.num_digits_max);
    let mut need_ns = false;
    let mut ns = 0u32;
    if num_digits != 0 {
        ns = pt.ns;
        // if (ns != 0) before reduction, we show all digits after digits reduction
        need_ns = ns != 0 || options.remove_zero_mode == PaxTimeRemoveZeroMode::DontRemoveZero;
        let mut d = 1u32;
        for _ in num_digits..9 {
            d *= 10;
        }
        ns /= d;
        ns *= d;
    }
    let mut v = String::new();
    {
        let mut sec = pt.sec;
        if pt.sec < 0 {
            sec = -sec;
            v.push('-');
            if ns != 0 {
                ns = 1_000_000_000 - ns;
                sec -= 1;
            }
        }
        v.push_str(&(sec as u64).to_string());
    }
    if need_ns {
        let mut d = format!("{ns:09}");
        d.truncate(num_digits as usize);
        // GNU TAR reduces '0' digits.
        if options.remove_zero_mode == PaxTimeRemoveZeroMode::RemoveZeroAlways {
            while d.ends_with('0') {
                d.pop();
            }
        }
        if !d.is_empty() {
            v.push('.');
            v.push_str(&d);
        }
    }
    add_pax_line(s, name, v.as_bytes());
}

fn add_pax_u32_if_big(s: &mut Vec<u8>, name: &str, v: u32) {
    if v > OCT7_VAL_MAX {
        add_pax_line(s, name, v.to_string().as_bytes());
    }
}

/// COutArchive.
pub struct TarOutArchive<'a> {
    stream: &'a mut dyn WriteSeek,
    glob_name: Vec<u8>,
    prefix: Vec<u8>,
    pub pos: u64,
    pub is_posix_mode: bool,
    pub time_options: TimeOptions,
}

impl<'a> TarOutArchive<'a> {
    pub fn new(stream: &'a mut dyn WriteSeek) -> Self {
        TarOutArchive {
            stream,
            glob_name: Vec::new(),
            prefix: Vec::new(),
            pos: 0,
            is_posix_mode: false,
            time_options: TimeOptions::default(),
        }
    }

    pub fn stream(&mut self) -> &mut dyn WriteSeek {
        self.stream
    }

    pub fn stream_seek(&mut self, pos: SeekFrom) -> Result<()> {
        self.stream.seek(pos)?;
        Ok(())
    }

    fn write_data(&mut self, data: &[u8]) -> Result<()> {
        self.pos += data.len() as u64;
        self.stream.write_all(data)?;
        Ok(())
    }

    /// Write_AfterDataResidual.
    pub fn write_after_data_residual(&mut self, data_size: u64) -> Result<()> {
        let v = (data_size as usize) & (RECORD_SIZE - 1);
        if v == 0 {
            return Ok(());
        }
        let buf = [0u8; RECORD_SIZE];
        self.write_data(&buf[..RECORD_SIZE - v])
    }

    fn write_data_and_residual(&mut self, data: &[u8]) -> Result<()> {
        self.write_data(data)?;
        self.write_after_data_residual(data.len() as u64)
    }

    /// WriteHeaderReal.
    fn write_header_real(&mut self, item: &Item, is_pax: bool) -> Result<()> {
        let mut record = [0u8; RECORD_SIZE];
        let mut cur = 0usize;
        {
            let name: &[u8] = if !is_pax && !self.glob_name.is_empty() { &self.glob_name } else { &item.name };
            copy_string(&mut record[cur..], name, NAME_SIZE);
            cur += NAME_SIZE;
        }
        write_octal_8(&mut record[cur..], item.mode);
        cur += 8;
        write_octal_8(&mut record[cur..], item.uid);
        cur += 8;
        write_octal_8(&mut record[cur..], item.gid);
        cur += 8;
        write_octal_12(&mut record[cur..], item.pack_size);
        cur += 12;
        write_octal_12_signed(&mut record[cur..], item.mtime);
        cur += 12;
        // checksum field (binary init below)
        cur += 8;
        record[cur] = item.link_flag;
        cur += 1;
        copy_string(&mut record[cur..], &item.link_name, NAME_SIZE);
        cur += NAME_SIZE;
        record[cur..cur + 8].copy_from_slice(&item.magic);
        cur += 8;
        copy_string(&mut record[cur..], &item.user, header::USER_NAME_SIZE);
        cur += header::USER_NAME_SIZE;
        copy_string(&mut record[cur..], &item.group, header::GROUP_NAME_SIZE);
        cur += header::GROUP_NAME_SIZE;

        let need_device = self.is_posix_mode && !is_pax;
        if item.device_major_defined {
            write_octal_8(&mut record[cur..], item.device_major);
        } else if need_device {
            write_octal_8(&mut record[cur..], 0);
        }
        cur += 8;
        if item.device_minor_defined {
            write_octal_8(&mut record[cur..], item.device_minor);
        } else if need_device {
            write_octal_8(&mut record[cur..], 0);
        }
        cur += 8;

        if !is_pax && !self.prefix.is_empty() {
            copy_string(&mut record[cur..], &self.prefix, PREFIX_SIZE);
        }

        if item.is_sparse() {
            record[482] = if item.sparse_blocks.len() > 4 { 1 } else { 0 };
            write_octal_12(&mut record[483..], item.size);
            for (i, sb) in item.sparse_blocks.iter().take(4).enumerate() {
                let p = 386 + 24 * i;
                write_octal_12(&mut record[p..], sb.offset);
                write_octal_12(&mut record[p + 12..], sb.size);
            }
        }

        {
            let mut sum: u32 = (b' ' as u32) * 8; // binary init
            for &b in record.iter() {
                sum += b as u32;
            }
            // checksum: [6] digits, a null, then a space
            const N: usize = 6;
            for i in 0..N {
                record[148 + N - 1 - i] = b'0' + (sum & 7) as u8;
                sum >>= 3;
            }
            record[148 + 7] = b' ';
        }

        self.write_data(&record)?;

        if item.is_sparse() {
            let mut i = 4;
            while i < item.sparse_blocks.len() {
                record.fill(0);
                let mut t = 0;
                while t < 21 && i < item.sparse_blocks.len() {
                    let sb = item.sparse_blocks[i];
                    let p = 24 * t;
                    write_octal_12(&mut record[p..], sb.offset);
                    write_octal_12(&mut record[p + 12..], sb.size);
                    t += 1;
                    i += 1;
                }
                record[21 * 24] = if i < item.sparse_blocks.len() { 1 } else { 0 };
                self.write_data(&record)?;
            }
        }
        Ok(())
    }

    /// WriteHeader.
    pub fn write_header(&mut self, item: &Item) -> Result<()> {
        self.glob_name.clear();
        self.prefix.clear();

        let mut name_pos = 0usize;
        let mut need_path_cut = false;
        let mut allow_prefix = false;

        if !fits(&item.name) {
            let s = &item.name;
            let mut p = s.len() - 1;
            while s[p] == b'/' && p != 0 {
                p -= 1;
            }
            while p != 0 && s[p - 1] != b'/' {
                p -= 1;
            }
            name_pos = p;
            need_path_cut = true;
        }

        if self.is_posix_mode {
            let mut s = Vec::new();
            if need_path_cut {
                let name_len = item.name.len() - name_pos;
                if item.link_flag >= lf::NORMAL
                    && item.link_flag <= lf::DIRECTORY
                    && name_pos > 1
                    && name_len != 0
                    && item.is_magic_posix_ustar_00()
                {
                    // GNU TAR decoder supports prefix field only if magic is "ustar\0"
                    allow_prefix = true;
                    if name_pos <= PREFIX_SIZE + 1 && name_len <= NAME_SIZE_MAX {
                        need_path_cut = false;
                    }
                }
                if need_path_cut {
                    add_pax_line(&mut s, "path", &item.name);
                }
            }

            if item.link_name.len() > NAME_SIZE_MAX {
                add_pax_line(&mut s, "linkpath", &item.link_name);
            }

            const PAX_SIZE_LIMIT: u64 = 1 << 33;
            if item.pack_size >= PAX_SIZE_LIMIT {
                // we write real size (>= 8 GiB) to main record in binary format too
                add_pax_line(&mut s, "size", item.pack_size.to_string().as_bytes());
            }

            if item.device_major_defined {
                add_pax_u32_if_big(&mut s, "devmajor", item.device_major);
            }
            if item.device_minor_defined {
                add_pax_u32_if_big(&mut s, "devminor", item.device_minor);
            }
            add_pax_u32_if_big(&mut s, "uid", item.uid);
            add_pax_u32_if_big(&mut s, "gid", item.gid);

            const PAX_MTIME_LIMIT: i64 = 1 << 33;
            let zero_mtime = item.mtime < 0 || item.mtime >= PAX_MTIME_LIMIT;

            let mtime = &item.pax_times.mtime;
            if mtime.is_defined() {
                let mut need_pax = false;
                if zero_mtime {
                    need_pax = true;
                } else if self.time_options.num_digits_max > 0
                    && (mtime.ns != 0
                        || (mtime.num_digits != 0
                            && self.time_options.remove_zero_mode == PaxTimeRemoveZeroMode::DontRemoveZero))
                {
                    need_pax = true;
                }
                if need_pax {
                    add_pax_time(&mut s, "mtime", mtime, &self.time_options);
                }
            }
            if item.pax_times.atime.is_defined() {
                add_pax_time(&mut s, "atime", &item.pax_times.atime, &self.time_options);
            }
            if item.pax_times.ctime.is_defined() {
                add_pax_time(&mut s, "ctime", &item.pax_times.ctime, &self.time_options);
            }
            if item.user.len() > header::USER_NAME_SIZE {
                add_pax_line(&mut s, "uname", &item.user);
            }
            if item.group.len() > header::GROUP_NAME_SIZE {
                add_pax_line(&mut s, "gname", &item.group);
            }

            if !s.is_empty() {
                let mut mi = item.clone();
                mi.link_name.clear();
                // GNU TAR writes empty for these fields
                mi.user.clear();
                mi.group.clear();
                mi.uid = 0;
                mi.gid = 0;
                mi.device_major_defined = false;
                mi.device_minor_defined = false;
                mi.name = b"PaxHeader/@PaxHeader".to_vec();
                mi.mode = 0o644;
                if zero_mtime {
                    mi.mtime = 0;
                }
                mi.link_flag = lf::PAX;
                mi.pack_size = s.len() as u64;
                self.write_header_real(&mi, true)?;
                self.write_data_and_residual(&s)?;
            }
        } else if !fits(&item.name) || !fits(&item.link_name) {
            let mut mi = item.clone();
            mi.link_name.clear();
            mi.name = header::LONG_LINK.to_vec();
            // 21.07 : we set Mode and MTime props as in GNU TAR:
            mi.mode = 0o644;
            mi.mtime = 0;
            mi.user.clear();
            mi.group.clear();
            mi.uid = 0;
            mi.gid = 0;
            mi.device_major_defined = false;
            mi.device_minor_defined = false;
            for i in 0..2 {
                let name: &[u8] = if i == 0 {
                    mi.link_flag = lf::GNU_LONG_LINK;
                    &item.link_name
                } else {
                    mi.link_flag = lf::GNU_LONG_NAME;
                    &item.name
                };
                if fits(name) {
                    continue;
                }
                // GNU TAR writes null character after NAME to file. We do same here:
                let mut data = name.to_vec();
                data.push(0);
                mi.pack_size = data.len() as u64;
                self.write_header_real(&mi, false)?;
                self.write_data_and_residual(&data)?;
            }
        }

        if !fits(&item.name) {
            let name_len = item.name.len() - name_pos;
            if !need_path_cut {
                self.prefix = item.name[..name_pos - 1].to_vec();
            } else {
                let mut g = format!("{PREFIX_PATH_CUT}/_pc_").into_bytes();
                if name_pos == 0 {
                    g.extend_from_slice(b"root");
                } else {
                    g.extend_from_slice(b"crc32/");
                    g.extend_from_slice(format!("{:08X}", crc32(&item.name[..name_pos - 1])).as_bytes());
                }
                if !allow_prefix || g.len() + 1 + name_len <= NAME_SIZE_MAX {
                    g.push(b'/');
                    self.glob_name = g;
                } else {
                    self.prefix = g;
                }
            }
            self.glob_name.extend_from_slice(&item.name[name_pos..]);
        }

        self.write_header_real(item, false)
    }

    /// WriteFinishHeader: two zero records.
    pub fn write_finish_header(&mut self) -> Result<()> {
        let record = [0u8; RECORD_SIZE];
        for _ in 0..2 {
            self.write_data(&record)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pax_line() {
        let mut s = Vec::new();
        add_pax_line(&mut s, "path", b"abc");
        assert_eq!(s, b"12 path=abc\n");
        let mut s = Vec::new();
        add_pax_line(&mut s, "path", &[b'x'; 95]);
        assert_eq!(&s[..4], b"105 ");
        assert_eq!(s.len(), 105);
    }

    #[test]
    fn pax_time_fmt() {
        let opt = TimeOptions { num_digits_max: 9, ..Default::default() };
        let mut s = Vec::new();
        add_pax_time(&mut s, "mtime", &PaxTime { num_digits: 9, ns: 120_000_000, sec: 5 }, &opt);
        assert_eq!(s, b"21 mtime=5.120000000\n");
        let mut s = Vec::new();
        add_pax_time(&mut s, "atime", &PaxTime { num_digits: 9, ns: 500_000_000, sec: -2 }, &opt);
        assert_eq!(s, b"22 atime=-1.500000000\n");
    }
}
