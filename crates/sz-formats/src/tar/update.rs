//! Port of 7z2606-src/CPP/7zip/Archive/Tar/TarUpdate.{h,cpp} and TarHandlerOut.cpp
//! (IOutArchive::UpdateItems, GetFileTimeType).
//!
//! sz-core's `UpdateItem` carries the properties 7-Zip reads with GetProperty (mode, times,
//! user / group names and ids, device numbers, symlink and hard-link targets). The values the
//! original re-reads from the opened file stream (IStreamGetProp) are the same `stat` data the
//! client used to fill `UpdateItem`, so they aren't read again.

use super::handler::TarHandler;
use super::input::ErrorType;
use super::item::header::link_flag as lf;
use super::item::{Item, PaxTime, PaxTimes, TimeOptions, lin};
use super::out::TarOutArchive;
use std::io::{Read, SeekFrom, Write};
use sz_core::time::{FileTime, TICKS_PER_SEC, UNIX_EPOCH_TICKS, prec};
use sz_core::util::string_to_codepage;
use sz_core::{OpResult, OutArchive, PropValue, Result, SzError, UpdateCallback, UpdateItem, WriteSeek};

/// CUpdateItem.
#[derive(Debug, Clone, Default)]
struct TarUpdateItem {
    index_in_arc: Option<u32>,
    index_in_client: usize,
    size: u64,
    mode: u32,
    new_data: bool,
    new_props: bool,
    is_dir: bool,
    uid: u32,
    gid: u32,
    device_major: u32,
    device_minor: u32,
    device_major_defined: bool,
    device_minor_defined: bool,
    name: Vec<u8>,
    user: Vec<u8>,
    group: Vec<u8>,
    pax_times: PaxTimes,
}

/// Prop_To_PaxTime.
pub(crate) fn prop_to_pax_time(t: Option<FileTime>) -> PaxTime {
    let Some(t) = t else { return PaxTime::default() };
    // FileTime_To_UnixTime64_and_Quantums
    let rel = t.ticks as i128 - UNIX_EPOCH_TICKS as i128;
    let sec = rel.div_euclid(TICKS_PER_SEC as i128) as i64;
    let quantums = rel.rem_euclid(TICKS_PER_SEC as i128) as u32;
    let mut ns = quantums * 100;
    let mut num_digits = 7;
    if t.prec >= prec::BASE {
        num_digits = (t.prec - prec::BASE) as i32;
        if t.ns100 < 100 {
            ns += t.ns100 as u32;
        }
    }
    PaxTime { num_digits, ns, sec }
}

/// Get_AString_From_UString.
fn to_astring(s: &str, code_page: u32) -> Vec<u8> {
    if code_page == super::handler::CP_UTF8 {
        s.as_bytes().to_vec()
    } else {
        string_to_codepage(s, code_page).unwrap_or_else(|| s.chars().map(|c| if (c as u32) < 0x100 { c as u8 } else { b'?' }).collect())
    }
}

/// GetUser (TarHandlerOut.cpp): an id clears the name; a name without an id sets the id to 0.
fn get_user(name: Option<&str>, id: Option<u32>, code_page: u32) -> (Vec<u8>, u32) {
    let mut res = (Vec::new(), 0u32);
    if let Some(id) = id {
        res.1 = id;
    }
    if let Some(s) = name {
        res.0 = to_astring(s, code_page);
        if id.is_none() {
            res.1 = 0;
        }
    }
    res
}

/// Copies `n` bytes from `input` to `out`, reporting progress; returns bytes copied.
fn copy_n(input: &mut dyn Read, out: &mut dyn Write, buf: &mut [u8], mut on_progress: impl FnMut(u64) -> Result<()>) -> Result<u64> {
    let mut total = 0u64;
    loop {
        let n = match input.read(buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        out.write_all(&buf[..n])?;
        total += n as u64;
        on_progress(total)?;
    }
    Ok(total)
}

impl TarHandler {
    /// UpdateArchive (TarUpdate.cpp).
    #[allow(clippy::too_many_arguments)] // mirrors UpdateArchive()'s parameters
    fn update_archive(
        &self,
        out_stream: &mut dyn WriteSeek,
        update_items: &[TarUpdateItem],
        client_items: &[UpdateItem],
        posix_mode: bool,
        time_options: TimeOptions,
        code_page: u32,
        cb: &dyn UpdateCallback,
    ) -> Result<()> {
        let start_pos = out_stream.stream_position()?;
        let mut complexity = 0u64;
        for ui in update_items {
            if ui.new_data {
                complexity += ui.size;
            } else {
                complexity += self.items[ui.index_in_arc.unwrap() as usize].get_full_size_aligned();
            }
        }
        cb.set_total(complexity);

        let mut buf = vec![0u8; 1 << 20];
        let mut complexity = 0u64;
        let mut out = TarOutArchive::new(out_stream);
        out.pos = start_pos;
        out.is_posix_mode = posix_mode;
        out.time_options = time_options;

        for ui in update_items {
            // lps->InSize = lps->OutSize = complexity; lps->SetCur()
            cb.set_ratio_info(complexity, complexity)?;
            cb.set_completed(complexity)?;
            let mut item: Item;
            if ui.new_props {
                item = Item::default();
                item.set_magic_posix(posix_mode);
                item.name = ui.name.clone();
                item.user = ui.user.clone();
                item.group = ui.group.clone();
                item.uid = ui.uid;
                item.gid = ui.gid;
                item.device_major = ui.device_major;
                item.device_minor = ui.device_minor;
                item.device_major_defined = ui.device_major_defined;
                item.device_minor_defined = ui.device_minor_defined;
                if ui.is_dir {
                    item.link_flag = lf::DIRECTORY;
                    item.pack_size = 0;
                } else {
                    item.pack_size = ui.size;
                    item.set_link_flag_for_file(ui.mode);
                }
                // 22.00
                item.mode = ui.mode & !lin::S_IFMT;
                item.pax_times = ui.pax_times;
                item.mtime = ui.pax_times.mtime.get_sec();
            } else {
                item = self.items[ui.index_in_arc.unwrap() as usize].item.clone();
            }

            let client = &client_items[ui.index_in_client];
            let mut sym_link = Vec::new();
            if ui.new_data || ui.new_props {
                if let Some(s) = &client.symlink {
                    sym_link = to_astring(s, code_page);
                }
                if !sym_link.is_empty() {
                    item.link_flag = lf::SYM_LINK;
                    item.link_name = sym_link.clone();
                }
            }
            cb.report_item(ui.index_in_client, &client.name);

            if ui.new_data {
                item.sparse_blocks.clear();
                item.pack_size = ui.size;
                item.size = ui.size;
                let mut file_in: Option<Box<dyn Read + Send>> = None;
                let mut need_write = true;
                if !sym_link.is_empty() {
                    item.pack_size = 0;
                    item.size = 0;
                } else {
                    let s = cb.get_stream(ui.index_in_client)?;
                    match s {
                        None if !ui.is_dir => need_write = false, // S_FALSE: can't open
                        None => {
                            item.pack_size = 0;
                            item.size = 0;
                        }
                        Some(s) => file_in = Some(s),
                    }
                    if file_in.is_some() {
                        // we must request kpidHardLink after updateCallback->GetStream()
                        let hard_link = client.hard_link.as_deref().map(|h| to_astring(h, code_page)).unwrap_or_default();
                        if !hard_link.is_empty() {
                            item.link_flag = lf::HARD_LINK;
                            item.link_name = hard_link;
                            item.pack_size = 0;
                            item.size = 0;
                            file_in = None;
                        }
                    }
                }
                if ui.new_props {
                    item.mtime = item.pax_times.mtime.get_sec();
                }
                if need_write {
                    let header_pos = out.pos;
                    out.write_header(&item)?;
                    if let Some(mut fin) = file_in.take() {
                        let data_pos = out.pos;
                        let base = complexity;
                        let total = copy_n(fin.as_mut(), out.stream(), &mut buf, |n| {
                            // copyCoder.Code(..., lps): SetRatioInfo(n, n) per 1 MiB chunk
                            cb.set_ratio_info(base + n, base + n)?;
                            cb.set_completed(base + n)
                        })?;
                        out.pos += total;
                        out.write_after_data_residual(total)?;
                        if total != item.pack_size {
                            // the file was changed: rewrite the header with the real size
                            let next_pos = out.pos;
                            out.stream_seek(SeekFrom::Start(header_pos))?;
                            out.pos = header_pos;
                            item.pack_size = total;
                            item.size = total;
                            out.write_header(&item)?;
                            if out.pos != data_pos {
                                // size of header was changed: the data can't be re-read
                                return Err(SzError::Other("E_FAIL: file size changed".into()));
                            }
                            out.stream_seek(SeekFrom::Start(next_pos))?;
                            out.pos = next_pos;
                        }
                    }
                }
                complexity += item.pack_size;
                cb.set_operation_result(ui.index_in_client, OpResult::Ok)?;
            } else {
                let exist = &self.items[ui.index_in_arc.unwrap() as usize];
                let (size, pos);
                if ui.new_props {
                    if !sym_link.is_empty() {
                        item.pack_size = 0;
                        item.size = 0;
                    } else {
                        if ui.is_dir == exist.is_dir() {
                            item.link_flag = exist.link_flag;
                        }
                        item.sparse_blocks = exist.sparse_blocks.clone();
                        item.size = exist.size;
                        item.pack_size = exist.pack_size;
                    }
                    item.device_major_defined = exist.device_major_defined;
                    item.device_minor_defined = exist.device_minor_defined;
                    item.device_major = exist.device_major;
                    item.device_minor = exist.device_minor;
                    item.uid = exist.uid;
                    item.gid = exist.gid;
                    out.write_header(&item)?;
                    size = exist.get_pack_size_aligned();
                    pos = exist.get_data_pos();
                } else {
                    size = exist.get_full_size_aligned();
                    pos = exist.header_pos;
                }
                if size != 0 {
                    let stream = self.stream.as_ref().ok_or_else(|| SzError::Other("E_FAIL".into()))?;
                    // 22.00 : we copy Residual data from old archive to new archive instead of zeroing
                    let mut p = pos;
                    let mut rem = size;
                    while rem != 0 {
                        let want = (rem as usize).min(buf.len());
                        let n = stream.read_full_at(p, &mut buf[..want])?;
                        out.stream().write_all(&buf[..n])?;
                        p += n as u64;
                        rem -= n as u64;
                        if n < want {
                            return Err(SzError::Other("E_FAIL: unexpected end of source archive".into()));
                        }
                        let done = complexity + (size - rem);
                        cb.set_ratio_info(done, done)?;
                        cb.set_completed(done)?;
                    }
                    out.pos += size;
                    complexity += size;
                }
            }
        }
        cb.set_completed(complexity)?;
        out.write_finish_header()?;
        out.stream().flush()?;
        Ok(())
    }
}

impl OutArchive for TarHandler {
    /// GetFileTimeType.
    fn file_time_type(&self) -> u32 {
        const K_WINDOWS: u32 = 0;
        const K_UNIX: u32 = 1;
        let mut t = K_UNIX;
        let p = self.handler_time_options.prec;
        if p != u32::MAX {
            t = K_WINDOWS;
            if p == 0 || p == prec::HUNDRED_NS as u32 {
                t = K_WINDOWS;
            } else if p == prec::HIGH_PREC as u32 {
                t = prec::NS as u32;
            } else if p >= prec::BASE as u32 {
                t = p;
            }
        }
        t
    }

    fn set_properties(&mut self, props: &[(String, PropValue)]) -> Result<()> {
        self.set_properties_impl(props)
    }

    /// UpdateItems.
    fn update(&mut self, out: &mut dyn WriteSeek, items: &[UpdateItem], cb: &dyn UpdateCallback) -> Result<()> {
        if self.stream.is_some() && (self.arc.error_type != ErrorType::Ok || self.arc.is_warning) {
            return Err(SzError::Unsupported("tar update of damaged archive".into()));
        }
        let code_page = if self.force_code_page { self.specified_code_page } else { self.open_code_page };
        let to = self.handler_time_options;
        let mut update_items = Vec::with_capacity(items.len());
        for (i, u) in items.iter().enumerate() {
            let mut ui = TarUpdateItem {
                new_props: u.new_props,
                new_data: u.new_data,
                index_in_arc: u.index_in_archive,
                index_in_client: i,
                ..Default::default()
            };
            if let Some(idx) = u.index_in_archive {
                if idx as usize >= self.items.len() {
                    return Err(SzError::InvalidArg("index in archive".into()));
                }
            } else if !u.new_data || !u.new_props {
                return Err(SzError::InvalidArg("item without data source".into()));
            }
            if u.new_props {
                ui.is_dir = u.is_dir;
                ui.mode = match u.posix_attrib {
                    Some(m) => m,
                    None => lin::S_IRWXO | lin::S_IRWXG | lin::S_IRWXU | if ui.is_dir { lin::S_IFDIR } else { lin::S_IFREG },
                };
                if to.write_mtime.val {
                    ui.pax_times.mtime = prop_to_pax_time(u.mtime);
                }
                if to.write_atime.val {
                    ui.pax_times.atime = prop_to_pax_time(u.atime);
                }
                if to.write_ctime.val {
                    ui.pax_times.ctime = prop_to_pax_time(u.ctime);
                }
                ui.name = to_astring(&u.name, code_page);
                if ui.is_dir && !ui.name.is_empty() && ui.name.last() != Some(&b'/') {
                    ui.name.push(b'/');
                }
                if self.posix_mode {
                    // GetDevice(kpidDeviceMajor / kpidDeviceMinor)
                    if let Some(v) = u.dev_major {
                        ui.device_major = v;
                        ui.device_major_defined = true;
                    }
                    if let Some(v) = u.dev_minor {
                        ui.device_minor = v;
                        ui.device_minor_defined = true;
                    }
                }
                (ui.user, ui.uid) = get_user(u.user.as_deref(), u.user_id, code_page);
                (ui.group, ui.gid) = get_user(u.group.as_deref(), u.group_id, code_page);
            } else if let Some(idx) = u.index_in_archive {
                ui.is_dir = self.items[idx as usize].is_dir();
            }
            if u.new_data {
                ui.size = u.size;
            }
            update_items.push(ui);
        }

        if self.stream.is_some() && self.arc.are_pax_items {
            // we restore original order of files, if there are pax items
            update_items.sort_by(|a, b| match (a.new_props, b.new_props) {
                (false, false) => a.index_in_arc.cmp(&b.index_in_arc),
                (false, true) => std::cmp::Ordering::Less,
                (true, false) => std::cmp::Ordering::Greater,
                (true, true) => a.index_in_client.cmp(&b.index_in_client),
            });
        }

        let mut time_options = TimeOptions::default();
        let p = to.prec;
        if p != u32::MAX {
            let mut num_digits = 0;
            if p == 0 {
                num_digits = 7;
            } else if p == prec::HIGH_PREC as u32 || p >= prec::NS as u32 {
                num_digits = 9;
            } else if p >= prec::BASE as u32 {
                num_digits = p - prec::BASE as u32;
            }
            time_options.num_digits_max = num_digits;
        }

        self.update_archive(out, &update_items, items, self.posix_mode, time_options, code_page, cb)
    }
}
