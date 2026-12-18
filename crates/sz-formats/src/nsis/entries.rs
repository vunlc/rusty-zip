//! Port of 7z2606-src/CPP/7zip/Archive/Nsis/NsisIn.cpp: CInArchive::ReadEntries (the item
//! collection part). The NSIS_SCRIPT parts of ReadEntries are dispatched to `script.rs` when the
//! script decompiler is enabled.

use super::input::{
    BlockHeader, InArchive, Item, K_CMD_SIZE, K_NUM_COMMAND_PARAMS, K_VAR_INSTDIR, K_VAR_OUTDIR, K_VAR_SPEC_OUTDIR, K_VAR_SPEC_OUTDIR_225,
    ew, u32le,
};
use super::script::ScriptState;
use sz_core::Result;

pub(crate) const WIN_GENERIC_WRITE: u32 = 1 << 30;
pub(crate) const WIN_CREATE_ALWAYS: u32 = 2;

impl InArchive {
    /// ReadEntries.
    pub(crate) fn read_entries(&mut self, bh: &BlockHeader) -> Result<()> {
        let sc = self.script_enabled;
        let mut st = if sc { self.script_entries_begin(bh) } else { ScriptState::default() };

        let mut spec_outdir_u: Vec<u16> = Vec::new();
        let mut spec_outdir_a: Vec<u8> = Vec::new();

        self.u_prefixes.push("$INSTDIR".encode_utf16().collect());
        self.a_prefixes.push(b"$INSTDIR".to_vec());

        let spec_outdir_var_index = if self.is_nsis225 { K_VAR_SPEC_OUTDIR_225 } else { K_VAR_SPEC_OUTDIR };

        let base = bh.offset as usize;
        let mut kkk: u32 = 0;
        while kkk < bh.num {
            let p = base + kkk as usize * K_CMD_SIZE;
            let mut command_id = self.get_cmd(self.d32(p));
            let mut params = [0u32; K_NUM_COMMAND_PARAMS];
            for (i, v) in params.iter_mut().enumerate() {
                *v = self.d32(p + 4 + 4 * i);
            }

            let mut num_skip_params = 0usize;
            let mut is_section_group = false;
            if sc {
                command_id = self.script_cmd_begin(&mut st, bh, kkk, command_id, &mut num_skip_params, &mut is_section_group);
            }

            match command_id {
                ew::CREATEDIR => {
                    let is_set_out_path = params[1] != 0;
                    if is_set_out_path && !self.createdir_processing_was_stopped {
                        self.add_out_path_prefix(&params, spec_outdir_var_index, &spec_outdir_u, &spec_outdir_a)?;
                    }
                    if sc {
                        self.script_createdir(&params)?;
                    }
                }
                ew::ASSIGNVAR => {
                    if params[0] == spec_outdir_var_index {
                        spec_outdir_u.clear();
                        spec_outdir_a.clear();
                        if self.is_var_str(params[1], K_VAR_OUTDIR) && params[2] == 0 && params[3] == 0 {
                            spec_outdir_u = self.u_prefixes.last().cloned().unwrap_or_default();
                            spec_outdir_a = self.a_prefixes.last().cloned().unwrap_or_default();
                        }
                    }
                    if sc {
                        self.script_assignvar(kkk, &params)?;
                    }
                }
                ew::EXTRACTFILE => {
                    let mut item = Item::default();
                    let par1 = params[1];
                    self.set_item_name(&mut item, par1)?;
                    item.pos = params[2];
                    item.mtime_low = params[3];
                    item.mtime_high = params[4];

                    if sc {
                        self.script_extractfile(&mut st, kkk, &params)?;
                    }

                    if self.is_var_str(par1, 10) {
                        // we parse InstallLib macro in 7-Zip installers
                        let mut k_back_offset: u32 = 28;
                        if kkk > 1 && self.d32(p - K_CMD_SIZE) == ew::NOP {
                            k_back_offset -= 2;
                        }
                        if kkk > k_back_offset {
                            let p2 = p - k_back_offset as usize * K_CMD_SIZE;
                            let cmd = self.d32(p2);
                            if cmd == ew::ASSIGNVAR {
                                let mut pars = [0u32; 6];
                                for (i, v) in pars.iter_mut().enumerate() {
                                    *v = self.d32(p2 + i * 4 + 4);
                                }
                                if pars[0] == 10 + 4 && pars[2] == 0 && pars[3] == 0 {
                                    item.prefix = -1;
                                    item.name_a.clear();
                                    item.name_u.clear();
                                    self.set_item_name(&mut item, pars[1])?;
                                }
                            }
                        }
                    }
                    self.items.push(item);
                }
                ew::SETFILEATTRIBUTES => {
                    if kkk > 0
                        && self.d32(p - K_CMD_SIZE) == ew::EXTRACTFILE
                        && params[0] == self.d32(p - K_CMD_SIZE + 4 + 4)
                        && let Some(item) = self.items.last_mut()
                    {
                        item.attrib_defined = true;
                        item.attrib = params[1];
                    }
                    if sc {
                        self.script_setfileattributes(&params)?;
                    }
                }
                ew::WRITEUNINSTALLER => 'blk: {
                    let path_ok = params[0] > 0 && self.is_good_string(params[0]);
                    if !path_ok {
                        if sc {
                            self.add_error("bad path");
                        }
                        break 'blk;
                    }
                    if sc {
                        self.script_writeuninstaller(&params)?;
                    }
                    if self.bad_cmd >= 0 && self.bad_cmd <= ew::WRITEUNINSTALLER as i32 {
                        if sc {
                            self.add_error("SKIP possible BadCmd");
                        }
                        break 'blk;
                    }
                    let mut item = Item::default();
                    self.set_item_name(&mut item, params[0])?;
                    item.pos = params[1];
                    item.patch_size = params[2];
                    item.is_uninstaller = true;
                    let param3 = params[3];
                    if param3 != 0 && item.prefix != -1 {
                        self.set_item_name(&mut item, param3)?;
                    }
                    item.prefix = -1;
                    self.items.push(item);
                }
                ew::FOPEN => {
                    let acc = params[1];
                    let creat = params[2];
                    if creat == WIN_CREATE_ALWAYS
                        && acc == WIN_GENERIC_WRITE
                        && kkk + 1 < bh.num
                        && self.d32(p + K_CMD_SIZE) == ew::FCLOSE
                        && self.d32(p + K_CMD_SIZE + 4) == params[0]
                    {
                        let mut item = Item { is_empty_file: true, ..Item::default() };
                        self.set_item_name(&mut item, params[3])?;
                        self.items.push(item);
                    }
                    if sc {
                        self.script_fopen(&params)?;
                    }
                }
                _ => {
                    if sc {
                        self.script_command(&mut st, bh, kkk, p, command_id, &params, is_section_group, &mut num_skip_params)?;
                    }
                }
            }

            if sc {
                self.script_cmd_end(&params, num_skip_params)?;
            }
            kkk += 1;
        }

        if sc {
            self.script_entries_end(&mut st, kkk);
        }
        let _ = (u32le, K_VAR_INSTDIR);
        Ok(())
    }
}
