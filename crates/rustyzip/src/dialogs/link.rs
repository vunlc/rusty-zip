//! Port of 7z2606-src/CPP/7zip/UI/FileManager/LinkDialog.cpp (and LinkDialog.rc):
//! the "Link" dialog of File > Link. macOS has hard links and symbolic links only, so the
//! "Directory Junction" and "WSL" radio buttons are shown disabled.
//!
//! As in 7-Zip, "Link from" is the path of the link to create and "Link to" is its target.

use std::path::{Path, PathBuf};

use egui::{Context, Id};

use super::{BXS, BXS_DOTS, BYS, DlgWin, M, MsgBox, client, enter_pressed, escape_pressed, show};
use crate::widgets::{button, combo_edit, dlu, group_box, label, radio};

/// IDR_LINK_TYPE_* radio buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    Hard,
    SymFile,
    SymDir,
    Junction,
    Wsl,
}

impl LinkType {
    const ALL: [(LinkType, &'static str); 5] = [
        (LinkType::Hard, "Hard Link"),
        (LinkType::SymFile, "File Symbolic Link"),
        (LinkType::SymDir, "Directory Symbolic Link"),
        (LinkType::Junction, "Directory Junction"),
        (LinkType::Wsl, "WSL"),
    ];

    /// Link types that macOS can create.
    pub fn supported(self) -> bool {
        matches!(self, LinkType::Hard | LinkType::SymFile | LinkType::SymDir)
    }
}

/// Initial dialog state (CLinkDialog::OnInit).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInit {
    pub from: String,
    pub to: String,
    /// IDT_LINK_PATH_TO_CUR: current target of an existing symbolic link.
    pub cur: String,
    pub kind: Option<LinkType>,
}

/// File info as NFind::CFileInfo::Find gives it: the link itself is not followed, but a
/// symbolic link to a directory counts as a directory (FILE_ATTRIBUTE_DIRECTORY).
struct Found {
    is_dir: bool,
    is_link: bool,
    size: u64,
}

fn find(path: &Path) -> Option<Found> {
    let m = std::fs::symlink_metadata(path).ok()?;
    let is_link = m.file_type().is_symlink();
    let is_dir = if is_link { std::fs::metadata(path).map(|t| t.is_dir()).unwrap_or(false) } else { m.is_dir() };
    Some(Found { is_dir, is_link, size: m.len() })
}

pub fn init_state(file_path: &str, another_path: &str) -> LinkInit {
    let mut r = LinkInit { from: String::new(), to: String::new(), cur: String::new(), kind: None };
    if file_path.is_empty() {
        return r;
    }
    match find(Path::new(file_path)) {
        None => r.kind = Some(LinkType::SymFile),
        Some(fi) if fi.is_link => {
            match std::fs::read_link(file_path) {
                Ok(t) => {
                    let t = t.to_string_lossy().into_owned();
                    r.cur = t.clone();
                    r.to = t;
                }
                Err(e) => r.cur = format!("ERROR: : {e}"),
            }
            r.from = file_path.to_string();
            r.kind = Some(if fi.is_dir { LinkType::SymDir } else { LinkType::SymFile });
        }
        Some(fi) => {
            r.from = another_path.to_string();
            r.to = file_path.to_string();
            r.kind = Some(if fi.is_dir { LinkType::SymDir } else { LinkType::Hard });
        }
    }
    r
}

/// NError::MyFormatMessage: the system message without the " (os error N)" suffix.
fn os_error(e: std::io::Error) -> String {
    let s = e.to_string();
    match s.find(" (os error") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

/// CLinkDialog::OnButton_Link. `Ok(false)`: nothing to do (empty "Link from").
pub fn create_link(from: &str, to: &str, kind: LinkType, cur_dir_prefix: &str) -> Result<bool, String> {
    let from = from.trim();
    let to = to.trim();
    if from.is_empty() {
        return Ok(false);
    }
    let from: PathBuf = if Path::new(from).is_absolute() { PathBuf::from(from) } else { Path::new(cur_dir_prefix).join(from) };
    if !kind.supported() {
        return Err("Operation is not supported.".to_string());
    }
    // A relative target of a symbolic link is relative to the link's folder.
    let to_abs = if Path::new(to).is_absolute() || to.is_empty() {
        PathBuf::from(to)
    } else if kind == LinkType::Hard {
        Path::new(cur_dir_prefix).join(to)
    } else {
        from.parent().unwrap_or(Path::new("/")).join(to)
    };
    let info1 = find(&from);
    let info2 = if to.is_empty() { None } else { find(&to_abs) };
    let is_dir_link = kind == LinkType::SymDir;
    if info1.as_ref().is_some_and(|i| i.is_dir != is_dir_link) || info2.as_ref().is_some_and(|i| i.is_dir != is_dir_link) {
        return Err("Incorrect link type".to_string());
    }
    if kind == LinkType::Hard {
        return std::fs::hard_link(&to_abs, &from).map(|_| true).map_err(os_error);
    }
    if let Some(i) = &info1
        && !i.is_dir
        && !i.is_link
        && i.size != 0
    {
        return Err(format!("WARNING: reparse point will hide the data of existing file\n{}", from.display()));
    }
    // Windows sets the reparse data of an existing (empty) file / directory or link;
    // here the empty item or the old link is replaced by the new link.
    if let Some(i) = &info1 {
        let r = if i.is_link || !i.is_dir { std::fs::remove_file(&from) } else { std::fs::remove_dir(&from) };
        r.map_err(os_error)?;
    }
    if to.is_empty() {
        // DeleteReparseData: removes the link.
        return Ok(true);
    }
    std::os::unix::fs::symlink(to, &from).map(|_| true).map_err(os_error)
}

pub struct LinkDialog {
    pub win: DlgWin,
    from: String,
    to: String,
    cur: String,
    kind: Option<LinkType>,
    cur_dir_prefix: String,
    history: Vec<String>,
    msg: Option<MsgBox>,
}

impl LinkDialog {
    /// `file_path`: the selected item; `another_path`: the other panel's folder (or the
    /// current folder); `cur_dir_prefix`: the current folder (for relative paths).
    pub fn new(file_path: &str, another_path: &str, cur_dir_prefix: &str) -> LinkDialog {
        let (xs, ys) = client(288.0, 214.0);
        let init = init_state(file_path, another_path);
        LinkDialog {
            win: DlgWin::new("link", "Link", xs, ys).resizable(egui::vec2(380.0, 340.0)),
            history: vec![],
            from: init.from,
            to: init.to,
            cur: init.cur,
            kind: init.kind,
            cur_dir_prefix: cur_dir_prefix.to_string(),
            msg: None,
        }
    }

    /// Some(true): the link was created (IDOK); Some(false): cancelled.
    pub fn show(&mut self, ctx: &Context, enabled: bool) -> Option<bool> {
        if let Some(m) = &mut self.msg
            && m.show(ctx, enabled).is_some()
        {
            self.msg = None;
        }
        let nested = self.msg.is_some();
        let mut win = self.win.clone();
        let mut browse: Option<bool> = None;
        let mut link = false;
        let me = &mut *self;
        let r = show(ctx, &mut win, enabled && !nested, false, |ui, full| {
            let o = full.min;
            let xs = full.width() / crate::theme::DLU_X;
            let ys = full.height() / crate::theme::DLU_Y;
            let xc = xs - 2.0 * M;
            label(ui, dlu(o, M, M, xc, 8.0), "Link from:", egui::Align::Min, true);
            combo_edit(ui, dlu(o, M, 20.0, xc - BXS_DOTS - M, 14.0), Id::unique("link_from"), &mut me.from, &me.history, true);
            if button(ui, dlu(o, xs - M - BXS_DOTS, 18.0, BXS_DOTS, BYS), "...", true, false).clicked() {
                browse = Some(false);
            }
            label(ui, dlu(o, M, 48.0, xc, 8.0), "Link to:", egui::Align::Min, true);
            combo_edit(ui, dlu(o, M, 60.0, xc - BXS_DOTS - M, 14.0), Id::unique("link_to"), &mut me.to, &me.history, true);
            if button(ui, dlu(o, xs - M - BXS_DOTS, 58.0, BXS_DOTS, BYS), "...", true, false).clicked() {
                browse = Some(true);
            }
            label(ui, dlu(o, M, 78.0, xc, 8.0), &me.cur, egui::Align::Min, true);
            group_box(ui, dlu(o, M, 104.0, xc, 90.0), "Link Type", true);
            for (i, (t, name)) in LinkType::ALL.iter().enumerate() {
                let y = 120.0 + 14.0 * i as f32;
                if radio(ui, dlu(o, M + M, y, xc - M - 2.0, 10.0), me.kind == Some(*t), name, t.supported()) {
                    me.kind = Some(*t);
                }
            }
            let bx1 = xs - M - BXS;
            let bx2 = bx1 - M - BXS;
            let by = ys - M - BYS;
            if button(ui, dlu(o, bx2, by, BXS, BYS), "Link", true, true).clicked() || enter_pressed(ui) {
                link = true;
            }
            if button(ui, dlu(o, bx1, by, BXS, BYS), "Cancel", true, false).clicked() || escape_pressed(ui) {
                return Some(false);
            }
            None
        });
        self.win = win;
        if let Some(to) = browse {
            let cur = if to { &self.to } else { &self.from };
            let mut fd = rfd::FileDialog::new().set_title("Specify a location for output folder.");
            if !cur.is_empty() {
                fd = fd.set_directory(cur);
            }
            if let Some(p) = fd.pick_folder() {
                // NormalizeDirPathPrefix
                let s = format!("{}/", p.to_string_lossy().trim_end_matches('/'));
                if to { self.to = s } else { self.from = s }
            }
        }
        if link {
            // A link type must be checked (the loop over k_LinkType_Buttons).
            let Some(kind) = self.kind else { return r };
            match create_link(&self.from, &self.to, kind, &self.cur_dir_prefix) {
                Ok(true) => return Some(true),
                Ok(false) => {}
                Err(e) => self.msg = Some(MsgBox::error("RustyZip", &e)),
            }
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rustyzip-link-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn init_and_create_links() {
        let d = tmp("a");
        let ds = format!("{}/", d.display());
        let file = d.join("f.txt");
        std::fs::write(&file, b"hello").unwrap();
        std::fs::create_dir(d.join("sub")).unwrap();

        // Regular file: from = other panel path, to = the file, hard link.
        let i = init_state(file.to_str().unwrap(), &ds);
        assert_eq!((i.from.as_str(), i.to.as_str(), i.kind), (ds.as_str(), file.to_str().unwrap(), Some(LinkType::Hard)));
        // Folder: directory symbolic link.
        assert_eq!(init_state(d.join("sub").to_str().unwrap(), &ds).kind, Some(LinkType::SymDir));

        // Hard link with a relative "from".
        assert!(create_link("hard.txt", file.to_str().unwrap(), LinkType::Hard, &ds).unwrap());
        assert_eq!(std::fs::read(d.join("hard.txt")).unwrap(), b"hello");
        // Wrong type for a folder target.
        assert_eq!(create_link("x", d.join("sub").to_str().unwrap(), LinkType::SymFile, &ds).unwrap_err(), "Incorrect link type");
        // File symbolic link (relative target).
        assert!(create_link("sym.txt", "f.txt", LinkType::SymFile, &ds).unwrap());
        assert_eq!(std::fs::read(d.join("sym.txt")).unwrap(), b"hello");
        // Existing symlink: from = link, to = its target.
        let i = init_state(d.join("sym.txt").to_str().unwrap(), &ds);
        assert_eq!((i.to.as_str(), i.cur.as_str(), i.kind), ("f.txt", "f.txt", Some(LinkType::SymFile)));
        // Directory symbolic link.
        assert!(create_link("dl", d.join("sub").to_str().unwrap(), LinkType::SymDir, &ds).unwrap());
        assert!(d.join("dl").is_dir());
        // Non-empty file would be hidden.
        assert!(create_link("f.txt", "other.txt", LinkType::SymFile, &ds).unwrap_err().starts_with("WARNING"));
        // Empty "to" deletes the link.
        assert!(create_link("sym.txt", "", LinkType::SymFile, &ds).unwrap());
        assert!(std::fs::symlink_metadata(d.join("sym.txt")).is_err());
        // Unsupported types.
        assert!(create_link("j", "sub", LinkType::Junction, &ds).is_err());
        assert!(!create_link("", "x", LinkType::Hard, &ds).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }
}
