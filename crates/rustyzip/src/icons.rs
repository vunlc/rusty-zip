//! Icons: the original 7-Zip toolbar bitmaps (FileManager/*.bmp, loaded like App.cpp AddButton
//! with ImageList_AddMasked(RGB(255,0,255))), the application icon FM.ico, the archive type
//! icons of Archive/Icons/*.ico (mapping from Bundles/Format7zF/resource.rc string 100) and
//! vector-drawn Windows-style shell icons (folder, file, drive, "up one level").

use std::collections::HashMap;

use egui::{Color32, ColorImage, Painter, Pos2, Rect, Shape, Stroke, TextureHandle, TextureOptions, pos2, vec2};

macro_rules! fm_res {
    ($f:literal) => {
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../7z2606-src/CPP/7zip/UI/FileManager/", $f))
    };
}
macro_rules! arc_icon {
    ($f:literal) => {
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../7z2606-src/CPP/7zip/Archive/Icons/", $f))
    };
}

/// Toolbar bitmaps in App.cpp order: Add, Extract, Test, Copy, Move, Delete, Info.
static TOOLBAR_LARGE: [&[u8]; 7] = [
    fm_res!("Add.bmp"),
    fm_res!("Extract.bmp"),
    fm_res!("Test.bmp"),
    fm_res!("Copy.bmp"),
    fm_res!("Move.bmp"),
    fm_res!("Delete.bmp"),
    fm_res!("Info.bmp"),
];
static TOOLBAR_SMALL: [&[u8]; 7] = [
    fm_res!("Add2.bmp"),
    fm_res!("Extract2.bmp"),
    fm_res!("Test2.bmp"),
    fm_res!("Copy2.bmp"),
    fm_res!("Move2.bmp"),
    fm_res!("Delete2.bmp"),
    fm_res!("Info2.bmp"),
];

pub static FM_ICO: &[u8] = fm_res!("FM.ico");
pub static LOGO_ICO: &[u8] = fm_res!("7zipLogo.ico");

/// Archive icons by index (Format7zF resource.rc ICON ids 0..26).
static ARC_ICONS: [&[u8]; 27] = [
    arc_icon!("7z.ico"),
    arc_icon!("zip.ico"),
    arc_icon!("bz2.ico"),
    arc_icon!("rar.ico"),
    arc_icon!("arj.ico"),
    arc_icon!("z.ico"),
    arc_icon!("lzh.ico"),
    arc_icon!("cab.ico"),
    arc_icon!("iso.ico"),
    arc_icon!("split.ico"),
    arc_icon!("rpm.ico"),
    arc_icon!("deb.ico"),
    arc_icon!("cpio.ico"),
    arc_icon!("tar.ico"),
    arc_icon!("gz.ico"),
    arc_icon!("wim.ico"),
    arc_icon!("lzma.ico"),
    arc_icon!("dmg.ico"),
    arc_icon!("hfs.ico"),
    arc_icon!("xar.ico"),
    arc_icon!("vhd.ico"),
    arc_icon!("fat.ico"),
    arc_icon!("ntfs.ico"),
    arc_icon!("xz.ico"),
    arc_icon!("squashfs.ico"),
    arc_icon!("apfs.ico"),
    arc_icon!("zst.ico"),
];

/// Format7zF resource.rc string 100.
const EXT_ICON_MAP: &str = "7z:0 zip:1 rar:3 001:9 cab:7 iso:8 xz:23 txz:23 lzma:16 tar:13 cpio:12 bz2:2 bzip2:2 tbz2:2 tbz:2 gz:14 gzip:14 tgz:14 tpz:14 zst:26 tzst:26 z:5 taz:5 lzh:6 lha:6 rpm:10 deb:11 arj:4 vhd:20 vhdx:20 wim:15 swm:15 esd:15 fat:21 ntfs:22 dmg:17 hfs:18 xar:19 squashfs:24 apfs:25";

/// Returns the archive icon index for a file name, if its extension is an archive type.
/// Extensions known to have archive icons (System options page list).
pub fn known_extensions() -> Vec<&'static str> {
    EXT_ICON_MAP.split(' ').filter_map(|kv| kv.split(':').next()).collect()
}

pub fn archive_icon_index(name: &str) -> Option<usize> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    EXT_ICON_MAP.split(' ').find_map(|pair| {
        let (e, i) = pair.split_once(':')?;
        if e == ext { i.parse().ok() } else { None }
    })
}

/// Decodes a DIB (BITMAPINFOHEADER + palette + pixels). `ico_mask`: the height includes the AND
/// mask (ICO entries). `mask_color`: RGB made transparent (ImageList_AddMasked).
fn decode_dib(d: &[u8], ico_mask: bool, mask_color: Option<[u8; 3]>, pix_off_override: Option<usize>) -> Option<ColorImage> {
    let rd32 = |o: usize| -> Option<u32> { Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?)) };
    let rd16 = |o: usize| -> Option<u16> { Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?)) };
    let hdr_size = rd32(0)? as usize;
    let w = rd32(4)? as i32;
    let h_raw = rd32(8)? as i32;
    let bpp = rd16(14)? as usize;
    let compression = rd32(16)?;
    if compression != 0 && !(compression == 3 && bpp == 32) {
        return None;
    }
    let clr_used = rd32(32)? as usize;
    let bottom_up = h_raw > 0;
    let mut h = h_raw.unsigned_abs() as usize;
    if ico_mask {
        h /= 2;
    }
    let w = w as usize;
    let pal_count = if bpp <= 8 { if clr_used != 0 { clr_used } else { 1 << bpp } } else { 0 };
    let mut pal_off = hdr_size;
    if compression == 3 {
        pal_off += 12;
    }
    let pal: Vec<[u8; 3]> = (0..pal_count)
        .map(|i| {
            let o = pal_off + i * 4;
            [*d.get(o + 2).unwrap_or(&0), *d.get(o + 1).unwrap_or(&0), *d.get(o).unwrap_or(&0)]
        })
        .collect();
    let pix_off = pix_off_override.unwrap_or(pal_off + pal_count * 4);
    let stride = (w * bpp).div_ceil(32) * 4;
    let mask_stride = w.div_ceil(32) * 4;
    let mask_off = pix_off + stride * h;
    let mut img = ColorImage::new([w, h], vec![Color32::TRANSPARENT; w * h]);
    let mut any_alpha = false;
    for y in 0..h {
        let src_y = if bottom_up { h - 1 - y } else { y };
        let row = pix_off + src_y * stride;
        for x in 0..w {
            let (rgb, mut a) = match bpp {
                1 | 4 | 8 => {
                    let bit = x * bpp;
                    let byte = *d.get(row + bit / 8)?;
                    let shift = 8 - bpp - (bit % 8);
                    let idx = ((byte >> shift) as usize) & ((1 << bpp) - 1);
                    (*pal.get(idx).unwrap_or(&[0, 0, 0]), 255u8)
                }
                24 => {
                    let o = row + x * 3;
                    ([*d.get(o + 2)?, *d.get(o + 1)?, *d.get(o)?], 255)
                }
                32 => {
                    let o = row + x * 4;
                    let a = *d.get(o + 3)?;
                    if a != 0 {
                        any_alpha = true;
                    }
                    ([*d.get(o + 2)?, *d.get(o + 1)?, *d.get(o)?], a)
                }
                _ => return None,
            };
            if ico_mask && (bpp != 32 || !any_alpha) {
                let mrow = mask_off + src_y * mask_stride;
                if let Some(&mb) = d.get(mrow + x / 8) {
                    if (mb >> (7 - (x % 8))) & 1 != 0 {
                        a = 0;
                    }
                }
            }
            if let Some(mc) = mask_color {
                if rgb == mc {
                    a = 0;
                }
            }
            img.pixels_mut()[y * w + x] = Color32::from_rgba_unmultiplied(rgb[0], rgb[1], rgb[2], a);
        }
    }
    Some(img)
}

/// Decodes a .bmp file.
pub fn decode_bmp(data: &[u8], mask_color: Option<[u8; 3]>) -> Option<ColorImage> {
    if data.get(0..2)? != b"BM" {
        return None;
    }
    let pix_off = u32::from_le_bytes(data.get(10..14)?.try_into().ok()?) as usize;
    let dib = &data[14..];
    let img = decode_dib(dib, false, mask_color, pix_off.checked_sub(14))?;
    Some(img)
}

/// Decodes the ICO entry closest to `want` pixels (prefers the most colors among equal sizes).
pub fn decode_ico(data: &[u8], want: u32) -> Option<ColorImage> {
    let n = u16::from_le_bytes(data.get(4..6)?.try_into().ok()?) as usize;
    let mut best: Option<(i64, usize, usize)> = None; // (score, offset, size)
    for i in 0..n {
        let e = 6 + i * 16;
        let w = *data.get(e)? as u32;
        let w = if w == 0 { 256 } else { w };
        let bpp = u16::from_le_bytes(data.get(e + 6..e + 8)?.try_into().ok()?) as i64;
        let size = u32::from_le_bytes(data.get(e + 8..e + 12)?.try_into().ok()?) as usize;
        let off = u32::from_le_bytes(data.get(e + 12..e + 16)?.try_into().ok()?) as usize;
        let diff = (w as i64 - want as i64).abs();
        let score = -diff * 1000 + bpp;
        if best.is_none_or(|b| score > b.0) {
            best = Some((score, off, size));
        }
    }
    let (_, off, size) = best?;
    let entry = data.get(off..off + size)?;
    if entry.starts_with(b"\x89PNG") {
        let img = image::load_from_memory_with_format(entry, image::ImageFormat::Png).ok()?.to_rgba8();
        let (w, h) = img.dimensions();
        return Some(ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw()));
    }
    decode_dib(entry, true, None, None)
}

/// Loaded textures.
pub struct Icons {
    pub toolbar_large: Vec<TextureHandle>,
    pub toolbar_small: Vec<TextureHandle>,
    pub app16: TextureHandle,
    pub app32: TextureHandle,
    pub app48: TextureHandle,
    pub logo: TextureHandle,
    arc16: HashMap<usize, TextureHandle>,
    arc32: HashMap<usize, TextureHandle>,
}

fn tex(ctx: &egui::Context, name: &str, img: ColorImage) -> TextureHandle {
    ctx.load_texture(name, img, TextureOptions::NEAREST)
}

impl Icons {
    pub fn load(ctx: &egui::Context) -> Icons {
        let magenta = Some([255u8, 0, 255]);
        let blank = || ColorImage::new([1, 1], vec![Color32::TRANSPARENT]);
        let toolbar_large = TOOLBAR_LARGE
            .iter()
            .enumerate()
            .map(|(i, d)| tex(ctx, &format!("tb_l{i}"), decode_bmp(d, magenta).unwrap_or_else(blank)))
            .collect();
        let toolbar_small = TOOLBAR_SMALL
            .iter()
            .enumerate()
            .map(|(i, d)| tex(ctx, &format!("tb_s{i}"), decode_bmp(d, magenta).unwrap_or_else(blank)))
            .collect();
        Icons {
            toolbar_large,
            toolbar_small,
            app16: tex(ctx, "fm16", decode_ico(FM_ICO, 16).unwrap_or_else(blank)),
            app32: tex(ctx, "fm32", decode_ico(FM_ICO, 32).unwrap_or_else(blank)),
            app48: tex(ctx, "fm48", decode_ico(FM_ICO, 48).unwrap_or_else(blank)),
            logo: tex(ctx, "logo", decode_ico(LOGO_ICO, 110).unwrap_or_else(blank)),
            arc16: HashMap::new(),
            arc32: HashMap::new(),
        }
    }

    /// Archive icon texture for an archive type index.
    pub fn archive(&mut self, ctx: &egui::Context, index: usize, size: u32) -> Option<TextureHandle> {
        let map = if size <= 16 { &mut self.arc16 } else { &mut self.arc32 };
        if let Some(t) = map.get(&index) {
            return Some(t.clone());
        }
        let data = ARC_ICONS.get(index)?;
        let img = decode_ico(data, if size <= 16 { 16 } else { 32 })?;
        let t = ctx.load_texture(format!("arc{index}_{size}"), img, TextureOptions::LINEAR);
        map.insert(index, t.clone());
        Some(t)
    }
}

/// Application icon for the window (eframe IconData) from FM.ico (48x48 entry).
pub fn app_icon_data() -> Option<egui::IconData> {
    let img = decode_ico(FM_ICO, 48)?;
    let mut rgba = Vec::with_capacity(img.pixels().len() * 4);
    for p in img.pixels() {
        let [r, g, b, a] = p.to_srgba_unmultiplied();
        rgba.extend_from_slice(&[r, g, b, a]);
    }
    Some(egui::IconData { rgba, width: img.resolution()[0] as u32, height: img.resolution()[1] as u32 })
}

/// Cached application icon for dialog windows.
pub fn app_icon_data_cached() -> Option<std::sync::Arc<egui::IconData>> {
    static ICON: std::sync::OnceLock<Option<std::sync::Arc<egui::IconData>>> = std::sync::OnceLock::new();
    ICON.get_or_init(|| app_icon_data().map(std::sync::Arc::new)).clone()
}

/// Kinds of vector shell icons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellIcon {
    Folder,
    File,
    Drive,
    Computer,
    Documents,
    Parent,
}

/// Paints a Windows 10 style yellow folder icon in `r` (16 or 32 px square).
pub fn paint_folder(p: &Painter, r: Rect) {
    let s = r.width() / 16.0;
    let at = |x: f32, y: f32| pos2(r.min.x + x * s, r.min.y + y * s);
    let back = Color32::from_rgb(0xE0, 0xA8, 0x2E);
    let front = Color32::from_rgb(0xFF, 0xD2, 0x5E);
    let edge = Color32::from_rgb(0xC9, 0x93, 0x1E);
    // back with tab
    p.add(Shape::convex_polygon(
        vec![at(1.0, 3.0), at(6.0, 3.0), at(7.5, 4.5), at(15.0, 4.5), at(15.0, 13.5), at(1.0, 13.5)],
        back,
        Stroke::NONE,
    ));
    // front
    p.rect_filled(Rect::from_min_max(at(1.0, 6.0), at(15.0, 13.5)), 0.0, front);
    p.line_segment([at(1.0, 6.0), at(15.0, 6.0)], Stroke::new(s.max(1.0) * 0.6, Color32::from_rgb(0xFF, 0xE8, 0xA6)));
    p.rect_stroke(
        Rect::from_min_max(at(1.0, 3.0), at(15.0, 13.5)),
        0.0,
        Stroke::new(0.6, edge),
        egui::StrokeKind::Inside,
    );
}

/// Paints a white document with a folded corner.
pub fn paint_file(p: &Painter, r: Rect) {
    let s = r.width() / 16.0;
    let at = |x: f32, y: f32| pos2(r.min.x + x * s, r.min.y + y * s);
    let border = Color32::from_rgb(0x8C, 0x8C, 0x8C);
    let pts = vec![at(3.0, 1.0), at(10.0, 1.0), at(13.0, 4.0), at(13.0, 15.0), at(3.0, 15.0)];
    p.add(Shape::convex_polygon(pts.clone(), Color32::WHITE, Stroke::NONE));
    p.add(Shape::closed_line(pts, Stroke::new(1.0, border)));
    p.add(Shape::convex_polygon(
        vec![at(10.0, 1.0), at(13.0, 4.0), at(10.0, 4.0)],
        Color32::from_rgb(0xE8, 0xE8, 0xE8),
        Stroke::new(1.0, border),
    ));
}

/// Paints a hard drive icon.
pub fn paint_drive(p: &Painter, r: Rect) {
    let s = r.width() / 16.0;
    let at = |x: f32, y: f32| pos2(r.min.x + x * s, r.min.y + y * s);
    p.rect_filled(Rect::from_min_max(at(1.0, 6.0), at(15.0, 12.0)), 1.0 * s, Color32::from_rgb(0xB8, 0xC0, 0xC8));
    p.rect_stroke(
        Rect::from_min_max(at(1.0, 6.0), at(15.0, 12.0)),
        1.0 * s,
        Stroke::new(1.0, Color32::from_rgb(0x6A, 0x72, 0x7A)),
        egui::StrokeKind::Inside,
    );
    p.rect_filled(Rect::from_min_max(at(2.5, 9.5), at(13.5, 10.5)), 0.0, Color32::from_rgb(0x80, 0x88, 0x90));
    p.circle_filled(at(12.5, 8.0), 0.8 * s, Color32::from_rgb(0x2E, 0xC4, 0x2E));
}

/// Paints a computer (monitor) icon.
pub fn paint_computer(p: &Painter, r: Rect) {
    let s = r.width() / 16.0;
    let at = |x: f32, y: f32| pos2(r.min.x + x * s, r.min.y + y * s);
    p.rect_filled(Rect::from_min_max(at(1.0, 2.0), at(15.0, 11.0)), 0.0, Color32::from_rgb(0x3A, 0x3F, 0x45));
    p.rect_filled(Rect::from_min_max(at(2.0, 3.0), at(14.0, 10.0)), 0.0, Color32::from_rgb(0x2D, 0x9C, 0xE8));
    p.rect_filled(Rect::from_min_max(at(6.0, 11.0), at(10.0, 13.0)), 0.0, Color32::from_rgb(0x70, 0x76, 0x7C));
    p.rect_filled(Rect::from_min_max(at(4.0, 13.0), at(12.0, 14.0)), 0.0, Color32::from_rgb(0x70, 0x76, 0x7C));
}

/// Paints the "Up One Level" icon (folder with a green up arrow).
pub fn paint_up_folder(p: &Painter, r: Rect, enabled: bool) {
    let s = r.width() / 16.0;
    let at = |x: f32, y: f32| pos2(r.min.x + x * s, r.min.y + y * s);
    paint_folder(p, Rect::from_min_size(at(0.0, 2.0), vec2(14.0 * s, 14.0 * s)));
    let green = if enabled { Color32::from_rgb(0x1E, 0x9E, 0x3C) } else { Color32::from_rgb(0xA0, 0xA0, 0xA0) };
    let arrow: Vec<Pos2> = vec![at(11.0, 0.5), at(15.5, 5.0), at(13.0, 5.0), at(13.0, 9.0), at(9.0, 9.0), at(9.0, 5.0), at(6.5, 5.0)];
    p.add(Shape::convex_polygon(vec![arrow[0], arrow[1], arrow[6]], green, Stroke::NONE));
    p.rect_filled(Rect::from_min_max(at(9.0, 5.0), at(13.0, 9.0)), 0.0, green);
}

/// Paints a shell icon.
pub fn paint_shell_icon(p: &Painter, r: Rect, icon: ShellIcon) {
    match icon {
        ShellIcon::Folder | ShellIcon::Documents => paint_folder(p, r),
        ShellIcon::File => paint_file(p, r),
        ShellIcon::Drive => paint_drive(p, r),
        ShellIcon::Computer => paint_computer(p, r),
        ShellIcon::Parent => paint_up_folder(p, r, true),
    }
}

/// Message box icons (MB_ICONERROR / MB_ICONWARNING / MB_ICONINFORMATION / MB_ICONQUESTION).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgIcon {
    Error,
    Warning,
    Info,
    Question,
}

/// Paints a 32x32 message box icon.
pub fn paint_msg_icon(p: &Painter, r: Rect, icon: MsgIcon) {
    let c = r.center();
    let rad = r.width() / 2.0 - 1.0;
    let font = egui::FontId::proportional(r.width() * 0.65);
    match icon {
        MsgIcon::Error => {
            p.circle_filled(c, rad, Color32::from_rgb(0xE8, 0x11, 0x23));
            let d = rad * 0.42;
            let st = Stroke::new(r.width() * 0.09, Color32::WHITE);
            p.line_segment([c + vec2(-d, -d), c + vec2(d, d)], st);
            p.line_segment([c + vec2(d, -d), c + vec2(-d, d)], st);
        }
        MsgIcon::Warning => {
            let pts = vec![pos2(c.x, r.min.y + 2.0), pos2(r.max.x - 1.0, r.max.y - 3.0), pos2(r.min.x + 1.0, r.max.y - 3.0)];
            p.add(Shape::convex_polygon(pts, Color32::from_rgb(0xFF, 0xC8, 0x0A), Stroke::NONE));
            p.text(c + vec2(0.0, 3.0), egui::Align2::CENTER_CENTER, "!", font, Color32::BLACK);
        }
        MsgIcon::Info => {
            p.circle_filled(c, rad, Color32::from_rgb(0x00, 0x63, 0xB1));
            p.text(c, egui::Align2::CENTER_CENTER, "i", font, Color32::WHITE);
        }
        MsgIcon::Question => {
            p.circle_filled(c, rad, Color32::from_rgb(0x00, 0x63, 0xB1));
            p.text(c, egui::Align2::CENTER_CENTER, "?", font, Color32::WHITE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toolbar_bitmaps_decode_with_mask() {
        for d in TOOLBAR_SMALL {
            let img = decode_bmp(d, Some([255, 0, 255])).unwrap();
            assert_eq!(img.resolution(), [24, 24]);
            assert_eq!(img.pixels()[0].a(), 0);
            assert!(img.pixels().iter().any(|p| p.a() == 255));
        }
        for d in TOOLBAR_LARGE {
            let img = decode_bmp(d, Some([255, 0, 255])).unwrap();
            assert_eq!(img.resolution(), [48, 36]);
        }
    }

    #[test]
    fn icons_decode() {
        let a = decode_ico(FM_ICO, 16).unwrap();
        assert_eq!(a.resolution(), [16, 16]);
        let b = decode_ico(FM_ICO, 48).unwrap();
        assert_eq!(b.resolution(), [48, 48]);
        for d in ARC_ICONS {
            let i = decode_ico(d, 16).unwrap();
            assert_eq!(i.resolution(), [16, 16]);
            assert!(i.pixels().iter().any(|p| p.a() == 0));
            assert!(i.pixels().iter().any(|p| p.a() == 255));
        }
        assert_eq!(archive_icon_index("x.zip"), Some(1));
        assert_eq!(archive_icon_index("x.TAR"), Some(13));
        assert_eq!(archive_icon_index("x.txt"), None);
        assert_eq!(archive_icon_index("noext"), None);
    }
}
