//! macOS integration: "open documents" Apple events. Port of the command line handling of
//! 7z2606-src/CPP/7zip/UI/FileManager/FM.cpp (7zFM.exe [path]) to Finder's "Open With".
//!
//! winit installs its own NSApplication delegate (`WinitApplicationDelegate`), which does not
//! handle "open documents". Before the event loop starts (the delegate class does not exist
//! yet, and AppKit delivers the launch-time open event before our egui app is created) we add
//! an `application:openURLs:` method to NSObject, which the delegate inherits. Files opened
//! from Finder ("Open With", drop on the Dock icon, `open -a RustyZip file.zip`) are queued in
//! `app::OPEN_REQUESTS` and opened in the focused panel. For a plain binary, paths come from
//! the command line.

use std::ffi::c_void;
use std::path::PathBuf;

static CTX: std::sync::OnceLock<egui::Context> = std::sync::OnceLock::new();

/// Lets the open-documents handler wake up the UI.
pub fn set_repaint_context(ctx: &egui::Context) {
    let _ = CTX.set(ctx.clone());
}

/// Wakes up the UI from an AppKit callback.
pub fn request_repaint() {
    if let Some(c) = CTX.get() {
        c.request_repaint();
    }
}

#[cfg(target_os = "macos")]
pub fn install_open_documents_handler() {
    use objc2::runtime::{AnyClass, AnyObject, Imp, Sel};
    use objc2::sel;
    use objc2_foundation::{NSArray, NSURL};

    unsafe extern "C-unwind" fn open_urls(_this: *mut AnyObject, _cmd: Sel, _app: *mut AnyObject, urls: *mut NSArray<NSURL>) {
        if urls.is_null() {
            return;
        }
        let urls: &NSArray<NSURL> = unsafe { &*urls };
        let mut paths = Vec::new();
        for i in 0..urls.count() {
            let url = urls.objectAtIndex(i);
            if let Some(p) = url.path() {
                paths.push(PathBuf::from(p.to_string()));
            }
        }
        crate::app::OPEN_REQUESTS.lock().unwrap_or_else(|e| e.into_inner()).extend(paths);
        if let Some(c) = CTX.get() {
            c.request_repaint();
        }
    }

    unsafe extern "C" {
        fn class_addMethod(cls: *const AnyClass, name: Sel, imp: Imp, types: *const std::ffi::c_char) -> bool;
    }

    let Some(cls) = AnyClass::get(c"WinitApplicationDelegate").or_else(|| AnyClass::get(c"NSObject")) else {
        return;
    };
    let sel = sel!(application:openURLs:);
    if cls.instance_method(sel).is_some() {
        return;
    }
    unsafe {
        let imp: Imp = std::mem::transmute::<*const c_void, Imp>(open_urls as *const c_void);
        class_addMethod(cls as *const AnyClass, sel, imp, c"v@:@@".as_ptr());
    }
}

#[cfg(not(target_os = "macos"))]
pub fn install_open_documents_handler() {}
