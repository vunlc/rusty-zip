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
//!
//! Multiple instances: 7-Zip starts a new 7zFM.exe process per archive opened from Explorer.
//! macOS instead hands a document to the running instance, so files that arrive after launch
//! are queued in `SPAWN_REQUESTS` and the FM starts a new instance for each one. The Dock
//! menu's "New Window" item starts an empty one.

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

static CTX: std::sync::OnceLock<egui::Context> = std::sync::OnceLock::new();

/// Set once the launch-time "open documents" event had its chance to arrive.
static LAUNCHED: AtomicBool = AtomicBool::new(false);

/// New instances to start: `Some(path)` opens `path`, `None` is an empty window.
pub static SPAWN_REQUESTS: std::sync::Mutex<Vec<Option<PathBuf>>> = std::sync::Mutex::new(Vec::new());

/// From now on documents opened from Finder start a new instance.
pub fn mark_launched() {
    LAUNCHED.store(true, Ordering::SeqCst);
}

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
        if LAUNCHED.load(Ordering::SeqCst) {
            SPAWN_REQUESTS.lock().unwrap_or_else(|e| e.into_inner()).extend(paths.into_iter().map(Some));
        } else {
            crate::app::OPEN_REQUESTS.lock().unwrap_or_else(|e| e.into_inner()).extend(paths);
        }
        request_repaint();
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

#[cfg(target_os = "macos")]
mod dock {
    use std::cell::RefCell;

    use objc2::rc::Retained;
    use objc2::runtime::{AnyClass, AnyObject, Imp, NSObject, NSObjectProtocol, Sel};
    use objc2::{MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
    use objc2_app_kit::{NSApplication, NSMenu, NSMenuItem};
    use objc2_foundation::NSString;

    define_class!(
        #[unsafe(super = NSObject)]
        #[thread_kind = MainThreadOnly]
        struct DockTarget;

        unsafe impl NSObjectProtocol for DockTarget {}

        impl DockTarget {
            #[unsafe(method(newWindow:))]
            fn new_window(&self, _sender: Option<&AnyObject>) {
                super::SPAWN_REQUESTS.lock().unwrap_or_else(|e| e.into_inner()).push(None);
                super::request_repaint();
            }
        }
    );

    thread_local! {
        /// The Dock menu and its item's target (NSMenuItem holds the target weakly).
        static MENU: RefCell<Option<(Retained<NSMenu>, Retained<DockTarget>)>> = const { RefCell::new(None) };
    }

    unsafe extern "C-unwind" fn dock_menu(_this: *mut AnyObject, _cmd: Sel, _app: *mut AnyObject) -> *mut NSMenu {
        MENU.with(|m| m.borrow().as_ref().map_or(std::ptr::null_mut(), |(menu, _)| Retained::as_ptr(menu) as *mut NSMenu))
    }

    pub fn install() {
        let Some(mtm) = MainThreadMarker::new() else { return };
        let app = NSApplication::sharedApplication(mtm);
        let Some(delegate) = app.delegate() else { return };
        let obj: &AnyObject = delegate.as_ref();
        let cls = obj.class();
        let sel = sel!(applicationDockMenu:);
        if cls.instance_method(sel).is_some() {
            return;
        }
        let target: Retained<DockTarget> = unsafe { msg_send![DockTarget::alloc(mtm), init] };
        let menu = NSMenu::new(mtm);
        // SAFETY: newWindow: is implemented by DockTarget, which MENU keeps alive.
        let item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                NSMenuItem::alloc(mtm),
                &NSString::from_str("New Window"),
                Some(sel!(newWindow:)),
                &NSString::from_str(""),
            )
        };
        unsafe { item.setTarget(Some(target.as_ref())) };
        menu.addItem(&item);
        MENU.with(|m| *m.borrow_mut() = Some((menu, target)));

        unsafe extern "C" {
            fn class_addMethod(cls: *const AnyClass, name: Sel, imp: Imp, types: *const std::ffi::c_char) -> bool;
        }
        // SAFETY: `dock_menu` matches `-(NSMenu *)applicationDockMenu:(NSApplication *)sender`.
        unsafe {
            let imp: Imp = std::mem::transmute::<*const std::ffi::c_void, Imp>(dock_menu as *const std::ffi::c_void);
            class_addMethod(cls as *const AnyClass, sel, imp, c"@@:@".as_ptr());
        }
    }
}

/// Adds "New Window" to the Dock icon's menu (applicationDockMenu: on winit's app delegate,
/// which exists once the event loop runs).
#[cfg(target_os = "macos")]
pub fn install_dock_menu() {
    dock::install();
}

#[cfg(not(target_os = "macos"))]
pub fn install_dock_menu() {}
