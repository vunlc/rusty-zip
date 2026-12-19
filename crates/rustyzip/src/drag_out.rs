//! Dragging panel items out of the window (to Finder or another app). Port of the drag source
//! half of 7z2606-src/CPP/7zip/UI/FileManager/PanelDrag.cpp (CPanel::OnDrag, CDataObject,
//! CDropSource) to AppKit.
//!
//! - Items of a file system folder are dragged as file URLs, with COPY and MOVE allowed
//!   (OnDrag: `effectsOK = DROPEFFECT_MOVE | DROPEFFECT_COPY`).
//! - Archive items are dragged as file promises (NSFilePromiseProvider). 7-Zip extracts them to
//!   a temp folder when Explorer asks for the CF_HDROP data and Explorer then moves them; on
//!   macOS the drop target hands over the destination URL instead, and the FM extracts straight
//!   into it (`take_promise_requests` / `complete_promise`).
//!
//! The drag inside the window (panel to panel) is done by egui; the native session starts only
//! when the pointer leaves the window. AppKit's drag session consumes the mouse-up, so the FM
//! releases the egui pointer itself when `take_ended` reports the end of the session.

use std::path::PathBuf;

/// What a native drag carries.
pub enum Payload {
    /// Files on disk (file system folder).
    Files(Vec<PathBuf>),
    /// Archive items, promised to the drop target: (file name, is folder).
    Promises(Vec<(String, bool)>),
}

/// A drop target asked for promised item `slot` of drag `drag_id`, to be written to `url`.
#[derive(Debug, Clone)]
pub struct PromiseRequest {
    pub drag_id: u64,
    pub slot: usize,
    pub url: PathBuf,
    /// Pass to [`complete_promise`] when the item is written.
    pub token: u64,
}

#[cfg(target_os = "macos")]
mod imp {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::path::PathBuf;

    use block2::{DynBlock, RcBlock};
    use objc2::rc::Retained;
    use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
    use objc2::{AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send};
    use objc2_app_kit::{
        NSApplication, NSDragOperation, NSDraggingContext, NSDraggingItem, NSDraggingSession, NSDraggingSource, NSEvent,
        NSEventModifierFlags, NSEventType, NSFilePromiseProvider, NSFilePromiseProviderDelegate, NSPasteboardWriting, NSView, NSWorkspace,
    };
    use objc2_foundation::{NSArray, NSError, NSOperationQueue, NSPoint, NSRect, NSSize, NSString, NSURL};

    use super::{Payload, PromiseRequest};

    #[derive(Default)]
    struct State {
        next_token: u64,
        requests: Vec<PromiseRequest>,
        handlers: HashMap<u64, RcBlock<dyn Fn(*mut NSError)>>,
        /// (drag id, drag operation) of a session that ended.
        ended: Option<(u64, usize)>,
        /// Sources and promise delegates of recent drags: AppKit holds them weakly.
        alive: Vec<(u64, Retained<NSObject>)>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    fn repaint() {
        crate::macos::request_repaint();
    }

    pub struct SourceIvars {
        drag_id: u64,
        outside: NSDragOperation,
    }

    define_class!(
        #[unsafe(super = NSObject)]
        #[thread_kind = MainThreadOnly]
        #[ivars = SourceIvars]
        struct DragSource;

        unsafe impl NSObjectProtocol for DragSource {}

        unsafe impl NSDraggingSource for DragSource {
            #[unsafe(method(draggingSession:sourceOperationMaskForDraggingContext:))]
            fn operation_mask(&self, _session: &NSDraggingSession, context: NSDraggingContext) -> NSDragOperation {
                // Inside our own window only COPY: it arrives as a Finder-style file drop.
                if context == NSDraggingContext::OutsideApplication { self.ivars().outside } else { NSDragOperation::Copy }
            }

            #[unsafe(method(draggingSession:endedAtPoint:operation:))]
            fn ended(&self, _session: &NSDraggingSession, _point: NSPoint, operation: NSDragOperation) {
                let id = self.ivars().drag_id;
                STATE.with(|s| s.borrow_mut().ended = Some((id, operation.0)));
                repaint();
            }
        }
    );

    pub struct PromiseIvars {
        drag_id: u64,
        slot: usize,
        name: String,
    }

    define_class!(
        #[unsafe(super = NSObject)]
        #[thread_kind = MainThreadOnly]
        #[ivars = PromiseIvars]
        struct PromiseDelegate;

        unsafe impl NSObjectProtocol for PromiseDelegate {}

        unsafe impl NSFilePromiseProviderDelegate for PromiseDelegate {
            #[unsafe(method_id(filePromiseProvider:fileNameForType:))]
            fn file_name(&self, _provider: &NSFilePromiseProvider, _file_type: &NSString) -> Retained<NSString> {
                NSString::from_str(&self.ivars().name)
            }

            #[unsafe(method(filePromiseProvider:writePromiseToURL:completionHandler:))]
            fn write_promise(&self, _provider: &NSFilePromiseProvider, url: &NSURL, completion: &DynBlock<dyn Fn(*mut NSError)>) {
                let Some(path) = url.path() else {
                    completion.call((std::ptr::null_mut(),));
                    return;
                };
                let iv = self.ivars();
                STATE.with(|s| {
                    let mut s = s.borrow_mut();
                    s.next_token += 1;
                    let token = s.next_token;
                    s.handlers.insert(token, completion.copy());
                    s.requests.push(PromiseRequest { drag_id: iv.drag_id, slot: iv.slot, url: PathBuf::from(path.to_string()), token });
                });
                repaint();
            }

            // The requests are handled by the UI thread, so deliver them there.
            #[unsafe(method_id(operationQueueForFilePromiseProvider:))]
            fn queue(&self, _provider: &NSFilePromiseProvider) -> Retained<NSOperationQueue> {
                NSOperationQueue::mainQueue()
            }
        }
    );

    fn icon(path_or_type: &str, is_path: bool) -> Retained<objc2_app_kit::NSImage> {
        let ws = NSWorkspace::sharedWorkspace();
        let s = NSString::from_str(path_or_type);
        #[allow(deprecated)] // iconForContentType needs UniformTypeIdentifiers; this takes an extension or UTI.
        if is_path { ws.iconForFile(&s) } else { ws.iconForFileType(&s) }
    }

    /// Starts a native drag of `payload` from `ns_view` at the current mouse position.
    pub fn start(ns_view: *mut c_void, drag_id: u64, payload: &Payload) -> bool {
        let Some(mtm) = MainThreadMarker::new() else { return false };
        if ns_view.is_null() {
            return false;
        }
        // SAFETY: eframe hands out the NSView of the live main window (RawWindowHandle::AppKit),
        // used only on the main thread during this frame.
        let view: &NSView = unsafe { &*(ns_view as *const NSView) };
        debug_assert!(view.isKindOfClass(<NSView as objc2::ClassType>::class()));
        let Some(window) = view.window() else { return false };
        let loc_win = window.mouseLocationOutsideOfEventStream();
        let loc = view.convertPoint_fromView(loc_win, None);
        let time = NSApplication::sharedApplication(mtm).currentEvent().map(|e| e.timestamp()).unwrap_or(0.0);
        let Some(event) = NSEvent::mouseEventWithType_location_modifierFlags_timestamp_windowNumber_context_eventNumber_clickCount_pressure(
            NSEventType::LeftMouseDragged,
            loc_win,
            NSEventModifierFlags::empty(),
            time,
            window.windowNumber(),
            None,
            0,
            1,
            1.0,
        ) else {
            return false;
        };

        let mut keep: Vec<Retained<NSObject>> = Vec::new();
        let mut items: Vec<Retained<NSDraggingItem>> = Vec::new();
        let frame = |i: usize| {
            let d = (i.min(4) * 4) as f64;
            NSRect::new(NSPoint::new(loc.x - 16.0 + d, loc.y - 16.0 - d), NSSize::new(32.0, 32.0))
        };
        let outside = match payload {
            Payload::Files(paths) => {
                for (i, p) in paths.iter().enumerate() {
                    let s = p.to_string_lossy();
                    let url = NSURL::fileURLWithPath(&NSString::from_str(&s));
                    let item = NSDraggingItem::initWithPasteboardWriter(NSDraggingItem::alloc(), ProtocolObject::from_ref(&*url));
                    let img = icon(&s, true);
                    // SAFETY: the contents of a dragging item is an NSImage.
                    unsafe { item.setDraggingFrame_contents(frame(i), Some(img.as_ref())) };
                    items.push(item);
                }
                NSDragOperation::Copy | NSDragOperation::Move | NSDragOperation::Generic
            }
            Payload::Promises(entries) => {
                for (i, (name, is_dir)) in entries.iter().enumerate() {
                    let delegate = PromiseDelegate::alloc(mtm).set_ivars(PromiseIvars { drag_id, slot: i, name: name.clone() });
                    let delegate: Retained<PromiseDelegate> = unsafe { msg_send![super(delegate), init] };
                    let ty = NSString::from_str(if *is_dir { "public.folder" } else { "public.data" });
                    let provider = NSFilePromiseProvider::initWithFileType_delegate(
                        NSFilePromiseProvider::alloc(),
                        &ty,
                        ProtocolObject::from_ref(&*delegate),
                    );
                    let writer: &ProtocolObject<dyn NSPasteboardWriting> = ProtocolObject::from_ref(&*provider);
                    let item = NSDraggingItem::initWithPasteboardWriter(NSDraggingItem::alloc(), writer);
                    let ext = std::path::Path::new(name).extension().map(|e| e.to_string_lossy().into_owned());
                    let img = match (is_dir, ext) {
                        (true, _) => icon("public.folder", false),
                        (false, Some(e)) => icon(&e, false),
                        (false, None) => icon("public.data", false),
                    };
                    // SAFETY: as above.
                    unsafe { item.setDraggingFrame_contents(frame(i), Some(img.as_ref())) };
                    items.push(item);
                    keep.push(Retained::into_super(delegate));
                }
                NSDragOperation::Copy
            }
        };
        if items.is_empty() {
            return false;
        }
        let source = DragSource::alloc(mtm).set_ivars(SourceIvars { drag_id, outside });
        let source: Retained<DragSource> = unsafe { msg_send![super(source), init] };
        let array = NSArray::from_retained_slice(&items);
        let _session = view.beginDraggingSessionWithItems_event_source(&array, &event, ProtocolObject::from_ref(&*source));
        keep.push(Retained::into_super(source));
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            // Keep the objects of the last few drags (promises are fulfilled after the drop).
            let min_id = drag_id.saturating_sub(3);
            s.alive.retain(|(id, _)| *id > min_id);
            s.alive.extend(keep.into_iter().map(|o| (drag_id, o)));
            s.ended = None;
        });
        true
    }

    pub fn take_ended() -> Option<(u64, bool)> {
        STATE.with(|s| s.borrow_mut().ended.take()).map(|(id, op)| (id, op & NSDragOperation::Move.0 != 0))
    }

    pub fn take_promise_requests() -> Vec<PromiseRequest> {
        STATE.with(|s| std::mem::take(&mut s.borrow_mut().requests))
    }

    pub fn complete_promise(token: u64, error: Option<&str>) {
        let Some(h) = STATE.with(|s| s.borrow_mut().handlers.remove(&token)) else { return };
        match error {
            None => h.call((std::ptr::null_mut(),)),
            Some(_) => {
                let domain = NSString::from_str("RustyZip");
                // SAFETY: no user info dictionary.
                let e = unsafe { NSError::errorWithDomain_code_userInfo(&domain, 1, None) };
                h.call((Retained::as_ptr(&e) as *mut NSError,));
            }
        }
    }

    /// The mouse position in the view, in points from the top left (egui coordinates).
    pub fn mouse_in_view(ns_view: *mut c_void) -> Option<(f32, f32)> {
        MainThreadMarker::new()?;
        if ns_view.is_null() {
            return None;
        }
        // SAFETY: as in `start`.
        let view: &NSView = unsafe { &*(ns_view as *const NSView) };
        let window = view.window()?;
        let p = view.convertPoint_fromView(window.mouseLocationOutsideOfEventStream(), None);
        let y = if view.isFlipped() { p.y } else { view.frame().size.height - p.y };
        Some((p.x as f32, y as f32))
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::{Payload, PromiseRequest};
    use std::ffi::c_void;
    pub fn start(_ns_view: *mut c_void, _drag_id: u64, _payload: &Payload) -> bool {
        false
    }
    pub fn take_ended() -> Option<(u64, bool)> {
        None
    }
    pub fn take_promise_requests() -> Vec<PromiseRequest> {
        Vec::new()
    }
    pub fn complete_promise(_token: u64, _error: Option<&str>) {}
    pub fn mouse_in_view(_ns_view: *mut c_void) -> Option<(f32, f32)> {
        None
    }
}

/// Starts the native drag; false if it could not start (the egui drag then goes on).
pub fn start(ns_view: *mut std::ffi::c_void, drag_id: u64, payload: &Payload) -> bool {
    imp::start(ns_view, drag_id, payload)
}

/// The native session that ended since the last call: (drag id, the target moved the files).
pub fn take_ended() -> Option<(u64, bool)> {
    imp::take_ended()
}

/// Promised items the drop target asked for since the last call.
pub fn take_promise_requests() -> Vec<PromiseRequest> {
    imp::take_promise_requests()
}

/// Tells the drop target that a promised item is written (or failed with `error`).
pub fn complete_promise(token: u64, error: Option<&str>) {
    imp::complete_promise(token, error)
}

/// Mouse position in the main window (egui points); used for Finder drops, which carry none.
pub fn mouse_in_view(ns_view: *mut std::ffi::c_void) -> Option<(f32, f32)> {
    imp::mouse_in_view(ns_view)
}
