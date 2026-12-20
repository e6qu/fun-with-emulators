//! The windowing side: each of the compositor's windows is an `NSWindow`
//! (an [`FweWindow`]) whose content view ([`FweView`]) hosts a layer for
//! each surface of the window, at its place; each surface's contents are
//! an IOSurface the window side fills. The view turns AppKit's events into
//! the compositor's input ([`FromUi`]), and the window's delegate
//! ([`FweDelegate`]) its size, states, focus and close.
//!
//! A toplevel the Mac decorates is a titled window; one that draws its own
//! decorations is a borderless one that can still be resized, minimized
//! and made key. A popup is a borderless child window of its parent, which
//! never takes the keyboard (its program's toplevel keeps it).
//!
//! All of it runs on the main thread, as AppKit requires. The compositor's
//! thread sends [`ToUi`] messages and has them read by a block on the main
//! queue ([`wake`]).

use crate::keys;
use crate::wayland::{Contents, Cursor, FromUi, Layer, Limits, SurfaceId, ToUi, WindowId};
use objc2::rc::{Allocated, Retained};
use objc2::runtime::{AnyClass, AnyObject, ProtocolObject};
use objc2::{
    AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, Message, define_class, msg_send,
};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSBitmapFormat,
    NSBitmapImageRep, NSColor, NSCursor, NSDeviceRGBColorSpace, NSEvent, NSEventModifierFlags,
    NSImage, NSPasteboard, NSPasteboardTypeHTML, NSPasteboardTypePNG, NSPasteboardTypeString,
    NSScreen, NSTrackingArea, NSTrackingAreaOptions, NSView, NSWindow, NSWindowDelegate,
    NSWindowOrderingMode, NSWindowStyleMask,
};
use objc2_foundation::{
    NSData, NSDictionary, NSNotification, NSNumber, NSObject, NSObjectProtocol, NSPoint, NSRect,
    NSSize, NSString,
};
use objc2_quartz_core::{CALayer, CATransaction};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Mutex, OnceLock};

/// The compositor's messages, read on the main thread.
static TO_UI: OnceLock<Mutex<Receiver<ToUi>>> = OnceLock::new();
/// The way back to the compositor: its channel, and the pipe that wakes it.
static FROM_UI: OnceLock<(Mutex<Sender<FromUi>>, OwnedFd)> = OnceLock::new();

thread_local! {
    /// The windows, by the compositor's id (main thread only).
    static WINDOWS: RefCell<HashMap<WindowId, Shown>> = RefCell::new(HashMap::new());
    /// The surfaces' contents, by the compositor's id.
    static SURFACES: RefCell<HashMap<SurfaceId, Image>> = RefCell::new(HashMap::new());
    /// The cursor the program the pointer is over set.
    static CURSOR: RefCell<Option<Retained<NSCursor>>> = const { RefCell::new(None) };
    /// The pasteboard's change count as fwe last read or wrote it.
    static PASTEBOARD_SEEN: Cell<isize> = const { Cell::new(-1) };
    /// The last press in a window: the event a drag the program asks for
    /// starts from.
    static LAST_DOWN: RefCell<Option<Retained<NSEvent>>> = const { RefCell::new(None) };
}

/// A window and what shows it.
struct Shown {
    window: Retained<FweWindow>,
    view: Retained<FweView>,
    _delegate: Retained<FweDelegate>,
    /// Its layers, by surface.
    layers: HashMap<SurfaceId, Retained<CALayer>>,
    /// Its parent, for a popup.
    parent: Option<WindowId>,
}

/// A surface's contents: two IOSurfaces, filled in turn (a layer shows a
/// new one at once, where a change to the one it shows might not be
/// redrawn), the one shown, and whether it is opaque.
#[derive(Default)]
struct Image {
    surfaces: [Option<(u32, u32, Retained<AnyObject>)>; 2],
    next: usize,
    shown: Option<Retained<AnyObject>>,
    size: (u32, u32),
    opaque: bool,
}

/// Tell the compositor `event`.
fn send(event: FromUi) {
    if let Some((tx, wake)) = FROM_UI.get()
        && tx.lock().is_ok_and(|tx| tx.send(event).is_ok())
    {
        fwe_kernel::host::sys::write(wake.as_raw_fd(), b"w");
    }
}

pub struct WindowIvars {
    /// A popup's: it never takes the keyboard.
    popup: bool,
}

define_class!(
    /// A window of the compositor's: one with no title bar can still be
    /// made key and main, but a popup is neither.
    #[unsafe(super(NSWindow))]
    #[thread_kind = MainThreadOnly]
    #[name = "FweWindow"]
    #[ivars = WindowIvars]
    pub struct FweWindow;

    impl FweWindow {
        #[unsafe(method(canBecomeKeyWindow))]
        fn can_become_key(&self) -> bool {
            !self.ivars().popup
        }

        #[unsafe(method(canBecomeMainWindow))]
        fn can_become_main(&self) -> bool {
            !self.ivars().popup
        }
    }
);

impl FweWindow {
    fn new(
        mtm: MainThreadMarker,
        frame: NSRect,
        style: NSWindowStyleMask,
        popup: bool,
    ) -> Retained<FweWindow> {
        let this = Self::alloc(mtm).set_ivars(WindowIvars { popup });
        // SAFETY: [ffi] NSWindow's designated initializer, on a fresh instance.
        unsafe {
            msg_send![super(this), initWithContentRect: frame, styleMask: style, backing: NSBackingStoreType::Buffered, defer: false]
        }
    }
}

pub struct ViewIvars {
    window: Cell<WindowId>,
    /// Whether the pointer is in the view.
    pointer_in: Cell<bool>,
    /// The modifiers held, as the keymap's masks (what was last sent).
    modifiers: Cell<(u32, u32)>,
}

define_class!(
    /// A window's content: its layers, and its input.
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[name = "FweView"]
    #[ivars = ViewIvars]
    pub struct FweView;

    impl FweView {
        #[unsafe(method(isFlipped))]
        fn is_flipped(&self) -> bool {
            true
        }

        #[unsafe(method(acceptsFirstResponder))]
        fn accepts_first_responder(&self) -> bool {
            true
        }

        #[unsafe(method(acceptsFirstMouse:))]
        fn accepts_first_mouse(&self, _event: Option<&NSEvent>) -> bool {
            true
        }

        #[unsafe(method(mouseMoved:))]
        fn mouse_moved(&self, event: &NSEvent) {
            self.pointer(event);
        }

        #[unsafe(method(mouseDragged:))]
        fn mouse_dragged(&self, event: &NSEvent) {
            self.pointer(event);
        }

        #[unsafe(method(rightMouseDragged:))]
        fn right_mouse_dragged(&self, event: &NSEvent) {
            self.pointer(event);
        }

        #[unsafe(method(otherMouseDragged:))]
        fn other_mouse_dragged(&self, event: &NSEvent) {
            self.pointer(event);
        }

        #[unsafe(method(mouseEntered:))]
        fn mouse_entered(&self, event: &NSEvent) {
            self.pointer(event);
        }

        #[unsafe(method(mouseExited:))]
        fn mouse_exited(&self, _event: &NSEvent) {
            self.ivars().pointer_in.set(false);
            NSCursor::arrowCursor().set();
            send(FromUi::PointerLeft { window: self.ivars().window.get() });
        }

        #[unsafe(method(mouseDown:))]
        fn mouse_down(&self, event: &NSEvent) {
            LAST_DOWN.set(Some(event.retain()));
            self.button(event, true);
        }

        #[unsafe(method(mouseUp:))]
        fn mouse_up(&self, event: &NSEvent) {
            self.button(event, false);
        }

        #[unsafe(method(rightMouseDown:))]
        fn right_mouse_down(&self, event: &NSEvent) {
            self.button(event, true);
        }

        #[unsafe(method(rightMouseUp:))]
        fn right_mouse_up(&self, event: &NSEvent) {
            self.button(event, false);
        }

        #[unsafe(method(otherMouseDown:))]
        fn other_mouse_down(&self, event: &NSEvent) {
            self.button(event, true);
        }

        #[unsafe(method(otherMouseUp:))]
        fn other_mouse_up(&self, event: &NSEvent) {
            self.button(event, false);
        }

        #[unsafe(method(scrollWheel:))]
        fn scroll_wheel(&self, event: &NSEvent) {
            // Wayland's axis is in points, down positive; AppKit's is up
            // positive, in lines for a wheel (taken as 10 points each, as
            // libinput takes a wheel click).
            let line = if event.hasPreciseScrollingDeltas() { 1.0 } else { 10.0 };
            let (dx, dy) = (-event.scrollingDeltaX() * line, -event.scrollingDeltaY() * line);
            send(FromUi::Scroll { window: self.ivars().window.get(), dx, dy });
        }

        #[unsafe(method(keyDown:))]
        fn key_down(&self, event: &NSEvent) {
            if !event.isARepeat() {
                self.key(event.keyCode(), true);
            }
        }

        #[unsafe(method(keyUp:))]
        fn key_up(&self, event: &NSEvent) {
            self.key(event.keyCode(), false);
        }

        #[unsafe(method(flagsChanged:))]
        fn flags_changed(&self, event: &NSEvent) {
            self.modifiers(event);
        }

        #[unsafe(method(performKeyEquivalent:))]
        fn perform_key_equivalent(&self, _event: &NSEvent) -> bool {
            // Command's combinations are the program's keys, not AppKit's
            // shortcuts: they reach `keyDown:`.
            false
        }
    }
);

impl FweView {
    fn new(mtm: MainThreadMarker, window: WindowId, frame: NSRect) -> Retained<FweView> {
        let this = Self::alloc(mtm).set_ivars(ViewIvars {
            window: Cell::new(window),
            pointer_in: Cell::new(false),
            modifiers: Cell::new((0, 0)),
        });
        // SAFETY: [ffi] NSView's designated initializer, on a fresh instance.
        let view: Retained<FweView> = unsafe { msg_send![super(this), initWithFrame: frame] };
        view.setWantsLayer(true);
        if let Some(layer) = view.layer() {
            // The layers' places are the compositor's: from the top left.
            layer.setGeometryFlipped(true);
        }
        let options = NSTrackingAreaOptions::MouseEnteredAndExited
            | NSTrackingAreaOptions::MouseMoved
            | NSTrackingAreaOptions::ActiveAlways
            | NSTrackingAreaOptions::InVisibleRect;
        // SAFETY: [ffi] a tracking area owned by the view it is added to.
        let area = unsafe {
            NSTrackingArea::initWithRect_options_owner_userInfo(
                NSTrackingArea::alloc(),
                frame,
                options,
                Some(&view),
                None,
            )
        };
        view.addTrackingArea(&area);
        view
    }

    /// Where `event` is in the view, in points from its top left.
    fn at(&self, event: &NSEvent) -> (f64, f64) {
        let p = self.convertPoint_fromView(event.locationInWindow(), None);
        (p.x, p.y)
    }

    fn pointer(&self, event: &NSEvent) {
        self.ivars().pointer_in.set(true);
        // (AppKit sets its own cursor as the pointer crosses windows and
        // their edges: the program's is set again as it moves.)
        CURSOR.with_borrow(|c| {
            if let Some(c) = c {
                c.set();
            }
        });
        let (x, y) = self.at(event);
        send(FromUi::Pointer { window: self.ivars().window.get(), x, y });
    }

    fn button(&self, event: &NSEvent, pressed: bool) {
        self.pointer(event);
        // Linux's BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, then BTN_SIDE and on.
        let button = match event.buttonNumber() {
            0 => 0x110,
            1 => 0x111,
            2 => 0x112,
            n => 0x113 + (n as u32).saturating_sub(3),
        };
        send(FromUi::Button { window: self.ivars().window.get(), button, pressed });
    }

    fn key(&self, mac: u16, pressed: bool) {
        if let Some(code) = keys::evdev(mac) {
            send(FromUi::Key { window: self.ivars().window.get(), code, pressed });
        }
    }

    /// A modifier key changed: its key, then the modifiers held.
    fn modifiers(&self, event: &NSEvent) {
        let flags = event.modifierFlags();
        let held = |f: NSEventModifierFlags, m: u32| if flags.contains(f) { m } else { 0 };
        let depressed = held(NSEventModifierFlags::Shift, keys::SHIFT)
            | held(NSEventModifierFlags::Control, keys::CONTROL)
            | held(NSEventModifierFlags::Option, keys::MOD1)
            | held(NSEventModifierFlags::Command, keys::MOD4);
        let locked = held(NSEventModifierFlags::CapsLock, keys::LOCK);
        let (was_depressed, was_locked) = self.ivars().modifiers.get();
        // The key itself: down if its modifier is now held. Caps Lock is a
        // press and release each time it toggles.
        let mac = event.keyCode();
        if mac == 0x39 {
            if locked != was_locked {
                self.key(mac, true);
                self.key(mac, false);
            }
        } else {
            let pressed = depressed & !was_depressed != 0;
            self.key(mac, pressed);
        }
        self.ivars().modifiers.set((depressed, locked));
        send(FromUi::Modifiers { window: self.ivars().window.get(), depressed, locked });
    }
}

pub struct DelegateIvars {
    window: WindowId,
}

define_class!(
    /// A window's delegate: its close, size, states and focus, to the
    /// compositor.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "FweWindowDelegate"]
    #[ivars = DelegateIvars]
    pub struct FweDelegate;

    // SAFETY: [ffi] an `NSObject` subclass, which conforms to the protocol
    // through its superclass.
    unsafe impl NSObjectProtocol for FweDelegate {}

    // SAFETY: [ffi] each method below has the signature the protocol
    // declares for its selector.
    unsafe impl NSWindowDelegate for FweDelegate {
        #[unsafe(method(windowShouldClose:))]
        fn window_should_close(&self, _sender: &NSWindow) -> bool {
            // The program decides: its window goes when it ends the toplevel.
            send(FromUi::CloseAsked { window: self.ivars().window });
            false
        }

        #[unsafe(method(windowDidResize:))]
        fn window_did_resize(&self, notification: &NSNotification) {
            let Some(window) = notification.object() else { return };
            let Ok(window) = window.downcast::<NSWindow>() else { return };
            // Only the user's resizing: the program's own size is shown
            // as it draws it.
            if !window.inLiveResize() {
                return;
            }
            let size = window.contentRectForFrameRect(window.frame()).size;
            send(FromUi::Resized {
                window: self.ivars().window,
                width: size.width.max(1.0),
                height: size.height.max(1.0),
            });
        }

        #[unsafe(method(windowDidMove:))]
        fn window_did_move(&self, notification: &NSNotification) {
            let Some(window) = notification.object() else { return };
            let Ok(window) = window.downcast::<NSWindow>() else { return };
            moved(self.ivars().window, &window);
        }

        #[unsafe(method(windowDidEndLiveResize:))]
        fn window_did_end_live_resize(&self, notification: &NSNotification) {
            self.states(notification);
        }

        #[unsafe(method(windowDidEnterFullScreen:))]
        fn window_did_enter_full_screen(&self, notification: &NSNotification) {
            self.states(notification);
        }

        #[unsafe(method(windowDidExitFullScreen:))]
        fn window_did_exit_full_screen(&self, notification: &NSNotification) {
            self.states(notification);
        }

        #[unsafe(method(windowDidBecomeKey:))]
        fn window_did_become_key(&self, _notification: &NSNotification) {
            // What the user copied elsewhere is the programs' to paste.
            if let Some(items) = pasteboard_changed() {
                send(FromUi::Clipboard { items });
            }
            send(FromUi::Focused { window: self.ivars().window, focused: true });
        }

        #[unsafe(method(windowDidResignKey:))]
        fn window_did_resign_key(&self, _notification: &NSNotification) {
            send(FromUi::Focused { window: self.ivars().window, focused: false });
        }
    }
);

impl FweDelegate {
    fn new(mtm: MainThreadMarker, window: WindowId) -> Retained<FweDelegate> {
        let this = Self::alloc(mtm).set_ivars(DelegateIvars { window });
        // SAFETY: [ffi] NSObject's initializer, on a fresh instance.
        unsafe { msg_send![super(this), init] }
    }

    /// The window's size and states, to the compositor.
    fn states(&self, notification: &NSNotification) {
        let Some(window) = notification.object() else { return };
        let Ok(window) = window.downcast::<NSWindow>() else { return };
        let fullscreen = window.styleMask().contains(NSWindowStyleMask::FullScreen);
        let id = self.ivars().window;
        send(FromUi::States { window: id, maximized: window.isZoomed(), fullscreen });
        let size = window.contentRectForFrameRect(window.frame()).size;
        send(FromUi::Resized {
            window: id,
            width: size.width.max(1.0),
            height: size.height.max(1.0),
        });
    }
}

/// An IOSurface of `width`×`height` BGRA pixels.
fn io_surface(width: u32, height: u32) -> Option<Retained<AnyObject>> {
    let class = AnyClass::get(c"IOSurface")?;
    let keys = [
        NSString::from_str("IOSurfaceWidth"),
        NSString::from_str("IOSurfaceHeight"),
        NSString::from_str("IOSurfaceBytesPerElement"),
        NSString::from_str("IOSurfacePixelFormat"),
    ];
    let values = [
        NSNumber::new_u32(width),
        NSNumber::new_u32(height),
        NSNumber::new_u32(4),
        // 'BGRA'.
        NSNumber::new_u32(0x4247_5241),
    ];
    let key_refs: Vec<&NSString> = keys.iter().map(|k| &**k).collect();
    let value_refs: Vec<&AnyObject> = values.iter().map(|v| &*****v).collect();
    let properties = NSDictionary::from_slices(&key_refs, &value_refs);
    // SAFETY: [ffi] IOSurface's initializer, with a dictionary of its
    // properties.
    unsafe {
        let s: Allocated<AnyObject> = msg_send![class, alloc];
        msg_send![s, initWithProperties: &*properties]
    }
}

/// Copy `contents` into `surface`'s pixels, which are as many.
fn fill(surface: &AnyObject, contents: &Contents) {
    let (width, height, stride) = (contents.width, contents.height, contents.stride);
    let pixels = &contents.pixels;
    // SAFETY: [ffi] the surface is locked while its memory is written, and
    // every row written is within both the surface's rows and the pixels given.
    unsafe {
        let _: i32 = msg_send![surface, lockWithOptions: 0u32, seed: std::ptr::null_mut::<u32>()];
        let base: *mut std::ffi::c_void = msg_send![surface, baseAddress];
        let base = base.cast::<u8>();
        let row_bytes: isize = msg_send![surface, bytesPerRow];
        let row_bytes = row_bytes.max(0) as usize;
        let row = (width as usize * 4).min(row_bytes).min(stride as usize);
        for y in 0..height as usize {
            let from = y * stride as usize;
            if from + row > pixels.len() {
                break;
            }
            std::ptr::copy_nonoverlapping(pixels.as_ptr().add(from), base.add(y * row_bytes), row);
        }
        let _: i32 = msg_send![surface, unlockWithOptions: 0u32, seed: std::ptr::null_mut::<u32>()];
    }
}

/// Act on the compositor's messages (main thread).
fn drain(mtm: MainThreadMarker) {
    let Some(rx) = TO_UI.get() else { return };
    CATransaction::begin();
    // The compositor's changes show as they are, not animated.
    CATransaction::setDisableActions(true);
    // (The lock is let go before each message is acted on: AppKit might
    // run the main queue's blocks meanwhile.)
    while let Some(msg) = rx.lock().ok().and_then(|rx| rx.try_recv().ok()) {
        handle(mtm, msg);
    }
    CATransaction::commit();
}

/// Act on one of the compositor's messages (main thread).
fn handle(mtm: MainThreadMarker, msg: ToUi) {
    match msg {
        ToUi::Open { window, title, decorated, popup, width, height, limits } => {
            open(mtm, window, &title, decorated, popup, (width, height), limits)
        }
        ToUi::Contents { surface, contents } => show_contents(surface, &contents),
        ToUi::Layers { window, width, height, layers } => lay_out(window, width, height, &layers),
        ToUi::Title { window, title } => with_window(window, |s| {
            s.window.setTitle(&NSString::from_str(&title));
        }),
        ToUi::Decorated { window, decorated } => with_window(window, |s| {
            s.window.setStyleMask(style(decorated));
        }),
        ToUi::Limits { window, limits } => with_window(window, |s| set_limits(&s.window, limits)),
        ToUi::Moved { window, x, y } => {
            let parent = WINDOWS.with_borrow(|w| w.get(&window).and_then(|s| s.parent));
            if let Some(parent) = parent {
                place_popup(window, parent, x, y);
            }
        }
        ToUi::Drag { window } => with_window(window, |s| {
            if let Some(down) = LAST_DOWN.with_borrow(Clone::clone) {
                s.window.performWindowDragWithEvent(&down);
            }
        }),
        ToUi::Minimize { window } => with_window(window, |s| s.window.miniaturize(None)),
        ToUi::Maximize { window, on } => with_window(window, |s| {
            if s.window.isZoomed() != on {
                s.window.zoom(None);
            }
        }),
        ToUi::Fullscreen { window, on } => with_window(window, |s| {
            if s.window.styleMask().contains(NSWindowStyleMask::FullScreen) != on {
                s.window.toggleFullScreen(None);
            }
        }),
        ToUi::Close { window } => close(mtm, window),
        ToUi::Forget { surface } => {
            SURFACES.with_borrow_mut(|s| s.remove(&surface));
        }
        ToUi::Clipboard { items } => to_pasteboard(&items),
        ToUi::Pasteboard => {
            if let Some(items) = pasteboard_changed() {
                send(FromUi::Clipboard { items });
            }
        }
        ToUi::Cursor { cursor } => {
            let cursor = mac_cursor(&cursor);
            if WINDOWS.with_borrow(|w| w.values().any(|s| s.view.ivars().pointer_in.get())) {
                cursor.set();
            }
            CURSOR.set(Some(cursor));
        }
    }
}

/// The forms a program's text is offered in, from the Mac's.
const TEXT_FORMS: [&str; 5] =
    ["text/plain;charset=utf-8", "text/plain", "UTF8_STRING", "TEXT", "STRING"];

/// The Mac's pasteboard types, and the forms programs name them by.
fn pasteboard_types() -> [(&'static NSString, &'static [&'static str]); 3] {
    // SAFETY: [ffi] AppKit's constant strings, valid for the process's life.
    unsafe {
        [
            (NSPasteboardTypeString, &TEXT_FORMS[..]),
            (NSPasteboardTypeHTML, &["text/html"][..]),
            (NSPasteboardTypePNG, &["image/png"][..]),
        ]
    }
}

/// A program's selection onto the Mac's pasteboard: its text (the first of
/// its text forms), HTML and PNG.
fn to_pasteboard(items: &[(String, Vec<u8>)]) {
    let board = NSPasteboard::generalPasteboard();
    board.clearContents();
    for (kind, forms) in pasteboard_types() {
        let item = forms.iter().find_map(|f| items.iter().find(|(form, _)| form == f));
        if let Some((_, bytes)) = item {
            board.setData_forType(Some(&NSData::with_bytes(bytes)), kind);
        }
    }
    PASTEBOARD_SEEN.set(board.changeCount());
}

/// The Mac's pasteboard, as programs' forms, if it changed since fwe last
/// read or wrote it.
fn pasteboard_changed() -> Option<Vec<(String, Vec<u8>)>> {
    let board = NSPasteboard::generalPasteboard();
    let count = board.changeCount();
    if PASTEBOARD_SEEN.replace(count) == count {
        return None;
    }
    let mut items = Vec::new();
    for (kind, forms) in pasteboard_types() {
        if let Some(data) = board.dataForType(kind) {
            let bytes = data.to_vec();
            items.extend(forms.iter().map(|f| (f.to_string(), bytes.clone())));
        }
    }
    Some(items)
}

/// The Mac's cursor for `cursor`.
fn mac_cursor(cursor: &Cursor) -> Retained<NSCursor> {
    match cursor {
        Cursor::Named(name) => named_cursor(name),
        Cursor::Image { contents, scale, hotspot } => {
            image_cursor(contents, *scale, *hotspot).unwrap_or_else(NSCursor::arrowCursor)
        }
        Cursor::Hidden => {
            let none = Contents {
                width: 1,
                height: 1,
                stride: 4,
                pixels: vec![0u8; 4].into(),
                opaque: false,
            };
            image_cursor(&none, 1, (0.0, 0.0)).unwrap_or_else(NSCursor::arrowCursor)
        }
    }
}

/// The Mac's cursor of a CSS cursor name: its own where it has one, its
/// arrow otherwise.
fn named_cursor(name: &str) -> Retained<NSCursor> {
    if objc2::available!(macos = 15.0)
        && let Some(cursor) = resize_cursor(name)
    {
        return cursor;
    }
    match name {
        "text" => NSCursor::IBeamCursor(),
        "vertical-text" => NSCursor::IBeamCursorForVerticalLayout(),
        "pointer" => NSCursor::pointingHandCursor(),
        "grab" | "move" | "all-scroll" | "all-resize" => NSCursor::openHandCursor(),
        "grabbing" => NSCursor::closedHandCursor(),
        "crosshair" | "cell" => NSCursor::crosshairCursor(),
        "not-allowed" | "no-drop" => NSCursor::operationNotAllowedCursor(),
        "copy" => NSCursor::dragCopyCursor(),
        "alias" => NSCursor::dragLinkCursor(),
        "context-menu" => NSCursor::contextualMenuCursor(),
        _ => older_resize_cursor(name).unwrap_or_else(NSCursor::arrowCursor),
    }
}

/// A resizing cursor, as macOS 15 and later draw them (diagonals too).
fn resize_cursor(name: &str) -> Option<Retained<NSCursor>> {
    use objc2_app_kit::{
        NSCursorFrameResizeDirections as D, NSCursorFrameResizePosition as P,
        NSHorizontalDirections, NSVerticalDirections,
    };
    let frame = |p: P| Some(NSCursor::frameResizeCursorFromPosition_inDirections(p, D::All));
    match name {
        "col-resize" => Some(NSCursor::columnResizeCursorInDirections(NSHorizontalDirections::All)),
        "row-resize" => Some(NSCursor::rowResizeCursorInDirections(NSVerticalDirections::All)),
        "e-resize" | "ew-resize" => frame(P::Right),
        "w-resize" => frame(P::Left),
        "n-resize" | "ns-resize" => frame(P::Top),
        "s-resize" => frame(P::Bottom),
        "ne-resize" | "nesw-resize" => frame(P::TopRight),
        "sw-resize" => frame(P::BottomLeft),
        "nw-resize" | "nwse-resize" => frame(P::TopLeft),
        "se-resize" => frame(P::BottomRight),
        _ => None,
    }
}

/// A resizing cursor, as macOS before 15 draws them (no diagonals).
#[allow(deprecated)] // macOS 15's replacements are `resize_cursor`'s
fn older_resize_cursor(name: &str) -> Option<Retained<NSCursor>> {
    Some(match name {
        "ew-resize" | "col-resize" => NSCursor::resizeLeftRightCursor(),
        "ns-resize" | "row-resize" => NSCursor::resizeUpDownCursor(),
        "e-resize" => NSCursor::resizeRightCursor(),
        "w-resize" => NSCursor::resizeLeftCursor(),
        "n-resize" => NSCursor::resizeUpCursor(),
        "s-resize" => NSCursor::resizeDownCursor(),
        _ => return None,
    })
}

/// A cursor of `contents` (`scale` pixels a point), its hotspot at
/// `hotspot` points.
fn image_cursor(
    contents: &Contents,
    scale: i32,
    hotspot: (f64, f64),
) -> Option<Retained<NSCursor>> {
    let (w, h) = (contents.width as isize, contents.height as isize);
    // SAFETY: [ffi] a bitmap that allocates its own pixels (no planes given),
    // of `w`×`h` premultiplied BGRA pixels (32-bit little-endian, alpha first).
    let rep = unsafe {
        NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bitmapFormat_bytesPerRow_bitsPerPixel(
            NSBitmapImageRep::alloc(),
            std::ptr::null_mut(),
            w,
            h,
            8,
            4,
            true,
            false,
            NSDeviceRGBColorSpace,
            NSBitmapFormat::AlphaFirst | NSBitmapFormat::ThirtyTwoBitLittleEndian,
            w * 4,
            32,
        )
    }?;
    let data = rep.bitmapData();
    if data.is_null() {
        return None;
    }
    let row = contents.width as usize * 4;
    for y in 0..contents.height as usize {
        let from = y * contents.stride as usize;
        let line = contents.pixels.get(from..from + row)?;
        // SAFETY: [ptr] row `y` of the bitmap's own `w * 4`-byte rows.
        unsafe { std::ptr::copy_nonoverlapping(line.as_ptr(), data.add(y * row), row) };
    }
    let scale = f64::from(scale.max(1));
    let size = NSSize::new(f64::from(contents.width) / scale, f64::from(contents.height) / scale);
    let image = NSImage::initWithSize(NSImage::alloc(), size);
    rep.setSize(size);
    image.addRepresentation(&rep);
    let hotspot = NSPoint::new(hotspot.0, hotspot.1);
    Some(NSCursor::initWithImage_hotSpot(NSCursor::alloc(), &image, hotspot))
}

fn with_window(window: WindowId, f: impl FnOnce(&Shown)) {
    WINDOWS.with_borrow(|w| {
        if let Some(s) = w.get(&window) {
            f(s);
        }
    });
}

/// A toplevel's style: titled (the Mac's decorations) or not.
fn style(decorated: bool) -> NSWindowStyleMask {
    let base = NSWindowStyleMask::Closable
        | NSWindowStyleMask::Miniaturizable
        | NSWindowStyleMask::Resizable;
    if decorated { base | NSWindowStyleMask::Titled } else { base }
}

fn set_limits(window: &NSWindow, limits: Limits) {
    let big = f64::from(u32::MAX);
    let max = |v: f64| if v > 0.0 { v } else { big };
    window.setContentMinSize(NSSize::new(limits.min.0.max(1.0), limits.min.1.max(1.0)));
    window.setContentMaxSize(NSSize::new(max(limits.max.0), max(limits.max.1)));
}

fn open(
    mtm: MainThreadMarker,
    id: WindowId,
    title: &str,
    decorated: bool,
    popup: Option<(WindowId, f64, f64)>,
    (width, height): (f64, f64),
    limits: Limits,
) {
    let frame = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(width, height));
    let window = if popup.is_some() {
        FweWindow::new(mtm, frame, NSWindowStyleMask::Borderless, true)
    } else {
        FweWindow::new(mtm, frame, style(decorated), false)
    };
    // SAFETY: [ffi] the window is kept in `WINDOWS` until the compositor closes
    // it.
    unsafe { window.setReleasedWhenClosed(false) };
    window.setTitle(&NSString::from_str(title));
    // What the program does not draw (its rounded corners) shows through.
    window.setOpaque(false);
    window.setBackgroundColor(Some(&NSColor::clearColor()));
    window.setHasShadow(true);
    let view = FweView::new(mtm, id, frame);
    window.setContentView(Some(&view));
    let delegate = FweDelegate::new(mtm, id);
    window.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    window.setAcceptsMouseMovedEvents(true);
    set_limits(&window, limits);
    let parent = popup.map(|(p, _, _)| p);
    WINDOWS.with_borrow_mut(|w| {
        w.insert(
            id,
            Shown {
                window: window.clone(),
                view: view.clone(),
                _delegate: delegate,
                layers: HashMap::new(),
                parent,
            },
        );
    });
    match popup {
        Some((parent, x, y)) => {
            place_popup(id, parent, x, y);
            let parent_window = WINDOWS.with_borrow(|w| w.get(&parent).map(|s| s.window.clone()));
            if let Some(p) = parent_window {
                // SAFETY: [ffi] both windows are kept in `WINDOWS`; the child
                // is taken off its parent before either closes (`close`).
                unsafe { p.addChildWindow_ordered(&window, NSWindowOrderingMode::Above) };
            }
            window.orderFront(None);
        }
        None => {
            window.center();
            moved(id, &window);
            window.makeKeyAndOrderFront(None);
            window.makeFirstResponder(Some(&view));
            let app = NSApplication::sharedApplication(mtm);
            app.setActivationPolicy(NSApplicationActivationPolicy::Regular);
            // (`activate` needs macOS 14; every macOS fwe runs on has this.)
            #[allow(deprecated)]
            app.activateIgnoringOtherApps(true);
        }
    }
    send(FromUi::Shown { window: id, shown: window.isVisible() });
}

/// Window `id`'s content's place on the screen, to the compositor: in
/// points from the main screen's top left.
fn moved(id: WindowId, window: &NSWindow) {
    let Some(mtm) = MainThreadMarker::new() else { return };
    let Some(main) = NSScreen::screens(mtm).firstObject() else { return };
    let content = window.contentRectForFrameRect(window.frame());
    let top = main.frame().size.height - (content.origin.y + content.size.height);
    send(FromUi::Moved { window: id, x: content.origin.x, y: top });
}

/// Popup `id` at (`x`, `y`) points in its parent's window.
fn place_popup(id: WindowId, parent: WindowId, x: f64, y: f64) {
    WINDOWS.with_borrow(|w| {
        let (Some(p), Some(s)) = (w.get(&parent), w.get(&id)) else { return };
        let content = p.window.contentRectForFrameRect(p.window.frame());
        let size = s.window.frame().size;
        // The parent's content's top left, then down: the screen's y is up.
        let origin = NSPoint::new(
            content.origin.x + x,
            content.origin.y + content.size.height - y - size.height,
        );
        s.window.setFrameOrigin(origin);
    });
}

/// A surface's new contents: into its next IOSurface, which its layer
/// shows.
fn show_contents(surface: SurfaceId, contents: &Contents) {
    let shown = SURFACES.with_borrow_mut(|images| {
        let image = images.entry(surface).or_default();
        let i = image.next;
        image.next ^= 1;
        let (w, h) = (contents.width, contents.height);
        let fits = matches!(&image.surfaces[i], Some((sw, sh, _)) if (*sw, *sh) == (w, h));
        if !fits {
            image.surfaces[i] = io_surface(w, h).map(|s| (w, h, s));
        }
        let (_, _, s) = image.surfaces[i].as_ref()?;
        fill(s, contents);
        image.shown = Some(s.clone());
        image.size = (w, h);
        image.opaque = contents.opaque;
        Some((s.clone(), contents.opaque))
    });
    let Some((s, opaque)) = shown else { return };
    WINDOWS.with_borrow(|w| {
        for shown in w.values() {
            if let Some(layer) = shown.layers.get(&surface) {
                // SAFETY: [ffi] a layer's contents can be an IOSurface.
                unsafe { layer.setContents(Some(&s)) };
                layer.setOpaque(opaque);
            }
        }
    });
}

/// Window `window`'s size and layers.
fn lay_out(window: WindowId, width: f64, height: f64, layers: &[Layer]) {
    WINDOWS.with_borrow_mut(|w| {
        let Some(shown) = w.get_mut(&window) else { return };
        let Some(root) = shown.view.layer() else { return };
        let mut kept = HashMap::new();
        for layer in layers {
            let l = shown.layers.remove(&layer.surface).unwrap_or_else(|| {
                let l = CALayer::new();
                l.setContentsGravity(&NSString::from_str("resize"));
                l
            });
            l.setFrame(NSRect::new(
                NSPoint::new(layer.x, layer.y),
                NSSize::new(layer.width, layer.height),
            ));
            SURFACES.with_borrow(|images| {
                if let Some(image) = images.get(&layer.surface)
                    && let Some(s) = &image.shown
                {
                    // SAFETY: [ffi] a layer's contents can be an IOSurface.
                    unsafe { l.setContents(Some(s)) };
                    l.setOpaque(image.opaque);
                    let (cw, ch) = (f64::from(image.size.0.max(1)), f64::from(image.size.1.max(1)));
                    let [sx, sy, sw, sh] = layer.source.unwrap_or([0.0, 0.0, cw, ch]);
                    l.setContentsRect(NSRect::new(
                        NSPoint::new(sx / cw, sy / ch),
                        NSSize::new(sw / cw, sh / ch),
                    ));
                }
            });
            // Bottom first: each added over the last.
            l.removeFromSuperlayer();
            root.addSublayer(&l);
            kept.insert(layer.surface, l);
        }
        for gone in shown.layers.values() {
            gone.removeFromSuperlayer();
        }
        shown.layers = kept;
        let content = shown.window.contentRectForFrameRect(shown.window.frame()).size;
        if (content.width, content.height) != (width, height) && !shown.window.inLiveResize() {
            shown.window.setContentSize(NSSize::new(width, height));
        }
    });
}

fn close(mtm: MainThreadMarker, window: WindowId) {
    let gone = WINDOWS.with_borrow_mut(|w| w.remove(&window));
    if let Some(shown) = gone {
        if let Some(parent) = shown.parent
            && let Some(p) = WINDOWS.with_borrow(|w| w.get(&parent).map(|s| s.window.clone()))
        {
            p.removeChildWindow(&shown.window);
        }
        shown.window.orderOut(None);
        shown.window.close();
    }
    let toplevels = WINDOWS.with_borrow(|w| w.values().filter(|s| s.parent.is_none()).count());
    if toplevels == 0 {
        // No window: no Dock icon either.
        NSApplication::sharedApplication(mtm)
            .setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    }
}

unsafe extern "C" {
    static _dispatch_main_q: u8;
    fn dispatch_async_f(
        queue: *const u8,
        context: *mut libc::c_void,
        work: extern "C" fn(*mut libc::c_void),
    );
}

extern "C" fn on_main(_: *mut libc::c_void) {
    if let Some(mtm) = MainThreadMarker::new() {
        drain(mtm);
    }
}

/// Have the main thread read the compositor's messages.
pub fn wake() {
    // SAFETY: [ffi] the main queue is libdispatch's own; the work function
    // takes no context.
    unsafe { dispatch_async_f(&raw const _dispatch_main_q, std::ptr::null_mut(), on_main) };
}

/// Run the application: windows as the compositor asks for them, until the
/// process ends. `to_ui` and `from_ui` are the compositor's channels, and
/// `wake` the pipe that wakes it.
pub fn run(to_ui: Receiver<ToUi>, from_ui: Sender<FromUi>, wake: OwnedFd) {
    let mtm = MainThreadMarker::new().expect("the windowing side runs on the main thread");
    // No application (AppKit, a Dock icon) until a program opens a window.
    let Ok(first) = to_ui.recv() else { return };
    let _ = TO_UI.set(Mutex::new(to_ui));
    let _ = FROM_UI.set((Mutex::new(from_ui), wake));
    let app = NSApplication::sharedApplication(mtm);
    handle(mtm, first);
    drain(mtm);
    app.run();
}
