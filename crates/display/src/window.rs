//! The windowing side: each toplevel is an `NSWindow` whose content view's
//! layer shows the toplevel's pixels, from an IOSurface the view fills.
//! The view turns AppKit's events into the compositor's input ([`FromUi`]).
//!
//! All of it runs on the main thread, as AppKit requires. The compositor's
//! thread sends [`ToUi`] messages and has them read by a block on the main
//! queue ([`wake`]).

use crate::keys;
use crate::wayland::{FromUi, ToUi, WindowId};
use objc2::rc::{Allocated, Retained};
use objc2::runtime::{AnyClass, AnyObject, ProtocolObject};
use objc2::{AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSEvent,
    NSEventModifierFlags, NSTrackingArea, NSTrackingAreaOptions, NSView, NSWindow,
    NSWindowDelegate, NSWindowStyleMask,
};
use objc2_foundation::{
    NSDictionary, NSNotification, NSNumber, NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize,
    NSString,
};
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
}

/// A window and what draws it.
struct Shown {
    window: Retained<NSWindow>,
    view: Retained<FweView>,
    _delegate: Retained<FweDelegate>,
    /// Two surfaces, filled in turn: a layer shows a new one at once, where
    /// a change to the one it shows might not be redrawn.
    surfaces: [Option<(u32, u32, Retained<AnyObject>)>; 2],
    next: usize,
}

/// Tell the compositor `event`.
fn send(event: FromUi) {
    if let Some((tx, wake)) = FROM_UI.get()
        && tx.lock().is_ok_and(|tx| tx.send(event).is_ok())
    {
        // SAFETY: a one-byte write to the compositor's wake pipe.
        unsafe { libc::write(wake.as_raw_fd(), b"w".as_ptr().cast(), 1) };
    }
}

pub struct ViewIvars {
    window: Cell<WindowId>,
    /// The modifiers held, as the keymap's masks (what was last sent).
    modifiers: Cell<(u32, u32)>,
}

define_class!(
    /// A window's content: its pixels, and its input.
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
            send(FromUi::PointerLeft { window: self.ivars().window.get() });
        }

        #[unsafe(method(mouseDown:))]
        fn mouse_down(&self, event: &NSEvent) {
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
            // Wayland's axis is in surface pixels, down positive; AppKit's
            // is up positive, in lines for a wheel (taken as 10 pixels each,
            // as libinput takes a wheel click).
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
        let this = Self::alloc(mtm)
            .set_ivars(ViewIvars { window: Cell::new(window), modifiers: Cell::new((0, 0)) });
        // SAFETY: NSView's designated initializer, on a fresh instance.
        let view: Retained<FweView> = unsafe { msg_send![super(this), initWithFrame: frame] };
        view.setWantsLayer(true);
        let options = NSTrackingAreaOptions::MouseEnteredAndExited
            | NSTrackingAreaOptions::MouseMoved
            | NSTrackingAreaOptions::ActiveAlways
            | NSTrackingAreaOptions::InVisibleRect;
        // SAFETY: a tracking area owned by the view it is added to.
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

    /// Where `event` is in the view, in surface pixels.
    fn at(&self, event: &NSEvent) -> (f64, f64) {
        let p = self.convertPoint_fromView(event.locationInWindow(), None);
        (p.x, p.y)
    }

    fn pointer(&self, event: &NSEvent) {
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
    /// A window's delegate: its close, size and focus, to the compositor.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "FweWindowDelegate"]
    #[ivars = DelegateIvars]
    pub struct FweDelegate;

    unsafe impl NSObjectProtocol for FweDelegate {}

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
            let size = window.contentRectForFrameRect(window.frame()).size;
            send(FromUi::Resized {
                window: self.ivars().window,
                width: size.width.max(1.0) as u32,
                height: size.height.max(1.0) as u32,
            });
        }

        #[unsafe(method(windowDidBecomeKey:))]
        fn window_did_become_key(&self, _notification: &NSNotification) {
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
        // SAFETY: NSObject's initializer, on a fresh instance.
        unsafe { msg_send![super(this), init] }
    }
}

/// An IOSurface of `width`×`height` BGRA pixels.
fn surface(width: u32, height: u32) -> Option<Retained<AnyObject>> {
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
    // SAFETY: IOSurface's initializer, with a dictionary of its properties.
    unsafe {
        let s: Allocated<AnyObject> = msg_send![class, alloc];
        msg_send![s, initWithProperties: &*properties]
    }
}

/// Copy `rows` of `stride` bytes into `surface`'s pixels, which are
/// `width`×`height`.
fn fill(surface: &AnyObject, width: u32, height: u32, stride: u32, pixels: &[u8]) {
    // SAFETY: the surface is locked while its memory is written, and every
    // row written is within both the surface's rows and the pixels given.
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
    loop {
        // (The lock is let go before each message is acted on: AppKit
        // might run the main queue's blocks meanwhile.)
        let Some(msg) = rx.lock().ok().and_then(|rx| rx.try_recv().ok()) else { return };
        handle(mtm, msg);
    }
}

/// Act on one of the compositor's messages (main thread).
fn handle(mtm: MainThreadMarker, msg: ToUi) {
    {
        match msg {
            ToUi::Open { window, title, width, height } => open(mtm, window, &title, width, height),
            ToUi::Frame { window, width, height, stride, pixels } => {
                WINDOWS.with_borrow_mut(|w| {
                    if let Some(shown) = w.get_mut(&window) {
                        show(shown, width, height, stride, &pixels);
                    }
                });
            }
            ToUi::Title { window, title } => WINDOWS.with_borrow(|w| {
                if let Some(shown) = w.get(&window) {
                    shown.window.setTitle(&NSString::from_str(&title));
                }
            }),
            ToUi::Close { window } => {
                if let Some(shown) = WINDOWS.with_borrow_mut(|w| w.remove(&window)) {
                    shown.window.orderOut(None);
                    shown.window.close();
                }
                if WINDOWS.with_borrow(HashMap::is_empty) {
                    // No window: no Dock icon either.
                    NSApplication::sharedApplication(mtm)
                        .setActivationPolicy(NSApplicationActivationPolicy::Accessory);
                }
            }
        }
    }
}

fn open(mtm: MainThreadMarker, id: WindowId, title: &str, width: u32, height: u32) {
    let frame = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(width as f64, height as f64));
    let style = NSWindowStyleMask::Titled
        | NSWindowStyleMask::Closable
        | NSWindowStyleMask::Miniaturizable
        | NSWindowStyleMask::Resizable;
    // SAFETY: NSWindow's designated initializer, on the main thread.
    let window = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(mtm),
            frame,
            style,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    // SAFETY: the window is kept in `WINDOWS` until the compositor closes it.
    unsafe { window.setReleasedWhenClosed(false) };
    window.setTitle(&NSString::from_str(title));
    let view = FweView::new(mtm, id, frame);
    window.setContentView(Some(&view));
    let delegate = FweDelegate::new(mtm, id);
    window.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    window.setAcceptsMouseMovedEvents(true);
    window.center();
    window.makeKeyAndOrderFront(None);
    send(FromUi::Shown { window: id, shown: window.isVisible() });
    window.makeFirstResponder(Some(&view));
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Regular);
    // (`activate` is macOS 14's; this one every macOS fwe runs on has.)
    #[allow(deprecated)]
    app.activateIgnoringOtherApps(true);
    WINDOWS.with_borrow_mut(|w| {
        w.insert(id, Shown { window, view, _delegate: delegate, surfaces: [None, None], next: 0 });
    });
}

fn show(shown: &mut Shown, width: u32, height: u32, stride: u32, pixels: &[u8]) {
    let i = shown.next;
    shown.next ^= 1;
    let fits = matches!(&shown.surfaces[i], Some((w, h, _)) if (*w, *h) == (width, height));
    if !fits {
        shown.surfaces[i] = surface(width, height).map(|s| (width, height, s));
    }
    let Some((_, _, s)) = &shown.surfaces[i] else { return };
    fill(s, width, height, stride, pixels);
    if let Some(layer) = shown.view.layer() {
        // SAFETY: a layer's contents may be an IOSurface.
        unsafe { layer.setContents(Some(s)) };
    }
    let content = shown.window.contentRectForFrameRect(shown.window.frame()).size;
    if (content.width as u32, content.height as u32) != (width, height)
        && !shown.window.inLiveResize()
    {
        shown.window.setContentSize(NSSize::new(width as f64, height as f64));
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
    // SAFETY: the main queue is libdispatch's own; the work function takes
    // no context.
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
