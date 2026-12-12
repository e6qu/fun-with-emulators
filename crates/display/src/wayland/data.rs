//! The clipboard: `wl_data_device_manager`, `wl_data_device`,
//! `wl_data_source` and `wl_data_offer`, and the Mac's pasteboard.
//!
//! The selection is a program's (a data source it set, or an X program's
//! `CLIPBOARD`, which the X window manager bridges: [`super::xwm`]) or the
//! Mac's (what the Mac's pasteboard held as a program of fwe's last took
//! the keyboard, [`super::FromUi::Clipboard`]). The program with the
//! keyboard is offered it whenever it changes, and as it takes the
//! keyboard. A program's selection is also read at once, in the forms the
//! Mac's pasteboard takes ([`MAC_FORMS`]), through pipes the compositor's
//! loop reads, and handed to the window side for the pasteboard
//! ([`ToUi::Clipboard`]); a program that reads the Mac's is written it
//! from a thread of its own.
//! Dragging and dropping is not offered: a drag a program starts is
//! cancelled at once.

use super::{State, ToUi};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::sync::Mutex;
use wayland_server::backend::ClientId;
use wayland_server::protocol::{
    wl_data_device, wl_data_device_manager, wl_data_offer, wl_data_source,
};
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, New, Resource};

pub(super) fn globals(dh: &DisplayHandle) {
    dh.create_global::<State, wl_data_device_manager::WlDataDeviceManager, ()>(3, ());
}

/// The forms of data the Mac's pasteboard takes, as programs name them.
pub const MAC_FORMS: [&str; 5] =
    ["text/plain;charset=utf-8", "text/plain", "UTF8_STRING", "text/html", "image/png"];

/// The selection.
#[derive(Default)]
pub(super) enum Selection {
    #[default]
    None,
    /// A program's: its data source.
    Program(wl_data_source::WlDataSource),
    /// An X program's `CLIPBOARD`: its forms, read through the X window
    /// manager ([`super::xwm::Request::Read`]).
    X(Vec<String>),
    /// The Mac's: each form and its bytes.
    Mac(Vec<(String, Vec<u8>)>),
}

/// A data source's forms, as its program offers them.
#[derive(Default)]
pub(super) struct Source {
    forms: Mutex<Vec<String>>,
}

/// What an offer stands for: the selection as it was made.
pub(super) enum Offered {
    Program(wl_data_source::WlDataSource),
    X,
    Mac(Vec<(String, Vec<u8>)>),
}

/// A program's selection being read for the Mac: each form's pipe, the
/// bytes read from it so far, and whether it is at its end.
pub(super) struct Reading {
    pipes: Vec<(String, OwnedFd, Vec<u8>, bool)>,
}

/// The most of one form the Mac's pasteboard is given: a form larger is
/// left out.
const MOST: usize = 64 << 20;

/// A pipe: its read and write ends.
pub(super) fn pipe() -> Option<(OwnedFd, OwnedFd)> {
    let mut ends = [0; 2];
    // SAFETY: pipe writes the two descriptors it makes.
    if unsafe { libc::pipe(ends.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the pipe's ends, just made, owned from here on.
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
    // SAFETY: plain host calls on the descriptors just made.
    unsafe {
        libc::fcntl(r.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK);
        libc::fcntl(r.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(w.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
    }
    Some((r, w))
}

/// Write `data` to `fd` and close it, on a thread of its own: a program
/// that reads slowly holds no one up.
pub(super) fn write_out(fd: OwnedFd, data: Vec<u8>) {
    std::thread::spawn(move || {
        use std::io::Write;
        let mut f = std::fs::File::from(fd);
        let _ = f.write_all(&data);
    });
}

impl State {
    /// The selection is now `selection`: offered to the program with the
    /// keyboard, and a program's read for the Mac.
    fn select(&mut self, selection: Selection) {
        if let Selection::Program(old) = &self.selection {
            let replaced = match &selection {
                Selection::Program(new) => new != old,
                _ => true,
            };
            if replaced {
                old.cancelled();
            }
        }
        self.reading = None;
        let x = matches!(selection, Selection::X(_));
        self.selection = selection;
        let mut pipes = Vec::new();
        for form in self.selection_forms() {
            if MAC_FORMS.contains(&form.as_str())
                && !matches!(self.selection, Selection::Mac(_))
                && let Some((r, w)) = pipe()
            {
                self.selection_send(form.clone(), w);
                pipes.push((form, r, Vec::new(), false));
            }
        }
        if !pipes.is_empty() {
            self.reading = Some(Reading { pipes });
        }
        if !x {
            self.x_requests.push(super::xwm::Request::Selection);
        }
        self.offer_selection();
    }

    /// The selection's forms.
    pub(super) fn selection_forms(&self) -> Vec<String> {
        match &self.selection {
            Selection::None => Vec::new(),
            Selection::Program(source) => source
                .data::<Source>()
                .and_then(|s| s.forms.lock().ok().map(|f| f.clone()))
                .unwrap_or_default(),
            Selection::X(forms) => forms.clone(),
            Selection::Mac(items) => items.iter().map(|(f, _)| f.clone()).collect(),
        }
    }

    /// The selection's data in form `form`, written to `fd` (by its
    /// program, the X window manager, or a thread of the display's for the
    /// Mac's), which is then closed.
    pub(super) fn selection_send(&mut self, form: String, fd: OwnedFd) {
        match &self.selection {
            Selection::None => {}
            Selection::Program(source) => source.send(form, fd.as_fd()),
            Selection::X(_) => self.x_requests.push(super::xwm::Request::Read { form, fd }),
            Selection::Mac(items) => {
                let data = items.iter().find(|(f, _)| *f == form).map(|(_, d)| d.clone());
                write_out(fd, data.unwrap_or_default());
            }
        }
    }

    /// An X program owns `CLIPBOARD` now, with `forms` (`Some`), or none
    /// does where one did (`None`).
    pub(super) fn x_selection(&mut self, forms: Option<Vec<String>>) {
        match forms {
            Some(forms) => self.select(Selection::X(forms)),
            None if matches!(self.selection, Selection::X(_)) => self.select(Selection::None),
            None => {}
        }
    }

    /// The selection, offered to the program with the keyboard (to each of
    /// its data devices).
    pub(super) fn offer_selection(&mut self) {
        let Some((_, surface)) = &self.keyboard_in else { return };
        let Some(owner) = self.surfaces.get(surface).and_then(|s| s.resource.client()) else {
            return;
        };
        let devices: Vec<wl_data_device::WlDataDevice> = self
            .data_devices
            .iter()
            .filter(|d| d.client().is_some_and(|c| c.id() == owner.id()))
            .cloned()
            .collect();
        for device in devices {
            let Some(client) = device.client() else { continue };
            let forms = self.selection_forms();
            let offered = match &self.selection {
                Selection::None => {
                    device.selection(None);
                    continue;
                }
                Selection::Program(source) => Offered::Program(source.clone()),
                Selection::X(_) => Offered::X,
                Selection::Mac(items) => Offered::Mac(items.clone()),
            };
            let Ok(offer) = client.create_resource::<wl_data_offer::WlDataOffer, _, State>(
                &self.display,
                device.version(),
                offered,
            ) else {
                continue;
            };
            device.data_offer(&offer);
            for form in forms {
                offer.offer(form);
            }
            device.selection(Some(&offer));
        }
    }

    /// The pipes a program's selection is being read from, to wait on.
    pub(super) fn reading_fds(&self) -> Vec<i32> {
        self.reading.as_ref().map_or_else(Vec::new, |r| {
            r.pipes.iter().filter(|p| !p.3).map(|(_, fd, _, _)| fd.as_raw_fd()).collect()
        })
    }

    /// Read what the selection's pipes hold; once all are at their end, the
    /// selection goes to the Mac's pasteboard.
    pub(super) fn read_selection(&mut self) {
        let Some(reading) = &mut self.reading else { return };
        let mut buf = vec![0u8; 65536];
        for (_, fd, bytes, ended) in reading.pipes.iter_mut().filter(|p| !p.3) {
            loop {
                // SAFETY: a read into a buffer of its length.
                let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    bytes.extend_from_slice(&buf[..n as usize]);
                    if bytes.len() > MOST {
                        bytes.clear();
                        *ended = true;
                        break;
                    }
                    continue;
                }
                let again = n < 0
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock;
                *ended = !again;
                break;
            }
        }
        if reading.pipes.iter().any(|p| !p.3) {
            return;
        }
        let Some(reading) = self.reading.take() else { return };
        let items: Vec<(String, Vec<u8>)> = reading
            .pipes
            .into_iter()
            .filter(|p| !p.2.is_empty())
            .map(|(form, _, bytes, _)| (form, bytes))
            .collect();
        if !items.is_empty() {
            self.send(ToUi::Clipboard { items });
        }
    }

    /// The Mac's pasteboard changed, to `items`, as a program of fwe's took
    /// the keyboard.
    pub(super) fn mac_clipboard(&mut self, items: Vec<(String, Vec<u8>)>) {
        self.select(Selection::Mac(items));
    }
}

impl GlobalDispatch<wl_data_device_manager::WlDataDeviceManager, ()> for State {
    fn bind(
        _: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        resource: New<wl_data_device_manager::WlDataDeviceManager>,
        _: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl Dispatch<wl_data_device_manager::WlDataDeviceManager, ()> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &wl_data_device_manager::WlDataDeviceManager,
        request: wl_data_device_manager::Request,
        _: &(),
        _: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        match request {
            wl_data_device_manager::Request::CreateDataSource { id } => {
                data_init.init(id, Source::default());
            }
            wl_data_device_manager::Request::GetDataDevice { id, .. } => {
                let device = data_init.init(id, ());
                state.data_devices.push(device);
                state.offer_selection();
            }
            _ => {}
        }
    }
}

impl Dispatch<wl_data_device::WlDataDevice, ()> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &wl_data_device::WlDataDevice,
        request: wl_data_device::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        match request {
            wl_data_device::Request::SetSelection { source, .. } => {
                state.select(source.map_or(Selection::None, Selection::Program));
            }
            wl_data_device::Request::StartDrag { source: Some(source), .. } => {
                source.cancelled();
            }
            _ => {}
        }
    }

    fn destroyed(state: &mut Self, _: ClientId, device: &wl_data_device::WlDataDevice, _: &()) {
        state.data_devices.retain(|d| d != device);
    }
}

impl Dispatch<wl_data_source::WlDataSource, Source> for State {
    fn request(
        _: &mut Self,
        _: &Client,
        _: &wl_data_source::WlDataSource,
        request: wl_data_source::Request,
        source: &Source,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if let wl_data_source::Request::Offer { mime_type } = request
            && let Ok(mut forms) = source.forms.lock()
        {
            forms.push(mime_type);
        }
    }

    fn destroyed(state: &mut Self, _: ClientId, source: &wl_data_source::WlDataSource, _: &Source) {
        if matches!(&state.selection, Selection::Program(s) if s == source) {
            // Its data goes with it, but for what the Mac took already.
            state.selection = Selection::None;
            state.reading = None;
            state.x_requests.push(super::xwm::Request::Selection);
            state.offer_selection();
        }
    }
}

impl Dispatch<wl_data_offer::WlDataOffer, Offered> for State {
    fn request(
        state: &mut Self,
        _: &Client,
        _: &wl_data_offer::WlDataOffer,
        request: wl_data_offer::Request,
        offered: &Offered,
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if let wl_data_offer::Request::Receive { mime_type, fd } = request {
            match offered {
                Offered::Program(source) => source.send(mime_type, fd.as_fd()),
                Offered::X => {
                    if matches!(state.selection, Selection::X(_)) {
                        state.x_requests.push(super::xwm::Request::Read { form: mime_type, fd });
                    }
                }
                Offered::Mac(items) => {
                    let data = items.iter().find(|(f, _)| *f == mime_type).map(|(_, d)| d.clone());
                    write_out(fd, data.unwrap_or_default());
                }
            }
        }
    }
}
