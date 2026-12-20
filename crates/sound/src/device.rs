//! The Mac's sound devices, through CoreAudio's audio units (plain FFI to
//! AudioToolbox and CoreAudio).
//!
//! - **Output** ([`Output`]): the default output unit, which plays on the
//!   Mac's default output device and moves to a new one as the user
//!   changes it, converting the server's frames (32-bit float, the sink's
//!   rate and channels) to the device's format. Its render callback takes
//!   frames from a [`Ring`] the mixer fills, and plays silence for what the
//!   ring lacks; it counts what it takes, so the mixer sees the device's
//!   pace.
//! - **Input** ([`Input`]): a HAL output unit with its input enabled on a
//!   device (the default input, [`default_input`]), delivering its frames,
//!   in its own rate and channels (the unit converts no rate on input), to
//!   a [`Ring`] the server reads. Recording needs the Mac's microphone
//!   permission for the app fwe runs from; without it, macOS delivers
//!   silence.
//!
//! Elsewhere than macOS there are no devices: opening one fails.

use crate::ring::Ring;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// What an output's render callback shares with the mixer.
pub struct OutShared {
    pub ring: Ring,
    channels: usize,
    /// Frames the device has taken from the ring, render calls made, and
    /// the most frames one call asked for.
    consumed: AtomicU64,
    calls: AtomicU64,
    burst: AtomicUsize,
}

impl OutShared {
    /// What an output of `channels` channels at `rate` shares: a ring of a
    /// second's frames.
    pub fn new(rate: u32, channels: usize) -> OutShared {
        OutShared {
            ring: Ring::new(rate as usize * channels),
            channels,
            consumed: AtomicU64::new(0),
            calls: AtomicU64::new(0),
            burst: AtomicUsize::new(0),
        }
    }

    /// A render call for `frames` frames into `out` (interleaved): what
    /// the ring holds, then silence.
    pub fn render(&self, out: &mut [f32], frames: usize) {
        let n = self.ring.pop(out) / self.channels;
        out[n * self.channels..].iter_mut().for_each(|s| *s = 0.0);
        self.consumed.fetch_add(n as u64, Ordering::Relaxed);
        self.calls.fetch_add(1, Ordering::Release);
        self.burst.fetch_max(frames, Ordering::Relaxed);
    }

    /// Frames the device has taken in all.
    pub fn consumed(&self) -> u64 {
        self.consumed.load(Ordering::Relaxed)
    }

    /// Render calls made in all.
    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::Acquire)
    }

    /// The most frames a render call has asked for.
    pub fn burst(&self) -> usize {
        self.burst.load(Ordering::Relaxed)
    }

    /// Frames queued for the device.
    pub fn queued(&self) -> usize {
        self.ring.len() / self.channels
    }
}

/// What an input's callback shares with the server.
pub struct InShared {
    pub ring: Ring,
    #[cfg(target_os = "macos")]
    unit: std::sync::atomic::AtomicPtr<std::ffi::c_void>,
    #[cfg(target_os = "macos")]
    buf: std::cell::UnsafeCell<Vec<f32>>,
    channels: usize,
}

// SAFETY: [ptr] `buf` is touched only by the input callback, which CoreAudio
// calls on one thread at a time; the rest is atomic or the ring's.
unsafe impl Sync for InShared {}

#[cfg(target_os = "macos")]
pub use mac::{Input, Output, default_input, default_output};

#[cfg(not(target_os = "macos"))]
pub use stand_in::{Input, Output, default_input, default_output};

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use std::ffi::c_void;

    type AudioUnit = *mut c_void;
    type AudioComponent = *mut c_void;
    type OSStatus = i32;

    #[repr(C)]
    struct AudioComponentDescription {
        component_type: u32,
        component_sub_type: u32,
        component_manufacturer: u32,
        component_flags: u32,
        component_flags_mask: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct AudioStreamBasicDescription {
        sample_rate: f64,
        format_id: u32,
        format_flags: u32,
        bytes_per_packet: u32,
        frames_per_packet: u32,
        bytes_per_frame: u32,
        channels_per_frame: u32,
        bits_per_channel: u32,
        reserved: u32,
    }

    #[repr(C)]
    struct AudioBuffer {
        number_channels: u32,
        data_byte_size: u32,
        data: *mut c_void,
    }

    #[repr(C)]
    struct AudioBufferList {
        number_buffers: u32,
        buffers: [AudioBuffer; 1],
    }

    type RenderCallback = unsafe extern "C" fn(
        ref_con: *mut c_void,
        action_flags: *mut u32,
        time_stamp: *const c_void,
        bus: u32,
        frames: u32,
        data: *mut AudioBufferList,
    ) -> OSStatus;

    #[repr(C)]
    struct AURenderCallbackStruct {
        input_proc: RenderCallback,
        input_proc_ref_con: *mut c_void,
    }

    #[repr(C)]
    struct AudioObjectPropertyAddress {
        selector: u32,
        scope: u32,
        element: u32,
    }

    #[link(name = "AudioToolbox", kind = "framework")]
    unsafe extern "C" {
        fn AudioComponentFindNext(
            component: AudioComponent,
            desc: *const AudioComponentDescription,
        ) -> AudioComponent;
        fn AudioComponentInstanceNew(component: AudioComponent, out: *mut AudioUnit) -> OSStatus;
        fn AudioComponentInstanceDispose(unit: AudioUnit) -> OSStatus;
        fn AudioUnitSetProperty(
            unit: AudioUnit,
            id: u32,
            scope: u32,
            element: u32,
            data: *const c_void,
            size: u32,
        ) -> OSStatus;
        fn AudioUnitGetProperty(
            unit: AudioUnit,
            id: u32,
            scope: u32,
            element: u32,
            data: *mut c_void,
            size: *mut u32,
        ) -> OSStatus;
        fn AudioUnitInitialize(unit: AudioUnit) -> OSStatus;
        fn AudioUnitUninitialize(unit: AudioUnit) -> OSStatus;
        fn AudioOutputUnitStart(unit: AudioUnit) -> OSStatus;
        fn AudioOutputUnitStop(unit: AudioUnit) -> OSStatus;
        fn AudioUnitRender(
            unit: AudioUnit,
            action_flags: *mut u32,
            time_stamp: *const c_void,
            bus: u32,
            frames: u32,
            data: *mut AudioBufferList,
        ) -> OSStatus;
    }

    #[link(name = "CoreAudio", kind = "framework")]
    unsafe extern "C" {
        fn AudioObjectGetPropertyData(
            object: u32,
            address: *const AudioObjectPropertyAddress,
            qualifier_size: u32,
            qualifier: *const c_void,
            size: *mut u32,
            data: *mut c_void,
        ) -> OSStatus;
    }

    const fn fourcc(c: &[u8; 4]) -> u32 {
        u32::from_be_bytes(*c)
    }

    const OUTPUT_TYPE: u32 = fourcc(b"auou");
    const DEFAULT_OUTPUT: u32 = fourcc(b"def ");
    const HAL_OUTPUT: u32 = fourcc(b"ahal");
    const APPLE: u32 = fourcc(b"appl");
    const LINEAR_PCM: u32 = fourcc(b"lpcm");
    const FLOAT_PACKED: u32 = 1 | 8;
    const STREAM_FORMAT: u32 = 8;
    const MAXIMUM_FRAMES_PER_SLICE: u32 = 14;
    const SET_RENDER_CALLBACK: u32 = 23;
    const CURRENT_DEVICE: u32 = 2000;
    const ENABLE_IO: u32 = 2003;
    const SET_INPUT_CALLBACK: u32 = 2005;
    const SCOPE_GLOBAL: u32 = 0;
    const SCOPE_INPUT: u32 = 1;
    const SCOPE_OUTPUT: u32 = 2;
    const SYSTEM_OBJECT: u32 = 1;
    const DEFAULT_OUTPUT_DEVICE: u32 = fourcc(b"dOut");
    const DEFAULT_INPUT_DEVICE: u32 = fourcc(b"dIn ");
    const PROPERTY_SCOPE_GLOBAL: u32 = fourcc(b"glob");

    fn check(what: &str, status: OSStatus) -> Result<(), String> {
        if status == 0 { Ok(()) } else { Err(format!("{what}: OSStatus {status}")) }
    }

    /// The system's default device of selector `which`, if it has one.
    fn default_device(which: u32) -> Option<u32> {
        let address = AudioObjectPropertyAddress {
            selector: which,
            scope: PROPERTY_SCOPE_GLOBAL,
            element: 0,
        };
        let mut device = 0u32;
        let mut size = 4u32;
        // SAFETY: [ffi] a property of the system object, read into a u32 of the
        // size given.
        let status = unsafe {
            AudioObjectGetPropertyData(
                SYSTEM_OBJECT,
                &address,
                0,
                std::ptr::null(),
                &mut size,
                (&raw mut device).cast(),
            )
        };
        (status == 0 && device != 0).then_some(device)
    }

    /// The Mac's default input device, if it has one.
    pub fn default_input() -> Option<u32> {
        default_device(DEFAULT_INPUT_DEVICE)
    }

    /// The Mac's default output device, if it has one.
    pub fn default_output() -> Option<u32> {
        default_device(DEFAULT_OUTPUT_DEVICE)
    }

    /// An audio unit, made, disposed of as it is dropped (stopped and
    /// uninitialized first, if it was started).
    struct Unit {
        unit: AudioUnit,
        started: bool,
    }

    impl Unit {
        fn new(sub_type: u32) -> Result<Unit, String> {
            let desc = AudioComponentDescription {
                component_type: OUTPUT_TYPE,
                component_sub_type: sub_type,
                component_manufacturer: APPLE,
                component_flags: 0,
                component_flags_mask: 0,
            };
            // SAFETY: [ffi] a description of the plain struct's layout; a null
            // component starts the search.
            let component = unsafe { AudioComponentFindNext(std::ptr::null_mut(), &desc) };
            if component.is_null() {
                return Err("no output audio unit".into());
            }
            let mut unit = std::ptr::null_mut();
            // SAFETY: [ffi] the component found, and a place for the instance.
            check("AudioComponentInstanceNew", unsafe {
                AudioComponentInstanceNew(component, &mut unit)
            })?;
            Ok(Unit { unit, started: false })
        }

        fn set<T>(&self, id: u32, scope: u32, element: u32, value: &T) -> Result<(), String> {
            // SAFETY: [ffi] the unit made, and a value of the property's type
            // and size.
            check(&format!("property {id}"), unsafe {
                AudioUnitSetProperty(
                    self.unit,
                    id,
                    scope,
                    element,
                    (value as *const T).cast(),
                    std::mem::size_of::<T>() as u32,
                )
            })
        }

        fn get<T>(&self, id: u32, scope: u32, element: u32, value: &mut T) -> Result<(), String> {
            let mut size = std::mem::size_of::<T>() as u32;
            // SAFETY: [ffi] the unit made, and room for a value of the
            // property's type, whose size is given.
            check(&format!("property {id}"), unsafe {
                AudioUnitGetProperty(
                    self.unit,
                    id,
                    scope,
                    element,
                    (value as *mut T).cast(),
                    &mut size,
                )
            })
        }

        fn start(&mut self) -> Result<(), String> {
            // SAFETY: [ffi] the unit made, with its formats and callback set.
            check("AudioUnitInitialize", unsafe { AudioUnitInitialize(self.unit) })?;
            // SAFETY: [ffi] as above, initialized.
            let started = unsafe { AudioOutputUnitStart(self.unit) };
            if let Err(e) = check("AudioOutputUnitStart", started) {
                // SAFETY: [ffi] initialized just now.
                unsafe { AudioUnitUninitialize(self.unit) };
                return Err(e);
            }
            self.started = true;
            Ok(())
        }
    }

    impl Drop for Unit {
        fn drop(&mut self) {
            // SAFETY: [ffi] the unit made; stopping returns once its callback
            // no longer runs, before what it shares goes.
            unsafe {
                if self.started {
                    AudioOutputUnitStop(self.unit);
                    AudioUnitUninitialize(self.unit);
                }
                AudioComponentInstanceDispose(self.unit);
            }
        }
    }

    fn float_format(rate: f64, channels: usize) -> AudioStreamBasicDescription {
        let bytes = 4 * channels as u32;
        AudioStreamBasicDescription {
            sample_rate: rate,
            format_id: LINEAR_PCM,
            format_flags: FLOAT_PACKED,
            bytes_per_packet: bytes,
            frames_per_packet: 1,
            bytes_per_frame: bytes,
            channels_per_frame: channels as u32,
            bits_per_channel: 32,
            reserved: 0,
        }
    }

    /// The Mac's default output, playing what its ring is given.
    pub struct Output {
        // (The unit goes first: stopped, its callback no longer runs.)
        _unit: Unit,
        shared: Box<OutShared>,
    }

    unsafe extern "C" fn render(
        ref_con: *mut c_void,
        _flags: *mut u32,
        _time: *const c_void,
        _bus: u32,
        frames: u32,
        data: *mut AudioBufferList,
    ) -> OSStatus {
        // SAFETY: [shared] the output's shared state, which outlives its unit,
        // and the buffer list CoreAudio gives: one interleaved buffer of the
        // format set, `frames` frames.
        unsafe {
            let shared = &*(ref_con as *const OutShared);
            let buffer = &(*data).buffers[0];
            let samples = (buffer.data_byte_size / 4) as usize;
            let out = std::slice::from_raw_parts_mut(buffer.data.cast::<f32>(), samples);
            shared.render(out, frames as usize);
        }
        0
    }

    impl Output {
        /// Open the default output for frames of `rate` Hz and `channels`
        /// channels, and start it.
        pub fn open(rate: u32, channels: usize) -> Result<Output, String> {
            if default_output().is_none() {
                return Err("the Mac has no output device".into());
            }
            let mut unit = Unit::new(DEFAULT_OUTPUT)?;
            let shared = Box::new(OutShared::new(rate, channels));
            unit.set(STREAM_FORMAT, SCOPE_INPUT, 0, &float_format(f64::from(rate), channels))?;
            let callback = AURenderCallbackStruct {
                input_proc: render,
                input_proc_ref_con: (&*shared as *const OutShared).cast_mut().cast(),
            };
            unit.set(SET_RENDER_CALLBACK, SCOPE_INPUT, 0, &callback)?;
            unit.start()?;
            Ok(Output { _unit: unit, shared })
        }

        pub fn shared(&self) -> &OutShared {
            &self.shared
        }
    }

    /// A device's input, delivering its frames to its ring.
    pub struct Input {
        _unit: Unit,
        shared: Box<InShared>,
        device: u32,
        rate: u32,
    }

    unsafe extern "C" fn input(
        ref_con: *mut c_void,
        flags: *mut u32,
        time: *const c_void,
        bus: u32,
        frames: u32,
        _data: *mut AudioBufferList,
    ) -> OSStatus {
        // SAFETY: [shared] the input's shared state, which outlives its unit;
        // its buffer, this callback's alone, holds the most frames a call
        // brings.
        unsafe {
            let shared = &*(ref_con as *const InShared);
            let buf = &mut *shared.buf.get();
            let samples = frames as usize * shared.channels;
            if samples > buf.len() {
                return 0;
            }
            let mut list = AudioBufferList {
                number_buffers: 1,
                buffers: [AudioBuffer {
                    number_channels: shared.channels as u32,
                    data_byte_size: (samples * 4) as u32,
                    data: buf.as_mut_ptr().cast(),
                }],
            };
            let unit = shared.unit.load(Ordering::Acquire);
            if AudioUnitRender(unit, flags, time, bus, frames, &mut list) == 0 {
                shared.ring.push_frames(&buf[..samples], shared.channels);
            }
        }
        0
    }

    impl Input {
        /// Open device `device`'s input, and start it.
        pub fn open(device: u32) -> Result<Input, String> {
            let mut unit = Unit::new(HAL_OUTPUT)?;
            unit.set(ENABLE_IO, SCOPE_INPUT, 1, &1u32)?;
            unit.set(ENABLE_IO, SCOPE_OUTPUT, 0, &0u32)?;
            unit.set(CURRENT_DEVICE, SCOPE_GLOBAL, 0, &device)?;
            let mut hw = AudioStreamBasicDescription::default();
            unit.get(STREAM_FORMAT, SCOPE_INPUT, 1, &mut hw)?;
            let channels = (hw.channels_per_frame as usize).clamp(1, 8);
            if hw.sample_rate < 1.0 {
                return Err("the input device has no rate".into());
            }
            unit.set(STREAM_FORMAT, SCOPE_OUTPUT, 1, &float_format(hw.sample_rate, channels))?;
            let mut most = 0u32;
            unit.get(MAXIMUM_FRAMES_PER_SLICE, SCOPE_GLOBAL, 0, &mut most)?;
            let most = (most as usize).max(4096);
            let rate = hw.sample_rate.round() as u32;
            let shared = Box::new(InShared {
                ring: Ring::new(rate as usize * channels),
                unit: std::sync::atomic::AtomicPtr::new(unit.unit),
                buf: std::cell::UnsafeCell::new(vec![0.0; most * channels]),
                channels,
            });
            let callback = AURenderCallbackStruct {
                input_proc: input,
                input_proc_ref_con: (&*shared as *const InShared).cast_mut().cast(),
            };
            unit.set(SET_INPUT_CALLBACK, SCOPE_GLOBAL, 0, &callback)?;
            unit.start()?;
            Ok(Input { _unit: unit, shared, device, rate })
        }

        pub fn device(&self) -> u32 {
            self.device
        }

        pub fn rate(&self) -> u32 {
            self.rate
        }

        pub fn channels(&self) -> usize {
            self.shared.channels
        }

        /// The frames delivered since the last read, appended to `out`.
        pub fn read(&self, out: &mut Vec<f32>) {
            let start = out.len();
            out.resize(start + self.shared.ring.len(), 0.0);
            let n = self.shared.ring.pop(&mut out[start..]);
            out.truncate(start + n / self.shared.channels * self.shared.channels);
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod stand_in {
    use super::*;

    /// No devices here.
    pub fn default_input() -> Option<u32> {
        None
    }

    /// No devices here.
    pub fn default_output() -> Option<u32> {
        None
    }

    /// An output never opens here.
    pub struct Output {
        shared: OutShared,
    }

    impl Output {
        pub fn open(_rate: u32, _channels: usize) -> Result<Output, String> {
            Err("sound devices are the Mac's".into())
        }

        pub fn shared(&self) -> &OutShared {
            &self.shared
        }
    }

    /// An input never opens here.
    pub struct Input {
        shared: InShared,
    }

    impl Input {
        pub fn open(_device: u32) -> Result<Input, String> {
            Err("sound devices are the Mac's".into())
        }

        pub fn device(&self) -> u32 {
            0
        }

        pub fn rate(&self) -> u32 {
            48_000
        }

        pub fn channels(&self) -> usize {
            self.shared.channels
        }

        pub fn read(&self, out: &mut Vec<f32>) {
            let _ = (out, &self.shared.ring);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A render call takes what the ring holds and plays silence for the
    /// rest, counting both.
    #[test]
    fn render_takes_from_the_ring() {
        let s = OutShared::new(10, 2);
        s.ring.push(&[0.5; 6]);
        let mut out = [1.0f32; 8];
        s.render(&mut out, 4);
        assert_eq!(out, [0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.0, 0.0]);
        assert_eq!((s.consumed(), s.calls(), s.burst(), s.queued()), (3, 1, 4, 0));
    }
}
