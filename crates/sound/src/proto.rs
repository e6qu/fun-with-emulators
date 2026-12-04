//! PulseAudio's native protocol, as libpulse 17 speaks it: its version,
//! commands, errors and the numbers its structures carry
//! (`src/pulsecore/native-common.h`, `src/pulse/def.h` and
//! `src/pulse/sample.h` of PulseAudio's sources).

/// The protocol version fwe's server speaks: PulseAudio 15's and later.
/// The version word's top bits are flags: shared memory and memfds offered.
pub const VERSION: u32 = 35;
pub const VERSION_MASK: u32 = 0x0000_ffff;

/// The oldest client version served: 13 (PulseAudio 0.9.11), from which
/// streams and clients carry property lists.
pub const OLDEST: u32 = 13;

/// "No index", and the tag of a message the server sends of its own.
pub const INVALID: u32 = u32::MAX;

/// A cookie's length, as `AUTH` sends it.
pub const COOKIE_LEN: usize = 256;

/// The commands, numbered as PulseAudio numbers them.
pub mod cmd {
    pub const ERROR: u32 = 0;
    pub const REPLY: u32 = 2;
    pub const CREATE_PLAYBACK_STREAM: u32 = 3;
    pub const DELETE_PLAYBACK_STREAM: u32 = 4;
    pub const CREATE_RECORD_STREAM: u32 = 5;
    pub const DELETE_RECORD_STREAM: u32 = 6;
    pub const EXIT: u32 = 7;
    pub const AUTH: u32 = 8;
    pub const SET_CLIENT_NAME: u32 = 9;
    pub const LOOKUP_SINK: u32 = 10;
    pub const LOOKUP_SOURCE: u32 = 11;
    pub const DRAIN_PLAYBACK_STREAM: u32 = 12;
    pub const STAT: u32 = 13;
    pub const GET_PLAYBACK_LATENCY: u32 = 14;
    pub const CREATE_UPLOAD_STREAM: u32 = 15;
    pub const DELETE_UPLOAD_STREAM: u32 = 16;
    pub const FINISH_UPLOAD_STREAM: u32 = 17;
    pub const PLAY_SAMPLE: u32 = 18;
    pub const REMOVE_SAMPLE: u32 = 19;
    pub const GET_SERVER_INFO: u32 = 20;
    pub const GET_SINK_INFO: u32 = 21;
    pub const GET_SINK_INFO_LIST: u32 = 22;
    pub const GET_SOURCE_INFO: u32 = 23;
    pub const GET_SOURCE_INFO_LIST: u32 = 24;
    pub const GET_MODULE_INFO: u32 = 25;
    pub const GET_MODULE_INFO_LIST: u32 = 26;
    pub const GET_CLIENT_INFO: u32 = 27;
    pub const GET_CLIENT_INFO_LIST: u32 = 28;
    pub const GET_SINK_INPUT_INFO: u32 = 29;
    pub const GET_SINK_INPUT_INFO_LIST: u32 = 30;
    pub const GET_SOURCE_OUTPUT_INFO: u32 = 31;
    pub const GET_SOURCE_OUTPUT_INFO_LIST: u32 = 32;
    pub const GET_SAMPLE_INFO: u32 = 33;
    pub const GET_SAMPLE_INFO_LIST: u32 = 34;
    pub const SUBSCRIBE: u32 = 35;
    pub const SET_SINK_VOLUME: u32 = 36;
    pub const SET_SINK_INPUT_VOLUME: u32 = 37;
    pub const SET_SOURCE_VOLUME: u32 = 38;
    pub const SET_SINK_MUTE: u32 = 39;
    pub const SET_SOURCE_MUTE: u32 = 40;
    pub const CORK_PLAYBACK_STREAM: u32 = 41;
    pub const FLUSH_PLAYBACK_STREAM: u32 = 42;
    pub const TRIGGER_PLAYBACK_STREAM: u32 = 43;
    pub const SET_DEFAULT_SINK: u32 = 44;
    pub const SET_DEFAULT_SOURCE: u32 = 45;
    pub const SET_PLAYBACK_STREAM_NAME: u32 = 46;
    pub const SET_RECORD_STREAM_NAME: u32 = 47;
    pub const KILL_CLIENT: u32 = 48;
    pub const KILL_SINK_INPUT: u32 = 49;
    pub const KILL_SOURCE_OUTPUT: u32 = 50;
    pub const LOAD_MODULE: u32 = 51;
    pub const UNLOAD_MODULE: u32 = 52;
    pub const ADD_AUTOLOAD: u32 = 53;
    pub const REMOVE_AUTOLOAD: u32 = 54;
    pub const GET_AUTOLOAD_INFO: u32 = 55;
    pub const GET_AUTOLOAD_INFO_LIST: u32 = 56;
    pub const GET_RECORD_LATENCY: u32 = 57;
    pub const CORK_RECORD_STREAM: u32 = 58;
    pub const FLUSH_RECORD_STREAM: u32 = 59;
    pub const PREBUF_PLAYBACK_STREAM: u32 = 60;
    pub const REQUEST: u32 = 61;
    pub const OVERFLOW: u32 = 62;
    pub const UNDERFLOW: u32 = 63;
    pub const PLAYBACK_STREAM_KILLED: u32 = 64;
    pub const RECORD_STREAM_KILLED: u32 = 65;
    pub const SUBSCRIBE_EVENT: u32 = 66;
    pub const MOVE_SINK_INPUT: u32 = 67;
    pub const MOVE_SOURCE_OUTPUT: u32 = 68;
    pub const SET_SINK_INPUT_MUTE: u32 = 69;
    pub const SUSPEND_SINK: u32 = 70;
    pub const SUSPEND_SOURCE: u32 = 71;
    pub const SET_PLAYBACK_STREAM_BUFFER_ATTR: u32 = 72;
    pub const SET_RECORD_STREAM_BUFFER_ATTR: u32 = 73;
    pub const UPDATE_PLAYBACK_STREAM_SAMPLE_RATE: u32 = 74;
    pub const UPDATE_RECORD_STREAM_SAMPLE_RATE: u32 = 75;
    pub const UPDATE_RECORD_STREAM_PROPLIST: u32 = 80;
    pub const UPDATE_PLAYBACK_STREAM_PROPLIST: u32 = 81;
    pub const UPDATE_CLIENT_PROPLIST: u32 = 82;
    pub const REMOVE_RECORD_STREAM_PROPLIST: u32 = 83;
    pub const REMOVE_PLAYBACK_STREAM_PROPLIST: u32 = 84;
    pub const REMOVE_CLIENT_PROPLIST: u32 = 85;
    pub const STARTED: u32 = 86;
    pub const EXTENSION: u32 = 87;
    pub const GET_CARD_INFO: u32 = 88;
    pub const GET_CARD_INFO_LIST: u32 = 89;
    pub const SET_CARD_PROFILE: u32 = 90;
    pub const SET_SINK_PORT: u32 = 96;
    pub const SET_SOURCE_PORT: u32 = 97;
    pub const SET_SOURCE_OUTPUT_VOLUME: u32 = 98;
    pub const SET_SOURCE_OUTPUT_MUTE: u32 = 99;
    pub const SET_PORT_LATENCY_OFFSET: u32 = 100;
    pub const SEND_OBJECT_MESSAGE: u32 = 104;
}

/// The errors a reply carries (`pa_error_code_t`).
pub mod err {
    pub const ACCESS: u32 = 1;
    pub const INVALID: u32 = 3;
    pub const NOENTITY: u32 = 5;
    pub const PROTOCOL: u32 = 7;
    pub const BADSTATE: u32 = 15;
    pub const VERSION: u32 = 17;
    pub const TOOLARGE: u32 = 18;
    pub const NOTSUPPORTED: u32 = 19;
    pub const NOEXTENSION: u32 = 21;
    pub const OBSOLETE: u32 = 22;
}

/// A memory block frame's seek modes (`pa_seek_mode_t`), in its flags'
/// low byte.
pub mod seek {
    pub const RELATIVE: u32 = 0;
    pub const ABSOLUTE: u32 = 1;
    pub const RELATIVE_ON_READ: u32 = 2;
    pub const RELATIVE_END: u32 = 3;
}

/// Subscription facilities, event types and masks
/// (`pa_subscription_event_type_t`, `pa_subscription_mask_t`).
pub mod sub {
    pub const SINK: u32 = 0;
    pub const SOURCE: u32 = 1;
    pub const SINK_INPUT: u32 = 2;
    pub const SOURCE_OUTPUT: u32 = 3;
    pub const CLIENT: u32 = 5;
    pub const SAMPLE_CACHE: u32 = 6;
    pub const SERVER: u32 = 7;
    pub const NEW: u32 = 0x00;
    pub const CHANGE: u32 = 0x10;
    pub const REMOVE: u32 = 0x20;
    /// Every facility's bit, `PA_SUBSCRIPTION_MASK_ALL`.
    pub const MASK_ALL: u32 = 0x02ff;
}

/// `PA_VOLUME_NORM`, 100%, and `PA_VOLUME_MAX`.
pub const VOLUME_NORM: u32 = 0x1_0000;
pub const VOLUME_MAX: u32 = u32::MAX / 2;

/// The most channels a sample spec has (`PA_CHANNELS_MAX`), and the
/// highest rate (`PA_RATE_MAX`).
pub const CHANNELS_MAX: u8 = 32;
pub const RATE_MAX: u32 = 48_000 * 16;

/// A sink's and a source's flags: latency queries, decibel volume
/// (`PA_SINK_LATENCY | PA_SINK_DECIBEL_VOLUME`, the same bits for a
/// source).
pub const DEVICE_FLAGS: u32 = 0x0002 | 0x0020;

/// A sink's and a source's states (`pa_sink_state_t`).
pub const STATE_RUNNING: u32 = 0;
pub const STATE_IDLE: u32 = 1;

/// `PA_ENCODING_PCM`.
pub const ENCODING_PCM: u8 = 1;

/// The ways a property list update applies (`pa_update_mode_t`).
pub const UPDATE_SET: u32 = 0;
pub const UPDATE_MERGE: u32 = 1;
pub const UPDATE_REPLACE: u32 = 2;
