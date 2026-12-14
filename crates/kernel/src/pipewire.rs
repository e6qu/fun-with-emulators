//! fwe's PipeWire tunnel module (`tools/pipewire/`: PipeWire's own
//! `module-pulse-tunnel` with fwe's patch, which makes its PulseAudio
//! connection once PipeWire's main loop runs), as a Linux program finds it:
//! [`MODULE`] in the PipeWire module directory of a Debian or Ubuntu root
//! ([`PLACE`]), a file of fwe's that fwe answers itself, as it answers
//! `/etc/drirc` ([`crate::fs`]); the directory's other files stay the
//! rootfs's. A PipeWire configuration loads it by name,
//! `libpipewire-module-fwe-pulse-tunnel`, which PipeWire looks for as
//! `<its module directory>/<name>.so`.
//!
//! The file is found the first time a program looks for it, by the finder
//! fwe's binary sets as it starts ([`set_finder`]): a build named by
//! `FWE_PIPEWIRE`, or the one of fwe's own release, fetched into the
//! user's cache. With none, the name is absent (`ENOENT`), and fwe says
//! why once on its standard error.

use fwe_abi::errno;
use std::path::PathBuf;
use std::sync::OnceLock;

/// The directory a Debian or Ubuntu root's PipeWire loads modules from.
pub const PLACE: &[u8] = b"/usr/lib/aarch64-linux-gnu/pipewire-0.3";
/// The module's file name.
pub const MODULE: &[u8] = b"libpipewire-module-fwe-pulse-tunnel.so";
/// The module's path: [`MODULE`] in [`PLACE`].
pub const PATH: &[u8] =
    b"/usr/lib/aarch64-linux-gnu/pipewire-0.3/libpipewire-module-fwe-pulse-tunnel.so";

/// What finds the host directory holding [`MODULE`]: an error says why
/// there is none.
pub type Finder = fn() -> Result<PathBuf, String>;

static FINDER: OnceLock<Finder> = OnceLock::new();
static FOUND: OnceLock<Option<Vec<u8>>> = OnceLock::new();

/// How the module is found: set once, as fwe starts.
pub fn set_finder(find: Finder) {
    let _ = FINDER.set(find);
}

/// Whether `absolute` names the module at its place ([`PATH`]), under
/// wherever the rootfs is mounted.
pub fn is_module(absolute: &[u8]) -> bool {
    absolute.ends_with(PATH)
}

/// The host directory holding the module: found once, the first time, and
/// `ENOENT` where there is none.
pub fn dir() -> Result<Vec<u8>, i32> {
    use std::os::unix::ffi::OsStringExt;
    FOUND
        .get_or_init(|| match FINDER.get()?() {
            Ok(d) => Some(d.into_os_string().into_vec()),
            Err(e) => {
                eprintln!(
                    "fwe: PipeWire's tunnel module, {}: {e}",
                    String::from_utf8_lossy(MODULE)
                );
                None
            }
        })
        .clone()
        .ok_or(errno::ENOENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The path is the module's name in its place, wherever the rootfs is.
    #[test]
    fn the_module_is_its_name_in_its_place() {
        assert_eq!(PATH, [PLACE, &b"/"[..], MODULE].concat());
        assert!(is_module(PATH));
        assert!(is_module(&[&b"/mnt/root"[..], PATH].concat()));
        assert!(!is_module(
            b"/usr/lib/aarch64-linux-gnu/pipewire-0.3/libpipewire-module-pulse-tunnel.so"
        ));
        assert!(!is_module(b"/usr/lib/pipewire-0.3/libpipewire-module-fwe-pulse-tunnel.so"));
    }
}
