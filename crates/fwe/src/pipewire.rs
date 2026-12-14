//! fwe's PipeWire tunnel module (`tools/pipewire/`), which fwe shows in a
//! Linux root's PipeWire module directory ([`fwe_kernel::pipewire`]): where
//! its file comes from, the first time a program looks for it.
//!
//! Where `FWE_PIPEWIRE` names a directory, from there (as
//! `tools/pipewire/build.py` makes one); else from fwe's release of the
//! same version, an archive on its release page checked against the
//! SHA-256 the release lists beside it and kept in the user's cache from
//! then on ([`crate::release`]).

use std::path::{Path, PathBuf};

/// The environment variable naming a directory of a build made locally.
pub const LOCAL_ENV: &str = "FWE_PIPEWIRE";

/// The environment variable naming where release archives are fetched
/// from, in place of fwe's release pages (a mirror; `file://` too).
pub const RELEASES_ENV: &str = "FWE_PIPEWIRE_RELEASES";

/// The directory holding the module: from `FWE_PIPEWIRE`, or fetched from
/// the release of this fwe's version into the cache.
pub fn locate() -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os(LOCAL_ENV) {
        let d = PathBuf::from(dir);
        return complete(&d).map(|()| d).map_err(|e| format!("{LOCAL_ENV}: {e}"));
    }
    let releases = std::env::var(RELEASES_ENV).unwrap_or_else(|_| crate::release::RELEASES.into());
    let home = std::env::var_os("HOME").ok_or("HOME is not set: no cache directory")?;
    let cache = PathBuf::from(home).join("Library/Caches/fwe/pipewire");
    fetched(&releases, &cache, env!("CARGO_PKG_VERSION"))
}

/// `Ok` if `dir` holds the module.
fn complete(dir: &Path) -> Result<(), String> {
    let module = dir.join(std::str::from_utf8(fwe_kernel::pipewire::MODULE).unwrap_or_default());
    if !module.is_file() {
        return Err(format!("{} holds no {}", dir.display(), module.display()));
    }
    Ok(())
}

/// The archive of release `version`.
pub fn archive_name(version: &str) -> String {
    format!("fwe-{version}-pipewire.tar.gz")
}

/// The file of the archive's SHA-256 in release `version`, as `shasum -a
/// 256` writes it.
pub fn sums_name(version: &str) -> String {
    format!("fwe-{version}-pipewire.sha256")
}

/// The module's directory from release `version` at `releases`, kept in
/// `cache` (`<cache>/<version>`): fetched once ([`crate::release::fetched`]).
fn fetched(releases: &str, cache: &Path, version: &str) -> Result<PathBuf, String> {
    let archive = crate::release::Archive {
        what: "PipeWire's tunnel module".into(),
        name: archive_name(version),
        sums: sums_name(version),
        complete,
    };
    crate::release::fetched(&archive, releases, version, &cache.join(version))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::{run, sha256};
    use std::process::Command;

    /// The module's archive is fetched, checked and kept, then found in the
    /// cache without fetching.
    #[test]
    fn the_module_is_fetched_once_and_kept() {
        let base = std::env::temp_dir().join(format!("fwe-pipewire-fetch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (rel, cache, src) =
            (base.join("releases/v9.9.9"), base.join("cache"), base.join("src"));
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&rel).unwrap();
        let module = std::str::from_utf8(fwe_kernel::pipewire::MODULE).unwrap();
        std::fs::write(src.join(module), b"module").unwrap();
        let archive = rel.join(archive_name("9.9.9"));
        run(Command::new("tar").arg("-czf").arg(&archive).arg("-C").arg(&src).arg(module), "tar")
            .unwrap();
        let sum = sha256(&archive).unwrap();
        std::fs::write(rel.join(sums_name("9.9.9")), format!("{sum}  {}\n", archive_name("9.9.9")))
            .unwrap();
        let releases = format!("file://{}", base.join("releases").display());
        let dir = fetched(&releases, &cache, "9.9.9").unwrap();
        assert_eq!(dir, cache.join("9.9.9"));
        assert_eq!(std::fs::read(dir.join(module)).unwrap(), b"module");
        std::fs::remove_dir_all(base.join("releases")).unwrap();
        assert_eq!(fetched(&releases, &cache, "9.9.9").unwrap(), dir);
        let _ = std::fs::remove_dir_all(&base);
    }
}
