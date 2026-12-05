//! A program run in gVisor: `--gvisor`, `--runsc` and `--runsc-patched`.
//!
//! fwe runs the program through gVisor's `runsc do`, which runs it in a
//! sandbox of gVisor's own kernel (its Sentry, on the systrap platform),
//! with the root filesystem the program would have had. Two builds of
//! runsc exist, and the backend decides which can run:
//!
//! - upstream gVisor, unmodified, which runs on 4 KiB pages only: in the
//!   VM (`--vm`), whose pages are 4 KiB;
//! - gVisor's 16 KiB port (`tools/gvisor/asahi-16k.patch`, as Linux on
//!   Apple Silicon needs it), which runs on fwe's own 16 KiB pages natively
//!   and on 4 KiB pages in the VM.
//!
//! `--gvisor` takes the one the backend runs best: the port natively,
//! upstream in the VM. `--runsc` and `--runsc-patched` name a build
//! themselves; upstream natively is refused, as nothing could run it.
//!
//! The builds come from fwe's release of the same version, as archives on
//! its release page, each checked against the SHA-256 the release lists
//! beside them and kept in the user's cache directory from then on; or,
//! where `FWE_GVISOR` names a directory, from there (`upstream/` and
//! `asahi-16k/`, each as `tools/gvisor/build.py` makes one). The build's
//! directory is shown to the program read-only at [`POINT`], in a mount
//! namespace of its own, and runsc runs from there, finding its Sentry
//! and helpers beside itself.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// A build of gVisor's runsc.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Build {
    /// Upstream gVisor, unmodified: 4 KiB pages only.
    Upstream,
    /// The 16 KiB port.
    Port,
}

impl Build {
    /// Its name: its directory's under `FWE_GVISOR`, and its archive's.
    pub fn name(self) -> &'static str {
        match self {
            Build::Upstream => "upstream",
            Build::Port => "asahi-16k",
        }
    }
}

/// An option that asks for gVisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    /// `--gvisor`: the build the backend runs best.
    Gvisor,
    /// `--runsc`: upstream.
    Runsc,
    /// `--runsc-patched`: the 16 KiB port.
    RunscPatched,
}

impl Asked {
    /// The option itself.
    pub fn flag(self) -> &'static str {
        match self {
            Asked::Gvisor => "--gvisor",
            Asked::Runsc => "--runsc",
            Asked::RunscPatched => "--runsc-patched",
        }
    }

    /// The option `arg` is, if it is one of these.
    pub fn of(arg: &[u8]) -> Option<Asked> {
        Some(match arg {
            b"--gvisor" => Asked::Gvisor,
            b"--runsc" => Asked::Runsc,
            b"--runsc-patched" => Asked::RunscPatched,
            _ => return None,
        })
    }
}

/// The build `asked` names, with the program in the VM (`vm`) or not:
/// none for none asked; an error for more than one, or for upstream
/// natively.
pub fn choose(asked: &[Asked], vm: bool) -> Result<Option<Build>, String> {
    match asked {
        [] => Ok(None),
        [Asked::Gvisor] if vm => Ok(Some(Build::Upstream)),
        [Asked::Gvisor] | [Asked::RunscPatched] => Ok(Some(Build::Port)),
        [Asked::Runsc] if vm => Ok(Some(Build::Upstream)),
        [Asked::Runsc] => Err("--runsc is upstream gVisor, which runs on 4 KiB pages only, \
             and fwe's pages are 16 KiB: add --vm (its pages are 4 KiB), or run gVisor's \
             16 KiB port with --gvisor or --runsc-patched"
            .into()),
        [a, b, ..] => Err(format!("{} and {} each choose a gVisor: give one", a.flag(), b.flag())),
    }
}

/// The guest path the build's directory is shown at: a name in `/`, as
/// [`fwe_kernel::Fs::bind_host_read_only`] takes no point below a
/// directory the root lacks.
pub const POINT: &[u8] = b"/.fwe-gvisor";

/// The environment variable naming a directory of builds made locally.
pub const LOCAL_ENV: &str = "FWE_GVISOR";

/// The environment variable naming where release archives are fetched
/// from, in place of fwe's release pages (a mirror; `file://` too).
pub const RELEASES_ENV: &str = "FWE_GVISOR_RELEASES";

/// Where fwe's releases keep their files: `<this>/v<version>/<file>`.
const RELEASES: &str = "https://github.com/e6qu/fun-with-emulators/releases/download";

/// The directory of `build`: from `FWE_GVISOR`, or fetched from the
/// release of this fwe's version into the cache.
pub fn locate(build: Build) -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os(LOCAL_ENV) {
        let d = PathBuf::from(dir).join(build.name());
        return complete(&d).map(|()| d).map_err(|e| format!("{LOCAL_ENV}: {e}"));
    }
    let releases = std::env::var(RELEASES_ENV).unwrap_or_else(|_| RELEASES.into());
    let home = std::env::var_os("HOME").ok_or("HOME is not set: no cache directory")?;
    let cache = PathBuf::from(home).join("Library/Caches/fwe/gvisor");
    fetched(build, &releases, &cache, env!("CARGO_PKG_VERSION"))
}

/// `Ok` if `dir` holds a build: runsc and the directory of its Sentry and
/// helpers.
fn complete(dir: &Path) -> Result<(), String> {
    if !dir.join("runsc").is_file() || !dir.join("gvisor-bin").is_dir() {
        return Err(format!("{} holds no runsc and gvisor-bin", dir.display()));
    }
    Ok(())
}

/// `Ok` if `root`, the guest's root, has the dynamic linker runsc in
/// `dir` names as its interpreter: a build's runsc is a Go PIE, which
/// relocates itself only through one (musl's, in an Alpine root; `apk add
/// musl` or an Alpine root elsewhere).
pub fn runnable_in(dir: &Path, root: &Path) -> Result<(), String> {
    use std::io::Read;
    let runsc = dir.join("runsc");
    let mut f = std::fs::File::open(&runsc).map_err(|e| format!("{}: {e}", runsc.display()))?;
    let len = f.metadata().map_err(|e| format!("{}: {e}", runsc.display()))?.len();
    let mut head = vec![0u8; 64 * 1024];
    let mut got = 0;
    while got < head.len() {
        match f.read(&mut head[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) => return Err(format!("{}: {e}", runsc.display())),
        }
    }
    let h = fwe_elf::Head::parse(&head[..got], len)
        .map_err(|e| format!("{}: {e:?}", runsc.display()))?;
    let Some(interp) = h.interpreter() else { return Ok(()) };
    let interp = String::from_utf8_lossy(interp).into_owned();
    // In the root, as the guest finds it (a symbolic link there counts:
    // its target is the root's, not the host's).
    if root.join(interp.trim_start_matches('/')).symlink_metadata().is_err() {
        return Err(format!(
            "runsc needs {interp}, musl's dynamic linker, which {} lacks (an Alpine root has it)",
            root.display()
        ));
    }
    Ok(())
}

/// The archive of `build` in release `version`.
pub fn archive_name(build: Build, version: &str) -> String {
    format!("fwe-{version}-gvisor-{}.tar.gz", build.name())
}

/// The file of the archives' SHA-256s in release `version`, as `shasum -a
/// 256` writes them.
pub fn sums_name(version: &str) -> String {
    format!("fwe-{version}-gvisor.sha256")
}

/// The directory of `build` from release `version` at `releases`, kept in
/// `cache` (`<cache>/<version>/<build>`): fetched once, its archive
/// checked against the SHA-256 the release lists, unpacked, and put in
/// place whole (a directory there is always complete).
fn fetched(build: Build, releases: &str, cache: &Path, version: &str) -> Result<PathBuf, String> {
    let dir = cache.join(version).join(build.name());
    if complete(&dir).is_ok() {
        return Ok(dir);
    }
    let parent = dir.parent().ok_or("no cache directory")?;
    std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    // A directory of this process's own: another fwe fetching at once
    // works in its own.
    let work = parent.join(format!(".fetch-{}-{}", build.name(), std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
    let r = fetch_into(build, releases, version, &work, &dir);
    let _ = std::fs::remove_dir_all(&work);
    r.map(|()| dir)
}

fn fetch_into(
    build: Build,
    releases: &str,
    version: &str,
    work: &Path,
    dir: &Path,
) -> Result<(), String> {
    let (archive, sums) = (archive_name(build, version), sums_name(version));
    let base = format!("{}/v{version}", releases.trim_end_matches('/'));
    eprintln!("fwe: fetching gVisor's runsc ({}) from {base}", build.name());
    download(&format!("{base}/{sums}"), &work.join(&sums))?;
    let listed = std::fs::read_to_string(work.join(&sums)).map_err(|e| format!("{sums}: {e}"))?;
    let want = listed
        .lines()
        .filter_map(|l| l.split_once("  "))
        .find(|&(_, name)| name == archive)
        .map(|(sum, _)| sum.to_owned())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| format!("{sums} lists no SHA-256 of {archive}"))?;
    let file = work.join(&archive);
    download(&format!("{base}/{archive}"), &file)?;
    let got = sha256(&file)?;
    if !got.eq_ignore_ascii_case(&want) {
        return Err(format!("{archive}: SHA-256 {got}, but the release lists {want}"));
    }
    let unpacked = work.join("unpacked");
    std::fs::create_dir(&unpacked).map_err(|e| format!("{}: {e}", unpacked.display()))?;
    run(Command::new("tar").arg("-xzf").arg(&file).arg("-C").arg(&unpacked), "tar")?;
    complete(&unpacked).map_err(|e| format!("{archive}: {e}"))?;
    // Whole, at once; another fwe's that got there first is as good.
    if std::fs::rename(&unpacked, dir).is_err() && complete(dir).is_err() {
        return Err(format!("{} could not be put in place", dir.display()));
    }
    Ok(())
}

/// Fetch `url` into `out` with the host's `curl`, following redirects
/// (a release's files are served from elsewhere), over HTTPS (or a local
/// file). A connection not made in 30 s, or a transfer slower than 1 KiB/s
/// for a minute, fails it (after its retries), never hangs it.
fn download(url: &str, out: &Path) -> Result<(), String> {
    run(
        Command::new("curl")
            .args(["-fsSL", "--proto", "=https,file", "--retry", "3", "--retry-all-errors"])
            .args(["--connect-timeout", "30", "--speed-limit", "1024", "--speed-time", "60"])
            .arg("-o")
            .arg(out)
            .arg(url),
        &format!("fetching {url}"),
    )
}

/// The SHA-256 of `file`, in hex, by the host's `shasum`.
fn sha256(file: &Path) -> Result<String, String> {
    let out = Command::new("shasum")
        .args(["-a", "256"])
        .arg(file)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("shasum: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    match text.split_whitespace().next() {
        Some(h) if out.status.success() && h.len() == 64 => Ok(h.to_owned()),
        _ => Err(format!("shasum {}: {}", file.display(), String::from_utf8_lossy(&out.stderr))),
    }
}

/// Run `cmd`; its failure is an error naming `what`, with what it said.
fn run(cmd: &mut Command, what: &str) -> Result<(), String> {
    let out = cmd.stdin(Stdio::null()).output().map_err(|e| format!("{what}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!("{what}: {} {}", out.status, String::from_utf8_lossy(&out.stderr).trim()))
}

/// The sandbox's network `--gvisor-network` names: `none` (loopback
/// alone) or `host` (the host's sockets, through fwe's). gVisor's own
/// network stack (`sandbox`) is refused: it sends and receives the
/// sandbox's packets on its `veth` end through a packet socket
/// (`AF_PACKET`), which fwe has none of.
pub fn network(mode: &str) -> Result<&'static str, String> {
    match mode {
        "none" => Ok("none"),
        "host" => Ok("host"),
        "sandbox" => {
            Err("--gvisor-network=sandbox: gVisor's own network stack needs packet sockets \
             (AF_PACKET), which fwe has none of; none or host"
                .into())
        }
        m => Err(format!("--gvisor-network={m}: none or host")),
    }
}

/// The guest's arguments for running `program` (with its arguments) in
/// gVisor: runsc, at its guest path, with `network` its sandbox's network
/// (runsc's `--network`), its debug log in guest directory `debug_log` if
/// one is given (runsc's `--debug --debug-log`, a file for each of its
/// processes), on the systrap platform, its `do`.
///
/// The host's network is runsc's rootless mode's (`--rootless`): only
/// there does `runsc do` give the sandbox its caller's network; as root
/// it makes the sandbox a network of its own behind a `veth` pair and NAT.
/// In that mode the sandbox runs as `nobody` in a user namespace of its
/// own.
pub fn argv(network: &str, debug_log: Option<&str>, program: Vec<OsString>) -> Vec<OsString> {
    let mut runsc = POINT.to_vec();
    runsc.extend_from_slice(b"/runsc");
    let mut v: Vec<OsString> = vec![std::os::unix::ffi::OsStringExt::from_vec(runsc)];
    if network == "host" {
        v.push("--rootless".into());
    }
    v.push(format!("--network={network}").into());
    if let Some(dir) = debug_log {
        v.push("--debug".into());
        v.push(format!("--debug-log={}/", dir.trim_end_matches('/')).into());
    }
    v.extend(["--platform=systrap".into(), "do".into()]);
    v.extend(program);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An arm64 PIE whose interpreter is `interp`: its ELF header, a
    /// `PT_INTERP` and a `PT_LOAD` of the whole file, then the path.
    fn pie_with_interpreter(interp: &str) -> Vec<u8> {
        let path = [interp.as_bytes(), b"\0"].concat();
        let at = 64 + 2 * 56;
        let len = (at + path.len()) as u64;
        let mut f = Vec::new();
        f.extend_from_slice(b"\x7fELF\x02\x01\x01");
        f.resize(16, 0);
        f.extend_from_slice(&3u16.to_le_bytes()); // ET_DYN
        f.extend_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        f.extend_from_slice(&1u32.to_le_bytes());
        f.extend_from_slice(&0u64.to_le_bytes()); // entry
        f.extend_from_slice(&64u64.to_le_bytes()); // phoff
        f.extend_from_slice(&0u64.to_le_bytes()); // shoff
        f.extend_from_slice(&0u32.to_le_bytes());
        for v in [64u16, 56, 2, 64, 0, 0] {
            f.extend_from_slice(&v.to_le_bytes());
        }
        for (kind, flags, off, size) in [(3u32, 4u32, at as u64, path.len() as u64), (1, 5, 0, len)]
        {
            f.extend_from_slice(&kind.to_le_bytes());
            f.extend_from_slice(&flags.to_le_bytes());
            for v in [off, off, off, size, size, 1] {
                f.extend_from_slice(&v.to_le_bytes());
            }
        }
        f.extend_from_slice(&path);
        f
    }

    /// runsc runs only in a root that has its interpreter (as a file or a
    /// symbolic link of the root's).
    #[test]
    fn runsc_needs_its_interpreter_in_the_root() {
        let base = std::env::temp_dir().join(format!("fwe-gvisor-interp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (build, alpine, debian) =
            (base.join("build"), base.join("alpine"), base.join("debian"));
        for d in [&build, &alpine.join("lib"), &debian.join("lib")] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(build.join("runsc"), pie_with_interpreter("/lib/ld-musl-aarch64.so.1"))
            .unwrap();
        std::os::unix::fs::symlink(
            "/lib/libc.musl-aarch64.so.1",
            alpine.join("lib/ld-musl-aarch64.so.1"),
        )
        .unwrap();
        let ok = runnable_in(&build, &alpine);
        let refused = runnable_in(&build, &debian);
        std::fs::remove_dir_all(&base).unwrap();
        assert_eq!(ok, Ok(()));
        assert!(refused.unwrap_err().contains("/lib/ld-musl-aarch64.so.1"));
    }

    /// The networks `--gvisor-network` takes, and those it refuses.
    #[test]
    fn the_network_is_none_or_the_hosts() {
        assert_eq!(network("none"), Ok("none"));
        assert_eq!(network("host"), Ok("host"));
        assert!(network("sandbox").unwrap_err().contains("AF_PACKET"));
        assert!(network("bridge").is_err());
        assert!(network("").is_err());
    }

    /// Each option, natively and in the VM, as the module documents.
    #[test]
    fn the_build_follows_the_option_and_the_backend() {
        use Asked::*;
        assert_eq!(choose(&[], false), Ok(None));
        assert_eq!(choose(&[Gvisor], false), Ok(Some(Build::Port)));
        assert_eq!(choose(&[Gvisor], true), Ok(Some(Build::Upstream)));
        assert_eq!(choose(&[RunscPatched], false), Ok(Some(Build::Port)));
        assert_eq!(choose(&[RunscPatched], true), Ok(Some(Build::Port)));
        assert_eq!(choose(&[Runsc], true), Ok(Some(Build::Upstream)));
        let native = choose(&[Runsc], false).unwrap_err();
        assert!(native.contains("--vm") && native.contains("--runsc-patched"), "{native}");
        for two in [[Gvisor, Runsc], [Runsc, RunscPatched], [Gvisor, Gvisor]] {
            assert!(choose(&two, true).is_err(), "{two:?}");
        }
    }

    /// A release's archive is fetched, checked, unpacked and kept, and
    /// later found in the cache without fetching; one whose SHA-256 is not
    /// the one listed is refused and nothing is kept.
    #[test]
    fn a_release_archive_is_checked_before_it_is_kept() {
        let base = std::env::temp_dir().join(format!("fwe-gvisor-fetch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (rel, cache, src) =
            (base.join("releases/v9.9.9"), base.join("cache"), base.join("src"));
        std::fs::create_dir_all(src.join("gvisor-bin")).unwrap();
        std::fs::create_dir_all(&rel).unwrap();
        std::fs::write(src.join("runsc"), b"runsc").unwrap();
        std::fs::write(src.join("gvisor-bin/gvisor_sentry"), b"sentry").unwrap();
        let archive = rel.join(archive_name(Build::Port, "9.9.9"));
        run(
            Command::new("tar")
                .arg("-czf")
                .arg(&archive)
                .arg("-C")
                .arg(&src)
                .args(["runsc", "gvisor-bin"]),
            "tar",
        )
        .unwrap();
        let sum = sha256(&archive).unwrap();
        let sums = rel.join(sums_name("9.9.9"));
        let releases = format!("file://{}", base.join("releases").display());
        // Wrong first: refused, nothing kept.
        std::fs::write(
            &sums,
            format!("{}  {}\n", "0".repeat(64), archive_name(Build::Port, "9.9.9")),
        )
        .unwrap();
        let e = fetched(Build::Port, &releases, &cache, "9.9.9").unwrap_err();
        assert!(e.contains("SHA-256"), "{e}");
        assert!(!cache.join("9.9.9/asahi-16k").exists());
        // Listed right: kept.
        std::fs::write(&sums, format!("{sum}  {}\n", archive_name(Build::Port, "9.9.9"))).unwrap();
        let dir = fetched(Build::Port, &releases, &cache, "9.9.9").unwrap();
        assert_eq!(std::fs::read(dir.join("gvisor-bin/gvisor_sentry")).unwrap(), b"sentry");
        // Then from the cache, with the release gone.
        std::fs::remove_dir_all(base.join("releases")).unwrap();
        assert_eq!(fetched(Build::Port, &releases, &cache, "9.9.9").unwrap(), dir);
        // Upstream was never released here.
        assert!(fetched(Build::Upstream, &releases, &cache, "9.9.9").is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn runsc_runs_the_program_with_do() {
        let words = |v: Vec<OsString>| -> Vec<String> {
            v.iter().map(|a| a.to_str().unwrap().to_owned()).collect()
        };
        let v = words(argv("none", None, vec!["/bin/echo".into(), "hi".into()]));
        assert_eq!(
            v,
            ["/.fwe-gvisor/runsc", "--network=none", "--platform=systrap", "do", "/bin/echo", "hi"]
        );
        // The host's network is the rootless mode's.
        let v = words(argv("host", None, vec!["/bin/true".into()]));
        assert_eq!(
            v,
            [
                "/.fwe-gvisor/runsc",
                "--rootless",
                "--network=host",
                "--platform=systrap",
                "do",
                "/bin/true"
            ]
        );
        let v = words(argv("none", Some("/tmp/runsc"), vec!["/bin/true".into()]));
        assert_eq!(
            v,
            [
                "/.fwe-gvisor/runsc",
                "--network=none",
                "--debug",
                "--debug-log=/tmp/runsc/",
                "--platform=systrap",
                "do",
                "/bin/true"
            ]
        );
    }
}
