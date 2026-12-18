//! Files of fwe's own release that fwe fetches the first time they are
//! needed (gVisor's runsc builds, PipeWire's tunnel module): each an
//! archive on the release page of fwe's own version, checked against the
//! SHA-256 the release lists beside it, unpacked, and kept in the user's
//! cache directory from then on.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Where fwe's releases keep their files: `<this>/v<version>/<file>`.
pub const RELEASES: &str = "https://github.com/e6qu/fun-with-emulators/releases/download";

/// An archive of a release.
pub struct Archive {
    /// What it holds, as fwe says it fetches it.
    pub what: String,
    /// Its file name in the release.
    pub name: String,
    /// The release's file of SHA-256s that lists it, as `shasum -a 256`
    /// writes them.
    pub sums: String,
    /// `Ok` if a directory holds what the archive unpacks to, else why
    /// not.
    pub complete: fn(&Path) -> Result<(), String>,
}

/// `archive` of release `version` at `releases`, unpacked into `dir` (in
/// the cache): fetched once, checked against the SHA-256 the release
/// lists, unpacked, and put in place whole (a directory there is always
/// complete).
pub fn fetched(
    archive: &Archive,
    releases: &str,
    version: &str,
    dir: &Path,
) -> Result<PathBuf, String> {
    if (archive.complete)(dir).is_ok() {
        return Ok(dir.to_path_buf());
    }
    let parent = dir.parent().ok_or("no cache directory")?;
    let leaf = dir.file_name().ok_or("no cache directory")?.to_string_lossy().into_owned();
    std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    // A directory of this process's own: another fwe fetching at once
    // works in its own.
    let work = parent.join(format!(".fetch-{leaf}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
    let r = fetch_into(archive, releases, version, &work, dir);
    let _ = std::fs::remove_dir_all(&work);
    r.map(|()| dir.to_path_buf())
}

fn fetch_into(
    archive: &Archive,
    releases: &str,
    version: &str,
    work: &Path,
    dir: &Path,
) -> Result<(), String> {
    let (name, sums) = (&archive.name, &archive.sums);
    let base = format!("{}/v{version}", releases.trim_end_matches('/'));
    eprintln!("fwe: fetching {} from {base}", archive.what);
    download(&format!("{base}/{sums}"), &work.join(sums))?;
    let listed = std::fs::read_to_string(work.join(sums)).map_err(|e| format!("{sums}: {e}"))?;
    let want = listed
        .lines()
        .filter_map(|l| l.split_once("  "))
        .find(|&(_, n)| n == name)
        .map(|(sum, _)| sum.to_owned())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| format!("{sums} lists no SHA-256 of {name}"))?;
    let file = work.join(name);
    download(&format!("{base}/{name}"), &file)?;
    let got = sha256(&file)?;
    if !got.eq_ignore_ascii_case(&want) {
        return Err(format!("{name}: SHA-256 {got}, but the release lists {want}"));
    }
    let unpacked = work.join("unpacked");
    std::fs::create_dir(&unpacked).map_err(|e| format!("{}: {e}", unpacked.display()))?;
    run(Command::new("tar").arg("-xzf").arg(&file).arg("-C").arg(&unpacked), "tar")?;
    (archive.complete)(&unpacked).map_err(|e| format!("{name}: {e}"))?;
    // Whole, at once; another fwe's that got there first is as good.
    if std::fs::rename(&unpacked, dir).is_err() && (archive.complete)(dir).is_err() {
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
pub(crate) fn sha256(file: &Path) -> Result<String, String> {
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
pub(crate) fn run(cmd: &mut Command, what: &str) -> Result<(), String> {
    let out = cmd.stdin(Stdio::null()).output().map_err(|e| format!("{what}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!("{what}: {} {}", out.status, String::from_utf8_lossy(&out.stderr).trim()))
}
