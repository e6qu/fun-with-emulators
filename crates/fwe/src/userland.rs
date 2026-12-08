//! A userland: a directory holding a Linux root filesystem and fwe's own
//! files for it, which `fwe -r DIR [COMMAND]` runs programs in as a Linux
//! login session does.
//!
//! ```text
//! DIR/
//!   fwe.toml   the userland's configuration ([`Config`])
//!   NAME/      the root filesystem (its name is fwe.toml's `root`)
//!   state/     fwe's records: the image the root was pulled from
//!   logs/      what --strace writes, unless --strace-file names a file
//! ```
//!
//! `fwe --pull IMAGE DIR` makes one ([`crate::pull`]), the root named
//! after `DIR`; `fwe -r DIR` pulls one the first time where `DIR`'s name
//! is a distribution's ([`default_image`]).
//!
//! A session ([`session`]) runs as the root's `root` user, with Linux's
//! environment rather than the Mac's: `HOME`, `SHELL`, `USER` and
//! `LOGNAME` from the root's `/etc/passwd`, Linux's default `PATH` (or
//! fwe.toml's `path`), `LANG` `C.UTF-8` (a locale every libc has built in;
//! the Mac's, such as `en_US.UTF-8`, is one a root seldom has), the Mac's
//! `TERM` and `COLORTERM`, then fwe.toml's `[env]` and the command line's
//! `-e NAME=VALUE`. It starts in fwe.toml's `cwd`, else the home. Its
//! command is a program looked up in that `PATH` in the root (a path with
//! a `/` is the root's), one argument with a space in it is a shell
//! command line (`/bin/sh -c`), and none is the user's login shell.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

/// The configuration's file in a userland.
pub const CONFIG: &str = "fwe.toml";

/// Linux's default `PATH`, as Debian's `login` and Docker give it.
pub const LINUX_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// A userland's configuration, `fwe.toml`.
///
/// It is TOML, of which fwe takes comments, `key = "string"` pairs (basic
/// strings with TOML's escapes, or literal ones) and the `[env]` table;
/// any other key, table or form is refused, so that a mistyped key is not
/// silently ignored.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// The image `fwe --pull` makes and updates the root from.
    pub image: Option<String>,
    /// The root filesystem: a directory in the userland's.
    pub root: String,
    /// The directory a session starts in (the root's path).
    pub cwd: Option<String>,
    /// A session's `PATH`.
    pub path: Option<String>,
    /// Variables a session's environment is given, in order.
    pub env: Vec<(String, String)>,
}

impl Config {
    /// The configuration in `text`.
    pub fn parse(text: &str) -> Result<Config, String> {
        let mut config = Config::default();
        let mut root = None;
        let mut in_env = false;
        let mut seen = std::collections::HashSet::new();
        for (n, line) in text.lines().enumerate() {
            let at = |e: String| format!("{CONFIG}, line {}: {e}", n + 1);
            let line = strip_comment(line).map_err(at)?.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(table) = line.strip_prefix('[') {
                match table.strip_suffix(']').map(str::trim) {
                    Some("env") if !in_env => in_env = true,
                    Some("env") => return Err(at("a second [env] table".into())),
                    _ => return Err(at(format!("no table {line} (fwe takes [env])"))),
                }
                continue;
            }
            let (key, value) = line.split_once('=').ok_or_else(|| at("not key = value".into()))?;
            let key = bare_key(key.trim()).map_err(at)?;
            let value = string(value.trim()).map_err(at)?;
            let table = if in_env { "env." } else { "" };
            if !seen.insert(format!("{table}{key}")) {
                return Err(at(format!("{key} is given twice")));
            }
            if in_env {
                config.env.push((key, value));
                continue;
            }
            match key.as_str() {
                "image" => config.image = Some(value),
                "root" => root = Some(value),
                "cwd" => config.cwd = Some(value),
                "path" => config.path = Some(value),
                _ => {
                    return Err(at(format!(
                        "no key {key} (fwe takes image, root, cwd, path and [env])"
                    )));
                }
            }
        }
        let root = root.ok_or_else(|| format!("{CONFIG} names no root"))?;
        let plain = Path::new(&root).components().count() == 1
            && matches!(
                Path::new(&root).components().next(),
                Some(std::path::Component::Normal(_))
            );
        if !plain {
            return Err(format!("{CONFIG}: root {root:?} is not a directory's name"));
        }
        if let Some(cwd) = &config.cwd
            && !cwd.starts_with('/')
        {
            return Err(format!("{CONFIG}: cwd {cwd:?} is not a path from the root"));
        }
        config.root = root;
        Ok(config)
    }

    /// The text of a new userland's configuration: image `image`, root
    /// `root`, and the rest described and left at their defaults.
    pub fn initial(image: &str, root: &str) -> String {
        format!(
            "# fwe's userland: `fwe -r DIR [COMMAND]` runs COMMAND in it (fwe's user guide).\n\
             \n\
             # The image `fwe --pull IMAGE DIR` makes and updates the root from.\n\
             image = {}\n\
             # The root filesystem: a directory beside this file.\n\
             root = {}\n\
             # The directory programs start in (by default, the user's home).\n\
             # cwd = \"/root\"\n\
             # The programs' PATH (by default, Linux's).\n\
             # path = \"{LINUX_PATH}\"\n\
             \n\
             # Variables the programs' environment is given.\n\
             [env]\n\
             # EDITOR = \"vi\"\n",
            quoted(image),
            quoted(root)
        )
    }
}

/// `text` with `image`'s line (`image = ...`, before any table) giving
/// `image`, added after the comments it opens with where it has none.
pub fn with_image(text: &str, image: &str) -> String {
    let line = format!("image = {}", quoted(image));
    let mut out = Vec::new();
    let mut done = false;
    for l in text.lines() {
        let bare = l.trim_start();
        let key = bare.split_once('=').map(|(k, _)| k.trim());
        if !done && bare.starts_with('[') {
            out.push(line.clone());
            done = true;
        }
        if !done && key == Some("image") {
            out.push(line.clone());
            done = true;
            continue;
        }
        out.push(l.to_string());
    }
    if !done {
        out.push(line);
    }
    let mut text = out.join("\n");
    text.push('\n');
    text
}

/// `s` as a TOML basic string.
fn quoted(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `line` without its comment (a `#` outside a string).
fn strip_comment(line: &str) -> Result<&str, String> {
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        match (quote, c) {
            (Some('"'), '\\') if !escaped => {
                escaped = true;
                continue;
            }
            (Some(q), c) if c == q && !escaped => quote = None,
            (None, '"' | '\'') => quote = Some(c),
            (None, '#') => return Ok(&line[..i]),
            _ => {}
        }
        escaped = false;
    }
    match quote {
        Some(_) => Err("a string with no end".into()),
        None => Ok(line),
    }
}

/// A bare key (`A-Za-z0-9_-`), or a quoted one.
fn bare_key(key: &str) -> Result<String, String> {
    if key.starts_with('"') || key.starts_with('\'') {
        return string(key);
    }
    let bare =
        !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !bare {
        return Err(format!("not a key: {key:?}"));
    }
    Ok(key.to_string())
}

/// A TOML string: basic (`"..."`, with escapes) or literal (`'...'`).
fn string(value: &str) -> Result<String, String> {
    if let Some(body) = value.strip_prefix('\'') {
        let body = body.strip_suffix('\'').ok_or("a literal string with no end")?;
        if body.contains('\'') {
            return Err(format!("not a string: {value}"));
        }
        return Ok(body.to_string());
    }
    let body = value
        .strip_prefix('"')
        .and_then(|b| b.strip_suffix('"'))
        .ok_or_else(|| format!("not a string: {value} (fwe takes strings, quoted)"))?;
    let mut out = String::new();
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Err(format!("not a string: {value}")),
            '\\' => {
                let e = chars.next().ok_or("an escape with no character")?;
                match e {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'u' | 'U' => {
                        let n = if e == 'u' { 4 } else { 8 };
                        let hex: String = chars.by_ref().take(n).collect();
                        let c = u32::from_str_radix(&hex, 16)
                            .ok()
                            .filter(|_| hex.len() == n)
                            .and_then(char::from_u32)
                            .ok_or_else(|| format!("not a character: \\{e}{hex}"))?;
                        out.push(c);
                    }
                    e => return Err(format!("no escape \\{e}")),
                }
            }
            c => out.push(c),
        }
    }
    Ok(out)
}

/// A userland: its directory and configuration.
#[derive(Debug)]
pub struct Userland {
    pub dir: PathBuf,
    pub config: Config,
}

impl Userland {
    /// The userland at `dir`.
    pub fn open(dir: &Path) -> Result<Userland, String> {
        let file = dir.join(CONFIG);
        let text = match std::fs::read_to_string(&file) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!(
                    "{} is not a userland (it has no {CONFIG}) and holds files fwe did not \
                     pull: name a new or empty directory, which fwe -r makes a userland, or \
                     run a root filesystem by itself with --root",
                    dir.display()
                ));
            }
            Err(e) => return Err(format!("{}: {e}", file.display())),
        };
        let config = Config::parse(&text)?;
        Ok(Userland { dir: dir.to_path_buf(), config })
    }

    /// Its root filesystem.
    pub fn root(&self) -> PathBuf {
        self.dir.join(&self.config.root)
    }

    /// Its directory of logs.
    pub fn logs(&self) -> PathBuf {
        self.dir.join("logs")
    }
}

/// Userland `dir`'s directory of fwe's records.
pub fn state(dir: &Path) -> PathBuf {
    dir.join("state")
}

/// Whether `dir` is a userland: it has a configuration.
pub fn is_userland(dir: &Path) -> bool {
    dir.join(CONFIG).is_file()
}

/// The image a userland named as `dir` is is made from the first time:
/// the distributions' current releases, by their names.
pub fn default_image(dir: &Path) -> Option<&'static str> {
    match dir.file_name()?.to_str()? {
        "debian" => Some("debian:trixie"),
        "alpine" => Some("alpine:3.24"),
        _ => None,
    }
}

/// What a session runs: the program (a host path in the root), its
/// arguments (the first the program's), the name it is given as
/// `argv[0]`, its environment and the directory it starts in (the root's
/// path).
#[derive(Debug, PartialEq, Eq)]
pub struct Session {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub argv0: OsString,
    pub env: Vec<(String, OsString)>,
    pub cwd: Vec<u8>,
}

/// The home and shell of the root's `root` user (`/etc/passwd`'s; `/root`
/// and `/bin/sh` where it has none).
fn account(root: &Path) -> (String, String) {
    let passwd = std::fs::read_to_string(root.join("etc/passwd")).unwrap_or_default();
    let fields = passwd
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.len() >= 7 && f[2] == "0");
    match fields {
        Some(f) => {
            let home = if f[5].is_empty() { "/" } else { f[5] };
            let shell = if f[6].is_empty() { "/bin/sh" } else { f[6] };
            (home.to_string(), shell.to_string())
        }
        None => ("/root".to_string(), "/bin/sh".to_string()),
    }
}

/// `guest`, a path of the root's, as a host path in `root`.
fn in_root(root: &Path, guest: &str) -> PathBuf {
    root.join(guest.trim_start_matches('/'))
}

/// The session of userland `u` for `command` (none: a login shell), with
/// `extra` (the command line's `-e`) added to its environment last and
/// `host` reading the Mac's environment.
pub fn session(
    u: &Userland,
    command: &[OsString],
    extra: &[(String, String)],
    host: impl Fn(&str) -> Option<OsString>,
) -> Result<Session, String> {
    let root = u.root();
    if !root.is_dir() {
        return Err(format!("{}: the userland's root is missing", root.display()));
    }
    let (home, shell) = account(&root);
    let path = u.config.path.clone().unwrap_or_else(|| LINUX_PATH.to_string());
    let mut env: Vec<(String, OsString)> = vec![
        ("HOME".into(), home.clone().into()),
        ("USER".into(), "root".into()),
        ("LOGNAME".into(), "root".into()),
        ("SHELL".into(), shell.clone().into()),
        ("PATH".into(), path.clone().into()),
        ("LANG".into(), "C.UTF-8".into()),
    ];
    for name in ["TERM", "COLORTERM"] {
        if let Some(v) = host(name) {
            env.push((name.into(), v));
        }
    }
    for (k, v) in u.config.env.iter().chain(extra) {
        env.retain(|(n, _)| n != k);
        env.push((k.clone(), v.into()));
    }
    let cwd = u.config.cwd.clone().unwrap_or(home);
    let name = |p: &str| Path::new(p).file_name().map_or_else(|| p.into(), |n| n.to_os_string());
    let (program, args, argv0) = match command {
        [] => {
            // A login shell, as login(1) starts one: `-` before its name.
            let mut argv0 = OsString::from("-");
            argv0.push(name(&shell));
            (in_root(&root, &shell), Vec::new(), argv0)
        }
        [line] if line.as_bytes().iter().any(u8::is_ascii_whitespace) => (
            in_root(&root, "/bin/sh"),
            vec![OsString::from("-c"), line.clone()],
            OsString::from("sh"),
        ),
        [first, rest @ ..] => {
            let text = first.to_string_lossy();
            let program = if text.starts_with('/') {
                in_root(&root, &text)
            } else if text.contains('/') {
                in_root(&root, &cwd).join(first)
            } else {
                path.split(':')
                    .filter(|d| d.starts_with('/'))
                    .map(|d| in_root(&root, d).join(first))
                    .find(|p| std::fs::symlink_metadata(p).is_ok())
                    .ok_or_else(|| format!("no {text} in the userland's PATH ({path})"))?
            };
            (program, rest.to_vec(), first.clone())
        }
    };
    let mut argv = vec![program.clone().into_os_string()];
    argv.extend(args);
    Ok(Session { program, args: argv, argv0, env, cwd: cwd.into_bytes() })
}

/// `-e`'s `NAME=VALUE`.
pub fn assignment(arg: &OsString) -> Result<(String, String), String> {
    let text = arg.to_str().ok_or("-e takes UTF-8 text")?;
    match text.split_once('=') {
        Some((k, v)) if !k.is_empty() && !k.contains('\0') => Ok((k.to_string(), v.to_string())),
        _ => Err(format!("-e takes NAME=VALUE, not {text:?}")),
    }
}

/// `env` as the guest's `NAME=VALUE` entries.
pub fn entries(env: &[(String, OsString)]) -> Vec<OsString> {
    env.iter()
        .map(|(k, v)| {
            let mut kv = OsString::from(k);
            kv.push("=");
            kv.push(v);
            kv
        })
        .collect()
}

/// A path's bytes as an `OsString`.
pub fn os(bytes: &[u8]) -> OsString {
    OsString::from_vec(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fwe-userland-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_new_configuration_reads_back() {
        let text = Config::initial("debian:trixie", "debian");
        let c = Config::parse(&text).unwrap();
        assert_eq!(c.image.as_deref(), Some("debian:trixie"));
        assert_eq!(c.root, "debian");
        assert_eq!((c.cwd, c.path, c.env), (None, None, Vec::new()));
    }

    #[test]
    fn the_configuration_takes_strings_and_env() {
        let c = Config::parse(
            "root = 'r' # its root\nimage=\"a\\\"b\\u00e9\"\ncwd = \"/w\"\n\n[env]\nX = \"1 # not a comment\"\n\"Y-Z\" = ''\n",
        )
        .unwrap();
        assert_eq!(c.root, "r");
        assert_eq!(c.image.as_deref(), Some("a\"bé"));
        assert_eq!(c.cwd.as_deref(), Some("/w"));
        assert_eq!(
            c.env,
            [("X".into(), "1 # not a comment".into()), ("Y-Z".into(), String::new())]
        );
    }

    #[test]
    fn the_configuration_refuses_what_it_does_not_take() {
        for bad in [
            "root = \"r\"\nimgae = \"x\"\n",
            "root = \"r\"\n[mounts]\n",
            "root = \"r\"\ncwd = 3\n",
            "root = \"r\"\nroot = \"s\"\n",
            "root = \"r\"\n[env]\nX = \"1\"\nX = \"2\"\n",
            "root = \"a/b\"\n",
            "root = \"..\"\n",
            "root = \"r\"\ncwd = \"w\"\n",
            "image = \"x\"\n",
            "root = \"r\nimage = \"x\"\n",
            "root = \"r\" junk\n",
            "root = \"\\q\"\n",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad:?} was taken");
        }
    }

    #[test]
    fn the_image_line_is_replaced_or_added() {
        let text = Config::initial("debian:trixie", "debian");
        let new = with_image(&text, "debian:forky");
        assert_eq!(Config::parse(&new).unwrap().image.as_deref(), Some("debian:forky"));
        assert_eq!(new.lines().count(), text.lines().count());
        let none = with_image("root = \"r\"\n[env]\nX = \"1\"\n", "alpine:3.24");
        assert_eq!(none, "root = \"r\"\nimage = \"alpine:3.24\"\n[env]\nX = \"1\"\n");
        let c = Config::parse(&none).unwrap();
        assert_eq!((c.image.as_deref(), c.env.len()), (Some("alpine:3.24"), 1));
    }

    #[test]
    fn a_session_is_a_linux_login() {
        let dir = scratch("session");
        let root = dir.join("r");
        for d in ["etc", "usr/bin", "bin", "root", "work"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(
            root.join("etc/passwd"),
            "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nroot:x:0:0:root:/root:/bin/bash\n",
        )
        .unwrap();
        std::fs::write(root.join("usr/bin/apt-get"), "").unwrap();
        std::os::unix::fs::symlink("/usr/bin/apt-get", root.join("bin/apt")).unwrap();
        let u = Userland {
            dir: dir.clone(),
            config: Config {
                root: "r".into(),
                env: vec![("EDITOR".into(), "vi".into()), ("LANG".into(), "de_DE.UTF-8".into())],
                ..Config::default()
            },
        };
        let host = |k: &str| (k == "TERM").then(|| OsString::from("xterm-256color"));
        let extra = [("EDITOR".to_string(), "nano".to_string())];

        let s = session(&u, &[OsString::from("apt-get"), "update".into()], &extra, host).unwrap();
        assert_eq!(s.program, root.join("usr/bin/apt-get"));
        assert_eq!(s.args, [root.join("usr/bin/apt-get").into_os_string(), "update".into()]);
        assert_eq!(s.argv0, "apt-get");
        assert_eq!(s.cwd, b"/root");
        let env: Vec<(&str, &str)> =
            s.env.iter().map(|(k, v)| (k.as_str(), v.to_str().unwrap())).collect();
        assert_eq!(
            env,
            [
                ("HOME", "/root"),
                ("USER", "root"),
                ("LOGNAME", "root"),
                ("SHELL", "/bin/bash"),
                ("PATH", LINUX_PATH),
                ("TERM", "xterm-256color"),
                ("LANG", "de_DE.UTF-8"),
                ("EDITOR", "nano"),
            ]
        );

        // A link in the PATH is found as the root has it; a path is the
        // root's; a command line goes to the shell; none is a login shell.
        let s = session(&u, &[OsString::from("apt")], &[], host).unwrap();
        assert_eq!(s.program, root.join("bin/apt"));
        let s = session(&u, &[OsString::from("/usr/bin/apt-get")], &[], host).unwrap();
        assert_eq!(s.program, root.join("usr/bin/apt-get"));
        let s = session(&u, &[OsString::from("apt-get update && ls")], &[], host).unwrap();
        assert_eq!(s.program, root.join("bin/sh"));
        assert_eq!(s.args[1..], [OsString::from("-c"), "apt-get update && ls".into()]);
        let s = session(&u, &[], &[], host).unwrap();
        assert_eq!((s.program, s.argv0), (root.join("bin/bash"), OsString::from("-bash")));
        assert!(session(&u, &[OsString::from("nope")], &[], host).is_err());

        // fwe.toml's directory and PATH.
        let u = Userland {
            dir: dir.clone(),
            config: Config {
                root: "r".into(),
                cwd: Some("/work".into()),
                path: Some("/bin".into()),
                ..Config::default()
            },
        };
        let s = session(&u, &[OsString::from("apt")], &[], host).unwrap();
        assert_eq!(s.cwd, b"/work");
        assert!(session(&u, &[OsString::from("apt-get")], &[], host).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn assignments_name_a_variable() {
        assert_eq!(assignment(&"A=b=c".into()).unwrap(), ("A".into(), "b=c".into()));
        assert!(assignment(&"=b".into()).is_err());
        assert!(assignment(&"Ab".into()).is_err());
    }
}
