//! `fwe`: run a Linux arm64 executable on macOS.
//!
//! The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
//! "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
//! "OPTIONAL" in this crate's documentation and comments are to be
//! interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only
//! when, they appear in all capitals, as shown here.

#[cfg(target_os = "macos")]
mod alloc;

mod gvisor;
mod json;
mod pipewire;
mod pull;
mod release;
mod tarlist;
mod userland;

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
usage: fwe -r DIR [command [args...]]
       fwe --pull IMAGE DIR
       fwe [options] <program> [args...]

Run Linux arm64 programs on the Mac.

  fwe -r ~/debian              a login shell in the userland ~/debian
  fwe -r ~/debian apt-get update
                               a program of its, found in its PATH
  fwe -r ~/debian 'ls | wc -l' a command line, run by its /bin/sh

A userland is a directory holding a Linux root filesystem and fwe.toml,
its configuration. `fwe -r ~/debian` or `fwe -r ~/alpine` makes one the
first time (Debian 13, Alpine 3.24); `fwe --pull IMAGE DIR` makes one of
any image, or updates one. Its programs run as its root user, with a
Linux environment of their own: its HOME and SHELL, Linux's PATH, the
Mac's TERM, fwe.toml's [env] and -e's.

options:
  -r, --userland DIR
               run in userland DIR, as a Linux login session does
  -e, --env NAME=VALUE
               give the program NAME in its environment (after the rest)
  --strace     trace system calls to standard error
  --strace=failures
               trace only the calls that fail, and fwe's notes
  --strace=NAME,...
               trace every call of each NAME (recvmsg, epoll_pwait...),
               with `failures` among them every call that fails
  --strace-file=PATH
               trace to PATH (appended to) instead, every process of the
               run, each line naming its process, the time (UTC) and
               the thread
  --root DIR   use DIR as the guest root filesystem, the program a path
               on the Mac and the environment fwe's
  --pull IMAGE DIR
               fetch a container image's linux/arm64 variant (alpine,
               debian:trixie, ghcr.io/owner/name:tag...) and make userland
               DIR of it (a new or empty directory), or update DIR to it
  --host-info  show host features that affect compatibility
  --probe NAME run one host-behaviour probe (diagnostic; used by CI)
  --hv-spike   check that the hypervisor backend can run here: a tiny guest
               in a VM (see docs/hypervisor.md; Apple Silicon, needs the
               entitlement)
  --vm         run every program in the VM (the hypervisor backend), not
               only those linked below 4 GiB: for programs that map memory
               below 4 GiB themselves, such as Wine (goes first)
  --hv-standin run the hypervisor backend on a software stand-in for
               Hypervisor.framework instead of a real VM (for development
               and tests; needs Unicorn; goes first)
  --hv-record DEST
               record the hypervisor backend's VM calls, synchronously, to
               file:PATH and/or udp:HOST:PORT (comma separated; also
               FWE_HV_RECORD; goes first; see docs/hypervisor.md)
  --gvisor     run the program in gVisor (runsc do, its systrap platform):
               natively gVisor's 16 KiB port, with --vm upstream gVisor.
               With -r, the program is found as the userland's session
               finds it; with --root, it is a path in the root. runsc
               comes from fwe's release (fetched once into
               ~/Library/Caches/fwe) or from FWE_GVISOR, a directory of
               builds
  --runsc      run it in upstream gVisor, which needs --vm (4 KiB pages)
  --runsc-patched
               run it in gVisor's 16 KiB port, natively or with --vm
  --gvisor-network=MODE
               the sandbox's network, runsc's --network: none (loopback
               alone, the default) or host (the Mac's, through fwe, in
               runsc's rootless mode)
  --runsc-debug-log=DIR
               runsc's debug log, a file for each of its processes, in DIR,
               a directory in the root (runsc's --debug --debug-log)
  -h, --help   show this help
  -V, --version
";

fn main() -> ExitCode {
    fwe_kernel::timing::init();
    fwe_kernel::inject::init();
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    // How many of the environment's first entries are fwe's, not the
    // guest's.
    #[cfg(target_os = "macos")]
    let hosts_first = match host_allocator(&mut args) {
        Ok(given) => {
            if given {
                fwe_kernel::room::HOST_ALLOCATOR_ENV.len()
            } else {
                0
            }
        }
        Err(code) => return code,
    };
    #[cfg(not(target_os = "macos"))]
    let hosts_first = 0;
    fwe_native::end_on_panic();
    // Until its handler is in place, a wake another process sends would
    // end this one ([`fwe_kernel::host::hold_wake`]).
    #[cfg(target_os = "macos")]
    fwe_kernel::host::hold_wake(true);
    fwe_native::install_kill_relay();
    fwe_native::remember_exe();
    // These come first, as fwe passes them on to every process it starts
    // for the guest.
    let mut record = std::env::var("FWE_HV_RECORD").ok().filter(|s| !s.is_empty());
    let mut vm = false;
    loop {
        match args.first().map(|a| a.as_bytes()) {
            Some(b"--hv-standin") => {
                args.remove(0);
                if !fwe_native::hv::use_standin() {
                    eprintln!("fwe: --hv-standin needs Apple Silicon macOS");
                    return ExitCode::from(2);
                }
            }
            Some(b"--vm") => {
                args.remove(0);
                vm = true;
            }
            Some(b"--hv-record") if args.len() > 1 => {
                args.remove(0);
                record = Some(args.remove(0).to_string_lossy().into_owned());
            }
            _ => break,
        }
    }
    // Checked after the loop: `--hv-standin` can follow `--vm`.
    if vm {
        if !fwe_native::hv::usable() {
            eprintln!(
                "fwe: --vm needs the hypervisor backend: fwe with the hypervisor \
                 entitlement on a Mac with hypervisor support, or --hv-standin"
            );
            return ExitCode::from(2);
        }
        fwe_native::hv::use_vm_always();
    }
    if let Some(spec) = record
        && let Err(e) = fwe_native::hv::start_recording(&spec)
    {
        eprintln!("fwe: --hv-record: {e}");
        return ExitCode::from(2);
    }
    if args.first().is_some_and(|a| a == "--hv-standin-watch") {
        // The stand-in's watcher of one VM process; not for direct use.
        fwe_native::hv::standin_watch(
            &args.get(1).map(|a| a.to_string_lossy()).unwrap_or_default(),
        );
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        // A process moving into a fresh fwe, and its keeper (see
        // fwe_native::moving); not for direct use.
        if args.first().is_some_and(|a| a == "--move-keeper") {
            fwe_native::moving::keeper();
        }
        if args.first().is_some_and(|a| a == "--move-in") {
            let pid = args.get(1).and_then(|a| a.to_str()?.parse().ok()).unwrap_or(0);
            fwe_native::moving::arrive(pid);
        }
    }
    if args.first().is_some_and(|a| a == "--hv-fork-child") {
        // A fork child of a VM process (see hv::fork); not for direct use.
        fwe_native::hv::fork_child();
    }
    // Anywhere else they would come too late: `--hv-spike --hv-standin`
    // would reach the real framework first.
    if let Some(late) = late_leading_option(&args) {
        eprintln!("fwe: {late} goes before the other options\n{USAGE}");
        return ExitCode::from(2);
    }
    let mut args = args.into_iter().peekable();
    let mut options = fwe_native::Options::default();
    // The host display and the host user's Xauthority file, given by the
    // fwe that re-executes this one.
    let mut host_display: Option<OsString> = None;
    let mut host_authority: Option<OsString> = None;
    // The Mac's sound server and its user's cookie, likewise.
    let mut host_pulse: Option<OsString> = None;
    let mut host_pulse_cookie: Option<OsString> = None;
    // The options asking for gVisor, and its sandbox's network.
    let mut asked: Vec<gvisor::Asked> = Vec::new();
    let mut network = String::from("none");
    let mut debug_log: Option<String> = None;
    // A userland to run in, the command line's variables, and whether the
    // trace has a file named.
    let mut userland_dir: Option<PathBuf> = None;
    let mut extra_env: Vec<(String, String)> = Vec::new();
    let mut trace_file = false;
    while let Some(arg) = args.peek() {
        match arg.as_bytes() {
            a if gvisor::Asked::of(a).is_some() => asked.extend(gvisor::Asked::of(a)),
            a if a.starts_with(b"--gvisor-network=") => {
                let mode = String::from_utf8_lossy(&a[b"--gvisor-network=".len()..]).into_owned();
                match gvisor::network(&mode) {
                    Ok(m) => network = m.into(),
                    Err(e) => {
                        eprintln!("fwe: {e}\n{USAGE}");
                        return ExitCode::from(2);
                    }
                }
            }
            a if a.starts_with(b"--runsc-debug-log=") => {
                let dir = String::from_utf8_lossy(&a[b"--runsc-debug-log=".len()..]).into_owned();
                debug_log = Some(dir);
            }
            a if a == b"--strace" || a.starts_with(b"--strace=") => {
                match fwe_kernel::Tracer::parse(a.strip_prefix(b"--strace=")) {
                    Ok(t) => options.strace = t,
                    Err(e) => {
                        eprintln!("fwe: --strace: {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            a if a.starts_with(b"--strace-file=") => {
                if let Err(e) = fwe_native::trace_to_file(&a[b"--strace-file=".len()..]) {
                    eprintln!("fwe: --strace-file: {e}");
                    return ExitCode::from(2);
                }
                trace_file = true;
            }
            b"-r" | b"--userland" => {
                args.next();
                match args.next() {
                    Some(dir) => userland_dir = Some(PathBuf::from(dir)),
                    None => {
                        eprintln!("fwe: -r needs a directory\n{USAGE}");
                        return ExitCode::from(2);
                    }
                }
                continue;
            }
            b"-e" | b"--env" => {
                args.next();
                match args.next().map(|a| userland::assignment(&a)) {
                    Some(Ok(kv)) => extra_env.push(kv),
                    Some(Err(e)) => {
                        eprintln!("fwe: {e}\n{USAGE}");
                        return ExitCode::from(2);
                    }
                    None => {
                        eprintln!("fwe: -e needs NAME=VALUE\n{USAGE}");
                        return ExitCode::from(2);
                    }
                }
                continue;
            }
            b"--root" => {
                args.next();
                match args.next() {
                    Some(dir) => options.root = Some(PathBuf::from(dir)),
                    None => {
                        eprintln!("fwe: --root needs a directory\n{USAGE}");
                        return ExitCode::from(2);
                    }
                }
                continue;
            }
            // Used when fwe re-executes itself for a guest execve.
            b"--guest-path" => options.guest_path = true,
            b"--cwd"
            | b"--argv0"
            | b"--comm"
            | b"--exec-state"
            | b"--exe-fd"
            | b"--exe-store"
            | b"--user-dir"
            | b"--host-display"
            | b"--host-xauthority"
            | b"--host-pulse"
            | b"--host-pulse-cookie" => {
                let flag = args.next().unwrap();
                let Some(value) = args.next() else {
                    eprintln!("fwe: {} needs a value\n{USAGE}", flag.to_string_lossy());
                    return ExitCode::from(2);
                };
                if flag == "--host-display" {
                    host_display = Some(value);
                } else if flag == "--host-xauthority" {
                    host_authority = Some(value);
                } else if flag == "--host-pulse" {
                    host_pulse = Some(value);
                } else if flag == "--host-pulse-cookie" {
                    host_pulse_cookie = Some(value);
                } else if flag == "--user-dir" {
                    fwe_native::adopt_user_dir(value.as_bytes());
                } else if flag == "--comm" {
                    options.comm = Some(value.as_bytes().to_vec());
                } else if flag == "--cwd" {
                    options.cwd = Some(value.as_bytes().to_vec());
                } else if flag == "--exec-state" {
                    options.exec_state = Some(value.as_bytes().to_vec());
                } else if flag == "--exe-fd" {
                    let Some(fd) = value.to_str().and_then(|v| v.parse().ok()) else {
                        eprintln!("fwe: --exe-fd needs a descriptor number\n{USAGE}");
                        return ExitCode::from(2);
                    };
                    options.exe_fd = Some(fd);
                } else if flag == "--exe-store" {
                    let Some(file) = value.to_str().and_then(fwe_native::parse_exe_store) else {
                        eprintln!("fwe: --exe-store needs a file of the store\n{USAGE}");
                        return ExitCode::from(2);
                    };
                    options.exe_store = Some(file);
                } else {
                    options.argv0 = Some(value);
                }
                continue;
            }
            b"-h" | b"--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            b"--probe" => {
                args.next();
                let name = args.next().unwrap_or_default();
                return match fwe_native::probe(&name.to_string_lossy()) {
                    Ok(r) => {
                        println!("{r}");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("fwe: {e}");
                        ExitCode::from(2)
                    }
                };
            }
            b"--pull" => {
                args.next();
                let (Some(image), Some(dir)) = (args.next(), args.next()) else {
                    eprintln!("fwe: --pull needs an image and a directory\n{USAGE}");
                    return ExitCode::from(2);
                };
                return match pull::pull(&image.to_string_lossy(), &PathBuf::from(dir)) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => {
                        eprintln!("fwe: --pull: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
            b"--host-info" => {
                println!("{}", fwe_native::host_support());
                return ExitCode::SUCCESS;
            }
            // The spike is the real framework's own check: it creates a VM
            // with no stand-in behind it.
            b"--hv-spike" if fwe_native::hv::standin_active() => {
                eprintln!("fwe: --hv-spike tests the real Hypervisor.framework, not the stand-in");
                return ExitCode::from(2);
            }
            b"--hv-spike" => {
                // A quick check that a VM runs here (docs/hypervisor.md).
                return match fwe_native::hv::spike() {
                    Ok(out) => {
                        use std::io::Write;
                        let _ = std::io::stdout().write_all(&out.stdout);
                        // The spike succeeded, so fwe exits 0; the guest's
                        // status (42 when it ran fully) is printed.
                        println!("fwe: hv spike guest exited with status {}", out.exit_code);
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("fwe: hv spike failed: {e}");
                        ExitCode::from(2)
                    }
                };
            }
            b"-V" | b"--version" => {
                println!("fwe {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            b"--" => {
                args.next();
                break;
            }
            a if a.starts_with(b"-") => {
                eprintln!("fwe: unknown option {}\n{USAGE}", arg.to_string_lossy());
                return ExitCode::from(2);
            }
            _ => break,
        }
        args.next();
    }
    let mut guest_args: Vec<OsString> = args.collect();
    // A userland's session: its root, its program found there, its
    // environment and directory.
    let session = match &userland_dir {
        Some(_) if options.root.is_some() => {
            eprintln!("fwe: -r and --root each name the root: give one\n{USAGE}");
            return ExitCode::from(2);
        }
        Some(dir) => {
            let land = match open_userland(dir) {
                Ok(land) => land,
                Err(e) => {
                    eprintln!("fwe: {e}");
                    return ExitCode::from(2);
                }
            };
            let session =
                match userland::session(&land, &guest_args, &extra_env, |k| std::env::var_os(k)) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("fwe: {e}");
                        return ExitCode::from(127);
                    }
                };
            options.root = Some(land.root());
            options.cwd = Some(session.cwd.clone());
            options.argv0 = Some(session.argv0.clone());
            guest_args = session.args.clone();
            // Its trace, in its logs unless a file is named.
            if options.strace.enabled && !trace_file {
                let file = land.logs().join("strace");
                let _ = std::fs::create_dir_all(land.logs());
                if let Err(e) = fwe_native::trace_to_file(file.as_os_str().as_bytes()) {
                    eprintln!("fwe: {}: {e}", file.display());
                    return ExitCode::from(2);
                }
            }
            Some(session)
        }
        None => None,
    };
    if guest_args.is_empty() {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    }
    // In gVisor: runsc runs the program, from the build shown at its
    // guest path.
    let in_gvisor = match gvisor::choose(&asked, vm) {
        Ok(build) => build,
        Err(e) => {
            eprintln!("fwe: {e}");
            return ExitCode::from(2);
        }
    };
    if let Some(build) = in_gvisor {
        let dir = match gvisor::locate(build) {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!("fwe: gVisor's runsc ({}): {e}", build.name());
                return ExitCode::from(2);
            }
        };
        let root = options.root.clone().unwrap_or_else(|| PathBuf::from("/"));
        if let Err(e) = gvisor::runnable_in(&dir, &root) {
            eprintln!("fwe: gVisor's runsc ({}): {e}", build.name());
            return ExitCode::from(2);
        }
        options.bind_read_only = Some((dir, gvisor::POINT.to_vec()));
        // A userland's program is given to runsc by its path in the root
        // (runsc's view); runsc runs as itself, with the session's
        // environment, which it passes on.
        if session.is_some() {
            options.argv0 = None;
            if let (Some(first), Some(root)) = (guest_args.first_mut(), &options.root)
                && let Ok(rest) = std::path::Path::new(first.as_os_str()).strip_prefix(root)
            {
                *first = std::path::Path::new("/").join(rest).into_os_string();
            }
        }
        guest_args = gvisor::argv(&network, debug_log.as_deref(), guest_args);
    } else if network != "none" || debug_log.is_some() {
        let which = if network != "none" { "--gvisor-network" } else { "--runsc-debug-log" };
        eprintln!("fwe: {which} is for a program run in gVisor\n{USAGE}");
        return ExitCode::from(2);
    }
    let path = PathBuf::from(&guest_args[0]);
    // The host display and sound server and their cookie files: fwe's
    // `DISPLAY`, `XAUTHORITY`, `PULSE_SERVER` (a Unix socket's) and
    // `PULSE_COOKIE`, or, for an fwe re-executed on a guest's program (whose
    // environment is the guest's), those given as options.
    let bytes = |v: Option<OsString>| v.map(|v| v.as_bytes().to_vec());
    let named_pulse = if options.guest_path {
        bytes(host_pulse)
    } else {
        std::env::var_os("PULSE_SERVER").and_then(|s| fwe_kernel::pulse::named_server(s.as_bytes()))
    };
    let (host, authority, pulse_cookie) = if options.guest_path {
        (host_display, bytes(host_authority), bytes(host_pulse_cookie))
    } else {
        (
            std::env::var_os("DISPLAY"),
            bytes(std::env::var_os("XAUTHORITY")),
            bytes(std::env::var_os("PULSE_COOKIE")),
        )
    };
    // With fwe's display installed, the guest's display `:0` is fwe's
    // ([`fwe_kernel::display`]): no host display is relayed, and a guest
    // given none is given `:0`.
    let own_display = fwe_kernel::display::addon().is_some();
    let (host, authority) = if own_display { (None, None) } else { (host, authority) };
    fwe_kernel::x11::set_host(host.as_ref().map(|v| v.as_bytes()), authority.as_deref());
    fwe_kernel::pulse::set_host(named_pulse.as_deref(), pulse_cookie.as_deref());
    fwe_kernel::pipewire::set_finder(pipewire::locate);
    // The guest's environment is fwe's, but for the host display, which
    // the guest knows by its number ([`fwe_kernel::x11`]), and the Mac's
    // sound server, which it knows by the system server's socket
    // ([`fwe_kernel::pulse`]). `XAUTHORITY` and `PULSE_COOKIE` are dropped:
    // fwe sends those cookies itself, and their paths are the Mac's.
    // With fwe's display, a guest gets what a Linux session gives: `DISPLAY`
    // `:0`, `WAYLAND_DISPLAY` `wayland-0` and its user's runtime directory
    // (root: [`fwe_kernel::host::uid_to_initial`]), each unless its
    // environment names one; the runtime directory is made where missing,
    // as `systemd-logind` makes it.
    let given = |k: &str| match &session {
        Some(s) => s.env.iter().any(|(n, _)| n == k),
        None => std::env::var_os(k).is_some(),
    };
    let display_env: Vec<OsString> = if own_display && !options.guest_path {
        let runtime = fwe_kernel::display::guest_runtime(0);
        if let Some(root) = &options.root {
            // `/run/user` searchable by every user, the user's own
            // directory theirs alone, as `systemd-logind` has them.
            use std::os::unix::fs::DirBuilderExt;
            let dir = root.join(std::ffi::OsStr::from_bytes(&runtime[1..]));
            if let Some(users) = dir.parent() {
                let _ = std::fs::DirBuilder::new().recursive(true).mode(0o755).create(users);
            }
            let _ = std::fs::DirBuilder::new().mode(0o700).create(dir);
        }
        let runtime: OsString = std::os::unix::ffi::OsStringExt::from_vec(runtime);
        [
            ("DISPLAY", OsString::from(":0")),
            ("WAYLAND_DISPLAY", "wayland-0".into()),
            ("XDG_RUNTIME_DIR", runtime),
        ]
        .into_iter()
        .filter(|(k, _)| !given(k))
        .map(|(k, v)| {
            let mut kv = OsString::from(k);
            kv.push("=");
            kv.push(v);
            kv
        })
        .collect()
    } else {
        Vec::new()
    };
    // A userland's session has its own environment, the Mac's display and
    // sound server named as fwe's environment names them.
    let host_display = fwe_kernel::x11::host_value().map(|v| {
        let mut kv = OsString::from("DISPLAY=");
        kv.push(userland::os(&fwe_kernel::x11::guest_display(v)));
        kv
    });
    let session_env = session.as_ref().map(|s| {
        let pulse = named_pulse.as_ref().map(|_| {
            let mut kv = OsString::from("PULSE_SERVER=");
            kv.push(userland::os(fwe_kernel::pulse::GUEST_SERVER));
            kv
        });
        let mut env = userland::entries(&s.env);
        env.extend(pulse.filter(|_| !given("PULSE_SERVER")));
        env.extend(host_display.filter(|_| !given("DISPLAY")));
        env.extend(display_env.iter().cloned());
        env
    });
    let mut env: Vec<OsString> = std::env::vars_os()
        .skip(hosts_first)
        .filter(|(k, _)| options.guest_path || (k != "XAUTHORITY" && k != "PULSE_COOKIE"))
        .map(|(k, v)| {
            use std::os::unix::ffi::{OsStrExt, OsStringExt};
            let v = if k == "DISPLAY" {
                OsString::from_vec(fwe_kernel::x11::guest_display(v.as_bytes()))
            } else if k == "PULSE_SERVER" && !options.guest_path && named_pulse.is_some() {
                OsString::from_vec(fwe_kernel::pulse::GUEST_SERVER.to_vec())
            } else {
                v
            };
            let mut kv = k;
            kv.push("=");
            kv.push(v);
            kv
        })
        .chain(display_env)
        .collect();
    // The command line's variables, after the rest.
    for (k, v) in &extra_env {
        let name = format!("{k}=");
        env.retain(|kv| !kv.as_bytes().starts_with(name.as_bytes()));
        env.push(userland::os(format!("{k}={v}").as_bytes()));
    }
    let env = session_env.unwrap_or(env);

    // runsc's path is the guest's, in its build's mount (set after the
    // choices above, which read `guest_path` as a re-executed fwe's).
    if in_gvisor.is_some() {
        options.guest_path = true;
    }
    let error = fwe_native::run(&path, &guest_args, &env, &options);
    eprintln!("fwe: {}: {error}", path.display());
    // The shell's "cannot execute" status.
    ExitCode::from(126)
}

/// Userland `dir`, made the first time from the image its name suggests
/// ([`userland::default_image`]) where it is missing or empty; a root an
/// earlier fwe pulled there is made a userland ([`pull::adopt_root`]).
fn open_userland(dir: &std::path::Path) -> Result<userland::Userland, String> {
    let empty = std::fs::read_dir(dir).map_or(true, |mut d| d.next().is_none());
    if empty && let Some(image) = userland::default_image(dir) {
        eprintln!("fwe: making userland {} from {image}", dir.display());
        pull::pull(image, dir)?;
    }
    pull::adopt_root(dir)?;
    if !dir.exists() {
        return Err(format!(
            "no userland {}: fwe --pull IMAGE {} makes one",
            dir.display(),
            dir.display()
        ));
    }
    userland::Userland::open(dir)
}

/// The option an fwe starting another fwe gives first: the first entries
/// of the environment are [`fwe_kernel::room::HOST_ALLOCATOR_ENV`]'s,
/// fwe's, not the guest's.
#[cfg(target_os = "macos")]
const HOST_ALLOCATOR: &str = "--host-allocator";

/// Keeps macOS's allocator out of the guest's room
/// ([`fwe_kernel::room::ALLOCATOR_BAND`]): when the host's allocator has
/// reserved part of it at start, fwe re-executes itself under
/// [`fwe_kernel::room::HOST_ALLOCATOR_ENV`], put first in the environment
/// and taken out of the guest's. Returns whether the environment's first
/// entries are fwe's ([`HOST_ALLOCATOR`] given, and taken out of `args`).
#[cfg(target_os = "macos")]
fn host_allocator(args: &mut Vec<OsString>) -> Result<bool, ExitCode> {
    use fwe_kernel::room::{HOST_ALLOCATOR_ENV, allocator_band_taken};
    use std::ffi::{CString, OsStr};
    use std::os::unix::ffi::OsStringExt;
    let entry = |(k, v): (OsString, OsString)| {
        let mut kv = k;
        kv.push("=");
        kv.push(v);
        kv
    };
    if args.first().is_some_and(|a| a == HOST_ALLOCATOR) {
        args.remove(0);
        let first: Vec<OsString> =
            std::env::vars_os().take(HOST_ALLOCATOR_ENV.len()).map(entry).collect();
        if first.iter().map(OsString::as_os_str).ne(HOST_ALLOCATOR_ENV.iter().map(OsStr::new)) {
            eprintln!(
                "fwe: {HOST_ALLOCATOR} without {} first in the environment",
                HOST_ALLOCATOR_ENV.join(" ")
            );
            return Err(ExitCode::from(2));
        }
        return Ok(true);
    }
    if !allocator_band_taken() {
        return Ok(false);
    }
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            eprintln!("fwe: its own path, to start under {}: {e}", HOST_ALLOCATOR_ENV.join(" "));
            return Err(ExitCode::from(126));
        }
    };
    let argv0 = std::env::args_os().next().unwrap_or_else(|| exe.clone().into_os_string());
    let argv: Vec<OsString> =
        [argv0, HOST_ALLOCATOR.into()].into_iter().chain(args.iter().cloned()).collect();
    let env: Vec<OsString> = HOST_ALLOCATOR_ENV
        .iter()
        .map(OsString::from)
        .chain(std::env::vars_os().map(entry))
        .collect();
    let c = |v: Vec<OsString>| -> Option<Vec<CString>> {
        v.into_iter().map(|s| CString::new(s.into_vec()).ok()).collect()
    };
    let (Some(cargv), Some(cenv), Ok(cexe)) =
        (c(argv), c(env), CString::new(exe.into_os_string().into_vec()))
    else {
        eprintln!("fwe: an argument or environment entry with a NUL byte");
        return Err(ExitCode::from(2));
    };
    let ptrs = |v: &[CString]| -> Vec<*const libc::c_char> {
        v.iter().map(|s| s.as_ptr()).chain(std::iter::once(std::ptr::null())).collect()
    };
    let (pargv, penv) = (ptrs(&cargv), ptrs(&cenv));
    fwe_kernel::timing::mark("starting again under the host's allocator");
    // SAFETY: NUL-terminated strings in NULL-terminated arrays, all alive
    // across the call; on success this process is replaced.
    unsafe { libc::execve(cexe.as_ptr(), pargv.as_ptr(), penv.as_ptr()) };
    eprintln!(
        "fwe: starting again under {}: {}",
        HOST_ALLOCATOR_ENV.join(" "),
        std::io::Error::last_os_error()
    );
    Err(ExitCode::from(126))
}

/// `--vm`, `--hv-standin` or `--hv-record` among fwe's own options after the first
/// position (the guest's arguments, after its program, are not looked at).
fn late_leading_option(args: &[OsString]) -> Option<String> {
    let mut i = 0;
    while let Some(a) = args.get(i) {
        match a.as_bytes() {
            b"--vm" | b"--hv-standin" | b"--hv-record" => {
                return Some(a.to_string_lossy().into_owned());
            }
            b"--root"
            | b"--cwd"
            | b"--argv0"
            | b"--comm"
            | b"--exec-state"
            | b"--exe-fd"
            | b"--exe-store"
            | b"--probe"
            | b"--host-display"
            | b"--host-xauthority"
            | b"--host-pulse"
            | b"--host-pulse-cookie"
            | b"--user-dir" => i += 2,
            b"--" => return None,
            o if o.starts_with(b"-") => i += 1,
            _ => return None,
        }
    }
    None
}

#[cfg(target_os = "macos")]
#[global_allocator]
static ALLOCATOR: alloc::Allocator = alloc::Allocator;
