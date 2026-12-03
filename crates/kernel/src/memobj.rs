//! fwe's own objects behind a guest's descriptor that Linux keeps in
//! kernel memory (an eBPF map or program): host shared memory objects,
//! each living as long as a descriptor or mapping of it does, in memory,
//! as Linux's does.
//!
//! The host gives such a descriptor no identity of its own (no device,
//! inode, path or attribute: `fstat` reports a mode of no file type and
//! inode 0), but keeps the name the object was made with for its life,
//! and tells it for a descriptor (`proc_pidfdinfo`). That name says what
//! the object is: `/fwe<euid><kind><id>`, the id in hex (a map's or
//! program's `<kind><FORMAT>-<id>`, of this build's records). What else it
//! holds is in its memory, which [`Mapping`] maps.
//!
//! **Reached by name.** A socket's filter runs in whichever process sends
//! to it, which holds none of its program's maps: the name stays while
//! something can reach the object ([`open`]). A record every fwe process
//! shares lists the named ones ([`Named`]); the collector
//! ([`crate::shared::collect`]) unlinks each that no live process holds a
//! descriptor of, no live program uses and no socket filter runs
//! ([`collect`]). Unlinked, an object lives on as long as a descriptor or
//! mapping of it does.

/// Kinds of object, the letter in its name.
pub const MAP: u8 = b'm';
pub const PROG: u8 = b'p';

/// Whether host `st` might be one of these objects (a host shared memory
/// object's: no file type, inode 0), before asking its name ([`identify`]).
pub fn may_be(st: &libc::stat) -> bool {
    st.st_mode & libc::S_IFMT == 0 && st.st_ino == 0
}

/// A shared mapping of an object, unmapped when dropped.
#[derive(Debug, PartialEq, Eq)]
pub struct Mapping {
    map: crate::hostmap::HostMap,
}

impl Mapping {
    /// Map `len` bytes of object `fd`, shared, for reading and writing.
    pub fn of(fd: i32, len: usize) -> Result<Mapping, i32> {
        let map =
            crate::hostmap::HostMap::file(fd, 0, len, libc::PROT_READ | libc::PROT_WRITE, true)
                .map_err(crate::host::errno_to_linux)?;
        Ok(Mapping { map })
    }

    /// `len` bytes of zeroed memory of this process's alone (for tests).
    #[cfg(test)]
    pub fn anonymous(len: usize) -> Mapping {
        let map = crate::hostmap::HostMap::anonymous(len, libc::PROT_READ | libc::PROT_WRITE)
            .expect("mapped");
        Mapping { map }
    }

    /// Its length.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether it is of no bytes.
    pub fn is_empty(&self) -> bool {
        self.map.len() == 0
    }

    /// `len` bytes at `at`, if inside.
    pub fn read(&self, at: usize, len: usize) -> Option<Vec<u8>> {
        if at.checked_add(len)? > self.map.len() {
            return None;
        }
        let mut b = vec![0u8; len];
        // SAFETY: inside the mapping, which lives as long as `self`; other
        // processes can write it meanwhile, as they can Linux's map.
        unsafe {
            std::ptr::copy_nonoverlapping((self.map.addr() + at) as *const u8, b.as_mut_ptr(), len)
        };
        Some(b)
    }

    /// Write `data` at `at`, if inside.
    pub fn write(&self, at: usize, data: &[u8]) -> Option<()> {
        if at.checked_add(data.len())? > self.map.len() {
            return None;
        }
        // SAFETY: as in `read`.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                (self.map.addr() + at) as *mut u8,
                data.len(),
            )
        };
        Some(())
    }
}

/// A host shared memory object of `len` bytes (zeroes) with no name (made
/// unlinked): memory a fork child maps as its parent does, as Linux's
/// shared anonymous memory is, never a file's pages to be written back to
/// the disk. Its descriptor, out of the guest's range (close-on-exec).
#[cfg(not(target_os = "linux"))]
pub fn nameless(len: u64) -> Result<std::os::fd::OwnedFd, i32> {
    use std::os::fd::FromRawFd;
    let last = || crate::host::errno_to_linux(crate::host::last_errno());
    let name = format!("/fwe{}a{:x}", crate::host::euid(), crate::shared::unique());
    let name = std::ffi::CString::new(name).map_err(|_| fwe_abi::errno::EINVAL)?;
    // (No `O_CLOEXEC`, which macOS 26 refuses: the descriptor moves into
    // fwe's range, close-on-exec, below.)
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL;
    // SAFETY: a NUL-terminated name.
    let fd = unsafe { libc::shm_open(name.as_ptr(), flags, 0o600 as libc::c_uint) };
    if fd < 0 {
        return Err(last());
    }
    // SAFETY: fwe's own object, open above, held by its descriptor.
    unsafe { libc::shm_unlink(name.as_ptr()) };
    // SAFETY: a descriptor just opened, owned from here on.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    use std::os::fd::AsRawFd;
    // SAFETY: a plain host call on the object just made.
    if unsafe { libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) } != 0 {
        return Err(last());
    }
    let moved = crate::fdtable::reserve(std::os::fd::IntoRawFd::into_raw_fd(fd))?;
    // SAFETY: the descriptor `reserve` moved it to, owned from here on.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(moved) })
}

/// The objects named, as (kind, identity): those [`collect`] looks at.
#[cfg(target_os = "macos")]
#[derive(Clone, Default, Debug)]
pub struct Named {
    objects: std::collections::BTreeSet<(u8, u64)>,
}

#[cfg(target_os = "macos")]
impl crate::shared::Data for Named {
    fn encode(&self, e: &mut crate::snapshot::Enc) {
        e.u64(self.objects.len() as u64);
        for (kind, id) in &self.objects {
            e.u8(*kind);
            e.u64(*id);
        }
    }

    fn decode(d: &mut crate::snapshot::Dec) -> Self {
        let n = d.count(9);
        Named { objects: (0..n).map(|_| (d.u8(), d.u64())).collect() }
    }
}

#[cfg(target_os = "macos")]
fn named() -> Option<&'static crate::shared::Record<Named>> {
    static R: std::sync::OnceLock<Option<crate::shared::Record<Named>>> =
        std::sync::OnceLock::new();
    R.get_or_init(|| crate::shared::Record::named("bpfobjects", 0, Named::default).ok()).as_ref()
}

/// The host name of object `id` of `kind` (a map's or program's): the
/// user's, and of this build's records ([`crate::shared::FORMAT`]), whose
/// counts give the identities.
#[cfg(target_os = "macos")]
fn name_of(kind: u8, id: u64) -> Result<std::ffi::CString, i32> {
    let name =
        format!("/fwe{}{}{}-{id:x}", crate::host::euid(), kind as char, crate::shared::FORMAT);
    std::ffi::CString::new(name).map_err(|_| fwe_abi::errno::EINVAL)
}

/// A new object of `kind` with identity `id`, of `len` bytes (zeroes): a
/// descriptor of it (the guest's, at the lowest free number), and a
/// mapping of it.
#[cfg(target_os = "macos")]
pub fn make(kind: u8, id: u64, len: usize) -> Result<(i32, Mapping), i32> {
    let last = || crate::host::errno_to_linux(crate::host::last_errno());
    let name = name_of(kind, id)?;
    let listed = named().ok_or(fwe_abi::errno::ENOMEM)?;
    listed.update(|n| {
        n.objects.insert((kind, id));
        Ok(())
    })?;
    // `O_CLOEXEC` is set after: macOS 26 refuses it here.
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL;
    // SAFETY: a NUL-terminated name.
    let open = || unsafe { libc::shm_open(name.as_ptr(), flags, 0o600 as libc::c_uint) };
    let mut fd = open();
    // The identity is new (counted): an object with its name is one left
    // by a run whose records are gone, which keeps it while it maps it.
    if fd < 0 && crate::host::last_errno().raw() == libc::EEXIST {
        // SAFETY: a NUL-terminated name.
        unsafe { libc::shm_unlink(name.as_ptr()) };
        fd = open();
    }
    if fd < 0 {
        return Err(last());
    }
    // SAFETY: a plain host call on the descriptor just opened. (Linux's
    // `bpf` makes its descriptors close-on-exec.)
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    // SAFETY: a plain host call on the object just made.
    let sized = unsafe { libc::ftruncate(fd, len as libc::off_t) } == 0;
    let made = if sized { Mapping::of(fd, len) } else { Err(last()) };
    match made {
        Ok(m) => Ok((fd, m)),
        Err(e) => {
            // SAFETY: closing the descriptor opened above, and taking away
            // the name of the object no one has.
            unsafe {
                libc::close(fd);
                libc::shm_unlink(name.as_ptr());
            }
            Err(e)
        }
    }
}

/// A new descriptor (close-on-exec) of object `id` of `kind`, by its
/// name: `None` once it is gone.
#[cfg(target_os = "macos")]
pub fn reopen(kind: u8, id: u64) -> Option<i32> {
    let name = name_of(kind, id).ok()?;
    // SAFETY: a NUL-terminated name. (`O_CLOEXEC` is set after: macOS 26
    // refuses it here.)
    let fd = unsafe { libc::shm_open(name.as_ptr(), libc::O_RDWR, 0) };
    if fd < 0 {
        return None;
    }
    // SAFETY: a plain host call on the descriptor just opened.
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    Some(fd)
}

/// A mapping of object `id` of `kind`, by its name, from a process that
/// holds no descriptor of it, and its size: `None` once it is gone.
#[cfg(target_os = "macos")]
pub fn open(kind: u8, id: u64) -> Option<(Mapping, usize)> {
    let name = name_of(kind, id).ok()?;
    // SAFETY: a NUL-terminated name.
    let fd = unsafe { libc::shm_open(name.as_ptr(), libc::O_RDWR, 0) };
    if fd < 0 {
        return None;
    }
    // SAFETY: a descriptor just opened, closed once mapped.
    let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
    let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
    // SAFETY: zeroed bytes are a valid `stat`, filled by the call.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-parameter.
    if unsafe { libc::fstat(raw, &mut st) } != 0 {
        return None;
    }
    let size = usize::try_from(st.st_size).ok()?;
    Some((Mapping::of(raw, size).ok()?, size))
}

/// Unlink each named object no live process holds a descriptor of, no
/// live program it holds uses (`uses`: a program's map identities, from
/// its memory), and `kept` does not name (the maps socket filters run
/// with): it lives on while descriptors or mappings of it do.
#[cfg(target_os = "macos")]
pub fn collect(kept: &std::collections::BTreeSet<u64>, uses: impl Fn(&Mapping) -> Vec<u64>) {
    let Some(listed) = named() else { return };
    let mut live: std::collections::BTreeSet<(u8, u64)> = Default::default();
    for (host, _) in crate::procreg::all() {
        for (fd, _) in crate::procpid::fds(host) {
            if let Some((kind, id, _)) = identify_in(host, fd) {
                live.insert((kind, id));
            }
        }
    }
    let progs: Vec<u64> = live.iter().filter(|o| o.0 == PROG).map(|o| o.1).collect();
    for id in progs {
        if let Some((m, _)) = open(PROG, id) {
            live.extend(uses(&m).into_iter().map(|m| (MAP, m)));
        }
    }
    live.extend(kept.iter().map(|&m| (MAP, m)));
    let gone: Vec<(u8, u64)> =
        listed.get().objects.iter().filter(|o| !live.contains(o)).copied().collect();
    for &(kind, id) in &gone {
        if let Ok(name) = name_of(kind, id) {
            // SAFETY: a NUL-terminated name of fwe's own object.
            unsafe { libc::shm_unlink(name.as_ptr()) };
        }
    }
    if !gone.is_empty() {
        let _ = listed.update(|n| {
            for o in &gone {
                n.objects.remove(o);
            }
            Ok(())
        });
    }
}

/// What object `fd` is a descriptor of, if one of these: its kind, its
/// identity and its size (whole pages).
#[cfg(target_os = "macos")]
pub fn identify(fd: i32) -> Option<(u8, u64, usize)> {
    identify_in(crate::host::pid(), fd)
}

/// [`identify`] for descriptor `fd` of host process `host`.
#[cfg(target_os = "macos")]
fn identify_in(host: crate::ids::HostPid, fd: i32) -> Option<(u8, u64, usize)> {
    // `struct pshm_fdinfo`: the size at 112 (`pshm_stat.vst_size`), the
    // name at 168.
    const PROC_PIDFDPSHMINFO: libc::c_int = 5;
    const INFO: usize = 1192;
    let mut info = [0u8; INFO];
    // SAFETY: a buffer of the size the call is given.
    let n = unsafe {
        libc::proc_pidfdinfo(
            host.get(),
            fd,
            PROC_PIDFDPSHMINFO,
            info.as_mut_ptr().cast(),
            INFO as libc::c_int,
        )
    };
    if n != INFO as libc::c_int {
        return None;
    }
    let size = i64::from_le_bytes(info[112..120].try_into().ok()?);
    let name = &info[168..];
    let name = &name[..name.iter().position(|&b| b == 0)?];
    let (kind, id) = parse_name(name)?;
    Some((kind, id, usize::try_from(size).ok()?))
}

/// The kind and identity a host object's name says (the user's): `None`
/// for a name of another kind of object of fwe's, or a map's or program's
/// of another build's records.
#[cfg(target_os = "macos")]
fn parse_name(name: &[u8]) -> Option<(u8, u64)> {
    let rest = name.strip_prefix(format!("/fwe{}", crate::host::euid()).as_bytes())?;
    let (&kind, hex) = rest.split_first()?;
    let hex = if matches!(kind, MAP | PROG) {
        hex.strip_prefix(format!("{}-", crate::shared::FORMAT).as_bytes())?
    } else {
        hex
    };
    let id = u64::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
    Some((kind, id))
}

#[cfg(not(target_os = "macos"))]
pub fn identify(_fd: i32) -> Option<(u8, u64, usize)> {
    None
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// Each kind of object's name says its kind and identity; a map's or
    /// program's of another build's records, and the process store's, say
    /// none.
    #[test]
    fn names_say_what_objects_are() {
        let me = |rest: &str| format!("/fwe{}{rest}", crate::host::euid()).into_bytes();
        let f = crate::shared::FORMAT;
        let name = name_of(MAP, 0x2a).unwrap();
        assert_eq!(parse_name(name.as_bytes()), Some((MAP, 0x2a)));
        assert_eq!(parse_name(&me(&format!("p{f}-7"))), Some((PROG, 7)));
        assert_eq!(parse_name(&me(&format!("p{}-7", f + 1))), None);
        assert_eq!(parse_name(&me("p7")), None);
        assert_eq!(parse_name(&me("d1f")), Some((b'd', 0x1f)));
        assert_eq!(parse_name(crate::procstore::name().as_bytes()), None);
    }
}
