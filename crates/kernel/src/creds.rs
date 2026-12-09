//! Virtual process credentials.
//!
//! A guest has its own user and group identity, independent of the host
//! process `fwe` runs as. Changing the host process's real credentials would
//! be wrong (one host process backs the guest) and would fail unless `fwe` ran
//! as root, so the identity is tracked here and the `get*`/`set*` id calls act
//! on it with Linux semantics. The default is root (uid 0), the usual identity
//! inside a container image, so a program that drops privileges can do so.
//!
//! Because the identity is virtual, the host does not enforce it on the
//! backing files, which are all the host user's: fwe checks permissions
//! itself ([`Access::permits`]) against the owner it keeps for each file
//! (`chown` records it, [`crate::owners`]) and its kept mode
//! ([`crate::modes`]), and a virtual root's capabilities pass the
//! permission bits as Linux root's do.
//!
//! Capabilities are held in the process's user namespace and count, as on
//! Linux, only over what that namespace owns: [`Creds::has`] asks the
//! initial namespace (what is the whole system's), [`Creds::has_in`] the
//! namespace owning an object (a process's, a namespace's owner),
//! [`Creds::has_own`] the caller's own, and [`Creds::has_over`] a file
//! (its owner and group mapped in the caller's namespace).

use fwe_abi::{err, errno};

/// What a file permission check needs of a caller: its file-system ids
/// and groups (initial-namespace ids), and whether it passes permission
/// bits (`CAP_DAC_OVERRIDE`) or reads and searches anything
/// (`CAP_DAC_READ_SEARCH`) in its own user namespace, and whether that is
/// one of fwe's (`scoped`), where the capabilities apply only to files
/// whose owner and group are mapped in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access {
    pub fsuid: u32,
    pub fsgid: u32,
    pub groups: Vec<u32>,
    pub dac_override: bool,
    pub dac_read_search: bool,
    pub scoped: bool,
}

impl Access {
    /// The access `c` has.
    pub fn of(c: &Creds) -> Access {
        Access {
            fsuid: c.fsuid,
            fsgid: c.fsgid,
            groups: c.groups().to_vec(),
            dac_override: c.has_own(crate::caps::CAP_DAC_OVERRIDE),
            dac_read_search: c.has_own(crate::caps::CAP_DAC_READ_SEARCH),
            scoped: crate::userns::nested(),
        }
    }

    /// Whether it can do `want` (`R_OK`, `W_OK`, `X_OK` bits) to a file
    /// whose guest metadata (owner and mode) is `st`, as Linux's
    /// permission check has it: `CAP_DAC_OVERRIDE` passes all but running
    /// a file nobody can run, `CAP_DAC_READ_SEARCH` reading and searching;
    /// else the owner's, the group's or the others' bits. In a user
    /// namespace of fwe's the capabilities count only for a file whose
    /// owner and group are mapped there.
    pub fn permits(&self, st: &libc::stat, want: u32) -> bool {
        self.permits_with(st, want, |uid, gid| {
            crate::userns::mapped(uid, false) && crate::userns::mapped(gid, true)
        })
    }

    /// [`Access::permits`], `mapped` telling whether a file's owner and
    /// group are mapped in the caller's user namespace.
    fn permits_with(&self, st: &libc::stat, want: u32, mapped: impl Fn(u32, u32) -> bool) -> bool {
        let over = (self.dac_override || self.dac_read_search)
            && (!self.scoped || mapped(st.st_uid, st.st_gid));
        permitted(
            (self.fsuid, self.fsgid, &self.groups),
            (self.dac_override && over, self.dac_read_search && over),
            st,
            want,
        )
    }

    /// Whether it passes every directory's search bits (in a user
    /// namespace of fwe's, only those of directories mapped there).
    pub fn searches_any(&self) -> bool {
        (self.dac_override || self.dac_read_search) && !self.scoped
    }
}

/// [`Access::permits`] for ids `(fsuid, fsgid, groups)` and capabilities
/// `(CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH)`.
#[allow(clippy::unnecessary_cast)] // `mode_t` differs by host
fn permitted(ids: (u32, u32, &[u32]), caps: (bool, bool), st: &libc::stat, want: u32) -> bool {
    let (fsuid, fsgid, groups) = ids;
    let (dac_override, dac_read_search) = caps;
    let dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
    if dac_override {
        return want & 1 == 0 || dir || st.st_mode & 0o111 != 0;
    }
    if dac_read_search && want & 2 == 0 && (want & 1 == 0 || dir) {
        return true;
    }
    let shift = if fsuid == st.st_uid {
        6
    } else if fsgid == st.st_gid || groups.contains(&st.st_gid) {
        3
    } else {
        0
    };
    (st.st_mode as u32 >> shift) & want == want
}

/// The process's [`Access`], as of its last system call ([`publish`]): for
/// what fwe checks outside the kernel (the path walk, a connect to a Unix
/// socket's file). Credentials change only in system calls.
pub(crate) static ACCESS: crate::forklock::ForkRwLock<Option<Access>> =
    crate::forklock::ForkRwLock::new(None);

thread_local! {
    /// The access this thread's lookups check in place of the process's
    /// ([`walking_as`]).
    static WALK_AS: std::cell::RefCell<Option<Access>> = const { std::cell::RefCell::new(None) };
}

/// Run `f` with this thread's lookups checking `a` instead of the
/// process's access: `faccessat` walks as the real ids it checks with.
pub fn walking_as<T>(a: Access, f: impl FnOnce() -> T) -> T {
    let old = WALK_AS.with(|w| w.replace(Some(a)));
    let r = f();
    WALK_AS.with(|w| *w.borrow_mut() = old);
    r
}

/// The process's [`Access`] (root's before any is published), or the one
/// this thread walks as ([`walking_as`]).
pub fn access() -> Access {
    if let Some(a) = WALK_AS.with(|w| w.borrow().clone()) {
        return a;
    }
    ACCESS.read().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or(Access {
        fsuid: 0,
        fsgid: 0,
        groups: Vec::new(),
        dac_override: true,
        dac_read_search: true,
        scoped: false,
    })
}

/// The process's real user id (an initial-namespace id), as last
/// published: what the signals it sends carry as their sender's
/// (`si_uid`, which each receiver sees in its own user namespace).
static REAL_UID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// The process's real user id ([`REAL_UID`]). Async-signal-safe.
pub fn real_uid() -> u32 {
    REAL_UID.load(std::sync::atomic::Ordering::Relaxed)
}

/// What sending credentials (`SCM_CREDENTIALS`) checks of a caller: its
/// real, effective and saved user and group ids (initial-namespace ids),
/// and whether it can claim another's (`CAP_SETUID`, `CAP_SETGID` in its
/// own user namespace) or another process's pid (`CAP_SYS_ADMIN` in the
/// user namespace owning its pid namespace), as Linux's `scm_check_creds`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub uids: [u32; 3],
    pub gids: [u32; 3],
    pub setuid: bool,
    pub setgid: bool,
    pub admin: bool,
}

impl Identity {
    fn of(c: &Creds) -> Identity {
        use crate::caps::{CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN};
        Identity {
            uids: [c.uid, c.euid, c.suid],
            gids: [c.gid, c.egid, c.sgid],
            setuid: c.has_own(CAP_SETUID),
            setgid: c.has_own(CAP_SETGID),
            admin: if crate::userns::nested() {
                let pid_ns = crate::pidns::current();
                let owner = pid_ns.first().map_or_else(Vec::new, |r| crate::ns::owner_dir(r.dir()));
                c.has_in(&owner, CAP_SYS_ADMIN)
            } else {
                c.caps.has(CAP_SYS_ADMIN)
            },
        }
    }
}

/// The process's [`Identity`], as of its last system call ([`publish`]).
pub(crate) static IDENTITY: crate::forklock::ForkRwLock<Option<Identity>> =
    crate::forklock::ForkRwLock::new(None);

/// The process's [`Identity`] (root's before any is published).
pub fn identity() -> Identity {
    IDENTITY.read().unwrap_or_else(|e| e.into_inner()).unwrap_or(Identity {
        uids: [0; 3],
        gids: [0; 3],
        setuid: true,
        setgid: true,
        admin: true,
    })
}

/// Publish the access `c` gives, after a system call that might have
/// changed it (written only when it did), and its real user id.
#[cfg_attr(
    target_os = "macos",
    unsafe(link_section = "__TEXT,__fwe_fork,regular,pure_instructions")
)]
pub fn publish(c: &Creds) {
    REAL_UID.store(c.uid, std::sync::atomic::Ordering::Relaxed);
    let id = Identity::of(c);
    if *IDENTITY.read().unwrap_or_else(|e| e.into_inner()) != Some(id) {
        set_identity(id);
    }
    // Compared where it is, as most calls change nothing: made anew only
    // when it changed.
    let same = ACCESS.read().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|a| {
        a.fsuid == c.fsuid
            && a.fsgid == c.fsgid
            && a.groups == c.groups()
            && a.dac_override == c.has_own(crate::caps::CAP_DAC_OVERRIDE)
            && a.dac_read_search == c.has_own(crate::caps::CAP_DAC_READ_SEARCH)
            && a.scoped == crate::userns::nested()
    });
    if !same {
        set_access(c);
    }
    // Root, or `CAP_SYS_RESOURCE` or `CAP_SYS_ADMIN`, is not held to
    // `RLIMIT_NPROC`.
    let exempt =
        c.uid == 0 || c.has(crate::caps::CAP_SYS_RESOURCE) || c.has(crate::caps::CAP_SYS_ADMIN);
    NPROC_USER
        .store(u64::from(c.uid) | u64::from(exempt) << 32, std::sync::atomic::Ordering::Relaxed);
}

/// [`publish`]'s identity `id`, changed.
#[inline(never)]
fn set_identity(id: Identity) {
    *IDENTITY.write().unwrap_or_else(|e| e.into_inner()) = Some(id);
}

/// [`publish`]'s access, that of `c`, changed.
#[inline(never)]
fn set_access(c: &Creds) {
    *ACCESS.write().unwrap_or_else(|e| e.into_inner()) = Some(Access::of(c));
}

/// The real uid (low half) and whether `RLIMIT_NPROC` binds it (bit 32
/// clear), as of the process's last system call ([`publish`]).
static NPROC_USER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1 << 32);

/// The real uid whose tasks `RLIMIT_NPROC` counts, if it binds the
/// process: for a thread made outside a system call's kernel.
pub fn nproc_user() -> Option<u32> {
    let v = NPROC_USER.load(std::sync::atomic::Ordering::Relaxed);
    (v >> 32 == 0).then_some(v as u32)
}

/// `(uid_t)-1`: "leave unchanged" in the `setre*`/`setres*` calls.
const KEEP: u32 = u32::MAX;

/// Real, effective, saved and filesystem ids for users and groups, plus the
/// supplementary groups.
#[derive(Clone, Debug)]
pub struct Creds {
    pub uid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
    pub gid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsgid: u32,
    pub groups: Vec<u32>,
    /// Capabilities (see [`crate::caps`]).
    pub caps: crate::caps::Caps,
}

impl Default for Creds {
    fn default() -> Self {
        Creds {
            uid: 0,
            euid: 0,
            suid: 0,
            fsuid: 0,
            gid: 0,
            egid: 0,
            sgid: 0,
            fsgid: 0,
            groups: vec![0],
            caps: crate::caps::Caps::default(),
        }
    }
}

fn pick(arg: u32, cur: u32) -> u32 {
    if arg == KEEP { cur } else { arg }
}

impl Creds {
    /// Can set any user id (`CAP_SETUID` in its own user namespace; the
    /// ids it can set are those mapped there).
    fn can_setuid(&self) -> bool {
        self.caps.has(crate::caps::CAP_SETUID)
    }

    /// Can set any group id (`CAP_SETGID` in its own user namespace).
    fn can_setgid(&self) -> bool {
        self.caps.has(crate::caps::CAP_SETGID)
    }

    /// Has capability `cap` in the initial user namespace: Linux's
    /// `capable`, for what is the whole system's (the clock, modules,
    /// sysctls, BPF, devices). A process in a user namespace of fwe's has
    /// none there, whatever its sets hold.
    pub fn has(&self, cap: u32) -> bool {
        !crate::userns::nested() && self.caps.has(cap)
    }

    /// Has capability `cap` in its own user namespace: its effective set
    /// (`ns_capable(current_user_ns(), cap)`).
    pub fn has_own(&self, cap: u32) -> bool {
        self.caps.has(cap)
    }

    /// Has capability `cap` in the user namespace whose record is `ns`
    /// (empty: the initial one), the namespace that owns the object at
    /// hand: Linux's `ns_capable` ([`crate::userns::capable_in`]).
    pub fn has_in(&self, ns: &[u8], cap: u32) -> bool {
        crate::userns::capable_in(ns, self.euid, self.caps.has(cap))
    }

    /// Has capability `cap` over a file owned by `uid` and `gid` (the
    /// initial namespace's ids): in its own user namespace, with both ids
    /// mapped there (Linux's `capable_wrt_inode_uidgid`).
    pub fn has_over(&self, cap: u32, uid: u32, gid: u32) -> bool {
        self.caps.has(cap) && crate::userns::mapped(uid, false) && crate::userns::mapped(gid, true)
    }

    /// The capability changes a change of user ids from `old` makes, root
    /// being uid 0 of the process's user namespace (the ids are kept as the
    /// initial namespace's).
    fn fix_caps(&mut self, old: (u32, u32, u32)) {
        let ns = |id| crate::userns::to_ns(id, false);
        let (old, new) =
            ((ns(old.0), ns(old.1), ns(old.2)), (ns(self.uid), ns(self.euid), ns(self.suid)));
        self.caps.after_setuid(old, new);
    }

    pub fn getuid(&self) -> i64 {
        self.uid as i64
    }
    pub fn geteuid(&self) -> i64 {
        self.euid as i64
    }
    pub fn getgid(&self) -> i64 {
        self.gid as i64
    }
    pub fn getegid(&self) -> i64 {
        self.egid as i64
    }

    /// `setuid(u)`.
    pub fn setuid(&mut self, u: u32) -> i64 {
        let old = self.resuid();
        if u == KEEP {
            return err(errno::EINVAL);
        }
        if self.can_setuid() {
            self.uid = u;
            self.euid = u;
            self.suid = u;
            self.fsuid = u;
            self.fix_caps(old);
            0
        } else if u == self.uid || u == self.suid {
            self.euid = u;
            self.fsuid = u;
            self.fix_caps(old);
            0
        } else {
            err(errno::EPERM)
        }
    }

    /// `seteuid(e)`; `-1` is a no-op.
    pub fn seteuid(&mut self, e: u32) -> i64 {
        let old = self.resuid();
        if e == KEEP {
            return 0;
        }
        if self.can_setuid() || e == self.uid || e == self.euid || e == self.suid {
            self.euid = e;
            self.fsuid = e;
            self.fix_caps(old);
            0
        } else {
            err(errno::EPERM)
        }
    }

    /// `setreuid(r, e)`.
    pub fn setreuid(&mut self, r: u32, e: u32) -> i64 {
        let old = self.resuid();
        let old_uid = self.uid;
        let nr = pick(r, self.uid);
        let ne = pick(e, self.euid);
        if !self.can_setuid() {
            if r != KEEP && !(nr == self.uid || nr == self.euid) {
                return err(errno::EPERM);
            }
            if e != KEEP && !(ne == self.uid || ne == self.euid || ne == self.suid) {
                return err(errno::EPERM);
            }
        }
        let real_changed = r != KEEP && nr != old_uid;
        self.uid = nr;
        self.euid = ne;
        if real_changed || (e != KEEP && ne != old_uid) {
            self.suid = ne;
        }
        self.fsuid = self.euid;
        self.fix_caps(old);
        0
    }

    /// `setresuid(r, e, s)`.
    pub fn setresuid(&mut self, r: u32, e: u32, s: u32) -> i64 {
        let old = self.resuid();
        let nr = pick(r, self.uid);
        let ne = pick(e, self.euid);
        let ns = pick(s, self.suid);
        if !self.can_setuid() {
            let cur = [self.uid, self.euid, self.suid];
            if (r != KEEP && !cur.contains(&nr))
                || (e != KEEP && !cur.contains(&ne))
                || (s != KEEP && !cur.contains(&ns))
            {
                return err(errno::EPERM);
            }
        }
        self.uid = nr;
        self.euid = ne;
        self.suid = ns;
        self.fsuid = ne;
        self.fix_caps(old);
        0
    }

    /// `getresuid` values.
    pub fn resuid(&self) -> (u32, u32, u32) {
        (self.uid, self.euid, self.suid)
    }

    /// `setfsuid(f)`; always returns the previous fsuid.
    pub fn setfsuid(&mut self, f: u32) -> i64 {
        let old = self.fsuid;
        if f != KEEP
            && (self.can_setuid()
                || f == self.uid
                || f == self.euid
                || f == self.suid
                || f == self.fsuid)
        {
            let ns = |id| crate::userns::to_ns(id, false);
            self.caps.after_setfsuid(ns(self.fsuid), ns(f));
            self.fsuid = f;
        }
        old as i64
    }

    /// `setgid(g)`.
    pub fn setgid(&mut self, g: u32) -> i64 {
        if g == KEEP {
            return err(errno::EINVAL);
        }
        if self.can_setgid() {
            self.gid = g;
            self.egid = g;
            self.sgid = g;
            self.fsgid = g;
            0
        } else if g == self.gid || g == self.sgid {
            self.egid = g;
            self.fsgid = g;
            0
        } else {
            err(errno::EPERM)
        }
    }

    /// `setegid(e)`; `-1` is a no-op.
    pub fn setegid(&mut self, e: u32) -> i64 {
        if e == KEEP {
            return 0;
        }
        if self.can_setgid() || e == self.gid || e == self.egid || e == self.sgid {
            self.egid = e;
            self.fsgid = e;
            0
        } else {
            err(errno::EPERM)
        }
    }

    /// `setregid(r, e)`.
    pub fn setregid(&mut self, r: u32, e: u32) -> i64 {
        let old_gid = self.gid;
        let nr = pick(r, self.gid);
        let ne = pick(e, self.egid);
        if !self.can_setgid() {
            if r != KEEP && !(nr == self.gid || nr == self.egid) {
                return err(errno::EPERM);
            }
            if e != KEEP && !(ne == self.gid || ne == self.egid || ne == self.sgid) {
                return err(errno::EPERM);
            }
        }
        let real_changed = r != KEEP && nr != old_gid;
        self.gid = nr;
        self.egid = ne;
        if real_changed || (e != KEEP && ne != old_gid) {
            self.sgid = ne;
        }
        self.fsgid = self.egid;
        0
    }

    /// `setresgid(r, e, s)`.
    pub fn setresgid(&mut self, r: u32, e: u32, s: u32) -> i64 {
        let nr = pick(r, self.gid);
        let ne = pick(e, self.egid);
        let ns = pick(s, self.sgid);
        if !self.can_setgid() {
            let cur = [self.gid, self.egid, self.sgid];
            if (r != KEEP && !cur.contains(&nr))
                || (e != KEEP && !cur.contains(&ne))
                || (s != KEEP && !cur.contains(&ns))
            {
                return err(errno::EPERM);
            }
        }
        self.gid = nr;
        self.egid = ne;
        self.sgid = ns;
        self.fsgid = ne;
        0
    }

    /// `getresgid` values.
    pub fn resgid(&self) -> (u32, u32, u32) {
        (self.gid, self.egid, self.sgid)
    }

    /// `setfsgid(f)`; always returns the previous fsgid.
    pub fn setfsgid(&mut self, f: u32) -> i64 {
        let old = self.fsgid;
        if f != KEEP
            && (self.can_setgid()
                || f == self.gid
                || f == self.egid
                || f == self.sgid
                || f == self.fsgid)
        {
            self.fsgid = f;
        }
        old as i64
    }

    /// Current supplementary groups.
    pub fn groups(&self) -> &[u32] {
        &self.groups
    }

    /// [`Access::permits`] for these credentials, as they are now.
    pub fn permits(&self, st: &libc::stat, want: u32) -> bool {
        Access::of(self).permits(st, want)
    }

    /// `setgroups`: privileged only.
    pub fn setgroups(&mut self, groups: Vec<u32>) -> i64 {
        if !self.can_setgid() {
            return err(errno::EPERM);
        }
        self.groups = groups;
        0
    }
}

#[cfg(test)]
mod tests {

    #[test]
    #[allow(clippy::unnecessary_cast)] // `mode_t` differs by host
    fn permission_bits_by_owner_group_and_others() {
        // SAFETY: zeroed bytes are a valid `stat`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        st.st_mode = (libc::S_IFREG as u32 | 0o640) as libc::mode_t;
        (st.st_uid, st.st_gid) = (1000, 100);
        let who = |fsuid, fsgid, groups: Vec<u32>| Access {
            fsuid,
            fsgid,
            groups,
            dac_override: false,
            dac_read_search: false,
            scoped: false,
        };
        assert!(who(1000, 1, vec![]).permits(&st, 6));
        assert!(who(2, 100, vec![]).permits(&st, 4) && !who(2, 100, vec![]).permits(&st, 2));
        assert!(who(2, 3, vec![100]).permits(&st, 4));
        assert!(!who(2, 3, vec![]).permits(&st, 4));
        // The capabilities: all but running what nobody can run; reading.
        let root = Access { dac_override: true, ..who(0, 0, vec![]) };
        assert!(root.permits(&st, 6) && !root.permits(&st, 1));
        let reader = Access { dac_read_search: true, ..who(2, 3, vec![]) };
        assert!(reader.permits(&st, 4) && !reader.permits(&st, 2));
    }

    #[test]
    #[allow(clippy::unnecessary_cast)] // `mode_t` differs by host
    fn capabilities_in_a_user_namespace_cover_only_mapped_files() {
        // SAFETY: zeroed bytes are a valid `stat`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        st.st_mode = (libc::S_IFREG as u32 | 0o600) as libc::mode_t;
        (st.st_uid, st.st_gid) = (0, 0);
        let root = Access {
            fsuid: 1000,
            fsgid: 1000,
            groups: vec![],
            dac_override: true,
            dac_read_search: true,
            scoped: true,
        };
        // Root of a namespace mapping only 1000: the initial root's file
        // is not its to read; a file of its own user's is.
        let maps_1000 = |uid: u32, gid: u32| uid == 1000 && gid == 1000;
        assert!(!root.permits_with(&st, 4, maps_1000));
        assert!(!root.searches_any());
        (st.st_uid, st.st_gid) = (1000, 1000);
        st.st_mode = (libc::S_IFREG as u32) as libc::mode_t;
        assert!(root.permits_with(&st, 6, maps_1000));
        // Mapped owner, unmapped group: not covered.
        st.st_gid = 0;
        assert!(!root.permits_with(&st, 4, maps_1000));
        // In the initial namespace every file is.
        let init = Access { scoped: false, ..root };
        assert!(init.permits_with(&st, 6, maps_1000) && init.searches_any());
    }

    use super::*;
    use fwe_abi::errno;

    #[test]
    fn root_drops_and_cannot_regain() {
        let mut c = Creds::default();
        assert_eq!(c.geteuid(), 0);
        // Root setuid sets all four ids.
        assert_eq!(c.setuid(1000), 0);
        assert_eq!(c.resuid(), (1000, 1000, 1000));
        assert_eq!(c.getuid(), 1000);
        // No longer privileged: cannot become root again.
        assert_eq!(c.setuid(0), err(errno::EPERM));
    }

    #[test]
    fn seteuid_switches_within_saved_set() {
        let mut c = Creds::default();
        // Root installs a real/saved split via setresuid.
        assert_eq!(c.setresuid(1000, 0, 0), 0);
        assert_eq!(c.resuid(), (1000, 0, 0));
        // Still euid 0 (privileged): can drop effective to the saved root...
        assert_eq!(c.seteuid(1000), 0);
        assert_eq!(c.resuid(), (1000, 1000, 0));
        // ...and back to the saved-set value 0.
        assert_eq!(c.seteuid(0), 0);
        assert_eq!(c.resuid(), (1000, 0, 0));
    }

    #[test]
    fn unprivileged_setresuid_is_constrained() {
        let mut c = Creds::default();
        assert_eq!(c.setresuid(1000, 1000, 1000), 0);
        // Only values in {uid,euid,suid} = {1000} are allowed now.
        assert_eq!(c.setresuid(KEEP, 0, KEEP), err(errno::EPERM));
        assert_eq!(c.setresuid(KEEP, 1000, KEEP), 0);
    }

    #[test]
    fn setfsuid_returns_previous() {
        let mut c = Creds::default();
        assert_eq!(c.setfsuid(1000), 0); // was 0
        assert_eq!(c.setfsuid(1234), 1000); // was 1000
        assert_eq!(c.fsuid, 1234);
    }

    #[test]
    fn setgroups_needs_privilege() {
        let mut c = Creds::default();
        assert_eq!(c.setgroups(vec![0, 10, 20]), 0);
        assert_eq!(c.groups(), &[0, 10, 20]);
        c.setuid(1000); // drop privilege
        assert_eq!(c.setgroups(vec![5]), err(errno::EPERM));
    }

    #[test]
    fn keep_sentinel_leaves_values() {
        let mut c = Creds::default();
        c.setresuid(1000, 1000, 1000);
        // seteuid(-1) is a no-op success.
        assert_eq!(c.seteuid(KEEP), 0);
        assert_eq!(c.resuid(), (1000, 1000, 1000));
    }
}
