//! Host memory of fwe's own, mapped where the host places it: [`HostMap`]
//! owns such a mapping and lets it go when dropped.
//!
//! Every mapping fwe makes is either the guest's or fwe's own. The guest's
//! is let go through [`crate::room::unmap`], which gives the part of it in
//! the guest's room back to the room. A plain `munmap` there would leave a
//! hole that the host fills with the next mapping it places, fwe's own,
//! where the guest then finds its own place taken. fwe's own memory is a
//! [`HostMap`], which takes no address. The host places it in its window
//! of the space, the only part below the guest's top the room leaves free
//! ([`crate::room`]), and the map is unmapped once, by its owner;
//! `libc::munmap` is not called elsewhere (`clippy.toml`). Its anonymous
//! memory carries fwe's own tag ([`OWN_TAG`]), so a host map (`vmmap`) or
//! fwe's own notes tell it from the guest's, which is untagged.

use crate::host::{HostErrno, last_errno};

/// The memory tag of fwe's own anonymous memory (`vmmap`'s "Memory Tag
/// 240"; the guest's room is 242, fwe's stubs 241).
pub const OWN_TAG: u8 = 240;

/// A mapping of fwe's own, where the host placed it, unmapped when dropped
/// unless kept past its owner ([`HostMap::keep`]). Two are equal when they
/// are the same mapping.
#[derive(Debug, PartialEq, Eq)]
pub struct HostMap {
    at: usize,
    len: usize,
}

impl HostMap {
    fn map(
        len: usize,
        prot: libc::c_int,
        flags: libc::c_int,
        fd: libc::c_int,
        offset: u64,
    ) -> Result<HostMap, HostErrno> {
        // SAFETY: [ffi] a new mapping where the host places it (no address, so
        // never over another), of the caller's descriptor or anonymous.
        let p = unsafe {
            libc::mmap(std::ptr::null_mut(), len, prot, flags, fd, offset as libc::off_t)
        };
        if p == libc::MAP_FAILED {
            return Err(last_errno());
        }
        Ok(HostMap { at: p as usize, len })
    }

    /// `len` bytes of fresh zeroed memory, private, with protection `prot`,
    /// tagged as fwe's own ([`OWN_TAG`]).
    pub fn anonymous(len: usize, prot: libc::c_int) -> Result<HostMap, HostErrno> {
        #[cfg(target_os = "macos")]
        return HostMap::tagged(len, prot, OWN_TAG);
        #[cfg(not(target_os = "macos"))]
        HostMap::map(len, prot, libc::MAP_PRIVATE | libc::MAP_ANON, -1, 0)
    }

    /// `len` bytes of fresh zeroed memory, shared with the processes this
    /// one forks from now on (`MAP_SHARED`), with protection `prot`, tagged
    /// as fwe's own ([`OWN_TAG`]).
    pub fn shared(len: usize, prot: libc::c_int) -> Result<HostMap, HostErrno> {
        #[cfg(target_os = "macos")]
        let tag = i32::from(OWN_TAG) << 24;
        #[cfg(not(target_os = "macos"))]
        let tag = -1;
        HostMap::map(len, prot, libc::MAP_SHARED | libc::MAP_ANON, tag, 0)
    }

    /// `len` bytes of fresh zeroed memory, private, with protection `prot`,
    /// tagged `tag` (`vmmap`'s "Memory Tag", `VM_MAKE_TAG`).
    #[cfg(target_os = "macos")]
    pub fn tagged(len: usize, prot: libc::c_int, tag: u8) -> Result<HostMap, HostErrno> {
        HostMap::map(len, prot, libc::MAP_PRIVATE | libc::MAP_ANON, i32::from(tag) << 24, 0)
    }

    /// `len` bytes of host descriptor `fd` from `offset` (a multiple of the
    /// host page), with protection `prot`: its pages shared (`MAP_SHARED`),
    /// or a copy of them (`MAP_PRIVATE`).
    pub fn file(
        fd: libc::c_int,
        offset: u64,
        len: usize,
        prot: libc::c_int,
        shared: bool,
    ) -> Result<HostMap, HostErrno> {
        let flags = if shared { libc::MAP_SHARED } else { libc::MAP_PRIVATE };
        HostMap::map(len, prot, flags, fd, offset)
    }

    /// Its address.
    pub fn addr(&self) -> usize {
        self.at
    }

    /// Its address, as a pointer.
    pub fn ptr(&self) -> *mut libc::c_void {
        self.at as *mut libc::c_void
    }

    /// Its length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether it is empty (never: the host maps no empty range).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Its bytes.
    ///
    /// # Safety
    ///
    /// The mapping MUST be readable, and nothing MUST write it while the
    /// slice lives (another process of a shared mapping included).
    pub unsafe fn bytes(&self) -> &[u8] {
        // SAFETY: [ptr] `len` mapped bytes at `at`, readable and unchanging as
        // the caller ensures, for as long as `self` is borrowed.
        unsafe { std::slice::from_raw_parts(self.at as *const u8, self.len) }
    }

    /// Map `len` bytes of shared memory object `fd`, from its start, read
    /// and written, over this mapping's bytes from `at`, which MUST lie
    /// within it (checked): the object's pages there in place of these.
    pub fn share_over(&self, at: usize, len: usize, fd: libc::c_int) -> Result<(), HostErrno> {
        assert!(at.checked_add(len).is_some_and(|end| end <= self.len), "within the mapping");
        // SAFETY: [shared] over this mapping's own bytes (checked above), which
        // its owner gives up to the object's pages.
        let p = unsafe {
            libc::mmap(
                (self.at + at) as *mut libc::c_void,
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_FIXED,
                fd,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(last_errno());
        }
        Ok(())
    }

    /// Map bytes `[offset, offset + len)` of shared memory object `fd`,
    /// with protection `prot`, over this mapping's bytes from `at`, which
    /// MUST lie within it (checked): the object's pages there in place of
    /// these.
    pub fn share_over_at(
        &self,
        at: usize,
        len: usize,
        fd: libc::c_int,
        offset: u64,
        prot: libc::c_int,
    ) -> Result<(), HostErrno> {
        assert!(at.checked_add(len).is_some_and(|end| end <= self.len), "within the mapping");
        // SAFETY: [shared] over this mapping's own bytes (checked above), which
        // its owner gives up to the object's pages.
        let p = unsafe {
            libc::mmap(
                (self.at + at) as *mut libc::c_void,
                len,
                prot,
                libc::MAP_SHARED | libc::MAP_FIXED,
                fd,
                offset as libc::off_t,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(last_errno());
        }
        Ok(())
    }

    /// Its bytes, to read and write.
    ///
    /// # Safety
    ///
    /// The mapping MUST be readable and writable, and no other thread of
    /// this process MUST reach it while the slice lives. (Another process
    /// of a shared mapping writes it only where the protocol it is shared
    /// for allows.)
    pub unsafe fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: [ptr] `len` mapped bytes at `at`, borrowed mutably with
        // `self`, as the caller ensures nothing else here reaches them.
        unsafe { std::slice::from_raw_parts_mut(self.at as *mut u8, self.len) }
    }

    /// Grow an anonymous mapping of fwe's own ([`HostMap::anonymous`]) to
    /// `len` bytes where the host pages after it are free: new pages
    /// there, zeroed, read and written, tagged as fwe's own. The pages it
    /// had stay as they are, neither copied nor zeroed again. Whether it
    /// grew (where those pages are taken, it is left as it was). Never
    /// over another mapping: the pages are asked for at a fixed address
    /// that the host gives only if nothing holds it. And never at an
    /// address of the guest's: while the room is held, only within the
    /// host's window ([`crate::room::TOP`] to [`crate::room::ANCHOR`]),
    /// where the guest has nothing, as a part of the room the guest let go
    /// is free for a moment before the room takes it back.
    #[cfg(target_os = "macos")]
    pub fn grow_in_place(&mut self, len: usize) -> bool {
        unsafe extern "C" {
            static mach_task_self_: u32;
            fn mach_vm_allocate(task: u32, addr: *mut u64, size: u64, flags: i32) -> i32;
        }
        let page = crate::mm::host_page_size() as usize;
        let (had, wants) = (self.len.next_multiple_of(page), len.next_multiple_of(page));
        if wants > had {
            let mut at = (self.at + had) as u64;
            let end = self.at as u64 + wants as u64;
            if crate::room::held() && !(at >= crate::room::TOP && end <= crate::room::ANCHOR) {
                return false;
            }
            // SAFETY: [ffi] new pages at a fixed address, which the host maps
            // only where nothing is (no `VM_FLAGS_OVERWRITE`): the flags
            // are `VM_FLAGS_FIXED` (0) and the tag (`VM_MAKE_TAG`).
            let kr = unsafe {
                mach_vm_allocate(
                    mach_task_self_,
                    &mut at,
                    (wants - had) as u64,
                    i32::from(OWN_TAG) << 24,
                )
            };
            if kr != 0 {
                return false;
            }
        }
        self.len = self.len.max(len);
        true
    }

    /// Keep it past its owner: its address, never unmapped unless taken
    /// back ([`HostMap::reclaim`]).
    pub fn keep(self) -> usize {
        let at = self.at;
        std::mem::forget(self);
        at
    }

    /// Take back the mapping of `len` bytes at `at` that a [`HostMap`] kept
    /// ([`HostMap::keep`]), to let it go.
    ///
    /// # Safety
    ///
    /// `[at, at + len)` MUST be a mapping a [`HostMap`] made and kept, which
    /// nothing else takes back and nothing uses past the map returned.
    pub unsafe fn reclaim(at: usize, len: usize) -> HostMap {
        HostMap { at, len }
    }
}

impl Drop for HostMap {
    fn drop(&mut self) {
        // SAFETY: [ffi] the mapping `map` made, which nothing uses past its
        // owner.
        #[expect(clippy::disallowed_methods, reason = "fwe's own mapping, in the host's window")]
        unsafe {
            libc::munmap(self.at as *mut libc::c_void, self.len)
        };
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// A mapping lives as long as its owner.
    #[test]
    fn a_host_mapping_lives_as_long_as_its_owner() {
        let page = crate::mm::host_page_size() as usize;
        let m = HostMap::anonymous(2 * page, libc::PROT_READ | libc::PROT_WRITE).expect("mapped");
        let at = m.addr() as u64;
        // SAFETY: [ptr] inside the writable mapping just made.
        unsafe { (m.ptr() as *mut u8).add(page).write(7) };
        assert!(crate::mm::region::query(at).is_some_and(|r| r.start <= at));
        drop(m);
        assert!(crate::mm::region::query(at).is_none_or(|r| r.start > at));
    }

    #[test]
    fn a_shared_mapping_holds_what_a_fork_child_writes() {
        // A fork child: the test runs alone in a process of its own.
        if !crate::alone::in_own_process(
            module_path!(),
            "a_shared_mapping_holds_what_a_fork_child_writes",
        ) {
            return;
        }
        let page = crate::mm::host_page_size() as usize;
        let m = HostMap::shared(page, libc::PROT_READ | libc::PROT_WRITE).expect("mapped");
        let p = m.ptr().cast::<std::sync::atomic::AtomicU64>();
        // SAFETY: [ffi] the child only stores a word and ends.
        let child = unsafe { libc::fork() };
        if child == 0 {
            // SAFETY: [shared] the shared mapping above, aligned; then the end.
            unsafe {
                (*p).store(7, std::sync::atomic::Ordering::SeqCst);
                libc::_exit(0);
            }
        }
        let mut status = 0;
        // SAFETY: [ffi] waiting for the child just made.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert_eq!(status, 0);
        // SAFETY: [shared] the shared mapping above, aligned, its writer gone.
        assert_eq!(unsafe { (*p).load(std::sync::atomic::Ordering::SeqCst) }, 7);
    }
}
