//! Mach's messages and the calls on tasks' memory that fwe's processes use
//! with each other: the VM backend's fork hands its child state through
//! them ([`crate::hv`]), and processes sharing an address space keep it
//! alike through them ([`crate::mmgroup`]).

pub(crate) type Port = u32;

pub(crate) const KERN_SUCCESS: i32 = 0;
pub(crate) const TASK_BOOTSTRAP_PORT: i32 = 4;
pub(crate) const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
pub(crate) const MACH_MSG_TYPE_MOVE_SEND_ONCE: u32 = 18;
pub(crate) const MACH_MSG_TYPE_COPY_SEND: u32 = 19;
pub(crate) const MACH_MSG_TYPE_MAKE_SEND: u32 = 20;
pub(crate) const MACH_MSG_TYPE_MAKE_SEND_ONCE: u32 = 21;
pub(crate) const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
pub(crate) const MACH_SEND_MSG: i32 = 1;
pub(crate) const MACH_RCV_MSG: i32 = 2;
pub(crate) const MACH_SEND_TIMEOUT: i32 = 0x10;
pub(crate) const MACH_RCV_TIMEOUT: i32 = 0x100;
pub(crate) const MACH_RCV_TIMED_OUT: i32 = 0x1000_4003;
/// A send to a right whose receive right is gone (its holder ended, or
/// destroyed it).
pub(crate) const MACH_SEND_INVALID_DEST: i32 = 0x1000_0003;
/// A receive on a right that is not there (destroyed) or went away while
/// waiting.
pub(crate) const MACH_RCV_INVALID_NAME: i32 = 0x1000_4002;
pub(crate) const MACH_RCV_PORT_DIED: i32 = 0x1000_4009;
pub(crate) const MACH_RCV_PORT_CHANGED: i32 = 0x1000_4006;
pub(crate) const MACH_MSG_VIRTUAL_COPY: u32 = 1;
pub(crate) const MACH_MSG_OOL_DESCRIPTOR: u32 = 1;
pub(crate) const MACH_MSG_OOL_PORTS_DESCRIPTOR: u32 = 2;

pub(crate) const VM_FLAGS_FIXED: i32 = 0;
pub(crate) const VM_FLAGS_ANYWHERE: i32 = 1;
pub(crate) const VM_FLAGS_OVERWRITE: i32 = 0x4000;
pub(crate) const VM_INHERIT_COPY: u32 = 1;
pub(crate) const VM_INHERIT_NONE: u32 = 2;
/// Read and write (`VM_PROT_DEFAULT`).
pub(crate) const VM_PROT_DEFAULT: i32 = 3;
/// Read, write and execute: as a maximum, with [`VM_INHERIT_COPY`] (the
/// default inheritance), what makes anonymous memory's `mach_vm_map` a
/// trap where any other is a Mach message.
pub(crate) const VM_PROT_ALL: i32 = 7;
/// `mach_make_memory_entry_64`: a new memory object, not one of a range.
pub(crate) const MAP_MEM_NAMED_CREATE: i32 = 0x02_0000;

/// `mach_msg_header_t`.
#[repr(C, packed(4))]
#[derive(Clone, Copy, Default)]
pub(crate) struct Header {
    pub(crate) bits: u32,
    pub(crate) size: u32,
    pub(crate) remote: Port,
    pub(crate) local: Port,
    pub(crate) voucher: Port,
    pub(crate) id: i32,
}
const _: () = assert!(size_of::<Header>() == 24 && std::mem::offset_of!(Header, id) == 20);

/// `mach_msg_ool_ports_descriptor_t` and `mach_msg_ool_descriptor_t` (the
/// same shape in a 64-bit task): an address, then one word of bit fields
/// (`deallocate:8, copy:8, disposition or pad:8, type:8`), then a count.
#[repr(C, packed(4))]
#[derive(Clone, Copy, Default)]
pub(crate) struct Ool {
    pub(crate) address: u64,
    pub(crate) bits: u32,
    pub(crate) count: u32,
}
const _: () = assert!(size_of::<Ool>() == 16 && std::mem::offset_of!(Ool, count) == 12);

impl Ool {
    /// Out-of-line bytes `data`, copied as the message is sent.
    pub(crate) fn bytes(data: &[u8]) -> Ool {
        Ool {
            address: data.as_ptr() as u64,
            bits: MACH_MSG_VIRTUAL_COPY << 8 | MACH_MSG_OOL_DESCRIPTOR << 24,
            count: data.len() as u32,
        }
    }

    /// Out-of-line send rights to `ports`, each copied.
    pub(crate) fn ports(ports: &[Port]) -> Ool {
        Ool {
            address: ports.as_ptr() as u64,
            bits: MACH_MSG_VIRTUAL_COPY << 8
                | MACH_MSG_TYPE_COPY_SEND << 16
                | MACH_MSG_OOL_PORTS_DESCRIPTOR << 24,
            count: ports.len() as u32,
        }
    }

    /// What a received descriptor of ports holds: the names, the memory
    /// given back.
    ///
    /// # Safety
    /// `self` MUST be a received out-of-line ports descriptor, read once.
    pub(crate) unsafe fn take_ports(&self) -> Vec<Port> {
        let (address, count) = (self.address, self.count as usize);
        if count == 0 {
            return Vec::new();
        }
        // SAFETY: [ffi] the kernel placed `count` names at `address` (the
        // caller's promise); copied out, the memory goes back.
        unsafe {
            let v = std::slice::from_raw_parts(address as *const Port, count).to_vec();
            mach_vm_deallocate(task(), address, (count * size_of::<Port>()) as u64);
            v
        }
    }

    /// What a received descriptor of bytes holds, the memory given back.
    ///
    /// # Safety
    /// `self` MUST be a received out-of-line bytes descriptor, read once.
    pub(crate) unsafe fn take_bytes(&self) -> Vec<u8> {
        let (address, count) = (self.address, self.count as usize);
        if count == 0 {
            return Vec::new();
        }
        // SAFETY: [ffi] the kernel placed `count` bytes at `address` (the
        // caller's promise); copied out, the memory goes back.
        unsafe {
            let v = std::slice::from_raw_parts(address as *const u8, count).to_vec();
            mach_vm_deallocate(task(), address, count as u64);
            v
        }
    }
}

/// `mach_msg_max_trailer_t`'s size: the most a receive appends, whatever
/// trailer it asks for.
const MAX_TRAILER: usize = 68;

/// Room for a received message and the trailer the kernel appends.
#[repr(C, packed(4))]
pub(crate) struct Received<T> {
    pub(crate) message: T,
    pub(crate) trailer: [u8; MAX_TRAILER],
}

impl<T: Default> Received<T> {
    /// Room for a `T`, zeroed.
    pub(crate) fn new() -> Received<T> {
        Received { message: T::default(), trailer: [0; MAX_TRAILER] }
    }
}

unsafe extern "C" {
    static mach_task_self_: Port;
    pub(crate) static mut bootstrap_port: Port;
    pub(crate) fn mach_port_allocate(task: Port, right: u32, name: *mut Port) -> i32;
    pub(crate) fn mach_port_insert_right(task: Port, name: Port, poly: Port, poly_type: u32)
    -> i32;
    pub(crate) fn mach_port_deallocate(task: Port, name: Port) -> i32;
    pub(crate) fn mach_port_mod_refs(task: Port, name: Port, right: u32, delta: i32) -> i32;
    pub(crate) fn task_get_special_port(task: Port, which: i32, port: *mut Port) -> i32;
    pub(crate) fn task_set_special_port(task: Port, which: i32, port: Port) -> i32;
    pub(crate) fn mach_msg(
        msg: *mut Header,
        option: i32,
        send_size: u32,
        rcv_size: u32,
        rcv_name: Port,
        timeout: u32,
        notify: Port,
    ) -> i32;
    pub(crate) fn mach_vm_deallocate(task: Port, address: u64, size: u64) -> i32;
    pub(crate) fn mach_vm_remap(
        target: Port,
        address: *mut u64,
        size: u64,
        mask: u64,
        flags: i32,
        source: Port,
        source_address: u64,
        copy: i32,
        cur: *mut i32,
        max: *mut i32,
        inheritance: u32,
    ) -> i32;
    pub(crate) fn mach_vm_protect(
        task: Port,
        address: u64,
        size: u64,
        set_maximum: i32,
        prot: i32,
    ) -> i32;
    pub(crate) fn mach_make_memory_entry_64(
        task: Port,
        size: *mut u64,
        offset: u64,
        permission: i32,
        entry: *mut Port,
        parent: Port,
    ) -> i32;
    pub(crate) fn mach_vm_map(
        task: Port,
        address: *mut u64,
        size: u64,
        mask: u64,
        flags: i32,
        object: Port,
        offset: u64,
        copy: i32,
        cur: i32,
        max: i32,
        inheritance: u32,
    ) -> i32;
    pub(crate) fn fileport_makeport(fd: i32, port: *mut Port) -> i32;
    pub(crate) fn fileport_makefd(port: Port) -> i32;
}

/// This task's own port.
pub(crate) fn task() -> Port {
    // SAFETY: [ffi] reading the task port the runtime set up at startup.
    unsafe { mach_task_self_ }
}
