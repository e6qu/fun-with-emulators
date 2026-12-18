//! The sysctls fwe keeps per namespace, as Linux does: a network
//! namespace's (`/proc/sys/net/...`, which container runtimes set) and an
//! IPC namespace's (`kernel.shmmax`, `kernel.msgmni` and the like, the
//! System V IPC limits, and `fs.mqueue.*`, the message queues'). Each
//! namespace of fwe's keeps its own values in its record
//! ([`crate::ns::Net`], [`crate::sysvipc::Ipc`]), which
//! `/proc/sys` shows and a write there changes, with Linux's checks. The
//! initial network namespace's start at Linux's defaults and are kept with
//! the sysctls of no namespace; fwe acts on them for the guest's sockets in
//! that namespace as it does in its own (the privileged ports, the buffer
//! sizes, the listen backlog, who can make a ping socket), and changing
//! them changes nothing on the host. The initial IPC namespace is fwe's
//! own, so root can change its limits.

use crate::fdmarks::{self, Mark};
use fwe_abi::errno;
use fwe_abi::mqueue as mq;

/// A sysctl fwe keeps: its path under `/proc/sys`, its default, and how a
/// value written to it is checked and kept.
struct Sysctl {
    path: &'static [u8],
    default: &'static str,
    kind: Kind,
    space: Space,
}

/// Which namespace a sysctl is of.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Space {
    Net,
    Ipc,
    /// A user namespace's limits (`user.max_*`): the initial one's with
    /// the rest, another's in a record inside its own ([`user_limit`]).
    User,
    /// The rest: fwe's own, every process's ([`Globals`]).
    Global,
    /// The caller's pid namespace's (`kernel.ns_last_pid`), kept in its
    /// record ([`crate::pidns::PidNs`]).
    Pid,
}

/// The sysctls of no namespace set from their defaults, by name: a record
/// every fwe process sees (`fs.inotify.*`, `kernel.keys.*`,
/// `vm.drop_caches`).
#[derive(Clone, Debug, Default)]
pub struct Globals(pub std::collections::BTreeMap<String, String>);

impl crate::shared::Data for Globals {
    fn encode(&self, e: &mut crate::snapshot::Enc) {
        e.u64(self.0.len() as u64);
        for (k, v) in &self.0 {
            e.bytes(k.as_bytes());
            e.bytes(v.as_bytes());
        }
    }
    fn decode(d: &mut crate::snapshot::Dec) -> Self {
        let n = d.count(16);
        Globals(
            (0..n)
                .map(|_| {
                    let (k, v) = (d.bytes(), d.bytes());
                    (
                        String::from_utf8_lossy(&k).into_owned(),
                        String::from_utf8_lossy(&v).into_owned(),
                    )
                })
                .collect(),
        )
    }
}

fn globals() -> Option<&'static crate::shared::Record<Globals>> {
    static G: std::sync::OnceLock<Option<crate::shared::Record<Globals>>> =
        std::sync::OnceLock::new();
    G.get_or_init(|| crate::shared::Record::named("sysctl", 0, Globals::default).ok()).as_ref()
}

/// Whether `fs.protected_symlinks` and `fs.protected_hardlinks` are on,
/// read again only when a sysctl has changed (the walk asks at each link).
pub fn protected_links() -> (bool, bool) {
    use std::sync::atomic::{AtomicU64, Ordering};
    /// The record's generation the values are of (`u64::MAX`: none yet),
    /// and the values (bit 0: symlinks, bit 1: hardlinks).
    static SEEN: AtomicU64 = AtomicU64::new(u64::MAX);
    static BITS: AtomicU64 = AtomicU64::new(0);
    let Some(r) = globals() else { return (false, false) };
    let now = r.generation();
    if SEEN.load(Ordering::Acquire) != now {
        let on = |p: &[u8]| number(p).is_some_and(|n| n != 0);
        let bits =
            u64::from(on(b"fs/protected_symlinks")) | u64::from(on(b"fs/protected_hardlinks")) << 1;
        BITS.store(bits, Ordering::Release);
        SEEN.store(now, Ordering::Release);
    }
    let bits = BITS.load(Ordering::Acquire);
    (bits & 1 != 0, bits & 2 != 0)
}

/// The value of the sysctl at `path` (under `/proc/sys`, `fs/inotify/...`)
/// as a number, if it is one fwe keeps.
pub fn number(path: &[u8]) -> Option<i64> {
    text(path)?.trim().parse().ok()
}

/// The value of the sysctl at `path` (under `/proc/sys`), if it is one fwe
/// keeps.
pub fn text(path: &[u8]) -> Option<String> {
    let i = SYSCTLS.iter().position(|s| s.path == path)?;
    Some(value(i))
}

#[derive(Clone, Copy)]
enum Kind {
    /// One integer, in a range.
    Int(i64, i64),
    /// Two integers, a range (`net.ipv4.ping_group_range`).
    Range,
    /// One unsigned 64-bit integer (`kernel.shmmax`).
    U64,
    /// The huge page pool's size (`vm.nr_hugepages`): a count asked for,
    /// of which the pool gets what can be allocated, which with fwe is
    /// none, so it stays 0.
    Pool,
    /// Integers, as many as given, each in a range (`kernel.sem`: four).
    Ints(usize, i64, i64),
    /// A line of text, up to the length given (with its NUL), the rest of
    /// a longer one dropped (`kernel.core_pattern`).
    Text(usize),
}

const INT_MAX: i64 = i32::MAX as i64;
/// Yama's `ptrace_scope`, whose writes are Yama's to check.
const YAMA_SCOPE: &[u8] = b"kernel/yama/ptrace_scope";
/// `kernel.unprivileged_bpf_disabled`, likewise BPF's.
const BPF_DISABLED: &[u8] = b"kernel/unprivileged_bpf_disabled";
/// `kernel.ns_last_pid`, whose writes are checked as it is written.
const NS_LAST_PID: &[u8] = b"kernel/ns_last_pid";
/// `IPCMNI`: the most objects of a kind a namespace can have.
const IPCMNI: i64 = 32768;

const SYSCTLS: &[Sysctl] = &[
    Sysctl {
        path: b"net/ipv4/ping_group_range",
        default: "1\t0",
        kind: Kind::Range,
        space: Space::Net,
    },
    Sysctl {
        path: b"net/ipv4/ip_unprivileged_port_start",
        default: "1024",
        kind: Kind::Int(0, 65535),
        space: Space::Net,
    },
    Sysctl { path: b"net/ipv4/ip_forward", default: "0", kind: Kind::Int(0, 1), space: Space::Net },
    // The most connections `listen` queues.
    Sysctl {
        path: b"net/core/somaxconn",
        default: "4096",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Net,
    },
    // The largest socket buffers `SO_RCVBUF` and `SO_SNDBUF` give.
    Sysctl {
        path: b"net/core/rmem_max",
        default: "212992",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Net,
    },
    Sysctl {
        path: b"net/core/wmem_max",
        default: "212992",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Net,
    },
    Sysctl {
        path: b"kernel/shmmax",
        default: "18446744073692774399",
        kind: Kind::U64,
        space: Space::Ipc,
    },
    Sysctl {
        path: b"kernel/shmall",
        default: "18446744073692774399",
        kind: Kind::U64,
        space: Space::Ipc,
    },
    Sysctl {
        path: b"kernel/shmmni",
        default: "4096",
        kind: Kind::Int(0, IPCMNI),
        space: Space::Ipc,
    },
    Sysctl {
        path: b"kernel/sem",
        default: "32000\t1024000000\t500\t32000",
        kind: Kind::Ints(4, 0, INT_MAX),
        space: Space::Ipc,
    },
    Sysctl {
        path: b"kernel/msgmax",
        default: "8192",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Ipc,
    },
    Sysctl {
        path: b"kernel/msgmnb",
        default: "16384",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Ipc,
    },
    Sysctl {
        path: b"kernel/msgmni",
        default: "32000",
        kind: Kind::Int(0, IPCMNI),
        space: Space::Ipc,
    },
    // The id the next object of a kind gets (-1: any), for checkpoint and
    // restore, used once ([`crate::sysvipc::Ipc::create`]).
    Sysctl {
        path: b"kernel/msg_next_id",
        default: "-1",
        kind: Kind::Int(-1, INT_MAX),
        space: Space::Ipc,
    },
    Sysctl {
        path: b"kernel/sem_next_id",
        default: "-1",
        kind: Kind::Int(-1, INT_MAX),
        space: Space::Ipc,
    },
    Sysctl {
        path: b"kernel/shm_next_id",
        default: "-1",
        kind: Kind::Int(-1, INT_MAX),
        space: Space::Ipc,
    },
    // The most AIO events all contexts can hold.
    Sysctl {
        path: b"fs/aio-max-nr",
        default: "65536",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    Sysctl {
        path: b"fs/lease-break-time",
        default: "45",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    Sysctl {
        path: b"fs/protected_hardlinks",
        default: "0",
        kind: Kind::Int(0, 1),
        space: Space::Global,
    },
    // Whether `bpf` is closed to callers without `CAP_BPF` or
    // `CAP_SYS_ADMIN`: 0 open (to maps and socket filters), 1 closed for
    // good, 2 closed (Linux's default).
    Sysctl { path: BPF_DISABLED, default: "2", kind: Kind::Int(0, 2), space: Space::Global },
    // Whether a process that raised privilege, or changed its credentials,
    // stays dumpable: 0 no, 1 yes, 2 for root only (`PR_GET_DUMPABLE` 2).
    Sysctl { path: b"fs/suid_dumpable", default: "0", kind: Kind::Int(0, 2), space: Space::Global },
    // Yama: who can attach to a process (`ptrace`, `/proc/<pid>/mem`,
    // `process_vm_readv`): 0 any process of the same ids, 1 only its
    // ancestors and the one it names, 2 only with `CAP_SYS_PTRACE`, 3 none.
    // Setting it takes `CAP_SYS_PTRACE`, and 3 cannot be undone.
    Sysctl {
        path: b"kernel/yama/ptrace_scope",
        default: "1",
        kind: Kind::Int(0, 3),
        space: Space::Global,
    },
    Sysctl {
        path: b"fs/protected_symlinks",
        default: "0",
        kind: Kind::Int(0, 1),
        space: Space::Global,
    },
    Sysctl {
        path: b"fs/pipe-max-size",
        default: "1048576",
        kind: Kind::Int(4096, INT_MAX),
        space: Space::Global,
    },
    Sysctl {
        path: b"kernel/keys/gc_delay",
        default: "300",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    Sysctl {
        path: b"kernel/keys/maxbytes",
        default: "20000",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    Sysctl {
        path: b"kernel/keys/maxkeys",
        default: "200",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    Sysctl {
        path: b"kernel/keys/persistent_keyring_expiry",
        default: "259200",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    Sysctl {
        path: b"kernel/keys/root_maxbytes",
        default: "25000000",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    Sysctl {
        path: b"kernel/keys/root_maxkeys",
        default: "1000000",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    Sysctl {
        path: b"fs/inotify/max_queued_events",
        default: "16384",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    Sysctl {
        path: b"fs/inotify/max_user_instances",
        default: "128",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    Sysctl {
        path: b"fs/inotify/max_user_watches",
        default: "8192",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    // The pid the caller's pid namespace gave last; the next is the one
    // after it that is free.
    Sysctl { path: NS_LAST_PID, default: "0", kind: Kind::Int(0, 4_194_304), space: Space::Pid },
    // Pids are below it (fwe's namespaces number below it; the host's
    // own pids are the host's).
    Sysctl {
        path: b"kernel/pid_max",
        default: "4194304",
        kind: Kind::Int(301, 4_194_304),
        space: Space::Global,
    },
    Sysctl {
        path: b"kernel/printk",
        default: "4\t4\t1\t7",
        kind: Kind::Ints(4, 0, INT_MAX),
        space: Space::Global,
    },
    Sysctl {
        path: b"kernel/core_pattern",
        default: "core",
        kind: Kind::Text(128),
        space: Space::Global,
    },
    Sysctl {
        path: b"kernel/core_uses_pid",
        default: "0",
        kind: Kind::Int(0, 1),
        space: Space::Global,
    },
    // Kept, with no effect: the page cache is the host's, which only the
    // host's root can drop.
    Sysctl { path: b"vm/drop_caches", default: "0", kind: Kind::Int(1, 4), space: Space::Global },
    // The huge page pool, empty: fwe has no huge pages to give, so a size
    // asked for gets none, as on a Linux that cannot allocate them; and
    // the group (beside `CAP_IPC_LOCK`) whose members can make
    // `SHM_HUGETLB` segments.
    Sysctl { path: b"vm/nr_hugepages", default: "0", kind: Kind::Pool, space: Space::Global },
    Sysctl {
        path: b"vm/hugetlb_shm_group",
        default: "0",
        kind: Kind::Int(i32::MIN as i64, INT_MAX),
        space: Space::Global,
    },
    // Pipe buffer pages a user can hold before new pipes get the least
    // (soft) or none (hard, 0: no limit), at Linux's defaults. Kept, not
    // enforced: a pipe is a host pipe, whose buffer the host sizes.
    Sysctl {
        path: b"fs/pipe-user-pages-soft",
        default: "16384",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    Sysctl {
        path: b"fs/pipe-user-pages-hard",
        default: "0",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    // The most descriptors a process can have: its `RLIMIT_NOFILE` and a
    // copy of a shared descriptor table are bounded by it.
    Sysctl {
        path: b"fs/nr_open",
        default: "1048576",
        kind: Kind::Int(64, 2_147_483_584),
        space: Space::Global,
    },
    Sysctl {
        path: b"vm/max_map_count",
        default: "65530",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Global,
    },
    // The most namespaces of each kind the user namespace and those below
    // it can hold, which [`crate::ns::may_make`] holds new ones to: half
    // of `kernel.threads-max` in the initial one, as on Linux, and no
    // limit of its own in another until set.
    Sysctl {
        path: b"user/max_cgroup_namespaces",
        default: "127414",
        kind: Kind::Int(0, INT_MAX),
        space: Space::User,
    },
    Sysctl {
        path: b"user/max_ipc_namespaces",
        default: "127414",
        kind: Kind::Int(0, INT_MAX),
        space: Space::User,
    },
    Sysctl {
        path: b"user/max_mnt_namespaces",
        default: "127414",
        kind: Kind::Int(0, INT_MAX),
        space: Space::User,
    },
    Sysctl {
        path: b"user/max_net_namespaces",
        default: "127414",
        kind: Kind::Int(0, INT_MAX),
        space: Space::User,
    },
    Sysctl {
        path: b"user/max_pid_namespaces",
        default: "127414",
        kind: Kind::Int(0, INT_MAX),
        space: Space::User,
    },
    Sysctl {
        path: b"user/max_time_namespaces",
        default: "127414",
        kind: Kind::Int(0, INT_MAX),
        space: Space::User,
    },
    Sysctl {
        path: b"user/max_user_namespaces",
        default: "127414",
        kind: Kind::Int(0, INT_MAX),
        space: Space::User,
    },
    Sysctl {
        path: b"user/max_uts_namespaces",
        default: "127414",
        kind: Kind::Int(0, INT_MAX),
        space: Space::User,
    },
    Sysctl {
        path: b"fs/mqueue/queues_max",
        default: "256",
        kind: Kind::Int(0, INT_MAX),
        space: Space::Ipc,
    },
    Sysctl {
        path: b"fs/mqueue/msg_max",
        default: "10",
        kind: Kind::Int(mq::MIN_MSGMAX, mq::HARD_MSGMAX),
        space: Space::Ipc,
    },
    Sysctl {
        path: b"fs/mqueue/msgsize_max",
        default: "8192",
        kind: Kind::Int(mq::MIN_MSGSIZEMAX, mq::HARD_MSGSIZEMAX),
        space: Space::Ipc,
    },
    Sysctl {
        path: b"fs/mqueue/msg_default",
        default: "10",
        kind: Kind::Int(mq::MIN_MSGMAX, mq::HARD_MSGMAX),
        space: Space::Ipc,
    },
    Sysctl {
        path: b"fs/mqueue/msgsize_default",
        default: "8192",
        kind: Kind::Int(mq::MIN_MSGSIZEMAX, mq::HARD_MSGSIZEMAX),
        space: Space::Ipc,
    },
];

/// The settings each interface of a network namespace has, under
/// `net/ipv4/conf/<interface>/` and `net/ipv6/conf/<interface>/`, with
/// `all` (every interface's) and `default` (what a new one takes): their
/// names, Linux's defaults and what they take. fwe keeps what is written;
/// of their effects, it has `forwarding`'s ([`forwarding`]). As on Linux:
///
/// - a new interface (made, or moved into the namespace) takes
///   `default`'s values ([`interface_made`]);
/// - IPv4's `all/forwarding` is `net.ipv4.ip_forward`, and writing it (or
///   IPv6's) sets `default`'s and every interface's `forwarding` too.
const CONF4: &[(&[u8], &str, Kind)] = &[
    (b"accept_local", "0", Kind::Int(0, 1)),
    (b"accept_redirects", "1", Kind::Int(0, 1)),
    (b"arp_announce", "0", Kind::Int(0, 2)),
    (b"arp_ignore", "0", Kind::Int(0, 8)),
    (b"arp_notify", "0", Kind::Int(0, 1)),
    (b"forwarding", "0", Kind::Int(0, 1)),
    (b"proxy_arp", "0", Kind::Int(0, 1)),
    (b"route_localnet", "0", Kind::Int(0, 1)),
    (b"rp_filter", "0", Kind::Int(0, 2)),
    (b"send_redirects", "1", Kind::Int(0, 1)),
    // A tag for userspace.
    (b"tag", "0", Kind::Int(0, u32::MAX as i64)),
];
const CONF6: &[(&[u8], &str, Kind)] = &[
    (b"accept_dad", "1", Kind::Int(-1, 2)),
    (b"accept_ra", "1", Kind::Int(0, 2)),
    (b"addr_gen_mode", "0", Kind::Int(0, 3)),
    (b"autoconf", "1", Kind::Int(0, 1)),
    (b"disable_ipv6", "0", Kind::Int(0, 1)),
    (b"forwarding", "0", Kind::Int(0, 2)),
    (b"keep_addr_on_down", "0", Kind::Int(-1, 1)),
    (b"use_tempaddr", "0", Kind::Int(-1, 2)),
];

/// The index [`Mark::NetConf`] gives `all`, and `default`.
const ALL: u32 = u32::MAX;
const DEFAULT: u32 = u32::MAX - 1;
/// [`DEFAULT`], for tests elsewhere.
#[cfg(test)]
pub(crate) const DEFAULT_INDEX: u32 = DEFAULT;

/// The interfaces the caller's network namespace has settings of: `all`,
/// `default`, and each of its own (`lo` among them, in the initial one
/// too), by name and index.
fn conf_interfaces() -> Vec<(Vec<u8>, u32)> {
    let mut v = vec![(b"all".to_vec(), ALL), (b"default".to_vec(), DEFAULT)];
    let ifs = match crate::netns::current() {
        Some(n) => crate::netlink::namespace_interfaces(&n.get(), n.dir()),
        None => crate::netlinks::interfaces_of(b""),
    };
    v.extend(ifs.into_iter().map(|f| (f.name, f.index)));
    if !v.iter().any(|(n, _)| n == b"lo") {
        v.push((b"lo".to_vec(), 1));
    }
    v
}

/// A path under `/proc/sys` (`rel`) in `net/ipv4/conf` or `net/ipv6/conf`:
/// whether IPv6's, and what follows (`<interface>[/<key>]`, or nothing).
fn conf_split(rel: &[u8]) -> Option<(bool, &[u8])> {
    for (v6, base) in [(false, &b"net/ipv4/conf"[..]), (true, &b"net/ipv6/conf"[..])] {
        if let Some(rest) = rel.strip_prefix(base) {
            if rest.is_empty() {
                return Some((v6, rest));
            }
            return rest.strip_prefix(b"/").map(|r| (v6, r));
        }
    }
    None
}

fn conf_table(v6: bool) -> &'static [(&'static [u8], &'static str, Kind)] {
    if v6 { CONF6 } else { CONF4 }
}

/// The index of key `forwarding` in [`conf_table`].
fn forwarding_key(v6: bool) -> usize {
    conf_table(v6).iter().position(|(n, ..)| *n == b"forwarding").unwrap_or(0)
}

/// The setting at `rel` (`net/ipv4/conf/<interface>/<key>`), of the
/// caller's namespace: whether IPv6's, the interface's index, and the
/// key's index.
fn conf_setting(rel: &[u8]) -> Option<(bool, u32, usize)> {
    let (v6, rest) = conf_split(rel)?;
    let slash = rest.iter().position(|&b| b == b'/')?;
    let (iface, key) = (&rest[..slash], &rest[slash + 1..]);
    let k = conf_table(v6).iter().position(|(n, ..)| *n == key)?;
    let index = conf_interfaces().into_iter().find(|(n, _)| n == iface)?.1;
    Some((v6, index, k))
}

/// The name a namespace keeps setting `k` of interface `index` under:
/// `all`'s and `default`'s by name, an interface's by its index, so that
/// it follows the interface through a rename and never passes to another
/// that takes its name.
fn conf_name(v6: bool, index: u32, k: usize) -> String {
    let who = match index {
        ALL => "all".to_string(),
        DEFAULT => "default".to_string(),
        i => format!("@{i}"),
    };
    format!(
        "net/ipv{}/conf/{who}/{}",
        if v6 { 6 } else { 4 },
        String::from_utf8_lossy(conf_table(v6)[k].0)
    )
}

/// What the namespace `net` is (`None`: the initial one) keeps under
/// `name`, if it was written.
fn net_kept(net: Option<&crate::shared::Record<crate::ns::Net>>, name: &str) -> Option<String> {
    match net {
        Some(n) => n.get().sysctls.get(name).cloned(),
        None => globals().and_then(|r| r.get().0.get(name).cloned()),
    }
}

/// Change the settings namespace `net` keeps (`None`: the initial one's)
/// with `f`.
fn net_update(
    net: Option<&crate::shared::Record<crate::ns::Net>>,
    f: impl FnOnce(&mut std::collections::BTreeMap<String, String>),
) -> Result<(), i32> {
    match net {
        Some(n) => n.update(|n| {
            f(&mut n.sysctls);
            Ok(())
        }),
        None => globals().ok_or(errno::ENOMEM)?.update(|t| {
            f(&mut t.0);
            Ok(())
        }),
    }
}

/// The value setting `k` of interface `index` has in the namespace `net`.
fn conf_value(
    net: Option<&crate::shared::Record<crate::ns::Net>>,
    v6: bool,
    index: u32,
    k: usize,
) -> String {
    if !v6 && k == forwarding_key(false) && index == ALL {
        return net_number(net, b"net/ipv4/ip_forward").unwrap_or(0).to_string();
    }
    net_kept(net, &conf_name(v6, index, k)).unwrap_or_else(|| conf_table(v6)[k].1.to_string())
}

/// Keep `kept` as setting `k` of interface `index` of namespace `net`,
/// whose interfaces are `ifaces` (their indexes); `all`'s `forwarding` sets
/// `default`'s and each interface's too, as Linux's
/// `inet_forward_change` and `addrconf_forward_change` do.
fn set_conf(
    net: Option<&crate::shared::Record<crate::ns::Net>>,
    v6: bool,
    index: u32,
    k: usize,
    kept: String,
    ifaces: &[u32],
) -> Result<(), i32> {
    net_update(net, |m| {
        if k == forwarding_key(v6) && index == ALL {
            for &i in ifaces.iter().filter(|&&i| i != ALL) {
                m.insert(conf_name(v6, i, k), kept.clone());
            }
        }
        let name = if !v6 && k == forwarding_key(false) && index == ALL {
            "net/ipv4/ip_forward".to_string()
        } else {
            conf_name(v6, index, k)
        };
        m.insert(name, kept);
    })
}

/// Interface `index` was made in (or moved into) the namespace whose
/// record is `ns` (empty: the initial one): its settings are `default`'s
/// there, as Linux gives a new device.
pub fn interface_made(ns: &[u8], index: u32) {
    let rec = if ns.is_empty() {
        None
    } else {
        match crate::shared::Record::<crate::ns::Net>::join(ns, 0) {
            Ok(r) => Some(r),
            Err(_) => return,
        }
    };
    let _ = net_update(rec.as_ref(), |m| {
        for v6 in [false, true] {
            for k in 0..conf_table(v6).len() {
                let from = conf_name(v6, DEFAULT, k);
                let to = conf_name(v6, index, k);
                match m.get(&from).cloned() {
                    Some(v) => m.insert(to, v),
                    None => m.remove(&to),
                };
            }
        }
    });
}

/// Setting `key` of interface `index` (`None`: `all`) of the namespace
/// `net` written with `value`, as a write to its file makes it.
#[cfg(test)]
pub(crate) fn conf_write(
    net: &crate::shared::Record<crate::ns::Net>,
    v6: bool,
    index: Option<u32>,
    key: &[u8],
    value: &str,
) {
    let k = conf_table(v6).iter().position(|(n, ..)| *n == key).unwrap();
    let ifaces: Vec<u32> = crate::netlinks::interfaces_of(net.dir())
        .iter()
        .map(|f| f.index)
        .chain([DEFAULT])
        .collect();
    set_conf(Some(net), v6, index.unwrap_or(ALL), k, value.into(), &ifaces).unwrap();
}

/// The value of setting `key` of interface `index` (`None`: `default`) of
/// the namespace `net`.
#[cfg(test)]
pub(crate) fn conf_read(
    net: &crate::shared::Record<crate::ns::Net>,
    v6: bool,
    index: Option<u32>,
    key: &[u8],
) -> String {
    let k = conf_table(v6).iter().position(|(n, ..)| *n == key).unwrap();
    conf_value(Some(net), v6, index.unwrap_or(DEFAULT), k)
}

/// Whether the namespace `net` forwards what arrives on interface `iif`:
/// for IPv4 by that interface's `forwarding`, for IPv6 by `all`'s, as
/// Linux decides; any value but 0 is on.
pub fn forwarding(net: Option<&crate::shared::Record<crate::ns::Net>>, v6: bool, iif: u32) -> bool {
    let index = if v6 { ALL } else { iif };
    conf_value(net, v6, index, forwarding_key(v6)).trim().parse::<i64>().is_ok_and(|v| v != 0)
}

fn index(path: &[u8]) -> Option<usize> {
    let rel = path.strip_prefix(b"/proc/sys/")?;
    SYSCTLS.iter().position(|s| s.path == rel)
}

/// The value of sysctl `i` in the process's namespace of its kind.
fn value(i: usize) -> String {
    let name = String::from_utf8_lossy(SYSCTLS[i].path).into_owned();
    let set = match SYSCTLS[i].space {
        Space::Net => match crate::netns::current() {
            Some(n) => n.get().sysctls.get(&name).cloned(),
            // The initial namespace's, kept with those of no namespace.
            None => globals().and_then(|r| r.get().0.get(&name).cloned()),
        },
        Space::Ipc => crate::sysvipc::current().and_then(|r| r.get().sysctls.get(&name).cloned()),
        Space::Pid => {
            return match crate::pidns::current().first() {
                Some(ns) => (ns.get().next - 1).max(0).to_string(),
                None => crate::host::last_pid().to_string(),
            };
        }
        Space::Global => globals().and_then(|r| r.get().0.get(&name).cloned()),
        Space::User => match crate::userns::chain().first() {
            Some(u) => {
                return limits_of(u.dir()).map_or_else(
                    || INT_MAX.to_string(),
                    |r| r.get().0.get(&name).cloned().unwrap_or_else(|| INT_MAX.to_string()),
                );
            }
            None => globals().and_then(|r| r.get().0.get(&name).cloned()),
        },
    };
    set.unwrap_or_else(|| SYSCTLS[i].default.to_string())
}

/// Network namespace sysctl `path` (`net/ipv4/ip_forward`) as a number,
/// in the namespace `net` is (`None`: the initial one), if fwe keeps it.
pub fn net_number(net: Option<&crate::shared::Record<crate::ns::Net>>, path: &[u8]) -> Option<i64> {
    let s = SYSCTLS.iter().find(|s| s.path == path && s.space == Space::Net)?;
    let name = String::from_utf8_lossy(s.path).into_owned();
    let set = match net {
        Some(n) => n.get().sysctls.get(&name).cloned(),
        None => globals().and_then(|r| r.get().0.get(&name).cloned()),
    };
    set.unwrap_or_else(|| s.default.to_string()).trim().parse().ok()
}

/// The limits set in the user namespace whose record is at `dir`: a
/// record inside it, which lives as long as it does (kept open, one per
/// namespace, for the process's life).
fn limits_of(dir: &[u8]) -> Option<std::sync::Arc<crate::shared::Record<Globals>>> {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    type Open = Mutex<Option<HashMap<Vec<u8>, Arc<crate::shared::Record<Globals>>>>>;
    static OPEN: Open = Mutex::new(None);
    let mut open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
    let open = open.get_or_insert_with(HashMap::new);
    if let Some(r) = open.get(dir) {
        return Some(r.clone());
    }
    let r = Arc::new(crate::shared::Record::at([dir, b"/limits"].concat(), Globals::default).ok()?);
    open.insert(dir.to_vec(), r.clone());
    Some(r)
}

/// The limit `name` (`user/max_net_namespaces`) of the user namespace
/// whose record is at `dir` (`None`: the initial one).
pub fn user_limit(dir: Option<&[u8]>, name: &str) -> i64 {
    let set = match dir {
        Some(d) => {
            limits_of(d).and_then(|r| r.get().0.get(name).cloned()).unwrap_or(INT_MAX.to_string())
        }
        None => globals()
            .and_then(|r| r.get().0.get(name).cloned())
            .or_else(|| {
                SYSCTLS.iter().find(|s| s.path == name.as_bytes()).map(|s| s.default.into())
            })
            .unwrap_or_default(),
    };
    set.trim().parse().unwrap_or(INT_MAX)
}

/// Set the sysctl of no namespace at `path` (under `/proc/sys`) to
/// `value`, as the kernel itself does (`syslog` setting the console's
/// level).
pub fn set_global(path: &[u8], value: String) -> Result<(), i32> {
    let s = SYSCTLS.iter().find(|s| s.path == path && s.space == Space::Global);
    let name = String::from_utf8_lossy(s.ok_or(errno::EINVAL)?.path).into_owned();
    globals().ok_or(errno::ENOMEM)?.update(|t| {
        t.0.insert(name, value);
        Ok(())
    })
}

/// What `/proc/sys` shows at `path` (a sysctl fwe keeps), if it is one.
pub fn read(path: &[u8]) -> Option<Vec<u8>> {
    if let Some(i) = index(path) {
        return Some(format!("{}\n", value(i)).into_bytes());
    }
    let (v6, index, k) = conf_setting(path.strip_prefix(b"/proc/sys/")?)?;
    let net = crate::netns::current();
    Some(format!("{}\n", conf_value(net.as_deref(), v6, index, k)).into_bytes())
}

/// The entries of `/proc/sys` directory `dir` that are sysctls fwe keeps
/// or directories of them.
pub fn children(dir: &[u8]) -> Vec<(Vec<u8>, bool)> {
    let Some(rel) = dir.strip_prefix(b"/proc/sys") else { return Vec::new() };
    let rel = rel.strip_prefix(b"/").unwrap_or(rel);
    let mut out: Vec<(Vec<u8>, bool)> = Vec::new();
    for s in SYSCTLS {
        let rest = if rel.is_empty() {
            Some(s.path)
        } else {
            s.path.strip_prefix(rel).and_then(|r| r.strip_prefix(b"/"))
        };
        let Some(rest) = rest else { continue };
        let (name, is_dir) = match rest.iter().position(|&b| b == b'/') {
            Some(i) => (&rest[..i], true),
            None => (rest, false),
        };
        if !out.iter().any(|(n, _)| n == name) {
            out.push((name.to_vec(), is_dir));
        }
    }
    let mut add = |name: &[u8], is_dir: bool| {
        if !out.iter().any(|(n, _)| n == name) {
            out.push((name.to_vec(), is_dir));
        }
    };
    match rel {
        b"net" => add(b"ipv6", true),
        b"net/ipv4" | b"net/ipv6" => add(b"conf", true),
        _ => {}
    }
    if let Some((v6, rest)) = conf_split(rel) {
        if rest.is_empty() {
            for (name, _) in conf_interfaces() {
                add(&name, true);
            }
        } else if conf_interfaces().iter().any(|(n, _)| n == rest) {
            for (key, ..) in conf_table(v6) {
                add(key, false);
            }
        }
    }
    out
}

/// Whether `path` is a directory of sysctls fwe keeps.
pub fn is_dir(path: &[u8]) -> bool {
    path.strip_prefix(b"/proc/sys/").is_some_and(|rel| {
        SYSCTLS.iter().any(|s| s.path.strip_prefix(rel).is_some_and(|r| r.first() == Some(&b'/')))
            || matches!(rel, b"net/ipv6" | b"net/ipv4/conf" | b"net/ipv6/conf")
            || conf_split(rel).is_some_and(|(_, rest)| {
                !rest.is_empty() && conf_interfaces().iter().any(|(n, _)| n == rest)
            })
    })
}

/// Opening sysctl `path` to write, by a caller with `creds`: the mark the
/// descriptor carries, or the error. The file is root's of the user
/// namespace owning the namespace it is of (the initial root's where that
/// maps none), mode 0644, as Linux sets it, so its owner writes it; and a
/// network one also `CAP_NET_ADMIN` in the user namespace owning the
/// network namespace, an IPC one `CAP_DAC_OVERRIDE` in the one owning the
/// IPC namespace, any other `CAP_DAC_OVERRIDE` in the initial one: a user
/// namespace has no say over the whole system's.
pub fn open_for_write(path: &[u8], creds: &crate::creds::Creds) -> Option<Result<Mark, i32>> {
    use crate::caps::{CAP_DAC_OVERRIDE, CAP_NET_ADMIN};
    let net_allowed = || {
        let owner = crate::netns::owner();
        creds.has_in(&owner, CAP_NET_ADMIN) || creds.euid == crate::userns::root_of(&owner).0
    };
    let Some(i) = index(path) else {
        let (v6, index, k) = conf_setting(path.strip_prefix(b"/proc/sys/")?)?;
        let key = k as u8 | if v6 { 0x80 } else { 0 };
        return Some(if net_allowed() {
            Ok(Mark::NetConf { index, key })
        } else {
            Err(errno::EACCES)
        });
    };
    if SYSCTLS[i].path == YAMA_SCOPE && !creds.has(crate::caps::CAP_SYS_PTRACE)
        || SYSCTLS[i].path == BPF_DISABLED && !creds.has(crate::caps::CAP_SYS_ADMIN)
    {
        return Some(Err(errno::EPERM));
    }
    let allowed = match SYSCTLS[i].space {
        Space::Net => net_allowed(),
        Space::Ipc => {
            let owner = crate::sysvipc::owner();
            creds.has_in(&owner, CAP_DAC_OVERRIDE) || creds.euid == crate::userns::root_of(&owner).0
        }
        Space::Global => creds.has(CAP_DAC_OVERRIDE) || creds.euid == 0,
        // `CAP_SYS_RESOURCE` in the caller's own user namespace, whose
        // limits these are, as Linux checks it.
        Space::User => creds.has_own(crate::caps::CAP_SYS_RESOURCE),
        // Anyone's to open (mode 0666); the write is checked.
        Space::Pid => true,
    };

    Some(if allowed { Ok(Mark::Sysctl(i as u8)) } else { Err(errno::EACCES) })
}

/// A write of `len` bytes, `data` the first of them, to `fd`: for a
/// sysctl opened for writing, what the write does (`Some` result; see
/// [`crate::specialwrite`]).
pub fn try_write(fd: i32, data: &[u8], len: u64) -> Option<i64> {
    match fdmarks::marked_if(fd, |m| matches!(m, Mark::Sysctl(_) | Mark::NetConf { .. })) {
        Some(Mark::Sysctl(_)) => write_value(fd, &data[..data.len().min(256)], len),
        Some(Mark::NetConf { index, key }) => {
            Some(write_conf(index, key, &data[..data.len().min(256)], len))
        }
        _ => None,
    }
}

/// Keep `data`, written to the setting [`Mark::NetConf`] names (`len`
/// bytes in all): `ENOENT` if its interface went, as Linux's file goes
/// with it.
fn write_conf(index: u32, key: u8, data: &[u8], len: u64) -> i64 {
    let (v6, k) = (key & 0x80 != 0, (key & 0x7f) as usize);
    let ifaces: Vec<u32> = conf_interfaces().into_iter().map(|(_, i)| i).collect();
    if !ifaces.contains(&index) {
        return fwe_abi::err(errno::ENOENT);
    }
    let Some(&(name, default, kind)) = conf_table(v6).get(k) else {
        return fwe_abi::err(errno::EINVAL);
    };
    let s = Sysctl { path: name, default, kind, space: Space::Net };
    let kept = match parse(&s, &String::from_utf8_lossy(data)) {
        Ok(k) => k,
        Err(e) => return fwe_abi::err(e),
    };
    let net = crate::netns::current();
    match set_conf(net.as_deref(), v6, index, k, kept, &ifaces) {
        Ok(()) => len as i64,
        Err(e) => fwe_abi::err(e),
    }
}

/// What sysctl `s` keeps of `text` written to it, or why it refuses it.
fn parse(s: &Sysctl, text: &str) -> Result<String, i32> {
    Ok(if let Kind::Text(max) = s.kind {
        // The first line, as much of it as fits.
        let line = text.split('\n').next().unwrap_or("");
        let mut end = line.len().min(max - 1);
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line[..end].to_string()
    } else if let Kind::Pool = s.kind {
        match text.trim().parse::<u64>() {
            Ok(_) => "0".to_string(),
            Err(_) => return Err(errno::EINVAL),
        }
    } else if let Kind::U64 = s.kind {
        match text.trim().parse::<u64>() {
            Ok(v) => v.to_string(),
            Err(_) => return Err(errno::EINVAL),
        }
    } else {
        let words: Vec<i64> = match text.split_whitespace().map(str::parse::<i64>).collect() {
            Ok(w) => w,
            Err(_) => return Err(errno::EINVAL),
        };
        match (s.kind, &words[..]) {
            // Yama's scope 3 is for good.
            (Kind::Int(..), [v])
                if s.path == YAMA_SCOPE && *v != 3 && number(YAMA_SCOPE) == Some(3) =>
            {
                return Err(errno::EINVAL);
            }
            // So is BPF's 1.
            (Kind::Int(..), [v])
                if s.path == BPF_DISABLED && *v != 1 && number(BPF_DISABLED) == Some(1) =>
            {
                return Err(errno::EPERM);
            }
            (Kind::Int(lo, hi), [v]) if (lo..=hi).contains(v) => v.to_string(),
            // A range of valid ids; a backwards one is taken as none
            // (`1 0`), as Linux takes it.
            (Kind::Range, [a, b])
                if *a >= 0 && *b >= 0 && *a.max(b) <= i64::from(u32::MAX >> 1) =>
            {
                if a <= b {
                    format!("{a}\t{b}")
                } else {
                    "1\t0".to_string()
                }
            }
            (Kind::Ints(n, lo, hi), w)
                if w.len() == n && w.iter().all(|v| (lo..=hi).contains(v)) =>
            {
                w.iter().map(i64::to_string).collect::<Vec<_>>().join("\t")
            }
            _ => return Err(errno::EINVAL),
        }
    })
}

/// Keep `data`, written to sysctl descriptor `fd` (`len` bytes in all).
fn write_value(fd: i32, data: &[u8], len: u64) -> Option<i64> {
    let Some(Mark::Sysctl(i)) = fdmarks::marked_if(fd, |m| matches!(m, Mark::Sysctl(_))) else {
        return None;
    };
    let s = SYSCTLS.get(i as usize)?;
    let text = String::from_utf8_lossy(data);
    let kept = match parse(s, &text) {
        Ok(k) => k,
        Err(e) => return Some(fwe_abi::err(e)),
    };
    let name = String::from_utf8_lossy(s.path).into_owned();
    if s.path == b"net/ipv4/ip_forward" {
        // `all/forwarding`, with every interface's.
        let ifaces: Vec<u32> = conf_interfaces().into_iter().map(|(_, i)| i).collect();
        let net = crate::netns::current();
        return Some(
            match set_conf(net.as_deref(), false, ALL, forwarding_key(false), kept, &ifaces) {
                Ok(()) => len as i64,
                Err(e) => fwe_abi::err(e),
            },
        );
    }
    if s.space == Space::Pid {
        let v: i32 = kept.parse().unwrap_or(0);
        return Some(match set_last_pid(v) {
            Ok(()) => len as i64,
            Err(e) => fwe_abi::err(e),
        });
    }
    let r = match s.space {
        Space::Net if crate::netns::current().is_some() => {
            let net = crate::netns::current()?;
            net.update(|n| {
                n.sysctls.insert(name.clone(), kept.clone());
                Ok(())
            })
        }
        Space::Ipc => {
            let Some(ipc) = crate::sysvipc::current() else {
                return Some(fwe_abi::err(errno::ENOMEM));
            };
            ipc.update(|t| {
                t.sysctls.insert(name.clone(), kept.clone());
                Ok(())
            })
        }
        Space::User if !crate::userns::chain().is_empty() => {
            let dir = crate::userns::chain()[0].dir().to_vec();
            let Some(r) = limits_of(&dir) else {
                return Some(fwe_abi::err(errno::ENOMEM));
            };
            r.update(|t| {
                t.0.insert(name.clone(), kept.clone());
                Ok(())
            })
        }
        Space::Pid => Err(errno::EINVAL),
        // The initial network namespace's, with those of no namespace.
        Space::Global | Space::Net | Space::User => {
            let Some(r) = globals() else {
                return Some(fwe_abi::err(errno::ENOMEM));
            };
            r.update(|t| {
                t.0.insert(name.clone(), kept.clone());
                Ok(())
            })
        }
    };
    Some(match r {
        Ok(()) => len as i64,
        Err(e) => fwe_abi::err(e),
    })
}

/// `kernel.ns_last_pid` written with `v`: the caller's pid namespace
/// numbers its next process from `v + 1`, as Linux's `pid_ns_ctl_handler`
/// sets it, if the caller has `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN`
/// in the user namespace owning it (its capabilities as its record holds
/// them), else `EPERM`. The initial namespace's numbers are the host's, not
/// fwe's to choose (`EPERM`).
fn set_last_pid(v: i32) -> Result<(), i32> {
    use crate::caps::{CAP_CHECKPOINT_RESTORE, CAP_SYS_ADMIN};
    let Some(ns) = crate::pidns::current().first().cloned() else { return Err(errno::EPERM) };
    let me = crate::host::pid();
    let effective = crate::procreg::security(me).unwrap_or_default().caps[0];
    let euid = crate::procreg::ids(me)[1];
    let owner = crate::ns::owner_dir(ns.dir());
    let own = crate::userns::own_dir();
    let may = |cap: u32| crate::userns::capable_of(&own, &owner, euid, effective & 1 << cap != 0);
    if !may(CAP_CHECKPOINT_RESTORE) && !may(CAP_SYS_ADMIN) {
        return Err(errno::EPERM);
    }
    ns.update(|n| {
        n.next = v + 1;
        Ok(())
    })
}

/// The lowest port a caller without `CAP_NET_BIND_SERVICE` can bind in the
/// process's network namespace.
pub fn unprivileged_port_start() -> u16 {
    index(b"/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .and_then(|i| value(i).trim().parse().ok())
        .unwrap_or(1024)
}

/// The most connections a `listen` in the process's network namespace
/// queues (`net.core.somaxconn`).
pub fn somaxconn() -> i32 {
    number(b"net/core/somaxconn").map_or(4096, |n| n.clamp(0, INT_MAX) as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In the initial pid namespace `kernel.ns_last_pid` reads the host's
    /// latest pid, at least the caller's own, and is not fwe's to set.
    #[test]
    fn the_initial_namespaces_last_pid_is_the_hosts() {
        let text = read(b"/proc/sys/kernel/ns_last_pid").unwrap();
        let last: i32 = String::from_utf8(text).unwrap().trim().parse().unwrap();
        assert!(last >= crate::host::pid().get());
        assert_eq!(set_last_pid(100), Err(errno::EPERM));
        assert!(children(b"/proc/sys/kernel").iter().any(|(n, _)| n == b"ns_last_pid"));
    }

    /// The huge page pool takes any count and gets none: it stays 0.
    #[test]
    fn the_huge_page_pool_stays_empty() {
        let pool = &SYSCTLS[index(b"/proc/sys/vm/nr_hugepages").unwrap()];
        assert_eq!(read(b"/proc/sys/vm/nr_hugepages").unwrap(), b"0\n");
        assert_eq!(parse(pool, "16\n"), Ok("0".to_string()));
        assert_eq!(parse(pool, "-1"), Err(errno::EINVAL));
        assert_eq!(parse(pool, "x"), Err(errno::EINVAL));
        assert_eq!(read(b"/proc/sys/vm/hugetlb_shm_group").unwrap(), b"0\n");
    }

    #[test]
    fn sysctls_and_their_directories() {
        assert_eq!(read(b"/proc/sys/net/ipv4/ping_group_range").unwrap(), b"1\t0\n");
        assert!(read(b"/proc/sys/net/ipv4/nope").is_none());
        assert!(is_dir(b"/proc/sys/net") && is_dir(b"/proc/sys/net/ipv4"));
        assert!(!is_dir(b"/proc/sys/net/ipv4/ip_forward"));
        let net: Vec<_> = children(b"/proc/sys/net").into_iter().map(|(n, _)| n).collect();
        assert_eq!(net, [b"ipv4".to_vec(), b"core".to_vec(), b"ipv6".to_vec()]);
        // Each interface's settings, `lo`'s among them; IPv4's
        // `all/forwarding` is `ip_forward`.
        assert!(is_dir(b"/proc/sys/net/ipv4/conf/lo") && is_dir(b"/proc/sys/net/ipv6/conf/all"));
        assert!(!is_dir(b"/proc/sys/net/ipv4/conf/nope"));
        let conf: Vec<_> =
            children(b"/proc/sys/net/ipv4/conf").into_iter().map(|(n, _)| n).collect();
        assert!(conf.starts_with(&[b"all".to_vec(), b"default".to_vec()]));
        assert_eq!(read(b"/proc/sys/net/ipv4/conf/lo/tag").unwrap(), b"0\n");
        assert_eq!(
            read(b"/proc/sys/net/ipv4/conf/all/forwarding"),
            read(b"/proc/sys/net/ipv4/ip_forward")
        );
        assert_eq!(read(b"/proc/sys/net/ipv6/conf/default/autoconf").unwrap(), b"1\n");
        assert!(read(b"/proc/sys/net/ipv4/conf/lo/nope").is_none());
        assert!(children(b"/proc/sys").contains(&(b"net".to_vec(), true)));
        assert_eq!(unprivileged_port_start(), 1024);
        assert_eq!(read(b"/proc/sys/net/core/rmem_max").unwrap(), b"212992\n");
        assert_eq!(read(b"/proc/sys/user/max_user_namespaces").unwrap(), b"127414\n");
        assert!(is_dir(b"/proc/sys/user"));
        let user: Vec<_> = children(b"/proc/sys/user").into_iter().map(|(n, _)| n).collect();
        assert_eq!(user.len(), 8);
        assert_eq!(somaxconn(), 4096);
    }
}
