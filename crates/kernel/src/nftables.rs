//! nf_tables, Linux's packet filter, as its netlink interface
//! (`NETLINK_NETFILTER`) shows it: what `nft` and `iptables-nft` (and so
//! Docker, netavark and runsc) set up.
//!
//! - **The ruleset** of each network namespace is a record every fwe
//!   process shares ([`Ruleset`]): its tables, their chains, the chains'
//!   rules and the tables' sets, each with the handle Linux numbers it by.
//!   A namespace of fwe's keeps it inside its own record; the initial
//!   namespace's is fwe's own (the Mac's packet filter is not the
//!   guest's).
//! - **Changes come in batches** (`NFNL_MSG_BATCH_BEGIN` to
//!   `NFNL_MSG_BATCH_END`) and are made whole or not at all, under the
//!   record's lock, as Linux commits a transaction: each message that
//!   fails is answered with its error, and every message that asked is
//!   acknowledged; one that succeeded counts a new generation.
//! - **A rule's expressions** are kept as they were sent and shown back
//!   so; a rule is taken only if each expression is one fwe acts on
//!   ([`crate::nfeval`] says which, and so what `iptables` learns from its
//!   revision queries, `NFNL_MSG_COMPAT_GET`), as Linux refuses an
//!   expression it has no module for (`ENOENT`).
//! - **Dumps** list tables, chains, rules, sets and their elements as
//!   Linux's do, each kind by family and, where asked, by table and chain.
//!
//! What the rules do to a connection is [`crate::nfeval`]'s.

use crate::netlink::{attr, attrs, message};
use crate::shared::{Data, Record};
use crate::snapshot::{Dec, Enc};
use fwe_abi::errno;
use std::sync::Arc;

/// `socket(AF_NETLINK, _, NETLINK_NETFILTER)`.
pub const NETLINK_NETFILTER: u64 = 12;

const NFNL_SUBSYS_NFTABLES: u8 = 10;
const NFNL_SUBSYS_NFT_COMPAT: u8 = 11;
/// A batch's start and end (subsystem 0).
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
/// The generation a batch was made against (`NFNL_BATCH_GENID`).
const NFNL_BATCH_GENID: u16 = 1;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_ACK: u16 = 4;
const NLM_F_MULTI: u16 = 2;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;
/// An acknowledgement carrying only the request's header.
const NLM_F_CAPPED: u16 = 0x100;
/// An attribute holding attributes.
const NESTED: u16 = 0x8000;

/// `NFT_MSG_*`.
const NEWTABLE: u8 = 0;
const GETTABLE: u8 = 1;
const DELTABLE: u8 = 2;
const NEWCHAIN: u8 = 3;
const GETCHAIN: u8 = 4;
const DELCHAIN: u8 = 5;
const NEWRULE: u8 = 6;
const GETRULE: u8 = 7;
const DELRULE: u8 = 8;
const NEWSET: u8 = 9;
const GETSET: u8 = 10;
const DELSET: u8 = 11;
const NEWSETELEM: u8 = 12;
const GETSETELEM: u8 = 13;
const DELSETELEM: u8 = 14;
const NEWGEN: u8 = 15;
const GETGEN: u8 = 16;
const GETOBJ: u8 = 19;
const GETOBJ_RESET: u8 = 21;
const GETFLOWTABLE: u8 = 23;
const GETRULE_RESET: u8 = 25;
const DESTROYTABLE: u8 = 26;
const DESTROYCHAIN: u8 = 27;
const DESTROYRULE: u8 = 28;
const DESTROYSET: u8 = 29;
const DESTROYSETELEM: u8 = 30;

/// `NFTA_TABLE_*`.
const TABLE_NAME: u16 = 1;
const TABLE_FLAGS: u16 = 2;
const TABLE_USE: u16 = 3;
const TABLE_HANDLE: u16 = 4;
const TABLE_USERDATA: u16 = 6;
/// `NFTA_CHAIN_*`.
const CHAIN_TABLE: u16 = 1;
const CHAIN_HANDLE: u16 = 2;
const CHAIN_NAME: u16 = 3;
const CHAIN_HOOK: u16 = 4;
const CHAIN_POLICY: u16 = 5;
const CHAIN_USE: u16 = 6;
const CHAIN_TYPE: u16 = 7;
const CHAIN_FLAGS: u16 = 10;
const CHAIN_ID: u16 = 11;
const CHAIN_USERDATA: u16 = 12;
/// `NFTA_HOOK_*`.
const HOOK_HOOKNUM: u16 = 1;
const HOOK_PRIORITY: u16 = 2;
const HOOK_DEV: u16 = 3;
/// `NFTA_RULE_*`.
const RULE_TABLE: u16 = 1;
const RULE_CHAIN: u16 = 2;
const RULE_HANDLE: u16 = 3;
const RULE_EXPRESSIONS: u16 = 4;
const RULE_POSITION: u16 = 6;
const RULE_USERDATA: u16 = 7;
const RULE_ID: u16 = 9;
const RULE_POSITION_ID: u16 = 10;
const RULE_CHAIN_ID: u16 = 11;
/// `NFTA_SET_*`.
const SET_TABLE: u16 = 1;
const SET_NAME: u16 = 2;
const SET_FLAGS: u16 = 3;
const SET_KEY_TYPE: u16 = 4;
const SET_KEY_LEN: u16 = 5;
const SET_DATA_TYPE: u16 = 6;
const SET_DATA_LEN: u16 = 7;
const SET_POLICY: u16 = 8;
const SET_DESC: u16 = 9;
const SET_ID: u16 = 10;
const SET_TIMEOUT: u16 = 11;
const SET_GC_INTERVAL: u16 = 12;
const SET_USERDATA: u16 = 13;
const SET_OBJ_TYPE: u16 = 15;
const SET_HANDLE: u16 = 16;
/// `NFTA_SET_ELEM_LIST_*`.
const ELEMS_TABLE: u16 = 1;
const ELEMS_SET: u16 = 2;
const ELEMS_ELEMENTS: u16 = 3;
const ELEMS_SET_ID: u16 = 4;
/// `NFTA_SET_ELEM_*`, `NFTA_LIST_ELEM`, `NFTA_DATA_VALUE`.
pub(crate) const ELEM_KEY: u16 = 1;
pub(crate) const ELEM_DATA: u16 = 2;
const ELEM_FLAGS: u16 = 3;
const ELEM_KEY_END: u16 = 10;
const LIST_ELEM: u16 = 1;
pub(crate) const DATA_VALUE: u16 = 1;
/// `NFT_SET_*` flags.
const SET_ANONYMOUS: u32 = 0x1;
const SET_INTERVAL: u32 = 0x4;
/// `NFT_SET_ELEM_INTERVAL_END`.
const ELEM_INTERVAL_END: u32 = 0x1;
/// `NFTA_GEN_*`.
const GEN_ID: u16 = 1;
const GEN_PROC_PID: u16 = 2;
const GEN_PROC_NAME: u16 = 3;
/// `NFTA_COMPAT_*`.
const COMPAT_NAME: u16 = 1;
const COMPAT_REV: u16 = 2;
const COMPAT_TYPE: u16 = 3;
/// `NFT_TABLE_F_*` Linux knows: dormant, owned, persistent.
const TABLE_FLAGS_KNOWN: u32 = 0x7;
/// The longest table, chain or set name (`NFT_NAME_MAXLEN` less 1).
const NAME_MAX: usize = 255;

/// The families of tables (`NFPROTO_*`): `inet`, `ipv4`, `arp`,
/// `netdev`, `bridge`, `ipv6`.
pub const INET: u8 = 1;
pub const IPV4: u8 = 2;
pub const IPV6: u8 = 10;
const FAMILIES: [u8; 6] = [1, 2, 3, 5, 7, 10];

/// A chain's hook.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hook {
    pub num: u32,
    pub priority: i32,
    pub dev: Vec<u8>,
}

/// One rule: its expressions as sent (`NFTA_RULE_EXPRESSIONS`'s value).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rule {
    pub handle: u64,
    pub exprs: Vec<u8>,
    pub userdata: Vec<u8>,
}

/// One chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chain {
    pub name: Vec<u8>,
    pub handle: u64,
    pub hook: Option<Hook>,
    /// A base chain's policy (`NF_ACCEPT` 1, `NF_DROP` 0).
    pub policy: u32,
    pub kind: Vec<u8>,
    pub flags: u32,
    pub userdata: Vec<u8>,
    pub rules: Vec<Rule>,
}

/// One element of a set: its key (and an interval's end), and its data
/// as sent (`NFTA_SET_ELEM_DATA`'s value: a map's).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Elem {
    pub key: Vec<u8>,
    pub key_end: Vec<u8>,
    pub data: Vec<u8>,
    pub flags: u32,
}

/// One set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Set {
    pub name: Vec<u8>,
    pub handle: u64,
    pub flags: u32,
    pub key_type: u32,
    pub key_len: u32,
    pub data_type: u32,
    pub data_len: u32,
    pub policy: Option<u32>,
    pub desc: Vec<u8>,
    pub timeout: Option<u64>,
    pub gc: Option<u32>,
    pub obj_type: Option<u32>,
    pub userdata: Vec<u8>,
    pub elems: Vec<Elem>,
}

/// One table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    pub family: u8,
    pub name: Vec<u8>,
    pub flags: u32,
    pub handle: u64,
    pub userdata: Vec<u8>,
    pub chains: Vec<Chain>,
    pub sets: Vec<Set>,
}

/// A namespace's ruleset.
#[derive(Clone, Default, Debug)]
pub struct Ruleset {
    pub genid: u32,
    pub(crate) next_handle: u64,
    pub tables: Vec<Table>,
}

fn put_opt<T: Copy>(e: &mut Enc, v: Option<T>, f: impl Fn(&mut Enc, T)) {
    e.bool(v.is_some());
    if let Some(v) = v {
        f(e, v);
    }
}

impl Data for Ruleset {
    fn encode(&self, e: &mut Enc) {
        e.u32(self.genid);
        e.u64(self.next_handle);
        e.u64(self.tables.len() as u64);
        for t in &self.tables {
            e.u8(t.family);
            e.bytes(&t.name);
            e.u32(t.flags);
            e.u64(t.handle);
            e.bytes(&t.userdata);
            e.u64(t.chains.len() as u64);
            for c in &t.chains {
                e.bytes(&c.name);
                e.u64(c.handle);
                put_opt(e, c.hook.as_ref(), |e, h| {
                    e.u32(h.num);
                    e.i32(h.priority);
                    e.bytes(&h.dev);
                });
                e.u32(c.policy);
                e.bytes(&c.kind);
                e.u32(c.flags);
                e.bytes(&c.userdata);
                e.u64(c.rules.len() as u64);
                for r in &c.rules {
                    e.u64(r.handle);
                    e.bytes(&r.exprs);
                    e.bytes(&r.userdata);
                }
            }
            e.u64(t.sets.len() as u64);
            for s in &t.sets {
                e.bytes(&s.name);
                e.u64(s.handle);
                for v in [s.flags, s.key_type, s.key_len, s.data_type, s.data_len] {
                    e.u32(v);
                }
                put_opt(e, s.policy, |e, v| e.u32(v));
                e.bytes(&s.desc);
                put_opt(e, s.timeout, |e, v| e.u64(v));
                put_opt(e, s.gc, |e, v| e.u32(v));
                put_opt(e, s.obj_type, |e, v| e.u32(v));
                e.bytes(&s.userdata);
                e.u64(s.elems.len() as u64);
                for el in &s.elems {
                    e.bytes(&el.key);
                    e.bytes(&el.key_end);
                    e.bytes(&el.data);
                    e.u32(el.flags);
                }
            }
        }
    }

    fn decode(d: &mut Dec) -> Self {
        let genid = d.u32();
        let next_handle = d.u64();
        let n = d.count(30);
        let tables = (0..n)
            .map(|_| {
                let (family, name, flags, handle, userdata) =
                    (d.u8(), d.bytes(), d.u32(), d.u64(), d.bytes());
                let n = d.count(40);
                let chains = (0..n)
                    .map(|_| {
                        let (name, handle) = (d.bytes(), d.u64());
                        let hook = d.bool().then(|| Hook {
                            num: d.u32(),
                            priority: d.i32(),
                            dev: d.bytes(),
                        });
                        let (policy, kind, flags, userdata) =
                            (d.u32(), d.bytes(), d.u32(), d.bytes());
                        let n = d.count(24);
                        let rules = (0..n)
                            .map(|_| Rule {
                                handle: d.u64(),
                                exprs: d.bytes(),
                                userdata: d.bytes(),
                            })
                            .collect();
                        Chain { name, handle, hook, policy, kind, flags, userdata, rules }
                    })
                    .collect();
                let n = d.count(60);
                let sets = (0..n)
                    .map(|_| {
                        let (name, handle) = (d.bytes(), d.u64());
                        let (flags, key_type, key_len, data_type, data_len) =
                            (d.u32(), d.u32(), d.u32(), d.u32(), d.u32());
                        let policy = d.bool().then(|| d.u32());
                        let desc = d.bytes();
                        let timeout = d.bool().then(|| d.u64());
                        let gc = d.bool().then(|| d.u32());
                        let obj_type = d.bool().then(|| d.u32());
                        let userdata = d.bytes();
                        let n = d.count(28);
                        let elems = (0..n)
                            .map(|_| Elem {
                                key: d.bytes(),
                                key_end: d.bytes(),
                                data: d.bytes(),
                                flags: d.u32(),
                            })
                            .collect();
                        Set {
                            name,
                            handle,
                            flags,
                            key_type,
                            key_len,
                            data_type,
                            data_len,
                            policy,
                            desc,
                            timeout,
                            gc,
                            obj_type,
                            userdata,
                            elems,
                        }
                    })
                    .collect();
                Table { family, name, flags, handle, userdata, chains, sets }
            })
            .collect();
        Ruleset { genid, next_handle, tables }
    }
}

/// The ruleset of the namespace whose record is `dir` (empty: the initial
/// one): inside the namespace's own record, so it lives as long as the
/// namespace does; kept open, one per namespace, for the process's life.
pub fn ruleset(dir: &[u8]) -> Option<Arc<Record<Ruleset>>> {
    use std::collections::HashMap;
    use std::sync::Mutex;
    type Open = Mutex<Option<HashMap<Vec<u8>, Arc<Record<Ruleset>>>>>;
    static OPEN: Open = Mutex::new(None);
    let mut open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
    let open = open.get_or_insert_with(HashMap::new);
    if let Some(r) = open.get(dir) {
        return Some(r.clone());
    }
    let r = if dir.is_empty() {
        Record::named("nftables", 0, Ruleset::default)
    } else {
        Record::at([dir, b"/nftables"].concat(), Ruleset::default)
    };
    let r = Arc::new(r.ok()?);
    open.insert(dir.to_vec(), r.clone());
    Some(r)
}

/// Whether the namespace whose record is `dir` has any table (most have
/// none, and their connections are not looked at). Asked of each
/// connection and datagram sent: the ruleset last asked of on this
/// thread is kept at hand.
pub fn any(dir: &[u8]) -> bool {
    use std::cell::RefCell;
    /// A namespace's record directory and its ruleset.
    type Kept = Option<(Vec<u8>, Arc<Record<Ruleset>>)>;
    thread_local! {
        static LAST: RefCell<Kept> = const { RefCell::new(None) };
    }
    let hit = LAST.with(|l| l.borrow().as_ref().filter(|(d, _)| d == dir).map(|(_, r)| r.clone()));
    let r = match hit {
        Some(r) => r,
        None => {
            let Some(r) = ruleset(dir) else { return false };
            LAST.with(|l| *l.borrow_mut() = Some((dir.to_vec(), r.clone())));
            r
        }
    };
    !r.get().tables.is_empty()
}

/// A string attribute's value, without its terminator.
fn text(v: &[u8]) -> Vec<u8> {
    v.split(|&b| b == 0).next().unwrap_or_default().to_vec()
}

fn be32(v: &[u8]) -> Option<u32> {
    v.get(..4).map(|b| u32::from_be_bytes(b.try_into().unwrap()))
}

fn be64(v: &[u8]) -> Option<u64> {
    v.get(..8).map(|b| u64::from_be_bytes(b.try_into().unwrap()))
}

/// A string attribute.
fn attr_text(out: &mut Vec<u8>, ty: u16, v: &[u8]) {
    let mut s = v.to_vec();
    s.push(0);
    attr(out, ty, &s);
}

/// One request's attributes, by type.
struct Attrs<'a>(Vec<(u16, &'a [u8])>);

impl<'a> Attrs<'a> {
    fn of(body: &'a [u8]) -> Attrs<'a> {
        Attrs(attrs(body, 4))
    }
    fn get(&self, t: u16) -> Option<&'a [u8]> {
        self.0.iter().find(|(x, _)| *x == t).map(|(_, v)| *v)
    }
    fn name(&self, t: u16) -> Option<Vec<u8>> {
        self.get(t).map(text)
    }
    fn u32(&self, t: u16) -> Option<u32> {
        self.get(t).and_then(be32)
    }
    fn u64(&self, t: u16) -> Option<u64> {
        self.get(t).and_then(be64)
    }
}

/// A name a table, chain or set can have.
fn valid_name(n: &[u8]) -> Result<(), i32> {
    if n.is_empty() || n.len() > NAME_MAX { Err(errno::EINVAL) } else { Ok(()) }
}

/// The attributes a request names a chain by: its table's, and its own
/// name, handle and the id its batch gave it.
#[derive(Clone, Copy)]
struct Refs {
    table: u16,
    name: u16,
    handle: u16,
    id: u16,
}

/// A chain's own request's attributes for it.
const CHAIN_REFS: Refs =
    Refs { table: CHAIN_TABLE, name: CHAIN_NAME, handle: CHAIN_HANDLE, id: CHAIN_ID };
/// A rule's request's attributes for its chain (which has no handle
/// there).
const RULE_REFS: Refs =
    Refs { table: RULE_TABLE, name: RULE_CHAIN, handle: u16::MAX, id: RULE_CHAIN_ID };

/// What a batch made so far, beyond the ruleset: the chains and sets it
/// made by the ids the requests gave them, and the rules by theirs.
#[derive(Default)]
struct Made {
    chains: Vec<(u32, u8, Vec<u8>, Vec<u8>)>,
    sets: Vec<(u32, u8, Vec<u8>, Vec<u8>)>,
    rules: Vec<(u32, u64)>,
    changed: bool,
}

impl Ruleset {
    fn handle(&mut self) -> u64 {
        self.next_handle += 1;
        self.next_handle
    }

    fn table_at(&self, family: u8, name: &[u8]) -> Option<usize> {
        self.tables.iter().position(|t| t.family == family && t.name == name)
    }

    /// The table a request names (`NFTA_*_TABLE`), in `family`.
    fn table_named(&self, family: u8, a: &Attrs, ty: u16) -> Result<usize, i32> {
        let name = a.name(ty).ok_or(errno::EINVAL)?;
        self.table_at(family, &name).ok_or(errno::ENOENT)
    }

    /// Apply one change of a batch.
    fn apply(
        &mut self,
        made: &mut Made,
        msg: u8,
        flags: u16,
        family: u8,
        body: &[u8],
    ) -> Result<(), i32> {
        let a = Attrs::of(body);
        match msg {
            NEWTABLE => self.new_table(made, flags, family, &a),
            DELTABLE | DESTROYTABLE => self.del_table(made, msg == DESTROYTABLE, family, &a),
            NEWCHAIN => self.new_chain(made, flags, family, &a),
            DELCHAIN | DESTROYCHAIN => self.del_chain(made, msg == DESTROYCHAIN, family, &a),
            NEWRULE => self.new_rule(made, flags, family, &a),
            DELRULE | DESTROYRULE => self.del_rule(made, msg == DESTROYRULE, family, &a),
            NEWSET => self.new_set(made, flags, family, &a),
            DELSET | DESTROYSET => self.del_set(made, msg == DESTROYSET, family, &a),
            NEWSETELEM => self.set_elems(made, family, &a, true, false),
            DELSETELEM | DESTROYSETELEM => {
                self.set_elems(made, family, &a, false, msg == DESTROYSETELEM)
            }
            _ => Err(errno::EOPNOTSUPP),
        }
    }

    fn new_table(&mut self, made: &mut Made, flags: u16, family: u8, a: &Attrs) -> Result<(), i32> {
        if !FAMILIES.contains(&family) {
            return Err(errno::EAFNOSUPPORT);
        }
        let name = a.name(TABLE_NAME).ok_or(errno::EINVAL)?;
        valid_name(&name)?;
        let tflags = a.u32(TABLE_FLAGS).unwrap_or(0);
        if tflags & !TABLE_FLAGS_KNOWN != 0 {
            return Err(errno::EOPNOTSUPP);
        }
        match self.table_at(family, &name) {
            Some(_) if flags & NLM_F_EXCL != 0 => Err(errno::EEXIST),
            Some(_) if flags & NLM_F_REPLACE != 0 => Err(errno::EOPNOTSUPP),
            Some(i) => {
                if a.get(TABLE_FLAGS).is_some() {
                    self.tables[i].flags = tflags;
                }
                made.changed = true;
                Ok(())
            }
            None => {
                let handle = self.handle();
                let userdata = a.get(TABLE_USERDATA).unwrap_or_default().to_vec();
                self.tables.push(Table {
                    family,
                    name,
                    flags: tflags,
                    handle,
                    userdata,
                    ..Table::default()
                });
                made.changed = true;
                Ok(())
            }
        }
    }

    fn del_table(
        &mut self,
        made: &mut Made,
        destroy: bool,
        family: u8,
        a: &Attrs,
    ) -> Result<(), i32> {
        let name = a.name(TABLE_NAME);
        let handle = a.u64(TABLE_HANDLE);
        if name.is_none() && handle.is_none() {
            // Every table of the family (`nft flush ruleset`).
            self.tables.retain(|t| family != 0 && t.family != family);
            made.changed = true;
            return Ok(());
        }
        let at = self.tables.iter().position(|t| {
            (family == 0 || t.family == family)
                && name.as_ref().is_none_or(|n| *n == t.name)
                && handle.is_none_or(|h| h == t.handle)
        });
        match at {
            Some(i) => {
                self.tables.remove(i);
                made.changed = true;
                Ok(())
            }
            None if destroy => Ok(()),
            None => Err(errno::ENOENT),
        }
    }

    /// The chain a request names, by name, handle or the id its batch
    /// gave it: (table, chain).
    fn chain_at(
        &self,
        made: &Made,
        family: u8,
        a: &Attrs,
        refs: Refs,
    ) -> Result<(usize, usize), i32> {
        let Refs { table: ty, name: name_ty, handle: handle_ty, id: id_ty } = refs;
        let t = self.table_named(family, a, ty)?;
        let chains = &self.tables[t].chains;
        let name = a.name(name_ty).or_else(|| {
            let id = a.u32(id_ty)?;
            made.chains
                .iter()
                .find(|(i, f, tn, _)| *i == id && *f == family && *tn == self.tables[t].name)
                .map(|(_, _, _, n)| n.clone())
        });
        let at = match (name, a.u64(handle_ty)) {
            (Some(n), _) => chains.iter().position(|c| c.name == n),
            (None, Some(h)) => chains.iter().position(|c| c.handle == h),
            (None, None) => return Err(errno::EINVAL),
        };
        at.map(|c| (t, c)).ok_or(errno::ENOENT)
    }

    fn new_chain(&mut self, made: &mut Made, flags: u16, family: u8, a: &Attrs) -> Result<(), i32> {
        let t = self.table_named(family, a, CHAIN_TABLE)?;
        let hook = match a.get(CHAIN_HOOK) {
            Some(h) => {
                let h = attrs(h, 0);
                let get = |ty: u16| h.iter().find(|(x, _)| *x == ty).map(|(_, v)| *v);
                let num = get(HOOK_HOOKNUM).and_then(be32).ok_or(errno::EINVAL)?;
                let priority = get(HOOK_PRIORITY).and_then(be32).ok_or(errno::EINVAL)? as i32;
                let dev = get(HOOK_DEV).map(text).unwrap_or_default();
                // The IP hooks: prerouting, input, forward, output,
                // postrouting (and netdev's ingress).
                if num > 4 && !(family == 5 && num == 0) {
                    return Err(errno::EOPNOTSUPP);
                }
                Some(Hook { num, priority, dev })
            }
            None => None,
        };
        let kind = a.name(CHAIN_TYPE).unwrap_or_else(|| b"filter".to_vec());
        if hook.is_some() && !matches!(&kind[..], b"filter" | b"nat" | b"route") {
            return Err(errno::ENOENT);
        }
        let policy = a.u32(CHAIN_POLICY);
        if policy.is_some_and(|p| p > 1) {
            return Err(errno::EINVAL);
        }
        let existing = match (a.name(CHAIN_NAME), a.u64(CHAIN_HANDLE)) {
            (Some(n), _) => {
                valid_name(&n)?;
                self.tables[t].chains.iter().position(|c| c.name == n).map(Ok).unwrap_or(Err(n))
            }
            (None, Some(h)) => {
                let c = self.tables[t].chains.iter().position(|c| c.handle == h);
                Ok(c.ok_or(errno::ENOENT)?)
            }
            (None, None) => return Err(errno::EINVAL),
        };
        match existing {
            Ok(_) if flags & NLM_F_EXCL != 0 => Err(errno::EEXIST),
            Ok(_) if flags & NLM_F_REPLACE != 0 => Err(errno::EOPNOTSUPP),
            Ok(c) => {
                let chain = &mut self.tables[t].chains[c];
                if hook.is_some() && chain.hook.is_none()
                    || hook.is_none() && a.get(CHAIN_HOOK).is_some()
                {
                    return Err(errno::EBUSY);
                }
                if let Some(p) = policy {
                    if chain.hook.is_none() {
                        return Err(errno::EOPNOTSUPP);
                    }
                    chain.policy = p;
                }
                made.changed = true;
                Ok(())
            }
            Err(name) => {
                if policy.is_some() && hook.is_none() {
                    return Err(errno::EOPNOTSUPP);
                }
                let handle = self.handle();
                let tname = self.tables[t].name.clone();
                if let Some(id) = a.u32(CHAIN_ID) {
                    made.chains.push((id, family, tname, name.clone()));
                }
                self.tables[t].chains.push(Chain {
                    name,
                    handle,
                    hook,
                    policy: policy.unwrap_or(1),
                    kind,
                    flags: a.u32(CHAIN_FLAGS).unwrap_or(0),
                    userdata: a.get(CHAIN_USERDATA).unwrap_or_default().to_vec(),
                    rules: Vec::new(),
                });
                made.changed = true;
                Ok(())
            }
        }
    }

    fn del_chain(
        &mut self,
        made: &mut Made,
        destroy: bool,
        family: u8,
        a: &Attrs,
    ) -> Result<(), i32> {
        let (t, c) = match self.chain_at(made, family, a, CHAIN_REFS) {
            Ok(at) => at,
            Err(errno::ENOENT) if destroy => return Ok(()),
            Err(e) => return Err(e),
        };
        let name = self.tables[t].chains[c].name.clone();
        if !self.tables[t].chains[c].rules.is_empty() || self.jumps_to(t, &name) > 0 {
            return Err(errno::EBUSY);
        }
        self.tables[t].chains.remove(c);
        made.changed = true;
        Ok(())
    }

    /// Expressions (or a map element's data, `data`) with the ids of
    /// chains and sets their batch made (in table `t`) put as their names.
    fn resolve(&self, made: &Made, t: usize, list: &[u8]) -> Result<Vec<u8>, i32> {
        let (family, tname) = (self.tables[t].family, &self.tables[t].name);
        let find = |v: &[(u32, u8, Vec<u8>, Vec<u8>)], id: u32| {
            v.iter()
                .find(|(i, f, tn, _)| *i == id && *f == family && tn == tname)
                .map(|x| x.3.clone())
        };
        crate::nfeval::resolve_ids(list, &|id| find(&made.chains, id), &|id| find(&made.sets, id))
    }

    fn resolve_data(&self, made: &Made, t: usize, data: &[u8]) -> Result<Vec<u8>, i32> {
        let (family, tname) = (self.tables[t].family, &self.tables[t].name);
        let find = |id: u32| {
            made.chains
                .iter()
                .find(|(i, f, tn, _)| *i == id && *f == family && tn == tname)
                .map(|x| x.3.clone())
        };
        crate::nfeval::resolve_verdict(data, &find)
    }

    /// How many rules of table `t` jump or go to chain `name`.
    fn jumps_to(&self, t: usize, name: &[u8]) -> u32 {
        self.tables[t]
            .chains
            .iter()
            .flat_map(|c| &c.rules)
            .map(|r| {
                crate::nfeval::chains_named(&r.exprs).iter().filter(|n| *n == name).count() as u32
            })
            .sum()
    }

    fn new_rule(&mut self, made: &mut Made, flags: u16, family: u8, a: &Attrs) -> Result<(), i32> {
        let (t, c) = self.chain_at(made, family, a, RULE_REFS)?;
        let exprs = self.resolve(made, t, a.get(RULE_EXPRESSIONS).unwrap_or_default())?;
        crate::nfeval::check(&exprs)?;
        for n in crate::nfeval::sets_named(&exprs) {
            if !self.tables[t].sets.iter().any(|s| s.name == n) {
                return Err(errno::ENOENT);
            }
        }
        // Each chain a verdict names is the table's (a base chain is
        // never jumped to).
        for n in crate::nfeval::chains_named(&exprs) {
            match self.tables[t].chains.iter().find(|c| c.name == n) {
                Some(target) if target.hook.is_some() => return Err(errno::EOPNOTSUPP),
                Some(_) => {}
                None => return Err(errno::ENOENT),
            }
        }
        let userdata = a.get(RULE_USERDATA).unwrap_or_default().to_vec();
        let rules = &self.tables[t].chains[c].rules;
        let position = match (a.u64(RULE_POSITION), a.u32(RULE_POSITION_ID)) {
            (Some(h), _) => Some(rules.iter().position(|r| r.handle == h).ok_or(errno::ENOENT)?),
            (None, Some(id)) => {
                let h = made
                    .rules
                    .iter()
                    .find(|(i, _)| *i == id)
                    .map(|(_, h)| *h)
                    .ok_or(errno::ENOENT)?;
                Some(rules.iter().position(|r| r.handle == h).ok_or(errno::ENOENT)?)
            }
            (None, None) => None,
        };
        if flags & NLM_F_REPLACE != 0 {
            let h = a.u64(RULE_HANDLE).ok_or(errno::EINVAL)?;
            let at = rules.iter().position(|r| r.handle == h).ok_or(errno::ENOENT)?;
            let rule = &mut self.tables[t].chains[c].rules[at];
            rule.exprs = exprs;
            rule.userdata = userdata;
            made.changed = true;
            return Ok(());
        }
        if a.get(RULE_HANDLE).is_some() {
            return Err(errno::EINVAL);
        }
        let at = match (position, flags & NLM_F_APPEND != 0) {
            (Some(p), true) => p + 1,
            (Some(p), false) => p,
            (None, true) => rules.len(),
            (None, false) => 0,
        };
        let handle = self.handle();
        if let Some(id) = a.u32(RULE_ID) {
            made.rules.push((id, handle));
        }
        self.tables[t].chains[c].rules.insert(at, Rule { handle, exprs, userdata });
        made.changed = true;
        let _ = NLM_F_CREATE;
        Ok(())
    }

    fn del_rule(
        &mut self,
        made: &mut Made,
        destroy: bool,
        family: u8,
        a: &Attrs,
    ) -> Result<(), i32> {
        let t = self.table_named(family, a, RULE_TABLE)?;
        if a.get(RULE_CHAIN).is_none() && a.get(RULE_CHAIN_ID).is_none() {
            // Every rule of the table.
            for c in &mut self.tables[t].chains {
                c.rules.clear();
            }
            made.changed = true;
            return Ok(());
        }
        let (t, c) = self.chain_at(made, family, a, RULE_REFS)?;
        let rules = &mut self.tables[t].chains[c].rules;
        let handle = a.u64(RULE_HANDLE).or_else(|| {
            let id = a.u32(RULE_ID)?;
            made.rules.iter().find(|(i, _)| *i == id).map(|(_, h)| *h)
        });
        match handle {
            // Every rule of the chain.
            None => rules.clear(),
            Some(h) => match rules.iter().position(|r| r.handle == h) {
                Some(i) => {
                    rules.remove(i);
                }
                None if destroy => return Ok(()),
                None => return Err(errno::ENOENT),
            },
        }
        made.changed = true;
        Ok(())
    }

    /// The set a request names: by name, else by the id its batch gave
    /// it, as Linux looks one up (an anonymous set comes named by its
    /// pattern, `__set%d`, and found by its id).
    fn set_at(
        &self,
        made: &Made,
        family: u8,
        a: &Attrs,
        table_ty: u16,
        name_ty: u16,
        id_ty: u16,
    ) -> Result<(usize, usize), i32> {
        let t = self.table_named(family, a, table_ty)?;
        let sets = &self.tables[t].sets;
        let named = a.name(name_ty);
        if let Some(s) = named.as_ref().and_then(|n| sets.iter().position(|s| s.name == *n)) {
            return Ok((t, s));
        }
        let Some(id) = a.u32(id_ty) else {
            return Err(if named.is_some() { errno::ENOENT } else { errno::EINVAL });
        };
        made.sets
            .iter()
            .find(|(i, f, tn, _)| *i == id && *f == family && *tn == self.tables[t].name)
            .and_then(|(_, _, _, n)| sets.iter().position(|s| s.name == *n))
            .map(|s| (t, s))
            .ok_or(errno::ENOENT)
    }

    fn new_set(&mut self, made: &mut Made, flags: u16, family: u8, a: &Attrs) -> Result<(), i32> {
        let t = self.table_named(family, a, SET_TABLE)?;
        let mut name = a.name(SET_NAME).ok_or(errno::EINVAL)?;
        valid_name(&name)?;
        let sflags = a.u32(SET_FLAGS).unwrap_or(0);
        // An anonymous set's name is a pattern Linux numbers (`__set%d`).
        if sflags & SET_ANONYMOUS != 0 && name.windows(2).any(|w| w == b"%d") {
            let taken = |n: &[u8]| self.tables[t].sets.iter().any(|s| s.name == n);
            let free = (0..)
                .map(|i| String::from_utf8_lossy(&name).replace("%d", &i.to_string()).into_bytes())
                .find(|n| !taken(n))
                .unwrap_or_default();
            name = free;
        }
        if let Some(i) = self.tables[t].sets.iter().position(|s| s.name == name) {
            if flags & NLM_F_EXCL != 0 {
                return Err(errno::EEXIST);
            }
            let _ = i;
            return Ok(());
        }
        let handle = self.handle();
        if let Some(id) = a.u32(SET_ID) {
            made.sets.push((id, family, self.tables[t].name.clone(), name.clone()));
        }
        self.tables[t].sets.push(Set {
            name,
            handle,
            flags: sflags,
            key_type: a.u32(SET_KEY_TYPE).unwrap_or(0),
            key_len: a.u32(SET_KEY_LEN).ok_or(errno::EINVAL)?,
            data_type: a.u32(SET_DATA_TYPE).unwrap_or(0),
            data_len: a.u32(SET_DATA_LEN).unwrap_or(0),
            policy: a.u32(SET_POLICY),
            desc: a.get(SET_DESC).unwrap_or_default().to_vec(),
            timeout: a.u64(SET_TIMEOUT),
            gc: a.u32(SET_GC_INTERVAL),
            obj_type: a.u32(SET_OBJ_TYPE),
            userdata: a.get(SET_USERDATA).unwrap_or_default().to_vec(),
            elems: Vec::new(),
        });
        made.changed = true;
        Ok(())
    }

    fn del_set(
        &mut self,
        made: &mut Made,
        destroy: bool,
        family: u8,
        a: &Attrs,
    ) -> Result<(), i32> {
        let t = self.table_named(family, a, SET_TABLE)?;
        let name = a.name(SET_NAME);
        let handle = a.u64(SET_HANDLE);
        let at = self.tables[t].sets.iter().position(|s| {
            name.as_ref().is_some_and(|n| *n == s.name) || handle.is_some_and(|h| h == s.handle)
        });
        let Some(s) = at else {
            return if destroy { Ok(()) } else { Err(errno::ENOENT) };
        };
        let sname = self.tables[t].sets[s].name.clone();
        let used = self.tables[t]
            .chains
            .iter()
            .flat_map(|c| &c.rules)
            .any(|r| crate::nfeval::sets_named(&r.exprs).contains(&sname));
        if used {
            return Err(errno::EBUSY);
        }
        self.tables[t].sets.remove(s);
        made.changed = true;
        Ok(())
    }

    fn set_elems(
        &mut self,
        made: &mut Made,
        family: u8,
        a: &Attrs,
        add: bool,
        destroy: bool,
    ) -> Result<(), i32> {
        let (t, s) = self.set_at(made, family, a, ELEMS_TABLE, ELEMS_SET, ELEMS_SET_ID)?;
        // Verdicts a map's elements give, their chains by name.
        let mut datas = Vec::new();
        if let Some(list) = a.get(ELEMS_ELEMENTS) {
            for (_, e) in attrs(list, 0) {
                let d = attrs(e, 0).into_iter().find(|(t, _)| *t == ELEM_DATA).map(|(_, v)| v);
                datas.push(match d {
                    Some(d) => self.resolve_data(made, t, d)?,
                    None => Vec::new(),
                });
            }
        }
        let mut datas = datas.into_iter();
        let set = &mut self.tables[t].sets[s];
        let Some(list) = a.get(ELEMS_ELEMENTS) else {
            if !add {
                // Every element (`nft flush set`).
                set.elems.clear();
                made.changed = true;
            }
            return Ok(());
        };
        for (ty, e) in attrs(list, 0) {
            if ty != LIST_ELEM {
                continue;
            }
            let ea = attrs(e, 0);
            let get = |x: u16| ea.iter().find(|(t, _)| *t == x).map(|(_, v)| *v);
            let value = |v: Option<&[u8]>| {
                v.map(|v| {
                    attrs(v, 0)
                        .into_iter()
                        .find(|(t, _)| *t == DATA_VALUE)
                        .map(|(_, x)| x.to_vec())
                        .unwrap_or_default()
                })
                .unwrap_or_default()
            };
            let key = value(get(ELEM_KEY));
            let elem = Elem {
                key: key.clone(),
                key_end: value(get(ELEM_KEY_END)),
                data: datas.next().unwrap_or_default(),
                flags: get(ELEM_FLAGS).and_then(be32).unwrap_or(0),
            };
            let at = set.elems.iter().position(|x| x.key == key && x.flags == elem.flags);
            match (add, at) {
                (true, Some(i)) => set.elems[i] = elem,
                (true, None) => set.elems.push(elem),
                (false, Some(i)) => {
                    set.elems.remove(i);
                }
                (false, None) if destroy => {}
                (false, None) => return Err(errno::ENOENT),
            }
        }
        let _ = (SET_INTERVAL, ELEM_INTERVAL_END);
        made.changed = true;
        Ok(())
    }
}

/// An `nfgenmsg` (family, version 0, the generation's low 16 bits).
fn genmsg(family: u8, genid: u32) -> Vec<u8> {
    let mut b = vec![family, 0];
    b.extend_from_slice(&(genid as u16).to_be_bytes());
    b
}

/// The message type of nf_tables message `msg`.
fn nft(msg: u8) -> u16 {
    u16::from(NFNL_SUBSYS_NFTABLES) << 8 | u16::from(msg)
}

fn table_body(t: &Table, genid: u32) -> Vec<u8> {
    let mut b = genmsg(t.family, genid);
    attr_text(&mut b, TABLE_NAME, &t.name);
    attr(&mut b, TABLE_FLAGS, &t.flags.to_be_bytes());
    let used = (t.chains.len() + t.sets.len()) as u32;
    attr(&mut b, TABLE_USE, &used.to_be_bytes());
    attr(&mut b, TABLE_HANDLE, &t.handle.to_be_bytes());
    if !t.userdata.is_empty() {
        attr(&mut b, TABLE_USERDATA, &t.userdata);
    }
    b
}

fn chain_body(rs: &Ruleset, ti: usize, c: &Chain) -> Vec<u8> {
    let t = &rs.tables[ti];
    let mut b = genmsg(t.family, rs.genid);
    attr_text(&mut b, CHAIN_TABLE, &t.name);
    attr(&mut b, CHAIN_HANDLE, &c.handle.to_be_bytes());
    attr_text(&mut b, CHAIN_NAME, &c.name);
    if let Some(h) = &c.hook {
        let mut hb = Vec::new();
        attr(&mut hb, HOOK_HOOKNUM, &h.num.to_be_bytes());
        attr(&mut hb, HOOK_PRIORITY, &h.priority.to_be_bytes());
        if !h.dev.is_empty() {
            attr_text(&mut hb, HOOK_DEV, &h.dev);
        }
        attr(&mut b, CHAIN_HOOK | NESTED, &hb);
        attr(&mut b, CHAIN_POLICY, &c.policy.to_be_bytes());
        attr_text(&mut b, CHAIN_TYPE, &c.kind);
    }
    let used = rs.jumps_to(ti, &c.name);
    attr(&mut b, CHAIN_USE, &used.to_be_bytes());
    if c.flags != 0 {
        attr(&mut b, CHAIN_FLAGS, &c.flags.to_be_bytes());
    }
    if !c.userdata.is_empty() {
        attr(&mut b, CHAIN_USERDATA, &c.userdata);
    }
    b
}

fn rule_body(t: &Table, c: &Chain, r: &Rule, genid: u32) -> Vec<u8> {
    let mut b = genmsg(t.family, genid);
    attr_text(&mut b, RULE_TABLE, &t.name);
    attr_text(&mut b, RULE_CHAIN, &c.name);
    attr(&mut b, RULE_HANDLE, &r.handle.to_be_bytes());
    attr(&mut b, RULE_EXPRESSIONS | NESTED, &r.exprs);
    if !r.userdata.is_empty() {
        attr(&mut b, RULE_USERDATA, &r.userdata);
    }
    b
}

fn set_body(t: &Table, s: &Set, genid: u32) -> Vec<u8> {
    let mut b = genmsg(t.family, genid);
    attr_text(&mut b, SET_TABLE, &t.name);
    attr_text(&mut b, SET_NAME, &s.name);
    attr(&mut b, SET_HANDLE, &s.handle.to_be_bytes());
    attr(&mut b, SET_FLAGS, &s.flags.to_be_bytes());
    attr(&mut b, SET_KEY_TYPE, &s.key_type.to_be_bytes());
    attr(&mut b, SET_KEY_LEN, &s.key_len.to_be_bytes());
    if s.data_len != 0 || s.data_type != 0 {
        attr(&mut b, SET_DATA_TYPE, &s.data_type.to_be_bytes());
        attr(&mut b, SET_DATA_LEN, &s.data_len.to_be_bytes());
    }
    if let Some(o) = s.obj_type {
        attr(&mut b, SET_OBJ_TYPE, &o.to_be_bytes());
    }
    if let Some(p) = s.policy {
        attr(&mut b, SET_POLICY, &p.to_be_bytes());
    }
    if !s.desc.is_empty() {
        attr(&mut b, SET_DESC | NESTED, &s.desc);
    }
    if let Some(v) = s.timeout {
        attr(&mut b, SET_TIMEOUT, &v.to_be_bytes());
    }
    if let Some(v) = s.gc {
        attr(&mut b, SET_GC_INTERVAL, &v.to_be_bytes());
    }
    if !s.userdata.is_empty() {
        attr(&mut b, SET_USERDATA, &s.userdata);
    }
    b
}

fn elems_body(t: &Table, s: &Set, genid: u32) -> Vec<u8> {
    let mut b = genmsg(t.family, genid);
    attr_text(&mut b, ELEMS_TABLE, &t.name);
    attr_text(&mut b, ELEMS_SET, &s.name);
    let mut list = Vec::new();
    for e in &s.elems {
        let mut eb = Vec::new();
        let mut k = Vec::new();
        attr(&mut k, DATA_VALUE, &e.key);
        attr(&mut eb, ELEM_KEY | NESTED, &k);
        if !e.key_end.is_empty() {
            let mut k = Vec::new();
            attr(&mut k, DATA_VALUE, &e.key_end);
            attr(&mut eb, ELEM_KEY_END | NESTED, &k);
        }
        if !e.data.is_empty() {
            attr(&mut eb, ELEM_DATA | NESTED, &e.data);
        }
        if e.flags != 0 {
            attr(&mut eb, ELEM_FLAGS, &e.flags.to_be_bytes());
        }
        attr(&mut list, LIST_ELEM | NESTED, &eb);
    }
    attr(&mut b, ELEMS_ELEMENTS | NESTED, &list);
    b
}

/// The replies to a `GET` request (`msg`, with `flags`, of `family`).
fn get(
    rs: &Ruleset,
    msg: u8,
    flags: u16,
    family: u8,
    body: &[u8],
    seq: u32,
    port: u32,
) -> Result<Vec<Vec<u8>>, i32> {
    let a = Attrs::of(body);
    let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
    let fam = |t: &Table| family == 0 || t.family == family;
    let table_ok = |t: &Table, ty: u16| a.name(ty).is_none_or(|n| n == t.name);
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut put = |ty: u8, b: Vec<u8>| {
        out.push(message(nft(ty), if dump { NLM_F_MULTI } else { 0 }, seq, port, &b))
    };
    match msg {
        GETGEN => {
            let mut b = genmsg(0, rs.genid);
            attr(&mut b, GEN_ID, &rs.genid.to_be_bytes());
            attr(&mut b, GEN_PROC_PID, &(crate::host::pid().get() as u32).to_be_bytes());
            attr_text(&mut b, GEN_PROC_NAME, b"fwe");
            put(NEWGEN, b);
            return Ok(out);
        }
        GETTABLE => {
            let name = a.name(TABLE_NAME);
            let found: Vec<&Table> = rs
                .tables
                .iter()
                .filter(|t| fam(t) && (dump || name.as_ref().is_some_and(|n| *n == t.name)))
                .collect();
            if !dump && found.is_empty() {
                return Err(errno::ENOENT);
            }
            for t in found {
                put(NEWTABLE, table_body(t, rs.genid));
            }
        }
        GETCHAIN => {
            let name = a.name(CHAIN_NAME);
            let mut any = false;
            for (ti, t) in
                rs.tables.iter().enumerate().filter(|(_, t)| fam(t) && table_ok(t, CHAIN_TABLE))
            {
                for c in
                    t.chains.iter().filter(|c| dump || name.as_ref().is_some_and(|n| *n == c.name))
                {
                    any = true;
                    put(NEWCHAIN, chain_body(rs, ti, c));
                }
            }
            if !dump && !any {
                return Err(errno::ENOENT);
            }
        }
        GETRULE | GETRULE_RESET => {
            let chain = a.name(RULE_CHAIN);
            let handle = a.u64(RULE_HANDLE);
            let mut any = false;
            for t in rs.tables.iter().filter(|t| fam(t) && table_ok(t, RULE_TABLE)) {
                for c in t.chains.iter().filter(|c| chain.as_ref().is_none_or(|n| *n == c.name)) {
                    for r in c.rules.iter().filter(|r| dump || handle == Some(r.handle)) {
                        any = true;
                        put(NEWRULE, rule_body(t, c, r, rs.genid));
                    }
                }
            }
            if !dump && !any {
                return Err(errno::ENOENT);
            }
        }
        GETSET => {
            let name = a.name(SET_NAME);
            let mut any = false;
            for t in rs.tables.iter().filter(|t| fam(t) && table_ok(t, SET_TABLE)) {
                for s in
                    t.sets.iter().filter(|s| dump || name.as_ref().is_some_and(|n| *n == s.name))
                {
                    any = true;
                    put(NEWSET, set_body(t, s, rs.genid));
                }
            }
            if !dump && !any {
                return Err(errno::ENOENT);
            }
        }
        // Stateful objects and flowtables: fwe makes none, so a dump lists
        // none and one asked for by name is not there.
        GETOBJ | GETOBJ_RESET | GETFLOWTABLE if !dump => return Err(errno::ENOENT),
        GETOBJ | GETOBJ_RESET | GETFLOWTABLE => {}
        GETSETELEM => {
            let t = rs.table_named(family, &a, ELEMS_TABLE)?;
            let t = &rs.tables[t];
            let name = a.name(ELEMS_SET).ok_or(errno::EINVAL)?;
            let s = t.sets.iter().find(|s| s.name == name).ok_or(errno::ENOENT)?;
            put(NEWSETELEM, elems_body(t, s, rs.genid));
        }
        _ => return Err(errno::EOPNOTSUPP),
    }
    if dump {
        out.push(message(NLMSG_DONE, NLM_F_MULTI, seq, port, &0i32.to_ne_bytes()));
    }
    Ok(out)
}

/// An acknowledgement (`code` 0) or error for request `whole` (its
/// header first), as Linux sends them: an error carries the request,
/// unless the socket asked for acknowledgements capped (`cap`).
fn ack(whole: &[u8], seq: u32, port: u32, code: i32, cap: bool) -> Vec<u8> {
    let mut b = (-code).to_ne_bytes().to_vec();
    let flags = if code == 0 || cap {
        b.extend_from_slice(&whole[..16]);
        NLM_F_CAPPED
    } else {
        b.extend_from_slice(whole);
        0
    };
    message(NLMSG_ERROR, flags, seq, port, &b)
}

/// The answer to an xt extension's revision query (`NFNL_MSG_COMPAT_GET`):
/// the highest revision fwe acts on, if it acts on the one asked for.
fn compat(body: &[u8], seq: u32, port: u32) -> Result<Vec<Vec<u8>>, i32> {
    let a = Attrs::of(body);
    let name = a.name(COMPAT_NAME).ok_or(errno::EINVAL)?;
    let rev = a.u32(COMPAT_REV).ok_or(errno::EINVAL)?;
    let target = a.u32(COMPAT_TYPE).ok_or(errno::EINVAL)? == 1;
    let revs = crate::nfeval::xt_revisions(&name, target).ok_or(errno::ENOENT)?;
    if !revs.contains(&rev) {
        return Err(errno::EPROTONOSUPPORT);
    }
    let best = *revs.iter().max().unwrap_or(&0);
    let mut b = genmsg(body.first().copied().unwrap_or(0), 0);
    attr_text(&mut b, COMPAT_NAME, &name);
    attr(&mut b, COMPAT_REV, &best.to_be_bytes());
    attr(&mut b, COMPAT_TYPE, &u32::from(target).to_be_bytes());
    let ty = u16::from(NFNL_SUBSYS_NFT_COMPAT) << 8;
    Ok(vec![message(ty, 0, seq, port, &b)])
}

/// The requests the guest sent on a netfilter socket (`data`, one or more
/// messages), in the namespace whose record is `here` (empty: the initial
/// one), by an opener who may change it (`admin`): the replies to send
/// back, from fwe's end, in order.
pub fn request(here: &[u8], admin: bool, port: u32, cap: bool, data: &[u8]) -> Vec<Vec<u8>> {
    let ack = |whole: &[u8], seq: u32, port: u32, code: i32| ack(whole, seq, port, code, cap);
    let mut replies: Vec<Vec<u8>> = Vec::new();
    let Some(rec) = ruleset(here) else { return replies };
    // The messages, by (type, flags, seq, whole).
    let mut msgs: Vec<(u16, u16, u32, &[u8])> = Vec::new();
    let mut at = 0;
    while at + 16 <= data.len() {
        let len = u32::from_ne_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        if len < 16 || at + len > data.len() {
            break;
        }
        let ty = u16::from_ne_bytes([data[at + 4], data[at + 5]]);
        let flags = u16::from_ne_bytes([data[at + 6], data[at + 7]]);
        let seq = u32::from_ne_bytes(data[at + 8..at + 12].try_into().unwrap());
        msgs.push((ty, flags, seq, &data[at..at + len]));
        at += (len + 3) & !3;
    }
    let mut i = 0;
    while i < msgs.len() {
        let (ty, flags, seq, whole) = msgs[i];
        let body = &whole[16..];
        let family = body.first().copied().unwrap_or(0);
        if ty == NFNL_MSG_BATCH_BEGIN {
            // The batch: up to its end, applied whole or not at all.
            let end =
                msgs[i + 1..].iter().position(|m| m.0 == NFNL_MSG_BATCH_END).map(|p| i + 1 + p);
            let Some(end) = end else {
                replies.push(ack(whole, seq, port, errno::EINVAL));
                break;
            };
            let begin_genid = attrs(body, 4)
                .into_iter()
                .find(|(t, _)| *t == NFNL_BATCH_GENID)
                .and_then(|(_, v)| be32(v));
            let batch = &msgs[i + 1..end];
            let mut answers: Vec<Vec<u8>> = Vec::new();
            let r = rec.update(|rs| {
                if let Some(g) = begin_genid
                    && g != rs.genid
                {
                    answers.push(ack(whole, seq, port, errno::ERESTART));
                    return Err(errno::ERESTART);
                }
                let mut made = Made::default();
                let mut failed = false;
                for &(ty, flags, seq, whole) in batch {
                    let body = &whole[16..];
                    let r = if ty >> 8 != u16::from(NFNL_SUBSYS_NFTABLES) {
                        Err(errno::EOPNOTSUPP)
                    } else if !admin {
                        Err(errno::EPERM)
                    } else {
                        rs.apply(
                            &mut made,
                            ty as u8,
                            flags,
                            body.first().copied().unwrap_or(0),
                            body,
                        )
                    };
                    match r {
                        Ok(()) if flags & NLM_F_ACK != 0 => answers.push(ack(whole, seq, port, 0)),
                        Ok(()) => {}
                        Err(e) => {
                            failed = true;
                            answers.push(ack(whole, seq, port, e));
                        }
                    }
                }
                if failed {
                    return Err(errno::EINVAL);
                }
                if made.changed {
                    rs.genid = rs.genid.wrapping_add(1);
                }
                Ok(())
            });
            let _ = r;
            replies.extend(answers);
            let (_, eflags, eseq, ewhole) = msgs[end];
            if eflags & NLM_F_ACK != 0 {
                replies.push(ack(ewhole, eseq, port, 0));
            }
            i = end + 1;
            continue;
        }
        let subsys = (ty >> 8) as u8;
        let r = match subsys {
            NFNL_SUBSYS_NFT_COMPAT => compat(body, seq, port),
            NFNL_SUBSYS_NFTABLES => {
                let msg = ty as u8;
                if matches!(
                    msg,
                    GETTABLE
                        | GETCHAIN
                        | GETRULE
                        | GETRULE_RESET
                        | GETSET
                        | GETSETELEM
                        | GETGEN
                        | GETOBJ
                        | GETOBJ_RESET
                        | GETFLOWTABLE
                ) {
                    get(&rec.get(), msg, flags, family, body, seq, port)
                } else {
                    // A change outside a batch: Linux takes changes only
                    // in one.
                    Err(errno::EOPNOTSUPP)
                }
            }
            _ => Err(errno::EOPNOTSUPP),
        };
        match r {
            Ok(out) => {
                replies.extend(out);
                if flags & NLM_F_ACK != 0 && flags & NLM_F_DUMP != NLM_F_DUMP {
                    replies.push(ack(whole, seq, port, 0));
                }
            }
            Err(e) => replies.push(ack(whole, seq, port, e)),
        }
        i += 1;
    }
    replies
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request: its header, then `body`.
    fn msg(ty: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
        message(ty, flags | 1, seq, 0, body)
    }

    fn named(ty: u16, v: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        attr_text(&mut b, ty, v);
        b
    }

    /// The error codes of the replies' acknowledgements.
    fn codes(replies: &[Vec<u8>]) -> Vec<i32> {
        replies
            .iter()
            .filter(|r| u16::from_ne_bytes([r[4], r[5]]) == NLMSG_ERROR)
            .map(|r| -i32::from_ne_bytes(r[16..20].try_into().unwrap()))
            .collect()
    }

    /// A batch of `inner` messages.
    fn batch(inner: &[Vec<u8>]) -> Vec<u8> {
        let mut b = msg(
            NFNL_MSG_BATCH_BEGIN,
            0,
            1,
            &genmsg(0, 0).iter().copied().chain([0, 10]).take(4).collect::<Vec<u8>>(),
        );
        for m in inner {
            b.extend_from_slice(m);
        }
        b.extend_from_slice(&msg(NFNL_MSG_BATCH_END, 0, 99, &genmsg(0, 0)));
        b
    }

    /// A table, a base chain and a rule made in one batch are listed back;
    /// a batch with a failing message changes nothing, and answers each of
    /// its messages that asked; a rule naming an expression fwe does not
    /// act on is refused as Linux refuses one it has no module for.
    #[test]
    fn a_batch_is_taken_whole_or_not_at_all() {
        let dir = format!("/nft-test-{}", std::process::id()).into_bytes();
        let _ = dir;
        let Ok(net) = Record::fresh("net", crate::ns::Net::default()) else { return };
        let here = net.dir().to_vec();
        let mut table = genmsg(IPV4, 0);
        table.extend(named(TABLE_NAME, b"filter"));
        let mut chain = genmsg(IPV4, 0);
        chain.extend(named(CHAIN_TABLE, b"filter"));
        chain.extend(named(CHAIN_NAME, b"INPUT"));
        let mut hook = Vec::new();
        attr(&mut hook, HOOK_HOOKNUM, &1u32.to_be_bytes());
        attr(&mut hook, HOOK_PRIORITY, &0i32.to_be_bytes());
        attr(&mut chain, CHAIN_HOOK | NESTED, &hook);
        chain.extend(named(CHAIN_TYPE, b"filter"));
        // `counter`, then an accept.
        let mut exprs = Vec::new();
        let mut e = Vec::new();
        attr_text(&mut e, 1, b"counter");
        attr(&mut exprs, LIST_ELEM | NESTED, &e);
        let mut rule = genmsg(IPV4, 0);
        rule.extend(named(RULE_TABLE, b"filter"));
        rule.extend(named(RULE_CHAIN, b"INPUT"));
        attr(&mut rule, RULE_EXPRESSIONS | NESTED, &exprs);
        let made = request(
            &here,
            true,
            0,
            false,
            &batch(&[
                msg(nft(NEWTABLE), NLM_F_ACK | NLM_F_CREATE, 2, &table),
                msg(nft(NEWCHAIN), NLM_F_ACK | NLM_F_CREATE, 3, &chain),
                msg(nft(NEWRULE), NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND, 4, &rule),
            ]),
        );
        assert_eq!(codes(&made), vec![0, 0, 0]);
        let rs = ruleset(&here).unwrap().get();
        assert_eq!(rs.genid, 1);
        assert_eq!(rs.tables[0].chains[0].rules.len(), 1);
        // A failing rule (its chain is missing) undoes the table made with it.
        let mut bad = genmsg(IPV4, 0);
        bad.extend(named(RULE_TABLE, b"filter"));
        bad.extend(named(RULE_CHAIN, b"NOPE"));
        let mut t2 = genmsg(IPV4, 0);
        t2.extend(named(TABLE_NAME, b"nat"));
        let failed = request(
            &here,
            true,
            0,
            false,
            &batch(&[msg(nft(NEWTABLE), NLM_F_ACK, 5, &t2), msg(nft(NEWRULE), NLM_F_ACK, 6, &bad)]),
        );
        assert_eq!(codes(&failed), vec![0, errno::ENOENT]);
        assert_eq!(ruleset(&here).unwrap().get().tables.len(), 1);
        // An expression fwe does not act on.
        let mut odd = Vec::new();
        let mut e = Vec::new();
        attr_text(&mut e, 1, b"osf");
        attr(&mut odd, LIST_ELEM | NESTED, &e);
        let mut r2 = genmsg(IPV4, 0);
        r2.extend(named(RULE_TABLE, b"filter"));
        r2.extend(named(RULE_CHAIN, b"INPUT"));
        attr(&mut r2, RULE_EXPRESSIONS | NESTED, &odd);
        let refused =
            request(&here, true, 0, false, &batch(&[msg(nft(NEWRULE), NLM_F_ACK, 7, &r2)]));
        assert_eq!(codes(&refused), vec![errno::ENOENT]);
        // Listed back: the table, by a dump of its family.
        let listed =
            request(&here, true, 0, false, &msg(nft(GETTABLE), NLM_F_DUMP, 8, &genmsg(IPV4, 0)));
        assert_eq!(listed.len(), 2);
        let a = attrs(&listed[0][16..], 4);
        assert!(a.iter().any(|(t, v)| *t == TABLE_NAME && *v == b"filter\0"));
        // A change by one without `CAP_NET_ADMIN`.
        let denied =
            request(&here, false, 0, false, &batch(&[msg(nft(NEWTABLE), NLM_F_ACK, 9, &t2)]));
        assert_eq!(codes(&denied), vec![errno::EPERM]);
    }

    /// An anonymous set made in a batch (`meta l4proto { udp, tcp }`) takes
    /// its elements by the name it was asked for under, `__set%d`, and the
    /// batch's id for it, as `nft` gives them; it is numbered `__set0`.
    #[test]
    fn an_anonymous_set_takes_its_elements_by_its_batch_id() {
        let Ok(net) = Record::fresh("net", crate::ns::Net::default()) else { return };
        let here = net.dir().to_vec();
        let mut table = genmsg(INET, 0);
        table.extend(named(TABLE_NAME, b"netavark"));
        let mut set = genmsg(INET, 0);
        set.extend(named(SET_TABLE, b"netavark"));
        set.extend(named(SET_NAME, b"__set%d"));
        attr(&mut set, SET_FLAGS, &(SET_ANONYMOUS | 0x2).to_be_bytes());
        attr(&mut set, SET_KEY_TYPE, &12u32.to_be_bytes());
        attr(&mut set, SET_KEY_LEN, &1u32.to_be_bytes());
        attr(&mut set, SET_ID, &7u32.to_be_bytes());
        let mut list = Vec::new();
        for proto in [17u8, 6] {
            let mut v = Vec::new();
            attr(&mut v, DATA_VALUE, &[proto]);
            let mut k = Vec::new();
            attr(&mut k, ELEM_KEY | NESTED, &v);
            attr(&mut list, LIST_ELEM | NESTED, &k);
        }
        let mut elems = genmsg(INET, 0);
        elems.extend(named(ELEMS_TABLE, b"netavark"));
        elems.extend(named(ELEMS_SET, b"__set%d"));
        attr(&mut elems, ELEMS_SET_ID, &7u32.to_be_bytes());
        attr(&mut elems, ELEMS_ELEMENTS | NESTED, &list);
        let made = request(
            &here,
            true,
            0,
            false,
            &batch(&[
                msg(nft(NEWTABLE), NLM_F_ACK | NLM_F_CREATE, 2, &table),
                msg(nft(NEWSET), NLM_F_ACK | NLM_F_CREATE, 3, &set),
                msg(nft(NEWSETELEM), NLM_F_ACK | NLM_F_CREATE, 4, &elems),
            ]),
        );
        assert_eq!(codes(&made), vec![0, 0, 0]);
        let rs = ruleset(&here).unwrap().get();
        let s = &rs.tables[0].sets[0];
        assert_eq!((&s.name[..], s.elems.len()), (&b"__set0"[..], 2));
    }
}
