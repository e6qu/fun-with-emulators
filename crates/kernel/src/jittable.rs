//! The JIT's lookup tables (`fwe-native`'s `jit`) apart from where they
//! are: translated code looks a program address up with no lock, reading
//! an entry (an address and a translation, or 0 for code not translated)
//! whole, while fwe's translator, the one writer, under its lock,
//! publishes and clears entries ([`publish`], [`unpublish`],
//! [`publish_in`], [`unpublish_in`]). Written against [`Entries`], so that
//! the model checks (`cfg(loom)`, the `models` below) check this code.
//! The lookups, which the translator makes in machine code, are modelled
//! there as their words run, with what drops blocks: a program's change of
//! its code and the code cache's flush.
//!
//! What a lookup finds is safe to go to: a translation is entered only by
//! a lookup of its own program address, a target read as not translated is
//! branched to as the program branched (where run-time code faults into
//! fwe), and a miss goes into fwe, which looks again under the lock. A
//! lookup that reads a pair of entries as an address moves between them
//! can miss it: arm64 orders neither of its two reads before the other.

/// The table of translations by program address: at an address an `orr`
/// can encode (a run of ones above the index's bits), in the host's window
/// ([`crate::room::TOP`] to [`crate::room::HOST_END`]), so the guest's room
/// is whole around it (each place fwe took in it was a host mapping more,
/// which every `fork` copies and every exit tears down), 2^20 entries of
/// (program address, translation). An address's entry is the one its bits
/// pick, or the other of the pair of entries that one is in: two addresses
/// whose entry is the same, both run often, would each push the other out
/// at every turn, a way into fwe each time.
pub const TABLE: u64 = 1 << 41;
/// The table of returns, laid out as [`TABLE`]: a call's return address,
/// and the way back into the translation of the call (the words after
/// its `bl`, where the block goes on), where a return goes with `ret`. The
/// processor predicts a return to where the last `bl` would have come
/// back to: found here, it is right, where a `br` to the address the
/// table of translations gives would be guessed from the branches before
/// it (a return to one of many callers, as a tree walk's, missed most
/// times).
pub const RETS: u64 = TABLE | 1 << 40;
/// The near table, a lookup's first look: laid out as [`TABLE`], but an
/// address's entry picked by its bits 6 to 19, its bits 0 to 5 the
/// index's top ([`near_entry`]), holding a translation only, the one
/// of an address there published last. Targets a lookup goes to that are
/// far apart in the program, as functions are, have their entries close
/// together: the entries of thousands of them stay in the data cache,
/// where the table's (one for each instruction of the program's) would
/// not, and the branch through a register waits for that read. Targets
/// close together (a switch's cases) have entries far apart. A target the
/// near table does not hold is looked for in the table.
pub const NEAR: u64 = RETS | 1 << 39;
/// The bits of a table's index.
pub const TABLE_BITS: u32 = 20;
/// Each table's bytes.
pub const TABLE_SIZE: u64 = 16 << TABLE_BITS;

// Each table in the host's window, clear of the others, its base's bits
// above its entries' offsets (an `orr` puts them together).
const _: () = {
    assert!(TABLE >= crate::room::TOP && NEAR + TABLE_SIZE <= crate::room::ANCHOR);
    assert!(TABLE + TABLE_SIZE <= RETS && RETS + TABLE_SIZE <= NEAR);
    assert!(TABLE.trailing_zeros() >= TABLE_BITS + 4);
    assert!(RETS.trailing_zeros() >= TABLE_BITS + 4);
    assert!(NEAR.trailing_zeros() >= TABLE_BITS + 4);
};

/// The tables' entries, each 16 bytes at its address: a key (a program
/// address, 0 for none) and a value.
pub trait Entries {
    /// Entry `e` as it is: key and value read at once.
    fn read(&self, e: u64) -> (u64, u64);
    /// Make entry `e` say `(key, value)` at once, after everything written
    /// before (the translation it leads to).
    fn write(&self, e: u64, key: u64, value: u64);
}

/// The entry of `table` ([`TABLE`] or [`RETS`]) program address `g`'s
/// bits pick, 16 bytes aligned. `g` is there or in the other entry of the
/// pair (the address `^ 16`).
pub fn entry_in(table: u64, g: u64) -> u64 {
    table | (((g >> 2) & ((1 << TABLE_BITS) - 1)) << 4)
}

/// `g`'s entry in the near table ([`NEAR`]): its bits 6 to 19 the index's
/// 0 to 13, its bits 0 to 5 the index's 14 to 19.
pub fn near_entry(g: u64) -> u64 {
    NEAR | ((((g >> 6) & 0x3fff) | ((g & 0x3f) << 14)) << 4)
}

/// The entry of `table` that holds `g`, if one of its pair does.
pub fn holding(t: &impl Entries, table: u64, g: u64) -> Option<u64> {
    let e = entry_in(table, g);
    [e, e ^ 16].into_iter().find(|&e| t.read(e).0 == g)
}

/// Make `g`'s entry in [`TABLE`] say `value` (a translation's, or 0 for
/// code not translated), and a translation's its near one too, in place
/// of whatever address there it held. Under the translator's lock: one
/// writer.
pub fn publish(t: &impl Entries, g: u64, value: u64) {
    publish_in(t, TABLE, g, value);
    if value != 0 {
        t.write(near_entry(g), g, value);
    }
}

/// Clear `g`'s entry if it says `value`, and its near one.
pub fn unpublish(t: &impl Entries, g: u64, value: u64) {
    unpublish_in(t, TABLE, g, value);
    let e = near_entry(g);
    if value != 0 && t.read(e) == (g, value) {
        t.write(e, 0, 0);
    }
}

/// Make `g`'s entry in `table` say `value`: the one that holds it, else
/// the one its bits pick, whose address moves to the other of the pair (a
/// lookup looks there first: the address wanted last stays where it is
/// found soonest), written there before it is written over.
pub fn publish_in(t: &impl Entries, table: u64, g: u64, value: u64) {
    let first = entry_in(table, g);
    let e = match holding(t, table, g) {
        Some(e) => e,
        None => {
            let (k, v) = t.read(first);
            if k != 0 {
                t.write(first ^ 16, k, v);
            }
            first
        }
    };
    t.write(e, g, value);
}

/// [`publish_in`] undone: `g`'s entry in `table` cleared if it says
/// `value`.
pub fn unpublish_in(t: &impl Entries, table: u64, g: u64, value: u64) {
    if let Some(e) = holding(t, table, g)
        && t.read(e).1 == value
    {
        t.write(e, 0, 0);
    }
}

/// The tables checked by `loom` against every order of their threads'
/// steps. A lookup is modelled as its words run: the near table's entry,
/// then the pair in the table, each read whole and its key compared with
/// the target, the translation found entered (0: the program's own
/// branch). A thread stops (a flush's `thread_suspend`) only between
/// those steps, which each run under a lock of the thread's own that the
/// flush takes; the host's zeroing of `x18` as a stopped thread enters
/// the kernel is a choice each model makes both ways. A translation's
/// words are made before any thread looks: their reaching the processor's
/// instruction fetch is cache maintenance, not this protocol.
#[cfg(all(test, loom))]
mod models {
    use super::*;
    use loom::sync::atomic::AtomicU64;
    use loom::sync::atomic::Ordering::{Acquire, Relaxed, Release, SeqCst};
    use loom::sync::{Arc, Mutex};

    /// The entries the model uses, each a key and value packed in one
    /// word (both under 2^32), so a read sees one write whole, as an
    /// aligned 16-byte `ldp` sees an `stp` (FEAT_LSE2).
    struct Model {
        at: Vec<(u64, AtomicU64)>,
    }

    impl Model {
        /// The entries the lookups and writes of addresses `gs` touch, empty.
        fn of(gs: &[u64]) -> Model {
            let mut es: Vec<u64> = gs
                .iter()
                .flat_map(|&g| {
                    let e = entry_in(TABLE, g);
                    [e, e ^ 16, near_entry(g)]
                })
                .collect();
            es.sort_unstable();
            es.dedup();
            Model { at: es.into_iter().map(|e| (e, AtomicU64::new(0))).collect() }
        }

        fn word(&self, e: u64) -> &AtomicU64 {
            &self.at.iter().find(|(at, _)| *at == e).expect("an entry the model has").1
        }
    }

    impl Entries for Model {
        fn read(&self, e: u64) -> (u64, u64) {
            // `ldp`: a plain load.
            let w = self.word(e).load(Relaxed);
            (w >> 32, w & 0xffff_ffff)
        }
        fn write(&self, e: u64, key: u64, value: u64) {
            assert!(key >> 32 == 0 && value >> 32 == 0);
            // `dmb ish` then `stp`.
            self.word(e).store(key << 32 | value, Release);
        }
    }

    /// Where a lookup went.
    #[derive(Debug, PartialEq, Clone, Copy)]
    enum Went {
        /// Into this translation.
        Into(u64),
        /// On as the program branched: not translated code.
        Outside,
        /// Into fwe, a miss.
        Fwe,
    }

    /// A lookup of `g` as its words run: the near table, which holds
    /// translations only, then each entry of the pair in the table.
    fn look(t: &Model, g: u64) -> Went {
        let (k, v) = t.read(near_entry(g));
        if k == g {
            return Went::Into(v);
        }
        let e = entry_in(TABLE, g);
        for e in [e, e ^ 16] {
            let (k, v) = t.read(e);
            if k == g {
                return if v == 0 { Went::Outside } else { Went::Into(v) };
            }
        }
        Went::Fwe
    }

    fn checked(f: impl Fn() + Sync + Send + 'static) {
        let mut b = loom::model::Builder::new();
        b.preemption_bound = Some(3);
        b.check(f);
    }

    /// Program addresses whose entries in the table and in the near table
    /// are the same ones.
    const A: u64 = 0x40;
    const B: u64 = A + (4 << TABLE_BITS);
    const C: u64 = A + (8 << TABLE_BITS);
    /// Their translations' values, and whose each is.
    const TA: u64 = 0x1004;
    const TB: u64 = 0x2004;
    const TC: u64 = 0x3004;

    fn owner(v: u64) -> u64 {
        match v {
            TA => A,
            TB => B,
            TC => C,
            _ => panic!("a lookup went to {v:#x}, no translation"),
        }
    }

    #[test]
    fn the_addresses_share_their_entries() {
        assert_eq!(entry_in(TABLE, A), entry_in(TABLE, B));
        assert_eq!(entry_in(TABLE, A), entry_in(TABLE, C));
        assert_eq!(near_entry(A), near_entry(B));
        assert_eq!(near_entry(A), near_entry(C));
    }

    /// As the translator publishes, moves and clears entries of one pair,
    /// a lookup of each address enters only that address's translation.
    #[test]
    fn a_lookup_enters_only_its_targets_translation() {
        checked(|| {
            let t = Arc::new(Model::of(&[A, B, C]));
            publish(&*t, A, TA);
            let reader = {
                let t = t.clone();
                loom::thread::spawn(move || [A, B, C].map(|g| (g, look(&t, g))))
            };
            publish(&*t, B, TB);
            unpublish(&*t, A, TA);
            publish(&*t, C, TC);
            publish(&*t, B, 0);
            for (g, went) in reader.join().unwrap() {
                if let Went::Into(v) = went {
                    assert_eq!(owner(v), g);
                }
            }
        });
    }

    /// A lookup that reads the pair as an address moves between its
    /// entries can miss it (the module's documentation says so): the
    /// checker finds that order.
    #[test]
    #[should_panic]
    fn a_lookup_as_its_address_moves_can_miss_it() {
        checked(|| {
            let t = Arc::new(Model::of(&[A, B]));
            // A in the table only (its near entry another's).
            publish_in(&*t, TABLE, A, TA);
            let reader = {
                let t = t.clone();
                loom::thread::spawn(move || {
                    let e = entry_in(TABLE, A);
                    [e, e ^ 16].into_iter().any(|e| t.read(e).0 == A)
                })
            };
            publish_in(&*t, TABLE, B, TB);
            assert!(reader.join().unwrap(), "a lookup of A missed it as it moved");
        });
    }

    /// A program that changes its code, invalidates it (`ic ivau`, which
    /// drops the blocks made from it) and then tells another thread, which
    /// then branches there, runs the new code: the lookup finds no old
    /// translation.
    #[test]
    fn code_the_program_changed_runs_new_on_every_thread() {
        checked(|| {
            let t = Arc::new(Model::of(&[A, B]));
            publish(&*t, A, TA);
            publish(&*t, B, TB);
            let told = Arc::new(AtomicU64::new(0));
            let reader = {
                let (t, told) = (t.clone(), told.clone());
                loom::thread::spawn(move || (told.load(Acquire) == 1).then(|| look(&t, A)))
            };
            // The `ic ivau` of A's line, then the program's store-release.
            unpublish(&*t, A, TA);
            told.store(1, Release);
            assert_ne!(reader.join().unwrap(), Some(Went::Into(TA)));
        });
    }

    /// The control: blocks dropped from the table but not from the near
    /// table go on being entered, which the checker finds.
    #[test]
    #[should_panic]
    fn code_dropped_from_the_table_alone_runs_old() {
        checked(|| {
            let t = Arc::new(Model::of(&[A]));
            publish(&*t, A, TA);
            let told = Arc::new(AtomicU64::new(0));
            let reader = {
                let (t, told) = (t.clone(), told.clone());
                loom::thread::spawn(move || (told.load(Acquire) == 1).then(|| look(&t, A)))
            };
            unpublish_in(&*t, TABLE, A, TA);
            told.store(1, Release);
            assert_ne!(reader.join().unwrap(), Some(Went::Into(TA)));
        });
    }

    /// A looking thread's registers as a stop sees them.
    #[derive(Default)]
    struct Regs {
        x17: u64,
        x18: u64,
        /// The next step of its lookup.
        step: u8,
    }

    /// The code cache: which translations' room a flush had back (and
    /// another translation took).
    struct Cache {
        reused: [AtomicU64; 2],
    }

    impl Cache {
        fn slot(v: u64) -> usize {
            match v {
                TA => 0,
                TB => 1,
                _ => panic!("no translation {v:#x}"),
            }
        }
    }

    /// A lookup of `g` through `x16` (the program's target in its slot),
    /// as [`look`]'s table part, step by step under `regs`' lock: each
    /// entry of the pair read whole into `x16` and `x17` until one is
    /// `g`'s, the translation kept in `x18` while `x17` reads the target
    /// again, taken back, and entered, or 0 branched to as the program
    /// branched. Returns where it went, and whether the room of the
    /// translation it entered was had back.
    fn look_through_x16(t: &Model, cache: &Cache, regs: &Mutex<Regs>, g: u64) -> (Went, bool) {
        let e = entry_in(TABLE, g);
        loop {
            let mut r = regs.lock().unwrap();
            match r.step {
                0 => {
                    // The entry its bits pick, then the other of the pair.
                    let Some((_, v)) =
                        [e, e ^ 16].map(|e| t.read(e)).into_iter().find(|&(k, _)| k == g)
                    else {
                        return (Went::Fwe, false);
                    };
                    r.x17 = v;
                }
                1 => r.x18 = r.x17,
                2 => r.x17 = g,
                3 => r.x17 = r.x18,
                _ => {
                    if r.x17 == 0 {
                        return (Went::Outside, false);
                    }
                    let reused = cache.reused[Cache::slot(r.x17)].load(SeqCst) != 0;
                    return (Went::Into(r.x17), reused);
                }
            }
            r.step += 1;
        }
    }

    /// The code cache's flush: the looking thread stopped (its lock
    /// taken), `x18` zeroed if `zeroed`, the translations its registers
    /// point into kept if `pin`, every entry cleared, and the room of the
    /// rest had back.
    fn flush(t: &Model, cache: &Cache, regs: &Mutex<Regs>, zeroed: bool, pin: bool) {
        let mut r = regs.lock().unwrap();
        if zeroed {
            r.x18 = 0;
        }
        let kept: Vec<u64> = if pin { vec![r.x17, r.x18] } else { Vec::new() };
        for (g, v) in [(A, TA), (B, TB)] {
            unpublish(t, g, v);
        }
        for v in [TA, TB] {
            if !kept.contains(&v) {
                cache.reused[Cache::slot(v)].store(1, SeqCst);
            }
        }
    }

    fn flushing(zeroed: bool, pin: bool) {
        let t = Arc::new(Model::of(&[A, B]));
        publish(&*t, A, TA);
        publish(&*t, B, TB);
        let cache = Arc::new(Cache { reused: [AtomicU64::new(0), AtomicU64::new(0)] });
        let regs = Arc::new(Mutex::new(Regs::default()));
        let reader = {
            let (t, cache, regs) = (t.clone(), cache.clone(), regs.clone());
            loom::thread::spawn(move || look_through_x16(&t, &cache, &regs, A))
        };
        flush(&t, &cache, &regs, zeroed, pin);
        let (went, reused) = reader.join().unwrap();
        if let Went::Into(v) = went {
            assert_eq!(owner(v), A);
        }
        assert!(!reused, "a thread entered a translation whose room was had back");
    }

    /// A thread stopped anywhere in a lookup by the code cache's flush
    /// enters no translation whose room the flush had back: the flush
    /// keeps those its registers point into, and one lost from `x18` as
    /// it stopped is branched to as not translated (where it faults into
    /// fwe).
    #[test]
    fn a_flush_has_back_no_room_a_stopped_thread_goes_into() {
        for zeroed in [false, true] {
            checked(move || flushing(zeroed, true));
        }
    }

    /// The control: a flush that keeps nothing a thread's registers point
    /// into lets it enter room had back, which the checker finds.
    #[test]
    #[should_panic]
    fn a_flush_that_keeps_nothing_lets_a_thread_into_room_had_back() {
        checked(|| flushing(false, false));
    }
}
