//! The store's protocol apart from its memory: a record's bytes written
//! into a chain of blocks, made an entry's between two changes of its
//! sequence number, and read without a lock (see [`super`]). It is written
//! against [`Cell`] and [`Blocks`], which the store's shared memory gives
//! and, in the model checks (`cfg(loom)`, the `models` below), the checker's
//! atomics give: the code checked against every order its threads' steps
//! can take is the code fwe runs.
//!
//! A reader can be reading a chain as it is given back, and its blocks
//! taken and written by another writer: it follows links and copies bytes
//! that mean nothing, ends (a chain is followed no further than its
//! length), and throws them away, as the sequence number changed. That
//! holds only if seeing a later writer's bytes means seeing the number
//! change too: the reader completes its reads before it looks at the
//! number again ([`unchanged`]), and a writer completes its taking of a
//! block before it writes into it ([`Cell::release_fence`]). The bytes
//! are plain loads and stores, which the host orders only by those fences.

/// A word of the protocol: an entry's sequence number, first block or
/// length, or a block's link. Every access is sequentially consistent.
pub(crate) trait Cell: Sync {
    fn get(&self) -> u32;
    fn set(&self, v: u32);
    /// Set it to `v`: what it held.
    fn exchange(&self, v: u32) -> u32;
    /// Complete this thread's reads before its later reads and writes.
    fn acquire_fence();
    /// Complete this thread's reads and writes before its later writes.
    fn release_fence();
}

impl Cell for std::sync::atomic::AtomicU32 {
    #[inline(always)]
    fn get(&self) -> u32 {
        self.load(std::sync::atomic::Ordering::SeqCst)
    }
    #[inline(always)]
    fn set(&self, v: u32) {
        self.store(v, std::sync::atomic::Ordering::SeqCst)
    }
    #[inline(always)]
    fn exchange(&self, v: u32) -> u32 {
        self.swap(v, std::sync::atomic::Ordering::SeqCst)
    }
    #[inline(always)]
    fn acquire_fence() {
        std::sync::atomic::fence(std::sync::atomic::Ordering::Acquire)
    }
    #[inline(always)]
    fn release_fence() {
        std::sync::atomic::fence(std::sync::atomic::Ordering::Release)
    }
}

/// The blocks records are written into, numbered from 1.
pub(crate) trait Blocks {
    type Cell: Cell;
    /// How many there are.
    fn count(&self) -> usize;
    /// The bytes each holds past its link.
    fn room(&self) -> usize;
    /// Block `b`'s link to the next (0 for none).
    fn link(&self, b: u32) -> &Self::Cell;
    /// Copy `bytes` into block `b`'s room from its byte `at` (`at` and
    /// their length at most [`Blocks::room`]).
    fn put(&self, b: u32, at: usize, bytes: &[u8]);
    /// Append `n` bytes of block `b`'s room from its byte `at` to `out`
    /// (`at` and `n` at most [`Blocks::room`]).
    fn get(&self, b: u32, at: usize, n: usize, out: &mut Vec<u8>);
    /// Take a free block: `None` with none free.
    fn take(&self) -> Option<u32>;
    /// Give block `b` back.
    fn give(&self, b: u32);
}

/// Write `bytes` into blocks taken now: the chain's first block and its
/// last. `None` with too few free (those taken are kept).
#[inline(always)]
pub(crate) fn write<B: Blocks + ?Sized>(s: &B, bytes: &[u8]) -> Option<(u32, u32)> {
    let mut chunks = bytes.chunks(s.room());
    let first = s.take()?;
    let mut b = first;
    let mut chunk = chunks.next().unwrap_or(&[]);
    loop {
        // A reader of the chain the block was in before sees these bytes
        // only once it can see the change of sequence number that gave the
        // block back.
        <B::Cell as Cell>::release_fence();
        s.put(b, 0, chunk);
        let Some(next) = chunks.next() else {
            s.link(b).set(0);
            return Some((first, b));
        };
        let n = s.take()?;
        s.link(b).set(n);
        (b, chunk) = (n, next);
    }
}

/// Bytes `start` to `end` of the chain from block `b`, as they read now
/// (the caller checks they were not changed meanwhile): `None` if the
/// chain is not whole that far.
#[inline(always)]
pub(crate) fn read<B: Blocks + ?Sized>(
    s: &B,
    mut b: u32,
    start: usize,
    end: usize,
) -> Option<Vec<u8>> {
    let room = s.room();
    if end < start || end > s.count() * room {
        return None;
    }
    if end == start {
        return Some(Vec::new());
    }
    let whole = |b: u32| b != 0 && b as usize <= s.count();
    for _ in 0..start / room {
        if !whole(b) {
            return None;
        }
        b = s.link(b).get();
    }
    let mut out = Vec::with_capacity(end - start);
    let mut at = start % room;
    while out.len() < end - start {
        if !whole(b) {
            return None;
        }
        let n = (end - start - out.len()).min(room - at);
        s.get(b, at, n, &mut out);
        at = 0;
        b = s.link(b).get();
    }
    Some(out)
}

/// Give back the blocks of the chain from `b` that its `len` bytes took
/// (a chain is never followed further than its length says).
#[inline(always)]
pub(crate) fn free<B: Blocks + ?Sized>(s: &B, mut b: u32, mut len: usize) {
    loop {
        if b == 0 || b as usize > s.count() {
            return;
        }
        let next = s.link(b).get();
        s.give(b);
        if len <= s.room() {
            return;
        }
        len -= s.room();
        b = next;
    }
}

/// An entry's words: its sequence number (odd while its record changes),
/// its record's first block (0 for none) and the record's length.
pub(crate) struct Entry<'a, C> {
    pub seq: &'a C,
    pub head: &'a C,
    pub len: &'a C,
}

/// Whether sequence number `seq` still holds `was` once every read before
/// this call is done: the reads of a record's bytes are plain loads, which
/// the host can complete after a later atomic load (arm64's load-acquire
/// orders only what follows it), and so could take a writer's bytes while
/// the number they are checked against is still the one before it. The
/// fence completes them first.
#[inline(always)]
pub(crate) fn unchanged<C: Cell>(seq: &C, was: u32) -> bool {
    C::acquire_fence();
    seq.get() == was
}

/// What `read` makes of the entry's first block and length, read at a
/// moment no writer changed them: a read that began and ended on one even
/// sequence number. `retry` is called after each read that was not, with
/// how many came before it and the number it began on.
#[inline(always)]
pub(crate) fn read_entry<C: Cell, T>(
    e: &Entry<'_, C>,
    mut read: impl FnMut(u32, usize) -> T,
    mut retry: impl FnMut(u32, u32),
) -> T {
    let mut round = 0u32;
    loop {
        let seq = e.seq.get();
        if seq.is_multiple_of(2) {
            let got = read(e.head.get(), e.len.get() as usize);
            if unchanged(e.seq, seq) {
                return got;
            }
        }
        retry(round, seq);
        round = round.saturating_add(1);
    }
}

/// Make the chain from `head`, of `len` bytes, the entry's record, its
/// writer holding the entry's lock: the old chain and its length. The
/// sequence number is set, not counted on, so one left odd by a writer
/// that died between its two changes is put right. `between` runs between
/// them.
#[inline(always)]
pub(crate) fn replace<C: Cell>(
    e: &Entry<'_, C>,
    head: u32,
    len: u32,
    between: impl FnOnce(),
) -> (u32, u32) {
    let odd = e.seq.get() | 1;
    e.seq.set(odd);
    between();
    let old = (e.head.exchange(head), e.len.exchange(len));
    e.seq.set(odd.wrapping_add(1));
    old
}

/// The protocol checked by `loom` against every order of its threads'
/// steps (up to a few preemptions), on blocks of its own whose bytes are
/// atomic words read and written relaxed, as weak as plain loads and
/// stores: run by CI's model checks job
/// (`RUSTFLAGS="--cfg loom" cargo test -p fwe-kernel --lib models`). The
/// same code on cells whose fences do nothing fails the check: the checker
/// finds the torn read the fences rule out.
#[cfg(all(test, loom))]
mod models {
    use super::*;
    use loom::sync::atomic::AtomicU32;
    use loom::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release};
    use loom::sync::{Arc, Mutex};

    /// A cell of the model, made with its first value.
    trait Fresh: Cell + Send + 'static {
        fn fresh(v: u32) -> Self;
    }

    // The model's words are taken and set with acquire and release, not
    // the store's sequential consistency: the checker runs sequentially
    // consistent operations in one order of them all, which hides what the
    // memory model lets a reader see (a writer's bytes with the number
    // before them), while it runs acquire and release as the memory model
    // has them. What is right with the weaker orderings is right with the
    // store's stronger ones.
    impl Cell for AtomicU32 {
        fn get(&self) -> u32 {
            self.load(Acquire)
        }
        fn set(&self, v: u32) {
            self.store(v, Release)
        }
        fn exchange(&self, v: u32) -> u32 {
            self.swap(v, AcqRel)
        }
        fn acquire_fence() {
            loom::sync::atomic::fence(Acquire)
        }
        fn release_fence() {
            loom::sync::atomic::fence(Release)
        }
    }

    impl Fresh for AtomicU32 {
        fn fresh(v: u32) -> Self {
            AtomicU32::new(v)
        }
    }

    /// A cell whose fences do nothing: the protocol without them.
    struct Unfenced(AtomicU32);

    impl Cell for Unfenced {
        fn get(&self) -> u32 {
            self.0.load(Acquire)
        }
        fn set(&self, v: u32) {
            self.0.store(v, Release)
        }
        fn exchange(&self, v: u32) -> u32 {
            self.0.swap(v, AcqRel)
        }
        fn acquire_fence() {}
        fn release_fence() {}
    }

    impl Fresh for Unfenced {
        fn fresh(v: u32) -> Self {
            Unfenced(AtomicU32::new(v))
        }
    }

    /// Bytes a block holds: one, so a record of two takes two blocks.
    const ROOM: usize = 1;
    /// Blocks: few, so that a write takes those an earlier one gave back.
    const COUNT: usize = 6;

    /// The model's blocks: a word for each byte, and a word of bits for
    /// those taken.
    struct Model<C> {
        links: Vec<C>,
        bytes: Vec<AtomicU32>,
        taken: AtomicU32,
    }

    impl<C: Fresh> Model<C> {
        fn new() -> Model<C> {
            Model {
                links: (0..COUNT).map(|_| C::fresh(0)).collect(),
                bytes: (0..COUNT * ROOM).map(|_| AtomicU32::new(0)).collect(),
                taken: AtomicU32::new(0),
            }
        }
    }

    impl<C: Fresh> Blocks for Model<C> {
        type Cell = C;
        fn count(&self) -> usize {
            COUNT
        }
        fn room(&self) -> usize {
            ROOM
        }
        fn link(&self, b: u32) -> &C {
            &self.links[b as usize - 1]
        }
        fn put(&self, b: u32, at: usize, bytes: &[u8]) {
            for (i, &v) in bytes.iter().enumerate() {
                self.bytes[(b as usize - 1) * ROOM + at + i].store(u32::from(v), Relaxed);
            }
        }
        fn get(&self, b: u32, at: usize, n: usize, out: &mut Vec<u8>) {
            for i in 0..n {
                out.push(self.bytes[(b as usize - 1) * ROOM + at + i].load(Relaxed) as u8);
            }
        }
        fn take(&self) -> Option<u32> {
            let mut cur = self.taken.load(Acquire);
            loop {
                let bit = (!cur).trailing_zeros();
                if bit as usize >= COUNT {
                    return None;
                }
                match self.taken.compare_exchange(cur, cur | 1 << bit, AcqRel, Acquire) {
                    Ok(_) => return Some(bit + 1),
                    Err(now) => cur = now,
                }
            }
        }
        fn give(&self, b: u32) {
            self.taken.fetch_and(!(1 << (b - 1)), AcqRel);
        }
    }

    /// An entry of the model.
    struct Words<C> {
        seq: C,
        head: C,
        len: C,
    }

    impl<C: Fresh> Words<C> {
        fn new() -> Words<C> {
            Words { seq: C::fresh(0), head: C::fresh(0), len: C::fresh(0) }
        }
        fn entry(&self) -> Entry<'_, C> {
            Entry { seq: &self.seq, head: &self.head, len: &self.len }
        }
    }

    /// Write `bytes` as the entry's record as the store's writers do: into
    /// a chain of their own, made the record's, the old chain given back.
    fn put<C: Fresh>(m: &Model<C>, w: &Words<C>, bytes: &[u8]) {
        let (head, _) = write(m, bytes).unwrap();
        let (old, old_len) = replace(&w.entry(), head, bytes.len() as u32, || {});
        free(m, old, old_len as usize);
    }

    /// The record as a reader takes it, looking again (and letting the
    /// others run) after each read a write came between.
    fn get<C: Fresh>(m: &Model<C>, w: &Words<C>) -> Option<Vec<u8>> {
        read_entry(
            &w.entry(),
            |head, len| if head == 0 { None } else { read(m, head, 0, len) },
            |_, _| loom::thread::yield_now(),
        )
    }

    fn checked(f: impl Fn() + Sync + Send + 'static) {
        let mut b = loom::model::Builder::new();
        b.preemption_bound = Some(3);
        // A reader that looks again while a write is under way takes steps
        // until the writer runs.
        b.max_branches = 20_000;
        b.check(f);
    }

    /// A reader against a writer whose second write takes the blocks the
    /// first gave back, which hold the record the reader might be reading.
    fn reader_against_reuse<C: Fresh + Sync>() {
        checked(|| {
            let (m, w) = (Arc::new(Model::<C>::new()), Arc::new(Words::<C>::new()));
            put(&m, &w, &[1, 1]);
            let writer = {
                let (m, w) = (m.clone(), w.clone());
                loom::thread::spawn(move || {
                    put(&m, &w, &[2, 2]);
                    put(&m, &w, &[3, 3]);
                })
            };
            let got = get(&m, &w);
            assert!(matches!(got.as_deref(), Some([1, 1] | [2, 2] | [3, 3])), "{got:?}");
            writer.join().unwrap();
            assert_eq!(get(&m, &w).as_deref(), Some(&[3, 3][..]));
        });
    }

    #[test]
    fn a_reader_takes_one_write_whole_as_a_writer_reuses_its_blocks() {
        reader_against_reuse::<AtomicU32>();
    }

    #[test]
    #[should_panic]
    fn without_the_fences_a_reader_can_take_a_torn_record() {
        reader_against_reuse::<Unfenced>();
    }

    #[test]
    fn writers_taking_turns_leave_a_reader_one_write_whole() {
        checked(|| {
            let (m, w) = (Arc::new(Model::<AtomicU32>::new()), Arc::new(Words::new()));
            put(&m, &w, &[1, 1]);
            // The entry's lock, which writers take in turn.
            let lock = Arc::new(Mutex::new(()));
            let writers: Vec<_> = [2u8, 3]
                .into_iter()
                .map(|v| {
                    let (m, w, lock) = (m.clone(), w.clone(), lock.clone());
                    loom::thread::spawn(move || {
                        let _held = lock.lock().unwrap();
                        put(&m, &w, &[v, v]);
                    })
                })
                .collect();
            let got = get(&m, &w);
            assert!(matches!(got.as_deref(), Some([1, 1] | [2, 2] | [3, 3])), "{got:?}");
            for t in writers {
                t.join().unwrap();
            }
            let last = get(&m, &w);
            assert!(matches!(last.as_deref(), Some([2, 2] | [3, 3])), "{last:?}");
        });
    }
}
