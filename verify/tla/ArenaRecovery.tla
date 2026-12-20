---------------------------- MODULE ArenaRecovery ----------------------------
(***************************************************************************)
(* A file store's arena, changed by processes that the host can kill at    *)
(* any step (crates/kernel/src/filestore/arena.rs: `Arena::lock`,          *)
(* `Arena::undo`, `Mem::keep`, `Mem`'s drop; crates/kernel/src/procstore.rs*)
(* `hold_word`).                                                           *)
(*                                                                         *)
(* The arena's lock word holds its holder's pid. A process takes it free,  *)
(* or takes it over from a holder that is gone (dead, a zombie, or an      *)
(* earlier process of its own pid); one it takes over with the arena       *)
(* marked changing first puts back what the journal keeps. Then it marks   *)
(* the arena changing and works on it. A change keeps in the journal what  *)
(* it is about to overwrite, writes in two steps, empties the journal,     *)
(* clears the mark and lets the lock go. The host's `SIGKILL` (a guest's   *)
(* waits until no lock is held) ends a process at any step; a pid of a     *)
(* process that ended can be taken by a new one.                           *)
(*                                                                         *)
(* Three choices, each TRUE in the code:                                   *)
(* - MarkFirst: the mark is set before the change begins (FALSE: after its *)
(*   first write);                                                         *)
(* - KeepFirst: what a write overwrites is kept before it (FALSE: after);  *)
(* - EmptyLast: the journal is emptied once the change is made (FALSE:     *)
(*   before its last write).                                               *)
(*                                                                         *)
(* Property: a holder works only on a whole arena, as some number of       *)
(* changes made whole left it.                                             *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS Pids, Procs, MarkFirst, KeepFirst, EmptyLast

VARIABLES
    lock,      \* the lock word: a pid, or 0
    changing,  \* the arena's mark
    journal,   \* the journal keeps what the change under way overwrote
    whole,     \* the arena is as whole changes left it
    pid,       \* each process's pid
    pc,        \* each process's place: 0 idle, Ended, or its step in Order
    ended      \* the processes that ended (their pids free)

vars == <<lock, changing, journal, whole, pid, pc, ended>>

Ended == 100

(* A holder's steps, in the order the choices make.                        *)
Order ==
    LET change == IF KeepFirst THEN <<"keep", "write1">> ELSE <<"write1", "keep">>
        finish == IF EmptyLast THEN <<"write2", "empty">> ELSE <<"empty", "write2">>
        body == change \o finish
        marked == IF MarkFirst THEN <<"mark", "work">> \o body
                  ELSE <<"work">> \o SubSeq(body, 1, 2) \o <<"mark">> \o SubSeq(body, 3, 4)
    IN marked \o <<"clear", "release">>

Init ==
    /\ lock = 0 /\ changing = FALSE /\ journal = FALSE /\ whole = TRUE
    /\ pid \in [Procs -> Pids]
    /\ \A p, q \in Procs : p # q => pid[p] # pid[q]
    /\ pc = [p \in Procs |-> 0]
    /\ ended = {}

Alive(p) == p \notin ended

(* The holder the word names is gone: no live process has its pid but      *)
(* this one, and this one holds nothing (an earlier process of its pid).   *)
Gone(p) == \A q \in Procs : (Alive(q) /\ pid[q] = lock) => q = p /\ pc[q] = 0

(* Taken free, or over; taken over with the mark set, the journal put      *)
(* back and emptied.                                                       *)
Take(p) ==
    /\ Alive(p) /\ pc[p] = 0
    /\ \/ /\ lock = 0
          /\ UNCHANGED <<journal, whole>>
       \/ /\ lock # 0 /\ Gone(p)
          /\ IF changing
             THEN /\ whole' = (whole \/ journal)
                  /\ journal' = FALSE
             ELSE UNCHANGED <<journal, whole>>
    /\ lock' = pid[p]
    /\ pc' = [pc EXCEPT ![p] = 1]
    /\ UNCHANGED <<changing, pid, ended>>

(* Step `name` of `p`'s is next.                                           *)
At(p, name) == Alive(p) /\ pc[p] \in 1..Len(Order) /\ Order[pc[p]] = name

Next1(p) == pc' = [pc EXCEPT ![p] = IF pc[p] = Len(Order) THEN 0 ELSE pc[p] + 1]

Mark(p) ==
    /\ At(p, "mark") /\ changing' = TRUE /\ Next1(p)
    /\ UNCHANGED <<lock, journal, whole, pid, ended>>

(* The holder reads the arena (and, writing, begins its change).           *)
Work(p) ==
    /\ At(p, "work") /\ Next1(p)
    /\ UNCHANGED <<lock, changing, journal, whole, pid, ended>>

Keep(p) ==
    /\ At(p, "keep") /\ journal' = TRUE /\ Next1(p)
    /\ UNCHANGED <<lock, changing, whole, pid, ended>>

(* The change's first write: the arena half changed until its second.      *)
Write1(p) ==
    /\ At(p, "write1") /\ whole' = FALSE /\ Next1(p)
    /\ UNCHANGED <<lock, changing, journal, pid, ended>>

Write2(p) ==
    /\ At(p, "write2") /\ whole' = TRUE /\ Next1(p)
    /\ UNCHANGED <<lock, changing, journal, pid, ended>>

Empty(p) ==
    /\ At(p, "empty") /\ journal' = FALSE /\ Next1(p)
    /\ UNCHANGED <<lock, changing, whole, pid, ended>>

Clear(p) ==
    /\ At(p, "clear") /\ changing' = FALSE /\ Next1(p)
    /\ UNCHANGED <<lock, journal, whole, pid, ended>>

Release(p) ==
    /\ At(p, "release") /\ lock' = 0 /\ Next1(p)
    /\ UNCHANGED <<changing, journal, whole, pid, ended>>

Kill(p) ==
    /\ Alive(p)
    /\ ended' = ended \cup {p}
    /\ pc' = [pc EXCEPT ![p] = Ended]
    /\ UNCHANGED <<lock, changing, journal, whole, pid>>

(* A process that ended is followed by a new one at the same pid.          *)
Reuse(p) ==
    /\ p \in ended
    /\ ended' = ended \ {p}
    /\ pc' = [pc EXCEPT ![p] = 0]
    /\ UNCHANGED <<lock, changing, journal, whole, pid>>

Next ==
    \E p \in Procs :
        \/ Take(p) \/ Mark(p) \/ Work(p) \/ Keep(p) \/ Write1(p) \/ Write2(p)
        \/ Empty(p) \/ Clear(p) \/ Release(p) \/ Kill(p) \/ Reuse(p)

Spec == Init /\ [][Next]_vars

(* A holder about to read or change the arena finds it whole.              *)
WorksOnAWholeArena == \A p \in Procs : At(p, "work") => whole
=============================================================================
