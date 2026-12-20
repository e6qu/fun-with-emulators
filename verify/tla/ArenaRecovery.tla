---------------------------- MODULE ArenaRecovery ----------------------------
(***************************************************************************)
(* A file store's arena, changed by processes that the host can kill at    *)
(* any step (crates/kernel/src/filestore/arena.rs: `Arena::lock`,          *)
(* `Mem::repairs`, `Mem`'s drop; crates/kernel/src/procstore.rs:           *)
(* `hold_word`; crates/kernel/src/filestore/tree.rs: `Tx::repair`).        *)
(*                                                                         *)
(* The arena's lock word holds its holder's pid. A process takes it free,  *)
(* or takes it over from a holder that is gone (dead, a zombie, or an      *)
(* earlier process of its own pid), then marks the arena changing. A       *)
(* change writes what the arena keeps (entries), then what is made of it   *)
(* (a directory's index by name), which a holder that took the lock over   *)
(* with the mark set makes again first (`repairs`). The holder clears the  *)
(* mark, then lets the lock go. The host's `SIGKILL` (a guest's waits      *)
(* until no lock is held) ends a process at any step; a pid of a process   *)
(* that ended can be taken by a new one.                                   *)
(*                                                                         *)
(* `MarkFirst`, as the code is: the mark is set before the change's first  *)
(* write (FALSE: after it). `ClearLast`, as the code is: the mark is       *)
(* cleared after the change's last write (FALSE: before it).               *)
(*                                                                         *)
(* A change's writes to the entries are one step here: a holder killed     *)
(* partway through them leaves what the repair does not make again.        *)
(*                                                                         *)
(* Property: a holder works only on an arena whose index is what its       *)
(* entries make, once it has made it again where it took it over half      *)
(* changed.                                                                *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Pids, Procs, MarkFirst, ClearLast

VARIABLES
    lock,      \* the lock word: a pid, or 0
    changing,  \* the arena's mark
    fresh,     \* the index is what the entries make
    pid,       \* each process's pid
    pc,        \* each process's place
    half,      \* each holder took the lock over with the mark set
    ended      \* the processes that ended (their pids free)

vars == <<lock, changing, fresh, pid, pc, half, ended>>

Init ==
    /\ lock = 0 /\ changing = FALSE /\ fresh = TRUE
    /\ pid \in [Procs -> Pids]
    /\ \A p, q \in Procs : p # q => pid[p] # pid[q]
    /\ pc = [p \in Procs |-> "idle"]
    /\ half = [p \in Procs |-> FALSE]
    /\ ended = {}

Alive(p) == p \notin ended

(* The holder the word names is gone: no live process has its pid but      *)
(* this one, and this one holds nothing (an earlier process of its pid).   *)
Gone(p) == \A q \in Procs : (Alive(q) /\ pid[q] = lock) => q = p /\ pc[q] \in {"idle", "taking"}

(* Where a holder goes once the entries are written.                       *)
AfterEntries == IF ClearLast THEN "write2" ELSE "clear"

Take(p) ==
    /\ Alive(p) /\ pc[p] = "idle"
    /\ IF lock = 0
       THEN lock' = pid[p] /\ half' = [half EXCEPT ![p] = FALSE]
       ELSE /\ Gone(p) /\ lock' = pid[p] /\ half' = [half EXCEPT ![p] = changing]
    /\ pc' = [pc EXCEPT ![p] = IF MarkFirst THEN "mark" ELSE "repair"]
    /\ UNCHANGED <<changing, fresh, pid, ended>>

Mark(p) ==
    /\ Alive(p) /\ pc[p] = "mark"
    /\ changing' = TRUE
    /\ pc' = [pc EXCEPT ![p] = IF MarkFirst THEN "repair" ELSE AfterEntries]
    /\ UNCHANGED <<lock, fresh, pid, half, ended>>

(* What the entries make, made again where the lock was taken over half    *)
(* changed.                                                                *)
Repair(p) ==
    /\ Alive(p) /\ pc[p] = "repair"
    /\ fresh' = IF half[p] THEN TRUE ELSE fresh
    /\ pc' = [pc EXCEPT ![p] = "work"]
    /\ UNCHANGED <<lock, changing, pid, half, ended>>

(* The holder reads the arena (and, writing, begins its change).           *)
Work(p) ==
    /\ Alive(p) /\ pc[p] = "work"
    /\ pc' = [pc EXCEPT ![p] = "write1"]
    /\ UNCHANGED <<lock, changing, fresh, pid, half, ended>>

(* The entries written: the index no longer what they make.                *)
Write1(p) ==
    /\ Alive(p) /\ pc[p] = "write1"
    /\ fresh' = FALSE
    /\ pc' = [pc EXCEPT ![p] = IF MarkFirst THEN AfterEntries ELSE "mark"]
    /\ UNCHANGED <<lock, changing, pid, half, ended>>

(* The index made of them.                                                 *)
Write2(p) ==
    /\ Alive(p) /\ pc[p] = "write2"
    /\ fresh' = TRUE
    /\ pc' = [pc EXCEPT ![p] = IF ClearLast THEN "clear" ELSE "release"]
    /\ UNCHANGED <<lock, changing, pid, half, ended>>

Clear(p) ==
    /\ Alive(p) /\ pc[p] = "clear"
    /\ changing' = FALSE
    /\ pc' = [pc EXCEPT ![p] = IF ClearLast THEN "release" ELSE "write2"]
    /\ UNCHANGED <<lock, fresh, pid, half, ended>>

Release(p) ==
    /\ Alive(p) /\ pc[p] = "release"
    /\ lock' = 0
    /\ pc' = [pc EXCEPT ![p] = "idle"]
    /\ UNCHANGED <<changing, fresh, pid, half, ended>>

Kill(p) ==
    /\ Alive(p)
    /\ ended' = ended \cup {p}
    /\ pc' = [pc EXCEPT ![p] = "ended"]
    /\ UNCHANGED <<lock, changing, fresh, pid, half>>

(* A process that ended is followed by a new one at the same pid.          *)
Reuse(p) ==
    /\ p \in ended
    /\ ended' = ended \ {p}
    /\ pc' = [pc EXCEPT ![p] = "idle"]
    /\ half' = [half EXCEPT ![p] = FALSE]
    /\ UNCHANGED <<lock, changing, fresh, pid>>

Next ==
    \E p \in Procs :
        \/ Take(p) \/ Mark(p) \/ Repair(p) \/ Work(p) \/ Write1(p) \/ Write2(p)
        \/ Clear(p) \/ Release(p) \/ Kill(p) \/ Reuse(p)

Spec == Init /\ [][Next]_vars

(* A holder about to read or change the arena finds the index fresh.       *)
WorksOnAFreshArena == \A p \in Procs : (Alive(p) /\ pc[p] = "work") => fresh
=============================================================================
