----------------------------- MODULE FutexTable -----------------------------
(***************************************************************************)
(* The slots of the shared futex table (crates/kernel/src/sharedfutex.rs:  *)
(* `take_slot`, `give_back`, `wake`, `rekey`, `requeue`, `pi_hand`,        *)
(* `process_started`, `settled`), each step one change of a slot as the    *)
(* code makes it, which verify/tla/FutexTableTrace.tla checks a trace of   *)
(* the code's changes against.                                             *)
(*                                                                         *)
(* A waiter takes a free slot (TAKEN), writes itself in as its owner, and  *)
(* marks it waiting; it gives it back (free) once a wake has claimed it    *)
(* (WOKEN) or it stops waiting (a timeout, a signal). A wake claims a      *)
(* waiting slot. A mover (a requeue, a move to a group's key, a PI lock's  *)
(* hand-over) holds a waiting slot (MOVING), then lets it go waiting again *)
(* or marks it woken; every wake and give-back waits for a held slot to be *)
(* let go. A thread frees the waiting slots of owners that have gone (a    *)
(* taker with no slot free, a wake that meets one, a process as it starts, *)
(* of those its pid's earlier process left).                               *)
(* A guest's `SIGKILL` can end any thread.                                 *)
(*                                                                         *)
(* `KillWaits`, as the code is: a guest's `SIGKILL` waits until a take or  *)
(* a move is done (`kill_waits_for`); FALSE: it lands between any two      *)
(* steps. `ReclaimWaiting`, as the code is: only a waiting slot is freed   *)
(* for its gone owner; FALSE: a taken one too, whose owner field is still  *)
(* its last owner's while its taker fills it in.                           *)
(*                                                                         *)
(* Properties: no slot stays held by a mover that has gone (every wake     *)
(* would wait for it for good); a taker never marks waiting a slot it no   *)
(* longer holds (its store would overwrite another's).                     *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    Slots,          \* the table's slots
    Threads,        \* the threads that wait, wake and move
    Old,            \* the owner a slot was left with, gone
    KillWaits, ReclaimWaiting

VARIABLES
    st,       \* each slot's state: "free", "taken", "waiting", "woken",
              \* "moving"
    owner,    \* each slot's owner field: a thread, or Old
    alive,    \* the threads not killed
    pc,       \* each thread's place: "idle", "took", "owned" (a take under
              \* way), "waiting", "holding", "dead"
    at,       \* the slot of a thread's take, wait or hold (Old for none)
    clobber   \* a taker marked waiting a slot it no longer held

vars == <<st, owner, alive, pc, at, clobber>>

Gone(o) == IF o = Old THEN TRUE ELSE ~alive[o]

Init ==
    /\ st = [s \in Slots |-> "free"]
    /\ owner = [s \in Slots |-> Old]
    /\ alive = [t \in Threads |-> TRUE]
    /\ pc = [t \in Threads |-> "idle"]
    /\ at = [t \in Threads |-> Old]
    /\ clobber = FALSE

Idle(t) == alive[t] /\ pc[t] = "idle"

(* `take_slot`: the compare-and-swap of a free slot to TAKEN.              *)
Take(t, s) ==
    /\ Idle(t) /\ st[s] = "free"
    /\ st' = [st EXCEPT ![s] = "taken"]
    /\ pc' = [pc EXCEPT ![t] = "took"] /\ at' = [at EXCEPT ![t] = s]
    /\ UNCHANGED <<owner, alive, clobber>>

(* Its owner field written.                                                *)
Own(t) ==
    /\ alive[t] /\ pc[t] = "took"
    /\ owner' = [owner EXCEPT ![at[t]] = t]
    /\ pc' = [pc EXCEPT ![t] = "owned"]
    /\ UNCHANGED <<st, alive, at, clobber>>

(* The store that marks it waiting: of a slot it still holds, or           *)
(* (clobbering) one freed, and perhaps taken by another, meanwhile.        *)
MarkWaiting(t) ==
    /\ alive[t] /\ pc[t] = "owned"
    /\ clobber' = \/ clobber
                  \/ st[at[t]] # "taken"
                  \/ \E u \in Threads \ {t} : pc[u] \in {"took", "owned"} /\ at[u] = at[t]
    /\ st' = [st EXCEPT ![at[t]] = "waiting"]
    /\ pc' = [pc EXCEPT ![t] = "waiting"]
    /\ UNCHANGED <<owner, alive, at>>

(* `give_back`: a waiting slot freed by compare-and-swap, or a woken one   *)
(* by a store; a held one is waited out.                                   *)
Leave(t) ==
    /\ alive[t] /\ pc[t] = "waiting" /\ st[at[t]] \in {"waiting", "woken"}
    /\ st' = [st EXCEPT ![at[t]] = "free"]
    /\ pc' = [pc EXCEPT ![t] = "idle"] /\ at' = [at EXCEPT ![t] = Old]
    /\ UNCHANGED <<owner, alive, clobber>>

(* A slot of an owner gone, freed by another thread.                       *)
Reclaim(t, s) ==
    /\ Idle(t) /\ Gone(owner[s])
    /\ IF ReclaimWaiting THEN st[s] = "waiting" ELSE st[s] \in {"taken", "waiting"}
    /\ st' = [st EXCEPT ![s] = "free"]
    /\ UNCHANGED <<owner, alive, pc, at, clobber>>

(* `wake`: the compare-and-swap of a waiting slot to WOKEN.                *)
Wake(t, s) ==
    /\ Idle(t) /\ st[s] = "waiting"
    /\ st' = [st EXCEPT ![s] = "woken"]
    /\ UNCHANGED <<owner, alive, pc, at, clobber>>

(* A mover's compare-and-swap of a waiting slot to MOVING.                 *)
Hold(t, s) ==
    /\ Idle(t) /\ st[s] = "waiting"
    /\ st' = [st EXCEPT ![s] = "moving"]
    /\ pc' = [pc EXCEPT ![t] = "holding"] /\ at' = [at EXCEPT ![t] = s]
    /\ UNCHANGED <<owner, alive, clobber>>

(* Let go waiting (moved to its new key, or a hand-over refused) ...       *)
LetGo(t) ==
    /\ alive[t] /\ pc[t] = "holding"
    /\ st' = [st EXCEPT ![at[t]] = "waiting"]
    /\ pc' = [pc EXCEPT ![t] = "idle"] /\ at' = [at EXCEPT ![t] = Old]
    /\ UNCHANGED <<owner, alive, clobber>>

(* ... or woken (a requeue's wake, a PI lock handed over).                 *)
WakeHeld(t) ==
    /\ alive[t] /\ pc[t] = "holding"
    /\ st' = [st EXCEPT ![at[t]] = "woken"]
    /\ pc' = [pc EXCEPT ![t] = "idle"] /\ at' = [at EXCEPT ![t] = Old]
    /\ UNCHANGED <<owner, alive, clobber>>

(* A guest's `SIGKILL`.                                                    *)
Kill(t) ==
    /\ alive[t]
    /\ KillWaits => pc[t] \notin {"took", "owned", "holding"}
    /\ alive' = [alive EXCEPT ![t] = FALSE] /\ pc' = [pc EXCEPT ![t] = "dead"]
    /\ UNCHANGED <<st, owner, at, clobber>>

Step(t) ==
    \/ \E s \in Slots : Take(t, s) \/ Reclaim(t, s) \/ Wake(t, s) \/ Hold(t, s)
    \/ Own(t) \/ MarkWaiting(t) \/ Leave(t) \/ LetGo(t) \/ WakeHeld(t) \/ Kill(t)

Next == \E t \in Threads : Step(t)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ st \in [Slots -> {"free", "taken", "waiting", "woken", "moving"}]
    /\ owner \in [Slots -> Threads \cup {Old}]
    /\ alive \in [Threads -> BOOLEAN]
    /\ pc \in [Threads -> {"idle", "took", "owned", "waiting", "holding", "dead"}]
    /\ at \in [Threads -> Slots \cup {Old}]

NoSlotHeldForGood ==
    \A s \in Slots : st[s] = "moving" => \E t \in Threads : pc[t] = "holding" /\ at[t] = s
NoClobber == ~clobber
=============================================================================
