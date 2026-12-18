----------------------------- MODULE FutexTable -----------------------------
(***************************************************************************)
(* A slot of the shared futex table (crates/kernel/src/sharedfutex.rs:     *)
(* `take_slot`, `rekey`, `requeue`, `pi_hand`, `settled`).                 *)
(*                                                                         *)
(* A taker takes a free slot (TAKEN), writes itself in as its owner, and   *)
(* marks it waiting. A mover (a requeue) holds a waiting slot (MOVING)     *)
(* while it changes the slot's key, then lets it go; every wake waits for  *)
(* a held slot to be let go. With no slot free, a taker frees the slots of *)
(* processes that have gone. A guest's `SIGKILL` can end the taker or the *)
(* mover.                                                                  *)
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

CONSTANTS KillWaits, ReclaimWaiting

VARIABLES
    slot,     \* "free", "taken", "waiting", "moving"
    owner,    \* the slot's owner field: "old" (its last owner, gone),
              \* "taker"
    taker,    \* the taker: "start", "took", "owned", "done", "dead"
    mover,    \* the mover: "idle", "holding", "done", "dead"
    clobber   \* the taker marked waiting a slot it no longer held

vars == <<slot, owner, taker, mover, clobber>>

Init ==
    /\ slot = "free" /\ owner = "old"
    /\ taker = "start" /\ mover = "idle" /\ clobber = FALSE

Take ==
    /\ taker = "start" /\ slot = "free"
    /\ slot' = "taken" /\ taker' = "took"
    /\ UNCHANGED <<owner, mover, clobber>>

Own ==
    /\ taker = "took"
    /\ owner' = "taker" /\ taker' = "owned"
    /\ UNCHANGED <<slot, mover, clobber>>

(* The store that marks the slot waiting: of a slot it still holds, or    *)
(* (clobbering) one freed meanwhile.                                       *)
MarkWaiting ==
    /\ taker = "owned"
    /\ clobber' = (slot # "taken")
    /\ slot' = "waiting" /\ taker' = "done"
    /\ UNCHANGED <<owner, mover>>

(* Another taker, finding no slot free, frees one whose owner is gone.    *)
Reclaim ==
    /\ owner = "old"
    /\ IF ReclaimWaiting THEN slot = "waiting" ELSE slot \in {"taken", "waiting"}
    /\ slot' = "free"
    /\ UNCHANGED <<owner, taker, mover, clobber>>

Hold ==
    /\ mover = "idle" /\ slot = "waiting"
    /\ slot' = "moving" /\ mover' = "holding"
    /\ UNCHANGED <<owner, taker, clobber>>

LetGo ==
    /\ mover = "holding"
    /\ slot' = "waiting" /\ mover' = "done"
    /\ UNCHANGED <<owner, taker, clobber>>

KillTaker ==
    /\ taker \in {"start", "took", "owned", "done"}
    /\ KillWaits => taker \in {"start", "done"}
    /\ taker' = "dead"
    /\ UNCHANGED <<slot, owner, mover, clobber>>

KillMover ==
    /\ mover \in {"idle", "holding", "done"}
    /\ KillWaits => mover \in {"idle", "done"}
    /\ mover' = "dead"
    /\ UNCHANGED <<slot, owner, taker, clobber>>

Next ==
    \/ Take \/ Own \/ MarkWaiting \/ Reclaim \/ Hold \/ LetGo \/ KillTaker \/ KillMover
    \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

NoSlotHeldForGood == ~(slot = "moving" /\ mover = "dead")
NoClobber == ~clobber
=============================================================================
