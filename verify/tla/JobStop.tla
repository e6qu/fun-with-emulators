------------------------------ MODULE JobStop ------------------------------
(***************************************************************************)
(* A process's job-control stop and its other threads' way into guest     *)
(* code (crates/kernel/src/signal.rs: `begin_group`, `park`,              *)
(* `in_group_stop`, `stop_entry`; crates/kernel/src/klock.rs:             *)
(* `settle_shared`; crates/native/src/quiesce.rs: `enter`, `enter_at`,     *)
(* `in_stop`, `hold`, `wait_out`, `let_in`).                               *)
(*                                                                         *)
(* The stopping thread publishes the stop, then sets its mark, wakes the  *)
(* others, waits until none is in guest code (each marks itself in or     *)
(* out), tells of the stop, and when it ends clears the mark. Another     *)
(* thread runs guest code, or is in fwe's code: at its signals (woken, or *)
(* at the end of a call that delivers), where it parks while the stop     *)
(* stands; or in a call that delivers nothing (one through the gate),     *)
(* from which it goes straight back toward guest code: it marks itself in *)
(* guest code, then reads the mark of the stop (`HoldOut`, as the code    *)
(* is), and set, goes to its signals first; FALSE: it reads no mark.      *)
(* GroupStop.tla has each park's own ends (a continue, a kill, an         *)
(* attach); here the stop ends as a whole.                                *)
(*                                                                         *)
(* Property: while the stop is told of, no other thread runs guest code.   *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Others, HoldOut

VARIABLES
    s,        \* the stopper: "run", "published", "marked", "stopped", "done"
    mark,     \* the stop's mark (`HELD_OUT`'s job bit)
    t,        \* each other thread: "guest", "nolock", "entering",
              \* "signals", "parked"
    inGuest,  \* each thread's mark of being in guest code
    woken     \* each thread's wake pending

vars == <<s, mark, t, inGuest, woken>>

Init ==
    /\ s = "run" /\ mark = FALSE
    /\ t = [x \in Others |-> "guest"]
    /\ inGuest = [x \in Others |-> TRUE]
    /\ woken = [x \in Others |-> FALSE]

Stands == s \in {"published", "marked", "stopped"}

(* The stop begins: published, then marked (`hold`), every other thread  *)
(* woken.                                                                 *)
Publish ==
    /\ s = "run" /\ s' = "published"
    /\ UNCHANGED <<mark, t, inGuest, woken>>

Hold ==
    /\ s = "published" /\ s' = "marked"
    /\ mark' = HoldOut
    /\ woken' = [x \in Others |-> TRUE]
    /\ UNCHANGED <<t, inGuest>>

(* `wait_out`: none marked in guest code, and the stop is told of; any    *)
(* still marked is woken again.                                           *)
Look ==
    /\ s = "marked"
    /\ IF \A x \in Others : ~inGuest[x]
         THEN s' = "stopped" /\ UNCHANGED woken
         ELSE /\ woken' = [x \in Others |-> woken[x] \/ inGuest[x]]
              /\ UNCHANGED s
    /\ UNCHANGED <<mark, t, inGuest>>

(* The stop ends: the mark cleared (`let_in`).                           *)
End ==
    /\ s = "stopped"
    /\ s' = "done" /\ mark' = FALSE
    /\ UNCHANGED <<t, inGuest, woken>>

(* A thread in guest code makes a call that delivers nothing, or one that *)
(* comes to its signals; woken, it comes to its signals.                  *)
CallNoLock(x) ==
    /\ t[x] = "guest" /\ ~woken[x]
    /\ t' = [t EXCEPT ![x] = "nolock"] /\ inGuest' = [inGuest EXCEPT ![x] = FALSE]
    /\ UNCHANGED <<s, mark, woken>>

ToSignals(x) ==
    /\ t[x] = "guest"
    /\ t' = [t EXCEPT ![x] = "signals"] /\ inGuest' = [inGuest EXCEPT ![x] = FALSE]
    /\ woken' = [woken EXCEPT ![x] = FALSE]
    /\ UNCHANGED <<s, mark>>

(* At its signals: the stop standing, it parks; else back toward guest   *)
(* code.                                                                  *)
Signals(x) ==
    /\ t[x] = "signals"
    /\ t' = [t EXCEPT ![x] = IF Stands THEN "parked" ELSE "nolock"]
    /\ UNCHANGED <<s, mark, inGuest, woken>>

Unpark(x) ==
    /\ t[x] = "parked" /\ s = "done"
    /\ t' = [t EXCEPT ![x] = "nolock"]
    /\ UNCHANGED <<s, mark, inGuest, woken>>

(* Back toward guest code: marked in guest code first.                    *)
Enter(x) ==
    /\ t[x] = "nolock"
    /\ t' = [t EXCEPT ![x] = "entering"] /\ inGuest' = [inGuest EXCEPT ![x] = TRUE]
    /\ UNCHANGED <<s, mark, woken>>

(* Then the stop's mark read: set, the thread leaves for its signals.    *)
Check(x) ==
    /\ t[x] = "entering"
    /\ IF mark
         THEN t' = [t EXCEPT ![x] = "signals"] /\ inGuest' = [inGuest EXCEPT ![x] = FALSE]
         ELSE t' = [t EXCEPT ![x] = "guest"] /\ UNCHANGED inGuest
    /\ UNCHANGED <<s, mark, woken>>

Next ==
    \/ Publish \/ Hold \/ Look \/ End
    \/ \E x \in Others :
         CallNoLock(x) \/ ToSignals(x) \/ Signals(x) \/ Unpark(x) \/ Enter(x) \/ Check(x)
    \/ (s = "done" /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars

StopStands == s = "stopped" => \A x \in Others : t[x] # "guest"
=============================================================================
