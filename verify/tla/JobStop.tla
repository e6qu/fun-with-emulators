------------------------------ MODULE JobStop ------------------------------
(***************************************************************************)
(* A process's job-control stop and its other threads                      *)
(* (crates/kernel/src/signal.rs: `job_stop`; crates/native/src/quiesce.rs: *)
(* `enter`, `enter_at`, `hold_out`, `let_in`, `wait_others_out`).          *)
(*                                                                         *)
(* The stopping thread holds the kernel lock throughout the stop. It wakes *)
(* the others, waits until none is in guest code (each marks itself in or *)
(* out), tells of the stop, and when it ends lets them back. Another      *)
(* thread runs guest code, or is in fwe's code: in a call that takes the   *)
(* kernel lock (it waits there for the stopper), or in one that takes no   *)
(* lock (a cache flush through the gate), from which it goes straight back *)
(* into guest code: it marks itself in guest code, then reads the mark of  *)
(* the stop (`HoldOut`, as the code is), and waits while the mark is set;  *)
(* FALSE: it reads no mark. A woken thread in guest code goes into fwe     *)
(* and takes the lock.                                                     *)
(*                                                                         *)
(* Property: while the stop is told of, no other thread runs guest code.   *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Others, HoldOut

VARIABLES
    s,        \* the stopper: "run", "marked", "stopped", "done"
    mark,     \* the stop's mark (`HELD_OUT`'s job bit)
    t,        \* each other thread: "guest", "nolock", "entering", "held",
              \* "lock" (in a call waiting for the kernel lock)
    inGuest,  \* each thread's mark of being in guest code
    woken     \* each thread's wake pending

vars == <<s, mark, t, inGuest, woken>>

Init ==
    /\ s = "run" /\ mark = FALSE
    /\ t = [x \in Others |-> "guest"]
    /\ inGuest = [x \in Others |-> TRUE]
    /\ woken = [x \in Others |-> FALSE]

(* The stop begins: the mark set (`hold_out`), every other thread woken.  *)
Begin ==
    /\ s = "run"
    /\ mark' = HoldOut
    /\ woken' = [x \in Others |-> TRUE]
    /\ s' = "marked"
    /\ UNCHANGED <<t, inGuest>>

(* `wait_others_out`: none marked in guest code, and the stop is told of; *)
(* any still marked is woken again.                                       *)
Look ==
    /\ s = "marked"
    /\ IF \A x \in Others : ~inGuest[x]
         THEN s' = "stopped" /\ UNCHANGED woken
         ELSE /\ woken' = [x \in Others |-> woken[x] \/ inGuest[x]]
              /\ UNCHANGED s
    /\ UNCHANGED <<mark, t, inGuest>>

(* The stop ends: the mark cleared (`let_in`), the lock let go.          *)
End ==
    /\ s = "stopped"
    /\ s' = "done" /\ mark' = FALSE
    /\ UNCHANGED <<t, inGuest, woken>>

(* A thread in guest code makes a call that takes no lock, or one that    *)
(* takes the kernel lock; woken, it goes into fwe and takes the lock.     *)
CallNoLock(x) ==
    /\ t[x] = "guest" /\ ~woken[x]
    /\ t' = [t EXCEPT ![x] = "nolock"] /\ inGuest' = [inGuest EXCEPT ![x] = FALSE]
    /\ UNCHANGED <<s, mark, woken>>

CallLock(x) ==
    /\ t[x] = "guest"
    /\ t' = [t EXCEPT ![x] = "lock"] /\ inGuest' = [inGuest EXCEPT ![x] = FALSE]
    /\ woken' = [woken EXCEPT ![x] = FALSE]
    /\ UNCHANGED <<s, mark>>

(* Back toward guest code (from a call with no lock, or with the kernel   *)
(* lock once the stopper let it go): marked in guest code first.         *)
Enter(x) ==
    /\ \/ t[x] = "nolock"
       \/ t[x] = "lock" /\ s \in {"run", "done"}
    /\ t' = [t EXCEPT ![x] = "entering"] /\ inGuest' = [inGuest EXCEPT ![x] = TRUE]
    /\ UNCHANGED <<s, mark, woken>>

(* Then the stop's mark read: set, the thread leaves and waits.          *)
Check(x) ==
    /\ t[x] = "entering"
    /\ IF mark
         THEN t' = [t EXCEPT ![x] = "held"] /\ inGuest' = [inGuest EXCEPT ![x] = FALSE]
         ELSE t' = [t EXCEPT ![x] = "guest"] /\ UNCHANGED inGuest
    /\ UNCHANGED <<s, mark, woken>>

Held(x) ==
    /\ t[x] = "held" /\ ~mark
    /\ t' = [t EXCEPT ![x] = "nolock"]
    /\ UNCHANGED <<s, mark, inGuest, woken>>

Next ==
    \/ Begin \/ Look \/ End
    \/ \E x \in Others :
         CallNoLock(x) \/ CallLock(x) \/ Enter(x) \/ Check(x) \/ Held(x)
    \/ (s = "done" /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars

StopStands == s = "stopped" => \A x \in Others : t[x] # "guest"
=============================================================================
