---------------------------- MODULE RoutedSignal ----------------------------
(***************************************************************************)
(* The host's `SIGIO` for an owned descriptor, routed as the signal its    *)
(* `F_SETSIG` chose to the thread or process its `F_SETOWN_EX` names       *)
(* (crates/kernel/src/signal.rs: `route_io_signal`, `drain_to_signalfd`;   *)
(* crates/kernel/src/thread.rs: `post_thread`, `post_process_waking`,      *)
(* `wait_ready_ns`, `wait_ends`).                                          *)
(*                                                                         *)
(* The host's `SIGIO` lands on one thread, the router, which takes it as   *)
(* its call ends and posts the chosen signal anew: to the owning thread,   *)
(* or to the process, which the router itself blocks. The other thread     *)
(* waits in a call (`poll` with no timeout, `sigtimedwait`): it looks for  *)
(* a signal it takes, then sleeps until its wake pipe is written; a wake   *)
(* written before it sleeps ends the sleep at once.                        *)
(*                                                                         *)
(* Constant (TRUE as the code is):                                         *)
(*   WakeOnRoute - the router wakes the thread the signal is for (its own  *)
(*                 wake for a thread's, every other thread for the         *)
(*                 process's); FALSE, the signal is posted with no wake,  *)
(*                 and a waiter that looked before it sleeps on.           *)
(*                                                                         *)
(* Property: a routed signal is taken by the waiting thread (`Taken`).     *)
(***************************************************************************)
CONSTANT WakeOnRoute

VARIABLES
    r,        \* the router: "idle", "routed"
    pending,  \* the routed signal pending, for the thread or the process
    wake,     \* the waiter's wake pipe written
    t         \* the waiter: "look", "sleep", "took"

vars == <<r, pending, wake, t>>

Init == r = "idle" /\ pending = FALSE /\ wake = FALSE /\ t = "look"

(* Posted to the waiting thread, or to the process (which the router      *)
(* blocks): either way, only the waiter takes it.                         *)
Route ==
    /\ r = "idle" /\ r' = "routed" /\ pending' = TRUE
    /\ wake' = (wake \/ WakeOnRoute)
    /\ UNCHANGED t

Look ==
    /\ t = "look"
    /\ IF pending
         THEN t' = "took" /\ pending' = FALSE
         ELSE t' = "sleep" /\ UNCHANGED pending
    /\ UNCHANGED <<r, wake>>

Wake ==
    /\ t = "sleep" /\ wake
    /\ t' = "look" /\ wake' = FALSE
    /\ UNCHANGED <<r, pending>>

Next == Route \/ Look \/ Wake

Fair == WF_vars(Look) /\ WF_vars(Wake)

Spec == Init /\ [][Next]_vars /\ Fair

Taken == r = "routed" ~> t = "took"
=============================================================================
