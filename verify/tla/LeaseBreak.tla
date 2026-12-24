----------------------------- MODULE LeaseBreak -----------------------------
(***************************************************************************)
(* An open that breaks another process's lease, and a signal to the        *)
(* opener meanwhile (crates/kernel/src/leases.rs: `break_for`;             *)
(* crates/kernel/src/thread.rs: `wait_ends`).                              *)
(*                                                                         *)
(* The opener breaks the conflicting lease (its holder told with its       *)
(* signal), then looks again every 10 ms: the lease let go or downgraded,  *)
(* it opens. The holder might never let go: the lease is taken away once   *)
(* `fs/lease-break-time` (45 s) passes, which this spec leaves out, as a  *)
(* signal that takes that long to end the wait is one Linux's             *)
(* interruptible wait ends at once.                                        *)
(*                                                                         *)
(* Constant (TRUE as the code is):                                         *)
(*   LooksAtSignals - each look takes a signal the opener takes (`SIGKILL` *)
(*                    among them) as the end of the wait, `EINTR`; FALSE,  *)
(*                    it looks only at the lease.                          *)
(*                                                                         *)
(* Property: once a signal is sent to the opener, its open ends, opened    *)
(* or interrupted (`Ends`).                                                *)
(***************************************************************************)
CONSTANT LooksAtSignals

VARIABLES
    o,       \* the opener: "look", "sleep", "opened", "interrupted"
    lease,   \* the holder's lease stands
    signal   \* a signal pending for the opener

vars == <<o, lease, signal>>

Init == o = "look" /\ lease = TRUE /\ signal = FALSE

Look ==
    /\ o = "look"
    /\ o' = CASE ~lease -> "opened"
              [] LooksAtSignals /\ signal -> "interrupted"
              [] OTHER -> "sleep"
    /\ UNCHANGED <<lease, signal>>

Sleep ==
    /\ o = "sleep" /\ o' = "look"
    /\ UNCHANGED <<lease, signal>>

(* The holder lets go, if it ever does; a signal comes, if one does.     *)
LetGo == lease /\ lease' = FALSE /\ UNCHANGED <<o, signal>>

Signal == ~signal /\ signal' = TRUE /\ UNCHANGED <<o, lease>>

Next == Look \/ Sleep \/ LetGo \/ Signal

Fair == WF_vars(Look) /\ WF_vars(Sleep)

Spec == Init /\ [][Next]_vars /\ Fair

Ends == signal ~> o \in {"opened", "interrupted"}
=============================================================================
