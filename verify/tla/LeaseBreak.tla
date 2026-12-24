----------------------------- MODULE LeaseBreak -----------------------------
(***************************************************************************)
(* An open that breaks another process's lease, the holder's answer, and  *)
(* a signal to the opener meanwhile (crates/kernel/src/leases.rs:          *)
(* `break_for`, `set`, `tidy`; crates/kernel/src/thread.rs: `wait_ends`).  *)
(*                                                                         *)
(* The holder has a write lease. The opener, to read or to write, breaks  *)
(* it (its holder told with its signal; the break's target is a read      *)
(* lease for a reader, none for a writer), then looks again every 10 ms:  *)
(* the lease no longer in its way, it opens. The holder downgrades to the *)
(* target or lets go, if it ever does; once `fs/lease-break-time` (45 s)  *)
(* passes, the lease becomes the target, as Linux's `time_out_leases`.    *)
(* Neither is bound to happen: a signal that ends the wait only when one  *)
(* of them does is one Linux's interruptible wait ends at once.           *)
(*                                                                         *)
(* Constants (TRUE as the code is):                                        *)
(*   LooksAtSignals - each look takes a signal the opener takes (`SIGKILL` *)
(*                    among them) as the end of the wait, `EINTR`; FALSE,  *)
(*                    it looks only at the lease.                          *)
(*   ByLease        - a look judges the conflict by the lease the holder   *)
(*                    has, as Linux's `leases_conflict`; FALSE, by what    *)
(*                    the break makes it, so a reader opens while the     *)
(*                    write lease stands.                                  *)
(*   Refuses        - the holder's change of the lease during a break     *)
(*                    succeeds only to one the opener does not conflict   *)
(*                    with, else `EAGAIN`, as Linux's                     *)
(*                    `check_conflicting_open` counts the waiting opener; *)
(*                    FALSE, a downgrade to a read lease succeeds while a *)
(*                    writer waits.                                       *)
(*                                                                         *)
(* Properties: no open beside a lease it conflicts with (`NoConflict`);   *)
(* during a break, no lease granted that the opener conflicts with but    *)
(* the write lease it breaks (`NoneGranted`);                             *)
(* once a signal is sent to the opener, its open ends, opened or          *)
(* interrupted (`Ends`).                                                   *)
(***************************************************************************)
CONSTANTS LooksAtSignals, ByLease, Refuses

VARIABLES
    o,       \* the opener: "look", "sleep", "opened", "interrupted"
    want,    \* what it opens for: "read", "write"
    kind,    \* the holder's lease: "write", "read", "none"
    target,  \* what the break makes it: "read", "none"; "" before it
    signal   \* a signal pending for the opener

vars == <<o, want, kind, target, signal>>

Conflicts(k) == k = "write" \/ (want = "write" /\ k = "read")

Init ==
    /\ o = "look" /\ want \in {"read", "write"} /\ kind = "write"
    /\ target = "" /\ signal = FALSE

Look ==
    /\ o = "look"
    /\ LET seen == IF ByLease \/ target = "" THEN kind ELSE target
       IN o' = CASE ~Conflicts(seen) -> "opened"
                 [] LooksAtSignals /\ signal -> "interrupted"
                 [] OTHER -> "sleep"
    /\ target' = IF Conflicts(kind) /\ target = ""
                 THEN (IF want = "write" THEN "none" ELSE "read")
                 ELSE target
    /\ UNCHANGED <<want, kind, signal>>

Sleep ==
    /\ o = "sleep" /\ o' = "look"
    /\ UNCHANGED <<want, kind, target, signal>>

(* The holder, told: it downgrades to a read lease (a break to read), or  *)
(* lets go.                                                               *)
Downgrade ==
    /\ target \in IF Refuses THEN {"read"} ELSE {"read", "none"}
    /\ kind' = "read"
    /\ target' = IF target = "read" THEN "" ELSE target
    /\ UNCHANGED <<o, want, signal>>

LetGo ==
    /\ target # "" /\ kind' = "none" /\ target' = ""
    /\ UNCHANGED <<o, want, signal>>

(* The break's time runs out: the lease becomes its target.               *)
TimeOut ==
    /\ target # "" /\ kind' = target /\ target' = ""
    /\ UNCHANGED <<o, want, signal>>

Signal == ~signal /\ signal' = TRUE /\ UNCHANGED <<o, want, kind, target>>

Next == Look \/ Sleep \/ Downgrade \/ LetGo \/ TimeOut \/ Signal

Fair == WF_vars(Look) /\ WF_vars(Sleep)

Spec == Init /\ [][Next]_vars /\ Fair

NoConflict == o = "opened" => ~Conflicts(kind)

NoneGranted == target # "" /\ kind # "write" => ~Conflicts(kind)

Ends == signal ~> o \in {"opened", "interrupted"}
=============================================================================
