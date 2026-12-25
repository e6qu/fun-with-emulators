------------------------------ MODULE TraceAsk ------------------------------
(***************************************************************************)
(* A tracer's request of its stopped tracee, and the tracee's end          *)
(* meanwhile (crates/kernel/src/ptrace.rs: `ask`, `serve`, `report_end`,   *)
(* `end`).                                                                 *)
(*                                                                         *)
(* The tracer writes its request, moves the request word on, and sleeps    *)
(* on the answer word until it is the request's, or the tracee ended. The *)
(* tracee in its stop answers each request; killed, it leaves its stop     *)
(* unanswered and ends, telling of its end in its mailbox (`EXITED`). The  *)
(* tracer's sleep also ends after a slice of 100 ms, which this spec       *)
(* leaves out.                                                             *)
(*                                                                         *)
(* Constant (TRUE as the code is):                                         *)
(*   WakeOnEnd - the tracee's end wakes the answer word's sleepers, and    *)
(*               the tracer takes `EXITED` as `ESRCH`; FALSE, it wakes     *)
(*               none, and the tracer sleeps on, unanswered.               *)
(*                                                                         *)
(* Property: a request is answered, or refused with `ESRCH` (`Ends`).      *)
(***************************************************************************)
EXTENDS Naturals

CONSTANT WakeOnEnd

VARIABLES
    a,       \* the tracer: "idle", "look", "sleep", "answered", "esrch"
    req,     \* the request word
    done,    \* the answer word
    ee,      \* the tracee: "stopped", "killed", "ended"
    woken    \* a wake reached the sleeping tracer

vars == <<a, req, done, ee, woken>>

Init == a = "idle" /\ req = 0 /\ done = 0 /\ ee = "stopped" /\ woken = FALSE

Ask ==
    /\ a = "idle" /\ a' = "look" /\ req' = req + 1
    /\ UNCHANGED <<done, ee, woken>>

(* The tracer looks: its answer, the tracee's end told, else it sleeps. *)
Look ==
    /\ a = "look"
    /\ a' = CASE done = req -> "answered"
              [] ee = "ended" /\ WakeOnEnd -> "esrch"
              [] OTHER -> "sleep"
    /\ UNCHANGED <<req, done, ee, woken>>

Wake ==
    /\ a = "sleep" /\ woken
    /\ a' = "look" /\ woken' = FALSE
    /\ UNCHANGED <<req, done, ee>>

(* The tracee in its stop answers the request made, waking the tracer.  *)
Answer ==
    /\ ee = "stopped" /\ done # req
    /\ done' = req /\ woken' = (woken \/ a = "sleep")
    /\ UNCHANGED <<a, req, ee>>

Killed ==
    /\ ee = "stopped" /\ ee' = "killed"
    /\ UNCHANGED <<a, req, done, woken>>

(* The killed tracee ends, its end told in its mailbox.                 *)
End ==
    /\ ee = "killed" /\ ee' = "ended"
    /\ woken' = (woken \/ (WakeOnEnd /\ a = "sleep"))
    /\ UNCHANGED <<a, req, done>>

Next == Ask \/ Look \/ Wake \/ Answer \/ Killed \/ End

Fair ==
    /\ WF_vars(Look) /\ WF_vars(Wake) /\ WF_vars(End)
    /\ WF_vars(Answer)

Spec == Init /\ [][Next]_vars /\ Fair

Ends == a = "look" ~> a \in {"answered", "esrch"}
=============================================================================
