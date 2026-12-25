------------------------------ MODULE AdoptWait ------------------------------
(***************************************************************************)
(* A call waiting for a descriptor handed over to this process, while the  *)
(* process's server hands it on to another member that asks for it        *)
(* (crates/kernel/src/fdgroup.rs: `Kernel::fds_await_adopted`, the         *)
(* server's `answer`, `ADOPTED_CAME`).                                     *)
(*                                                                         *)
(* The waiter, under the adopted list's lock, looks: the descriptor in the *)
(* list (to take in), held at its number, or the table no longer naming   *)
(* this process its holder ends the wait; else it sleeps on the condition  *)
(* variable, the lock let go as it sleeps. The server, asked for the      *)
(* descriptor by another member, takes it out of the list (under the       *)
(* lock), sends it, and then names this process its holder no more in the *)
(* table; a send that fails puts it back in the list.                      *)
(*                                                                         *)
(* Constant (TRUE as the code is):                                         *)
(*   NotifyOnAnswer - the server, once the table no longer names this     *)
(*                    process (or once it put the descriptor back), takes  *)
(*                    the list's lock and wakes the waiters; FALSE, it     *)
(*                    wakes none, and a waiter that looked between the     *)
(*                    taking out and the table's change sleeps for good.   *)
(*                                                                         *)
(* Property: a waiter that sleeps wakes and ends its wait (`Ends`).        *)
(***************************************************************************)
CONSTANT NotifyOnAnswer

VARIABLES
    w,        \* the waiter: "look", "sleep", "done"
    srv,      \* the server: "idle", "sending", "sent", "told", "done"
    listedIn, \* the descriptor is in the adopted list
    named,    \* the table names this process its holder
    notified  \* a notify reached the sleeping waiter

vars == <<w, srv, listedIn, named, notified>>

Init ==
    /\ w = "look" /\ srv = "idle"
    /\ listedIn = TRUE /\ named = TRUE /\ notified = FALSE

(* The waiter's look and its sleep: one step under the list's lock.      *)
Look ==
    /\ w = "look"
    /\ w' = IF listedIn \/ ~named THEN "done" ELSE "sleep"
    /\ UNCHANGED <<srv, listedIn, named, notified>>

Wake ==
    /\ w = "sleep" /\ notified
    /\ w' = "look" /\ notified' = FALSE
    /\ UNCHANGED <<srv, listedIn, named>>

(* A notify wakes the waiters sleeping as it is made (under the lock).   *)
Notify == notified' = (notified \/ w = "sleep")

Take ==
    /\ srv = "idle" /\ listedIn
    /\ srv' = "sending" /\ listedIn' = FALSE
    /\ UNCHANGED <<w, named, notified>>

Sent ==
    /\ srv = "sending" /\ srv' = "sent"
    /\ UNCHANGED <<w, listedIn, named, notified>>

(* The send failed: the descriptor back in the list.                     *)
Failed ==
    /\ srv = "sending" /\ srv' = "done" /\ listedIn' = TRUE
    /\ IF NotifyOnAnswer THEN Notify ELSE UNCHANGED notified
    /\ UNCHANGED <<w, named>>

Untold ==
    /\ srv = "sent" /\ srv' = "told" /\ named' = FALSE
    /\ UNCHANGED <<w, listedIn, notified>>

Woken ==
    /\ srv = "told" /\ NotifyOnAnswer /\ srv' = "done" /\ Notify
    /\ UNCHANGED <<w, listedIn, named>>

Next == Look \/ Wake \/ Take \/ Sent \/ Failed \/ Untold \/ Woken

Fair ==
    /\ WF_vars(Look) /\ WF_vars(Wake)
    /\ WF_vars(Sent \/ Failed) /\ WF_vars(Untold) /\ WF_vars(Woken)

Spec == Init /\ [][Next]_vars /\ Fair

Ends == w = "sleep" ~> w = "done"
=============================================================================
