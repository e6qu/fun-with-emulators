----------------------------- MODULE FdHandOver -----------------------------
(***************************************************************************)
(* A process leaving a descriptor table shared with other processes hands  *)
(* a descriptor only it holds to another member                            *)
(* (crates/kernel/src/fdgroup.rs: `leave_active`, `hand_over`, the         *)
(* server's `ADOPT`, `fds_fetch`, `fds_forget`).                           *)
(*                                                                         *)
(* The leaver sends the descriptor to a member's server and waits for its  *)
(* answer: taken in, or refused (the member left the table, or ended).     *)
(* Then, in one update of the table, it leaves and names the member that   *)
(* took it in as the holder; a number with no holder left is removed. A    *)
(* member before it is asked can leave the table. Another member that      *)
(* wants the number asks its holders, and forgets it (removes it) once     *)
(* every holder named is gone. A guest's `SIGKILL` ends the leaver; the    *)
(* member that took the descriptor in can end, or leave, in turn.          *)
(*                                                                         *)
(* `TryAll`, as the code is: a member that refuses is followed by the next *)
(* (FALSE: one member asked, then none).                                   *)
(* `AtomicLeave`, as the code is: a guest `SIGKILL` waits until the table  *)
(* is updated (`procstore::Holding`), and lands then; FALSE: it ends the   *)
(* leaver at once.                                                         *)
(* A kill before the leave began takes the leaver's copies with it, which  *)
(* docs/architecture.md lists as a limitation; it is not modeled.          *)
(*                                                                         *)
(* Properties: a member that took the descriptor in keeps it while it is   *)
(* there (the number is not forgotten under it); and a leave never removes *)
(* the number while a member is left in the table to take it.              *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS N, TryAll, AtomicLeave

Heirs == 1..N

VARIABLES
    l,       \* the leaver: "asking", "handed", "gaveup", "done", "dead"
    cur,     \* the member it asks now
    member,  \* each member still in the table
    took,    \* each member took the descriptor in
    listed,  \* the holders the table names: 0 (the leaver) or members
    entry,   \* the number: "open", "removed"
    lost     \* the leave removed it with a member left to take it

vars == <<l, cur, member, took, listed, entry, lost>>

Init ==
    /\ l = "asking"
    /\ cur = 1
    /\ member = [i \in Heirs |-> TRUE]
    /\ took = [i \in Heirs |-> FALSE]
    /\ listed = {0}
    /\ entry = "open"
    /\ lost = FALSE

(* Member `cur` answers: taken in, or refused, having left.               *)
Ask ==
    /\ l = "asking"
    /\ IF member[cur]
       THEN /\ took' = [took EXCEPT ![cur] = TRUE]
            /\ l' = "handed"
            /\ UNCHANGED cur
       ELSE /\ IF TryAll /\ cur < N
               THEN /\ cur' = cur + 1 /\ UNCHANGED l
               ELSE /\ l' = "gaveup" /\ UNCHANGED cur
            /\ UNCHANGED took
    /\ UNCHANGED <<member, listed, entry, lost>>

Update ==
    /\ l \in {"handed", "gaveup"}
    /\ listed' = IF l = "handed" THEN {cur} ELSE {}
    /\ entry' = IF l = "handed" THEN entry ELSE "removed"
    /\ lost' = (lost \/ (l = "gaveup" /\ \E i \in Heirs : member[i]))
    /\ l' = "done"
    /\ UNCHANGED <<cur, member, took>>

(* A member not yet given the descriptor leaves the table.                *)
Leave(i) ==
    /\ member[i] /\ ~took[i]
    /\ member' = [member EXCEPT ![i] = FALSE]
    /\ UNCHANGED <<l, cur, took, listed, entry, lost>>

(* The member that took it in ends (or leaves, handing it on in turn).     *)
TakerEnds(i) ==
    /\ member[i] /\ took[i]
    /\ member' = [member EXCEPT ![i] = FALSE]
    /\ UNCHANGED <<l, cur, took, listed, entry, lost>>

Kill ==
    /\ l \in IF AtomicLeave THEN {"done"} ELSE {"asking", "handed", "gaveup", "done"}
    /\ l' = "dead"
    /\ UNCHANGED <<cur, member, took, listed, entry, lost>>

(* Another member asks the holders named; every one gone, it forgets the  *)
(* number.                                                                *)
Gone(h) == IF h = 0 THEN l = "dead" ELSE ~member[h]

Forget ==
    /\ entry = "open"
    /\ lost = FALSE
    /\ \A h \in listed : Gone(h)
    /\ entry' = "removed"
    /\ UNCHANGED <<l, cur, member, took, listed, lost>>

Next == Ask \/ Update \/ Kill \/ Forget \/ \E i \in Heirs : Leave(i) \/ TakerEnds(i)

Spec == Init /\ [][Next]_vars

TakerKeepsIt == \A i \in Heirs : took[i] /\ member[i] => entry = "open"

NotLostByLeave == ~lost
=============================================================================
