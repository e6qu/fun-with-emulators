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
(* every holder named is gone. A guest's `SIGKILL` ends the leaver.        *)
(*                                                                         *)
(* `TryAll`, as the code is: a member that refuses is followed by the next *)
(* (FALSE: one member asked, then none).                                   *)
(* `AtomicLeave`, as the code is: a guest `SIGKILL` waits until the table  *)
(* is updated (`procstore::Holding`; FALSE: it ends the leaver at once).   *)
(* A kill before the leave began takes the leaver's copies with it, which  *)
(* docs/architecture.md lists as a limitation; it is not modeled.          *)
(*                                                                         *)
(* Properties: a member that took the descriptor in keeps it (the number   *)
(* is not forgotten under it); and a leave that ended with a member left   *)
(* in the table never removed the number.                                  *)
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
    entry    \* the number: "open", "removed"

vars == <<l, cur, member, took, listed, entry>>

Init ==
    /\ l = "asking"
    /\ cur = 1
    /\ member = [i \in Heirs |-> TRUE]
    /\ took = [i \in Heirs |-> FALSE]
    /\ listed = {0}
    /\ entry = "open"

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
    /\ UNCHANGED <<member, listed, entry>>

Update ==
    /\ l \in {"handed", "gaveup"}
    /\ listed' = IF l = "handed" THEN {cur} ELSE {}
    /\ entry' = IF l = "handed" THEN entry ELSE "removed"
    /\ l' = "done"
    /\ UNCHANGED <<cur, member, took>>

(* A member not yet given the descriptor leaves the table.                *)
Leave(i) ==
    /\ member[i] /\ ~took[i]
    /\ member' = [member EXCEPT ![i] = FALSE]
    /\ UNCHANGED <<l, cur, took, listed, entry>>

Kill ==
    /\ l \in {"asking", "handed", "gaveup"}
    /\ ~AtomicLeave
    /\ l' = "dead"
    /\ UNCHANGED <<cur, member, took, listed, entry>>

(* Another member asks the holders named; every one gone, it forgets the  *)
(* number.                                                                *)
Gone(h) == IF h = 0 THEN l = "dead" ELSE ~member[h]

Forget ==
    /\ entry = "open"
    /\ \A h \in listed : Gone(h)
    /\ entry' = "removed"
    /\ UNCHANGED <<l, cur, member, took, listed>>

Next == Ask \/ Update \/ Kill \/ Forget \/ \E i \in Heirs : Leave(i)

Spec == Init /\ [][Next]_vars

TakerKeepsIt == \A i \in Heirs : took[i] => entry = "open"

NotLostByLeave ==
    (l = "done" /\ entry = "removed") => \A i \in Heirs : ~member[i]
=============================================================================
