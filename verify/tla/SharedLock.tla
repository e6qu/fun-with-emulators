----------------------------- MODULE SharedLock -----------------------------
(***************************************************************************)
(* A lock of fwe's shared memory (crates/kernel/src/procstore.rs:          *)
(* `hold_word`, `Holding`, `kill_holding_nothing`).                        *)
(*                                                                         *)
(* The lock word holds its holder's pid. A process that finds it held      *)
(* takes it over if the holder is gone or a zombie; a live process at the  *)
(* pid holds it (the word has no room to tell an earlier process of that   *)
(* pid from a later one). A guest's `SIGKILL` ends the holder, which is a  *)
(* zombie until reaped; its pid can then be another process's.             *)
(*                                                                         *)
(* `DeferKill`, as the code is: a guest's `SIGKILL` of a process holding a *)
(* lock ends it as it lets the last go; FALSE: at once. The host's own     *)
(* `SIGKILL`, from outside fwe, is not modeled. The process is one holder  *)
(* here; its threads, and how the end keeps them from taking a lock after  *)
(* its look, are ProcessEnd.tla's.                                         *)
(*                                                                         *)
(* Property: the lock is never held for good, by a pid another process     *)
(* took from a holder that died holding it.                                *)
(***************************************************************************)
EXTENDS Naturals

CONSTANT DeferKill

VARIABLES
    word,     \* "free", or "a" (the holder's pid)
    a,        \* the process at pid a: "idle", "holding", "dying" (killed
              \* while holding, ending as it lets go), "zombie", "reaped",
              \* "reused" (another process took its pid)
    other     \* a process that wants the lock: "wants", "has", "done"

vars == <<word, a, other>>

Init == word = "free" /\ a = "idle" /\ other = "wants"

Take ==
    /\ a = "idle" /\ word = "free"
    /\ word' = "a" /\ a' = "holding"
    /\ UNCHANGED other

LetGo ==
    /\ a \in {"holding", "dying"} /\ word = "a"
    /\ word' = "free"
    /\ a' = IF a = "dying" THEN "zombie" ELSE "idle"
    /\ UNCHANGED other

Kill ==
    /\ a \in {"idle", "holding"}
    /\ a' = IF a = "holding" /\ DeferKill THEN "dying" ELSE "zombie"
    /\ UNCHANGED <<word, other>>

Reap == a = "zombie" /\ a' = "reaped" /\ UNCHANGED <<word, other>>
Reuse == a = "reaped" /\ a' = "reused" /\ UNCHANGED <<word, other>>

(* The other process: takes a free lock, or takes over one whose holder   *)
(* is gone or a zombie; a live process at the pid holds it still.         *)
OtherTakes ==
    /\ other = "wants"
    /\ \/ word = "free"
       \/ word = "a" /\ a \in {"zombie", "reaped"}
    /\ word' = "a" /\ other' = "has"   \* (now its own pid's: a stand-in)
    /\ UNCHANGED a

OtherDone ==
    /\ other = "has"
    /\ word' = "free" /\ other' = "done"
    /\ UNCHANGED a

Next == Take \/ LetGo \/ Kill \/ Reap \/ Reuse \/ OtherTakes \/ OtherDone \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

(* Held for good: by pid a, which another process now has, while the     *)
(* other process waits.                                                   *)
NeverHeldForGood == ~(word = "a" /\ a = "reused" /\ other = "wants")
=============================================================================
