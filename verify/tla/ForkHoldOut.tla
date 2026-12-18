----------------------------- MODULE ForkHoldOut -----------------------------
(***************************************************************************)
(* The threads of a process held out of the program's code while one of   *)
(* them forks (crates/native/src/quiesce.rs: `fork_stopped`, `enter`,      *)
(* `leave`, `wait_let_in`).                                                *)
(*                                                                         *)
(* A thread enters the program's code by marking itself in it, then        *)
(* reading the hold-out word: with the fork's bit set it unmarks itself    *)
(* and waits until the bit is clear, then tries again. It leaves by        *)
(* unmarking itself. The forking thread sets the bit, then suspends each   *)
(* other thread in turn and reads its mark: one in the program's code is   *)
(* kept suspended, any other let go at once. Then it forks, clears the     *)
(* bit and lets the kept ones go. A suspended thread takes no step.        *)
(*                                                                         *)
(* `MarkFirst`, as the code is: the bit is set before the first thread is  *)
(* looked at (FALSE: once all have been).                                  *)
(*                                                                         *)
(* Property: while the fork runs, no thread runs the program's code.       *)
(***************************************************************************)
EXTENDS FiniteSets

CONSTANTS Threads, MarkFirst

VARIABLES
    pc,        \* each thread: "fwe", "marked", "guest", "waiting"
    inGuest,   \* each thread's mark
    held,      \* the hold-out word's fork bit
    f,         \* the forking thread: "start", "looking", "forking", "done"
    todo,      \* the threads it has yet to look at
    kept       \* those it keeps suspended

vars == <<pc, inGuest, held, f, todo, kept>>

Init ==
    /\ pc = [t \in Threads |-> "fwe"]
    /\ inGuest = [t \in Threads |-> FALSE]
    /\ held = FALSE
    /\ f = "start"
    /\ todo = Threads
    /\ kept = {}

Runs(t) == t \notin kept

Mark(t) ==
    /\ Runs(t) /\ pc[t] = "fwe"
    /\ inGuest' = [inGuest EXCEPT ![t] = TRUE] /\ pc' = [pc EXCEPT ![t] = "marked"]
    /\ UNCHANGED <<held, f, todo, kept>>

ReadWord(t) ==
    /\ Runs(t) /\ pc[t] = "marked"
    /\ IF held
       THEN /\ inGuest' = [inGuest EXCEPT ![t] = FALSE]
            /\ pc' = [pc EXCEPT ![t] = "waiting"]
       ELSE /\ pc' = [pc EXCEPT ![t] = "guest"] /\ UNCHANGED inGuest
    /\ UNCHANGED <<held, f, todo, kept>>

WaitOver(t) ==
    /\ Runs(t) /\ pc[t] = "waiting" /\ ~held
    /\ pc' = [pc EXCEPT ![t] = "fwe"]
    /\ UNCHANGED <<inGuest, held, f, todo, kept>>

Leave(t) ==
    /\ Runs(t) /\ pc[t] = "guest"
    /\ inGuest' = [inGuest EXCEPT ![t] = FALSE] /\ pc' = [pc EXCEPT ![t] = "fwe"]
    /\ UNCHANGED <<held, f, todo, kept>>

Begin ==
    /\ f = "start"
    /\ f' = "looking"
    /\ held' = MarkFirst
    /\ UNCHANGED <<pc, inGuest, todo, kept>>

(* Suspended, off the processor, and its mark read: kept if marked.        *)
Look(t) ==
    /\ f = "looking" /\ t \in todo
    /\ todo' = todo \ {t}
    /\ kept' = IF inGuest[t] THEN kept \cup {t} ELSE kept
    /\ UNCHANGED <<pc, inGuest, held, f>>

Fork ==
    /\ f = "looking" /\ todo = {}
    /\ f' = "forking"
    /\ held' = TRUE
    /\ UNCHANGED <<pc, inGuest, todo, kept>>

Done ==
    /\ f = "forking"
    /\ f' = "done" /\ held' = FALSE /\ kept' = {}
    /\ UNCHANGED <<pc, inGuest, todo>>

Next ==
    \/ Begin \/ Fork \/ Done
    \/ \E t \in Threads : Mark(t) \/ ReadWord(t) \/ WaitOver(t) \/ Leave(t) \/ Look(t)

Spec == Init /\ [][Next]_vars

NoneRunsTheProgramWhileForking ==
    f = "forking" => \A t \in Threads : pc[t] = "guest" => t \in kept
=============================================================================
