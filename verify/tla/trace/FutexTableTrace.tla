-------------------------- MODULE FutexTableTrace --------------------------
(***************************************************************************)
(* A trace of the shared futex table's steps, as a run of fwe took them    *)
(* (FutexTableLog, made by tools/spec-trace.py), checked to be a behaviour *)
(* of FutexTable.tla: each thread's steps in its order, every step one of  *)
(* the spec's actions for that thread, with the slot's state word as the  *)
(* code read it (`old`) and left it (`new`). TLC looks for an order of the *)
(* threads' steps in which each is taken where the spec allows it and the  *)
(* words follow on; finding one, `NotDone` is violated in its last state.  *)
(* A slot starts in the state of the word its first step read (the table  *)
(* outlives processes), its owner gone.                                    *)
(***************************************************************************)
EXTENDS FutexTable, FutexTableLog, Sequences

VARIABLES pos, word

tvars == <<vars, pos, word>>

TraceThreads == 1..Len(Log)
Steps == UNION {{Log[t][i] : i \in 1..Len(Log[t])} : t \in TraceThreads}
TraceSlots == {e.slot : e \in Steps}

StateOf(w) ==
    CASE w % 256 = 0 -> "free"
      [] w % 256 = 1 -> "taken"
      [] w % 256 = 2 -> "waiting"
      [] w % 256 = 3 -> "woken"
      [] w % 256 = 4 -> "moving"

(* The word a slot's first step read: one no step left it at.              *)
Start(s) ==
    CHOOSE w \in {e.old : e \in {x \in Steps : x.slot = s}} :
        \A e \in {x \in Steps : x.slot = s} : e.new # w \/ e.new = e.old

TInit ==
    /\ st = [s \in Slots |-> StateOf(Start(s))]
    /\ owner = [s \in Slots |-> Old]
    /\ alive = [t \in Threads |-> TRUE]
    /\ pc = [t \in Threads |-> "idle"]
    /\ at = [t \in Threads |-> Old]
    /\ held = [t \in Threads |-> {}]
    /\ clobber = FALSE
    /\ pos = [t \in Threads |-> 0]
    /\ word = [s \in Slots |-> Start(s)]

(* The spec's action a step is, for thread `t`.                             *)
Act(t, e) ==
    CASE e.k = "take" -> Take(t, e.slot)
      [] e.k = "own" -> Own(t) /\ at[t] = e.slot
      [] e.k = "wait" -> MarkWaiting(t) /\ at[t] = e.slot
      [] e.k = "leave" -> Leave(t) /\ at[t] = e.slot
      [] e.k = "reclaim" -> Reclaim(t, e.slot)
      [] e.k = "wake" -> Wake(t, e.slot)
      [] e.k = "hold" -> Hold(t, e.slot)
      [] e.k = "letgo" -> LetGo(t, e.slot)
      [] e.k = "wakeheld" -> WakeHeld(t, e.slot)

TNext ==
    \E t \in Threads :
        /\ pos[t] < Len(Log[t])
        /\ LET e == Log[t][pos[t] + 1] IN
            /\ word[e.slot] = e.old
            /\ Act(t, e)
            /\ StateOf(e.new) = st'[e.slot]
            /\ word' = [word EXCEPT ![e.slot] = e.new]
            /\ pos' = [pos EXCEPT ![t] = @ + 1]

TSpec == TInit /\ [][TNext]_tvars

(* Every thread's steps taken: the trace is a behaviour of the spec.        *)
NotDone == \E t \in Threads : pos[t] < Len(Log[t])
=============================================================================
