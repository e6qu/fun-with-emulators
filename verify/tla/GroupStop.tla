------------------------------ MODULE GroupStop ------------------------------
(***************************************************************************)
(* A job-control stop of a process of several threads, with a continue, a  *)
(* `SIGKILL` and a tracer's attach to one of its threads meanwhile         *)
(* (crates/kernel/src/signal.rs: `begin_group`, `park`, `look`,            *)
(* `Kernel::in_group_stop`, `end_group`, `tell_stopped`;                   *)
(* crates/kernel/src/klock.rs: `KernelLock::deliver_pending`;              *)
(* crates/kernel/src/ptrace.rs: `attach_id`, `attached`).                  *)
(*                                                                         *)
(* A thread takes its signals under the kernel lock, one step here. The   *)
(* first to take the stop signal begins the group stop and wakes the      *)
(* others; each thread that comes to its signals while it stands parks:   *)
(* it sleeps on the process's park word, which a continue, a kill and an  *)
(* attach move on. The stop is told of once no thread runs the program's  *)
(* code but one its tracer resumed. A parked thread woken takes its       *)
(* signals again: a kill ends the process, an attach of it makes it its   *)
(* tracer's (traced, its stop told to the tracer), a continue ends the    *)
(* stop, which the first thread to take it ends for all. A traced thread  *)
(* the tracer resumes runs, as Linux's does in a group stop.              *)
(*                                                                         *)
(* Constant (TRUE as the code is):                                         *)
(*   ParkUnlocked - each thread parks holding no lock (the stop served    *)
(*                  without the kernel lock, as a tracer's is); FALSE,    *)
(*                  the thread that began the stop keeps the kernel lock  *)
(*                  through it and looks only at its own attach, and the  *)
(*                  others wait for the lock: an attach of another thread *)
(*                  is never served.                                       *)
(*                                                                         *)
(* Properties: while the stop is told of and not continued, no thread    *)
(* runs the program's code but one its tracer resumed (`StopStands`); a  *)
(* continue ends the stop, but while every thread is stopped for its      *)
(* tracer, which none of them runs to see (`Continues`); a kill ends the  *)
(* process                                                                *)
(* (`KillEnds`); an attached thread is traced (`AttachServed`).           *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Threads, None, ParkUnlocked

VARIABLES
    t,        \* each thread: "guest", "taking" (into fwe for its
              \* signals), "parked", "traced", "resumed" (traced, run on
              \* by its tracer)
    woken,    \* each thread's wake pending
    group,    \* the group stop: "none", "begun", "told"
    starter,  \* the thread that began it (it keeps the lock if
              \* ~ParkUnlocked), or None
    stopSent, \* the stop signal sent, not yet taken
    contSent, \* a continue sent
    killed,   \* a `SIGKILL` pending for the process
    attach,   \* each thread's attach waiting
    dead

vars == <<t, woken, group, starter, stopSent, contSent, killed, attach, dead>>

Init ==
    /\ t = [x \in Threads |-> "guest"]
    /\ woken = [x \in Threads |-> FALSE]
    /\ group = "none" /\ starter = None
    /\ stopSent = FALSE /\ contSent = FALSE /\ killed = FALSE
    /\ attach = [x \in Threads |-> FALSE]
    /\ dead = FALSE

AllWoken == [x \in Threads |-> TRUE]

(* The kernel lock is the starter's through the stop, if it keeps it.    *)
LockFree(x) == ParkUnlocked \/ group = "none" \/ starter = x

(* What other processes do: each once, whenever.                         *)
SendStop ==
    /\ ~dead /\ ~stopSent /\ group = "none" /\ ~contSent
    /\ stopSent' = TRUE /\ woken' = AllWoken
    /\ UNCHANGED <<t, group, starter, contSent, killed, attach, dead>>

SendCont ==
    /\ ~dead /\ group # "none" /\ ~contSent
    /\ contSent' = TRUE /\ woken' = AllWoken
    /\ UNCHANGED <<t, group, starter, stopSent, killed, attach, dead>>

SendKill ==
    /\ ~dead /\ ~killed
    /\ killed' = TRUE /\ woken' = AllWoken
    /\ UNCHANGED <<t, group, starter, stopSent, contSent, attach, dead>>

Attach(x) ==
    /\ ~dead /\ group # "none" /\ ~attach[x] /\ t[x] \notin {"traced", "resumed"}
    /\ attach' = [attach EXCEPT ![x] = TRUE] /\ woken' = AllWoken
    /\ UNCHANGED <<t, group, starter, stopSent, contSent, killed, dead>>

(* A woken thread in the program's code goes into fwe for its signals.   *)
Enter(x) ==
    /\ ~dead /\ t[x] \in {"guest", "resumed"} /\ woken[x]
    /\ t' = [t EXCEPT ![x] = IF t[x] = "resumed" THEN "resumed" ELSE "taking"]
    /\ woken' = [woken EXCEPT ![x] = FALSE]
    /\ UNCHANGED <<group, starter, stopSent, contSent, killed, attach, dead>>

(* Its signals taken, under the kernel lock: a kill ends the process; a  *)
(* continue ends the stop, for every thread (and its attach, if any, is  *)
(* taken next); its attach makes it traced;                               *)
(* the stop sent begins the group stop; a stop standing parks it; else   *)
(* back into the program's code.                                          *)
Take(x) ==
    /\ ~dead /\ t[x] = "taking" /\ LockFree(x)
    /\ CASE killed ->
              /\ dead' = TRUE
              /\ UNCHANGED <<t, group, starter, stopSent, contSent, attach>>
         [] contSent /\ group # "none" ->
              /\ t' = [t EXCEPT ![x] = IF attach[x] THEN "traced" ELSE "guest"]
              /\ attach' = [attach EXCEPT ![x] = FALSE]
              /\ group' = "none" /\ starter' = None /\ contSent' = FALSE
              /\ UNCHANGED <<stopSent, dead>>
         [] attach[x] ->
              /\ t' = [t EXCEPT ![x] = "traced"]
              /\ attach' = [attach EXCEPT ![x] = FALSE]
              /\ UNCHANGED <<group, starter, stopSent, contSent, dead>>
         [] group # "none" /\ ~contSent ->
              /\ t' = [t EXCEPT ![x] = "parked"]
              /\ UNCHANGED <<group, starter, stopSent, contSent, attach, dead>>
         [] stopSent /\ ~contSent ->
              /\ t' = [t EXCEPT ![x] = "parked"]
              /\ group' = "begun" /\ starter' = x /\ stopSent' = FALSE
              /\ UNCHANGED <<contSent, attach, dead>>
         [] OTHER ->
              /\ t' = [t EXCEPT ![x] = "guest"]
              /\ UNCHANGED <<group, starter, stopSent, contSent, attach, dead>>
    /\ UNCHANGED <<woken, killed>>

(* No thread in the program's code but one its tracer resumed: the stop  *)
(* is told of.                                                            *)
Tell ==
    /\ ~dead /\ group = "begun"
    /\ \A x \in Threads : t[x] # "guest"
    /\ group' = "told"
    /\ UNCHANGED <<t, woken, starter, stopSent, contSent, killed, attach, dead>>

(* A parked thread woken looks again: a kill, its attach, the continue or *)
(* the stop ended takes it back to its signals (the starter, keeping the  *)
(* lock, sees only its own attach and the process's kill and continue).   *)
Unpark(x) ==
    /\ ~dead /\ t[x] = "parked" /\ woken[x]
    /\ woken' = [woken EXCEPT ![x] = FALSE]
    /\ t' = [t EXCEPT ![x] = IF killed \/ attach[x] \/ contSent \/ group = "none"
                             THEN "taking" ELSE "parked"]
    /\ UNCHANGED <<group, starter, stopSent, contSent, killed, attach, dead>>

(* The tracer resumes its thread, which runs; or the thread's tracing    *)
(* ends there, a kill reaching it.                                       *)
Resume(x) ==
    /\ ~dead /\ t[x] = "traced"
    /\ t' = [t EXCEPT ![x] = "resumed"]
    /\ UNCHANGED <<woken, group, starter, stopSent, contSent, killed, attach, dead>>

(* A thread its tracer resumed, come to its signals as it enters the      *)
(* program's code, ends a stop continued (`stop_entry`).                  *)
TracedEnds(x) ==
    /\ ~dead /\ t[x] = "resumed" /\ contSent /\ group # "none" /\ LockFree(x)
    /\ group' = "none" /\ starter' = None /\ contSent' = FALSE
    /\ UNCHANGED <<t, woken, stopSent, killed, attach, dead>>

TracedKilled(x) ==
    /\ ~dead /\ t[x] \in {"traced", "resumed"} /\ killed
    /\ dead' = TRUE
    /\ UNCHANGED <<t, woken, group, starter, stopSent, contSent, killed, attach>>

Next ==
    \/ SendStop \/ SendCont \/ SendKill \/ Tell
    \/ \E x \in Threads :
         \/ Attach(x) \/ Enter(x) \/ Take(x) \/ Unpark(x) \/ Resume(x)
         \/ TracedEnds(x) \/ TracedKilled(x)

Fair ==
    /\ WF_vars(Tell)
    /\ \A x \in Threads :
         WF_vars(Enter(x)) /\ WF_vars(Take(x)) /\ WF_vars(Unpark(x))
         /\ WF_vars(TracedEnds(x)) /\ WF_vars(TracedKilled(x))

Spec == Init /\ [][Next]_vars /\ Fair

StopStands == group = "told" /\ ~contSent => \A x \in Threads : t[x] # "guest"

Continues == contSent ~> (dead \/ group = "none" \/ \A x \in Threads : t[x] = "traced")

KillEnds == killed ~> dead

AttachServed == \A x \in Threads : attach[x] ~> (dead \/ t[x] \in {"traced", "resumed"})
=============================================================================
