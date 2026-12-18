------------------------------ MODULE ChildWait ------------------------------
(***************************************************************************)
(* A thread's `wait` for what the host does not report, as `wait4` with    *)
(* `WUNTRACED` waits (crates/native/src/process.rs `reaper_wait`;          *)
(* crates/kernel/src/reaper.rs `Waiter`, `wake_waiters`;                   *)
(* crates/kernel/src/thread.rs `post_landed`).                             *)
(*                                                                         *)
(* The waiter registers (`Waiter::new`: a slot, every host signal          *)
(* blocked), looks (the host's `wait4` with `WNOHANG`: a zombie child is   *)
(* reaped), and sleeps in `sigsuspend`, which unblocks and sleeps in one   *)
(* step; a handler run on it ends the sleep, and it registers again. The   *)
(* child's end makes the host's `SIGCHLD` pending for the process, which   *)
(* the host gives to one thread that does not block it: the waiter, when   *)
(* not registered or asleep, or another thread, in guest code, that takes  *)
(* it. A wake (`wake_waiters`) is signalled to each registered waiter.     *)
(*                                                                         *)
(* `Woken`, as the code is: the `SIGCHLD` handler, on whichever thread it  *)
(* runs, wakes the registered waiters (FALSE: only the waiter's own        *)
(* handler ends its sleep).                                                *)
(*                                                                         *)
(* Property: never stuck. The waiter never sleeps while its child is a     *)
(* zombie with no signal or wake on the way to it.                         *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Woken

VARIABLES
    w,       \* the waiter: "start", "looking", "ready", "asleep", "done"
    child,   \* "running", "zombie", "reaped"
    sigchld, \* the host's SIGCHLD pending for the process
    wake     \* a wake pending for the waiter

vars == <<w, child, sigchld, wake>>

Init ==
    /\ w = "start"
    /\ child = "running"
    /\ sigchld = FALSE
    /\ wake = FALSE

(* Registered: in its slot, its signals blocked until it sleeps.          *)
Registered == w \in {"looking", "ready", "asleep"}

Register ==
    /\ w = "start"
    /\ w' = "looking"
    /\ UNCHANGED <<child, sigchld, wake>>

Look ==
    /\ w = "looking"
    /\ IF child = "zombie"
       THEN /\ child' = "reaped" /\ w' = "done"
       ELSE /\ w' = "ready" /\ UNCHANGED child
    /\ UNCHANGED <<sigchld, wake>>

(* `sigsuspend`: a wake pending is taken at once; else it sleeps.          *)
Sleep ==
    /\ w = "ready"
    /\ IF wake
       THEN /\ wake' = FALSE /\ w' = "start"
       ELSE /\ w' = "asleep" /\ UNCHANGED wake
    /\ UNCHANGED <<child, sigchld>>

WakeLands ==
    /\ wake /\ w = "asleep"
    /\ wake' = FALSE /\ w' = "start"
    /\ UNCHANGED <<child, sigchld>>

Exit ==
    /\ child = "running"
    /\ child' = "zombie" /\ sigchld' = TRUE
    /\ UNCHANGED <<w, wake>>

(* The host gives SIGCHLD to the waiter, which does not block it now: its  *)
(* handler runs, and a sleep ends.                                         *)
ToWaiter ==
    /\ sigchld /\ w \in {"start", "asleep"}
    /\ sigchld' = FALSE
    /\ w' = "start"
    /\ UNCHANGED <<child, wake>>

(* Or to the other thread, in guest code: its handler wakes the waiter if *)
(* `Woken`.                                                               *)
ToOther ==
    /\ sigchld
    /\ sigchld' = FALSE
    /\ wake' = (wake \/ (Woken /\ Registered))
    /\ UNCHANGED <<w, child>>

Next == Register \/ Look \/ Sleep \/ WakeLands \/ Exit \/ ToWaiter \/ ToOther

Spec == Init /\ [][Next]_vars

NeverStuck ==
    ~ (w = "asleep" /\ child = "zombie" /\ ~sigchld /\ ~wake)
=============================================================================
