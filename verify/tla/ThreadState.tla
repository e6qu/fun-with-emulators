----------------------------- MODULE ThreadState -----------------------------
(***************************************************************************)
(* A thread's state as `/proc/<pid>/task/<tid>/stat` shows it              *)
(* (crates/kernel/src/thread.rs: `InCall`, `own_busy_enter`,               *)
(* `own_busy_leave`, `host_state`; crates/kernel/src/procstore.rs `Busy`). *)
(*                                                                         *)
(* The thread begins and ends calls a signal ends (`InCall`: a count moved *)
(* on by one, odd while in one), and fwe's own work in them or out of them *)
(* (`Busy`: a depth, and the count moved on by two each time it begins or  *)
(* ends). The host shows it waiting or not, whatever it does. A reader     *)
(* reads the count and the depth, then the host's state, then the count   *)
(* again, and shows the thread asleep (`S`) where the host showed it       *)
(* waiting, the count did not move, was odd, and the depth was 0.          *)
(*                                                                         *)
(* `Marked`, as the code is: fwe's work moves the count and the reader     *)
(* reads the depth (FALSE: only calls are counted, as the main thread's    *)
(* own mark was the only one fwe's work set).                              *)
(*                                                                         *)
(* Property: shown asleep only for the guest's wait. A thread shown `S`    *)
(* was, as the host looked, in a call doing none of fwe's work.            *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Marked, MaxCount, MaxBusy

VARIABLES
    inCall,   \* the thread is in a call a signal ends
    busy,     \* its fwe work under way
    count,    \* its count
    waiting,  \* the host shows it waiting
    r,        \* the reader: "idle", "looked", "sampled", "done"
    before, depth, hostS, guestWait, shown

vars == <<inCall, busy, count, waiting, r, before, depth, hostS, guestWait, shown>>

Init ==
    /\ inCall = FALSE /\ busy = 0 /\ count = 0 /\ waiting = FALSE
    /\ r = "idle" /\ before = 0 /\ depth = 0 /\ hostS = FALSE
    /\ guestWait = FALSE /\ shown = "none"

Thread == UNCHANGED <<r, before, depth, hostS, guestWait, shown>>

EnterCall ==
    /\ ~inCall /\ count < MaxCount
    /\ inCall' = TRUE /\ count' = count + 1
    /\ UNCHANGED <<busy, waiting>> /\ Thread

(* A call ends once the work in it has (the marks nest).                   *)
LeaveCall ==
    /\ inCall /\ busy = 0 /\ count < MaxCount
    /\ inCall' = FALSE /\ count' = count + 1
    /\ UNCHANGED <<busy, waiting>> /\ Thread

BusyEnter ==
    /\ busy < MaxBusy /\ count + 2 <= MaxCount
    /\ busy' = busy + 1
    /\ count' = IF Marked THEN count + 2 ELSE count
    /\ UNCHANGED <<inCall, waiting>> /\ Thread

BusyLeave ==
    /\ busy > 0 /\ count + 2 <= MaxCount
    /\ busy' = busy - 1
    /\ count' = IF Marked THEN count + 2 ELSE count
    /\ UNCHANGED <<inCall, waiting>> /\ Thread

Wait ==
    /\ waiting' = ~waiting
    /\ UNCHANGED <<inCall, busy, count>> /\ Thread

LookBefore ==
    /\ r = "idle"
    /\ r' = "looked" /\ before' = count /\ depth' = busy
    /\ UNCHANGED <<inCall, busy, count, waiting, hostS, guestWait, shown>>

(* The host's state, and what the thread did as it was taken.             *)
Sample ==
    /\ r = "looked"
    /\ r' = "sampled" /\ hostS' = waiting /\ guestWait' = (inCall /\ busy = 0)
    /\ UNCHANGED <<inCall, busy, count, waiting, before, depth, shown>>

LookAfter ==
    /\ r = "sampled"
    /\ LET inOne == before = count /\ before % 2 = 1 /\ (Marked => depth = 0)
       IN shown' = IF hostS /\ inOne THEN "S" ELSE "R"
    /\ r' = "done"
    /\ UNCHANGED <<inCall, busy, count, waiting, before, depth, hostS, guestWait>>

Next ==
    \/ EnterCall \/ LeaveCall \/ BusyEnter \/ BusyLeave \/ Wait
    \/ LookBefore \/ Sample \/ LookAfter

Spec == Init /\ [][Next]_vars

AsleepOnlyForTheGuest == shown = "S" => guestWait
=============================================================================
