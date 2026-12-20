---------------------------- MODULE SignalHold ----------------------------
(***************************************************************************)
(* The hold of signals another process queued in a process's mailbox while *)
(* the process is at its RLIMIT_SIGPENDING limit                           *)
(* (crates/kernel/src/thread.rs: `admits`, `room`, `uncount`,              *)
(* `room_freed`; crates/kernel/src/signote.rs: `drain`;                    *)
(* crates/kernel/src/posixtimer.rs: `sys_timer_delete`).                   *)
(*                                                                         *)
(* The wake handler drains the mailbox, one drain at a time. A signal the  *)
(* process has no room for stays queued, and the handler marks the hold    *)
(* (`HELD`). Room is freed by a thread taking a pending signal (the count  *)
(* lowered) or by a POSIX timer deleted (each holds a signal's room):      *)
(* then the hold, if marked, is cleared and the handler woken. Each step   *)
(* below is one atomic operation of the code, in one order: the mark, the  *)
(* look, the count's fall and the take of the mark are SeqCst, which Arm's *)
(* memory model keeps in one order with the pool's count lowered before    *)
(* them (relaxed) and the counts raised (relaxed) beside them              *)
(* (verify/litmus: SignalHold, SignalHoldPool).                            *)
(*                                                                         *)
(* Three choices, each TRUE in the code:                                   *)
(* - HeldFirst: `admits` marks the hold, then looks for room (FALSE: looks *)
(*   and then marks);                                                      *)
(* - WakeToProcess: the wake is sent to the process, which the host gives  *)
(*   a thread not blocking it (FALSE: to the calling thread, which, the    *)
(*   POSIX timers' thread, blocks every signal: its wake is lost);         *)
(* - DeleteFrees: a timer deleted clears the hold and wakes (FALSE: it     *)
(*   frees room silently).                                                 *)
(*                                                                         *)
(* Property: never stuck. No state has a signal queued in the mailbox that *)
(* nothing will take: no wake pending, the handler idle, no freer about to *)
(* wake it, and no room to be freed that would (the hold unmarked, or      *)
(* nothing left to free).                                                  *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    Limit,          \* RLIMIT_SIGPENDING
    Queued,         \* signals queued in the mailbox at the start
    Timers,         \* POSIX timers at the start, each holding room
    Takers,         \* threads that take signals
    TimerThread,    \* the POSIX timers' thread, one of Takers: it takes
                    \* signals as it posts (a post can dequeue)
    HeldFirst, WakeToProcess, DeleteFrees

VARIABLES
    mailbox,    \* signals queued in the mailbox
    count,      \* COUNT: signals pending in the process
    timers,     \* POSIX timers that exist
    held,       \* HELD
    wake,       \* a wake signal pending for a thread that takes it
    h,          \* the handler's place
    t,          \* each taker's place
    d           \* the deleter's place

vars == <<mailbox, count, timers, held, wake, h, t, d>>

Used == count + timers

Init ==
    /\ mailbox = Queued
    /\ count = Limit - Timers    \* at the limit: the first signals wait
    /\ timers = Timers
    /\ held = FALSE
    /\ wake = TRUE               \* the senders' wake
    /\ h = "idle"
    /\ t = [x \in Takers |-> "idle"]
    /\ d = "idle"

(* The handler runs on a wake: one drain looks at the queued signals.     *)
HandlerWakes ==
    /\ h = "idle" /\ wake
    /\ wake' = FALSE
    /\ h' = IF mailbox = 0 THEN "idle" ELSE IF HeldFirst THEN "mark" ELSE "look"
    /\ UNCHANGED <<mailbox, count, timers, held, t, d>>

(* `room`: the count and the timers loaded. Room posts the signal (COUNT  *)
(* up), the mark cleared again (HeldFirst: the drain holds no other; one   *)
(* signal number here); none marks the hold (HeldFirst: already marked)   *)
(* and ends the drain.                                                     *)
HandlerLooks ==
    /\ h = "look"
    /\ IF Used < Limit
         THEN /\ mailbox' = mailbox - 1
              /\ count' = count + 1
              /\ h' = IF mailbox - 1 = 0 THEN "idle"
                      ELSE IF HeldFirst THEN "mark" ELSE "look"
              /\ held' = IF HeldFirst THEN FALSE ELSE held
         ELSE /\ UNCHANGED <<mailbox, count, held>>
              /\ h' = IF HeldFirst THEN "idle" ELSE "mark"
    /\ UNCHANGED <<timers, wake, t, d>>

(* `HELD.store(true)`.                                                     *)
HandlerMarks ==
    /\ h = "mark"
    /\ held' = TRUE
    /\ h' = IF HeldFirst THEN "look" ELSE "idle"
    /\ UNCHANGED <<mailbox, count, timers, wake, t, d>>

(* The wake a freer sends, if the hold was marked.                         *)
Woken(x) == IF ~WakeToProcess /\ x = TimerThread THEN wake ELSE wake \/ held

(* A thread takes a pending signal: `COUNT.fetch_sub`, then               *)
(* `HELD.swap(false)`, waking the handler if it was marked.              *)
TakerTakes(x) ==
    /\ t[x] = "idle" /\ count > 0
    /\ count' = count - 1
    /\ t' = [t EXCEPT ![x] = "swap"]
    /\ UNCHANGED <<mailbox, timers, held, wake, h, d>>

TakerSwaps(x) ==
    /\ t[x] = "swap"
    /\ held' = FALSE
    /\ wake' = Woken(x)
    /\ t' = [t EXCEPT ![x] = "idle"]
    /\ UNCHANGED <<mailbox, count, timers, h, d>>

(* `timer_delete`: the timer's slot let go, then (DeleteFrees) the swap.   *)
TimerDeleted ==
    /\ d = "idle" /\ timers > 0
    /\ timers' = timers - 1
    /\ d' = IF DeleteFrees THEN "swap" ELSE "idle"
    /\ UNCHANGED <<mailbox, count, held, wake, h, t>>

DeleterSwaps ==
    /\ d = "swap"
    /\ held' = FALSE
    /\ wake' = (wake \/ held)
    /\ d' = "idle"
    /\ UNCHANGED <<mailbox, count, timers, h, t>>

Next ==
    \/ HandlerWakes \/ HandlerLooks \/ HandlerMarks
    \/ \E x \in Takers : TakerTakes(x) \/ TakerSwaps(x)
    \/ TimerDeleted \/ DeleterSwaps
    \/ (mailbox = 0 /\ UNCHANGED vars)   \* all delivered: done

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ mailbox \in 0..Queued
    /\ count \in 0..(Limit + Queued)
    /\ timers \in 0..Timers
    /\ held \in BOOLEAN /\ wake \in BOOLEAN
    /\ h \in {"idle", "look", "mark"}
    /\ t \in [Takers -> {"idle", "swap"}]
    /\ d \in {"idle", "swap"}

(* Room is still to be freed by a take or a deletion that would wake.      *)
WakeToCome ==
    held /\ (count > 0 \/ (DeleteFrees /\ timers > 0))

NeverStuck ==
    ~ ( /\ mailbox > 0
        /\ ~wake
        /\ h = "idle"
        /\ \A x \in Takers : t[x] = "idle"
        /\ d = "idle"
        /\ ~WakeToCome )
=============================================================================
