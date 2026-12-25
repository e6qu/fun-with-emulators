----------------------------- MODULE ProcessEnd -----------------------------
(***************************************************************************)
(* How a native process ends, and the guest's `SIGKILL` that ends it       *)
(* (crates/native/src/trap.rs: `on_kill_relay`, `take_async`,              *)
(* `die_of_fault`; crates/native/src/lib.rs: `end_of_signal`,              *)
(* `hold_others_out`, `exit_current_thread`; crates/kernel/src/            *)
(* procstore.rs: `end_alone`, `end_holding_nothing`, `Holding::enter`;     *)
(* crates/kernel/src/thread.rs: `post_kill`, `wake_others_if_asked`;       *)
(* crates/native/src/quiesce.rs: `hold_for_end`, `enter`).                 *)
(*                                                                         *)
(* A thread runs guest code, is in a call of fwe's, takes or holds a lock  *)
(* of shared memory, goes back toward guest code (marked in it, then       *)
(* reading the hold-out's mark), or ends itself alone. The relay of a      *)
(* guest's `SIGKILL` lands on a thread that does not block it: one in      *)
(* guest code (or entering it) takes it at once; any other notes it, its   *)
(* call cut short, and it is pending for the process, which a thread       *)
(* takes as its call ends or as a wake reaches it in guest code. A         *)
(* thread ends the process as it takes the `SIGKILL`, at a fault, or by    *)
(* `exit_group`: one end at a time, then the other threads held out of     *)
(* guest code, every robust list walked, new locks kept out, and the       *)
(* process dies once no lock is held.                                      *)
(*                                                                         *)
(* Each constant is one choice of the code's, TRUE as the code is:         *)
(*   EndAlone   - a thread that comes to its end while another ends the    *)
(*                process waits (`end_alone`);                             *)
(*   HoldOut    - the ender holds the other threads out of guest code      *)
(*                before it walks their lists (`hold_others_out`);         *)
(*   Recheck    - a thread taking a lock looks again at the end's mark     *)
(*                once it is counted (`Holding::enter`);                   *)
(*   HoldRelay  - a thread ending alone, or kept for the next, blocks the  *)
(*                relay (`hold_kill_relay`);                               *)
(*   WakeOnExit - a thread ending alone wakes the others for a signal     *)
(*                that landed on it (`wake_others_if_asked`);              *)
(*   DieAtOnce  - a fault's ender takes its signal before its handler      *)
(*                returns (`die_of_fault`), rather than on the way back    *)
(*                toward guest code, which the hold-out keeps it from.     *)
(*                                                                         *)
(* Properties: one end walks the lists (`OneEnd`); none walks them while   *)
(* another thread runs guest code (`WalkAlone`); the process never dies    *)
(* with a lock held (`NoHalfChange`); and once a `SIGKILL` is sent, or an  *)
(* end begun, the process dies (`Ends`).                                   *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Threads, None, EndAlone, HoldOut, Recheck, HoldRelay, WakeOnExit, DieAtOnce

VARIABLES
    t,        \* each thread: "guest", "call", "reading" (the end's mark
              \* read, unset), "taking" (counted), "holding", "waitLock",
              \* "entering", "heldOut", "exiting", "gone", "ending",
              \* "waitEnd"
    how,      \* what an ending thread ends the process for: "none",
              \* "kill", "fault", "exit"
    stage,    \* an ending thread's step: "none", "holdout", "waitout",
              \* "walk", "stop", "look", "die", "back"
    inGuest,  \* each thread's mark of being in guest code
    woken,    \* each thread's wake pending
    noted,    \* the relay landed on the thread in a call, cut short
    asked,    \* the thread is to wake the others (`post_kill`)
    relay,    \* "none", "sent", "landed"
    pending,  \* the `SIGKILL` pending for the process
    ender,    \* the thread that ends the process, or None
    mark,     \* the hold-out's mark (`HELD_OUT`)
    stopping, \* the end's mark that keeps new locks out (`STOPPING`)
    held,     \* locks counted (`HOLDING`)
    walks,    \* robust-list walks made
    badWalk,  \* a walk made while another thread ran guest code
    dead

vars == <<t, how, stage, inGuest, woken, noted, asked, relay, pending, ender,
          mark, stopping, held, walks, badWalk, dead>>

Init ==
    /\ t = [x \in Threads |-> "guest"]
    /\ how = [x \in Threads |-> "none"]
    /\ stage = [x \in Threads |-> "none"]
    /\ inGuest = [x \in Threads |-> TRUE]
    /\ woken = [x \in Threads |-> FALSE]
    /\ noted = [x \in Threads |-> FALSE]
    /\ asked = [x \in Threads |-> FALSE]
    /\ relay = "none" /\ pending = FALSE /\ ender = None
    /\ mark = FALSE /\ stopping = FALSE /\ held = 0
    /\ walks = 0 /\ badWalk = FALSE /\ dead = FALSE

Others(x) == Threads \ {x}

(* Thread x comes to its end, for `h`: it ends the process, or waits for  *)
(* the one that does. Sets t, how, stage and ender.                       *)
Begin(x, h) ==
    IF EndAlone /\ ender \notin {None, x}
      THEN /\ t' = [t EXCEPT ![x] = "waitEnd"]
           /\ UNCHANGED <<how, stage, ender>>
      ELSE /\ t' = [t EXCEPT ![x] = "ending"]
           /\ how' = [how EXCEPT ![x] = h]
           /\ stage' = [stage EXCEPT ![x] = IF HoldOut THEN "holdout" ELSE "walk"]
           /\ ender' = x

SendKill ==
    /\ ~dead /\ relay = "none"
    /\ relay' = "sent"
    /\ UNCHANGED <<t, how, stage, inGuest, woken, noted, asked, pending, ender,
                   mark, stopping, held, walks, badWalk, dead>>

(* The relay lands on a thread that does not block it.                    *)
Land(x) ==
    /\ ~dead /\ relay = "sent"
    /\ t[x] \notin {"exiting", "gone"} \/ ~HoldRelay
    /\ relay' = "landed" /\ pending' = TRUE
    /\ asked' = [asked EXCEPT ![x] = TRUE]
    /\ IF t[x] \in {"guest", "entering"} /\ how[x] = "none"
         THEN /\ Begin(x, "kill")
              /\ inGuest' = [inGuest EXCEPT ![x] = FALSE]
              /\ UNCHANGED noted
         ELSE /\ noted' = [noted EXCEPT ![x] = TRUE]
              /\ UNCHANGED <<t, how, stage, ender, inGuest>>
    /\ UNCHANGED <<woken, mark, stopping, held, walks, badWalk, dead>>

(* Guest code makes a call (or runs on: nothing makes it).                *)
Call(x) ==
    /\ ~dead /\ t[x] = "guest"
    /\ t' = [t EXCEPT ![x] = "call"]
    /\ inGuest' = [inGuest EXCEPT ![x] = FALSE]
    /\ UNCHANGED <<how, stage, woken, noted, asked, relay, pending, ender,
                   mark, stopping, held, walks, badWalk, dead>>

(* A wake reaches a thread in guest code: into fwe, where it takes what   *)
(* is pending.                                                            *)
WakeInGuest(x) ==
    /\ ~dead /\ t[x] = "guest" /\ woken[x]
    /\ woken' = [woken EXCEPT ![x] = FALSE]
    /\ inGuest' = [inGuest EXCEPT ![x] = FALSE]
    /\ IF pending
         THEN Begin(x, "kill")
         ELSE /\ t' = [t EXCEPT ![x] = "call"]
              /\ UNCHANGED <<how, stage, ender>>
    /\ UNCHANGED <<noted, asked, relay, pending, mark, stopping, held, walks,
                   badWalk, dead>>

(* A call ends (cut short by a wake or the relay, or of its own): what is *)
(* pending is taken, or the thread goes back toward guest code.           *)
EndCall(x) ==
    /\ ~dead /\ t[x] = "call"
    /\ woken' = [woken EXCEPT ![x] = FALSE]
    /\ noted' = [noted EXCEPT ![x] = FALSE]
    /\ IF pending
         THEN /\ Begin(x, "kill")
              /\ UNCHANGED inGuest
         ELSE /\ t' = [t EXCEPT ![x] = "entering"]
              /\ inGuest' = [inGuest EXCEPT ![x] = TRUE]
              /\ UNCHANGED <<how, stage, ender>>
    /\ UNCHANGED <<asked, relay, pending, mark, stopping, held, walks, badWalk, dead>>

(* Marked in guest code, the thread reads the hold-out's mark: set, it    *)
(* waits; else in. A fault's ender that comes back takes its signal here. *)
Check(x) ==
    /\ ~dead /\ t[x] = "entering"
    /\ CASE mark ->
              /\ t' = [t EXCEPT ![x] = "heldOut"]
              /\ inGuest' = [inGuest EXCEPT ![x] = FALSE]
              /\ UNCHANGED dead
         [] ~mark /\ how[x] = "fault" ->
              /\ dead' = TRUE
              /\ UNCHANGED <<t, inGuest>>
         [] OTHER ->
              /\ t' = [t EXCEPT ![x] = "guest"]
              /\ UNCHANGED <<inGuest, dead>>
    /\ UNCHANGED <<how, stage, woken, noted, asked, relay, pending, ender,
                   mark, stopping, held, walks, badWalk>>

(* A fault the program does not handle, once.                            *)
Fault(x) ==
    /\ ~dead /\ t[x] = "guest" /\ \A y \in Threads : how[y] # "fault"
    /\ Begin(x, "fault")
    /\ inGuest' = [inGuest EXCEPT ![x] = FALSE]
    /\ UNCHANGED <<woken, noted, asked, relay, pending, mark, stopping, held,
                   walks, badWalk, dead>>

(* `exit_group`, once.                                                    *)
ExitGroup(x) ==
    /\ ~dead /\ t[x] = "call" /\ \A y \in Threads : how[y] # "exit"
    /\ Begin(x, "exit")
    /\ UNCHANGED <<inGuest, woken, noted, asked, relay, pending, mark, stopping,
                   held, walks, badWalk, dead>>

(* The raw `exit` of a thread that is not the last: it delivers nothing   *)
(* more.                                                                  *)
Exit(x) ==
    /\ ~dead /\ t[x] = "call"
    /\ \E y \in Others(x) : t[y] \notin {"exiting", "gone"}
    /\ t' = [t EXCEPT ![x] = "exiting"]
    /\ UNCHANGED <<how, stage, inGuest, woken, noted, asked, relay, pending,
                   ender, mark, stopping, held, walks, badWalk, dead>>

ExitDone(x) ==
    /\ ~dead /\ t[x] = "exiting"
    /\ t' = [t EXCEPT ![x] = "gone"]
    /\ woken' = IF WakeOnExit /\ asked[x]
                  THEN [y \in Threads |-> y # x \/ woken[y]]
                  ELSE woken
    /\ UNCHANGED <<how, stage, inGuest, noted, asked, relay, pending, ender,
                   mark, stopping, held, walks, badWalk, dead>>

(* Taking a lock of shared memory: the end's mark read (set: the thread  *)
(* waits for good), the count raised, the mark read again.               *)
TakeRead(x) ==
    /\ ~dead /\ t[x] = "call"
    /\ t' = [t EXCEPT ![x] = IF stopping THEN "waitLock" ELSE "reading"]
    /\ UNCHANGED <<how, stage, inGuest, woken, noted, asked, relay, pending,
                   ender, mark, stopping, held, walks, badWalk, dead>>

TakeInc(x) ==
    /\ ~dead /\ t[x] = "reading"
    /\ t' = [t EXCEPT ![x] = "taking"] /\ held' = held + 1
    /\ UNCHANGED <<how, stage, inGuest, woken, noted, asked, relay, pending,
                   ender, mark, stopping, walks, badWalk, dead>>

TakeCheck(x) ==
    /\ ~dead /\ t[x] = "taking"
    /\ IF Recheck /\ stopping
         THEN t' = [t EXCEPT ![x] = "waitLock"] /\ held' = held - 1
         ELSE t' = [t EXCEPT ![x] = "holding"] /\ UNCHANGED held
    /\ UNCHANGED <<how, stage, inGuest, woken, noted, asked, relay, pending,
                   ender, mark, stopping, walks, badWalk, dead>>

Release(x) ==
    /\ ~dead /\ t[x] = "holding"
    /\ t' = [t EXCEPT ![x] = "call"] /\ held' = held - 1
    /\ UNCHANGED <<how, stage, inGuest, woken, noted, asked, relay, pending,
                   ender, mark, stopping, walks, badWalk, dead>>

(* The ender's steps.                                                     *)
Step(x, from, to) ==
    /\ ~dead /\ t[x] = "ending" /\ stage[x] = from
    /\ stage' = [stage EXCEPT ![x] = to]

HoldOutStep(x) ==
    /\ Step(x, "holdout", "waitout")
    /\ mark' = TRUE
    /\ woken' = [y \in Threads |-> y # x \/ woken[y]]
    /\ UNCHANGED <<t, how, inGuest, noted, asked, relay, pending, ender,
                   stopping, held, walks, badWalk, dead>>

WaitOut(x) ==
    /\ Step(x, "waitout", "walk")
    /\ \A y \in Others(x) : ~inGuest[y]
    /\ UNCHANGED <<t, how, inGuest, woken, noted, asked, relay, pending, ender,
                   mark, stopping, held, walks, badWalk, dead>>

Walk(x) ==
    /\ Step(x, "walk", "stop")
    /\ walks' = walks + 1
    /\ badWalk' = (badWalk \/ \E y \in Others(x) : t[y] = "guest")
    /\ UNCHANGED <<t, how, inGuest, woken, noted, asked, relay, pending, ender,
                   mark, stopping, held, dead>>

Stop(x) ==
    /\ Step(x, "stop", "look")
    /\ stopping' = TRUE
    /\ UNCHANGED <<t, how, inGuest, woken, noted, asked, relay, pending, ender,
                   mark, held, walks, badWalk, dead>>

Look(x) ==
    /\ Step(x, "look", "die")
    /\ held = 0
    /\ UNCHANGED <<t, how, inGuest, woken, noted, asked, relay, pending, ender,
                   mark, stopping, held, walks, badWalk, dead>>

(* The process dies; a fault's ender that does not die at once goes back  *)
(* toward guest code, its signal pending.                                 *)
Die(x) ==
    /\ ~dead /\ t[x] = "ending" /\ stage[x] = "die"
    /\ IF how[x] = "fault" /\ ~DieAtOnce
         THEN /\ t' = [t EXCEPT ![x] = "entering"]
              /\ inGuest' = [inGuest EXCEPT ![x] = TRUE]
              /\ stage' = [stage EXCEPT ![x] = "back"]
              /\ UNCHANGED dead
         ELSE /\ dead' = TRUE
              /\ UNCHANGED <<t, inGuest, stage>>
    /\ UNCHANGED <<how, woken, noted, asked, relay, pending, ender, mark,
                   stopping, held, walks, badWalk>>

Next ==
    \/ SendKill
    \/ \E x \in Threads :
         \/ Land(x) \/ Call(x) \/ WakeInGuest(x) \/ EndCall(x) \/ Check(x)
         \/ Fault(x) \/ ExitGroup(x) \/ Exit(x) \/ ExitDone(x)
         \/ TakeRead(x) \/ TakeInc(x) \/ TakeCheck(x) \/ Release(x)
         \/ HoldOutStep(x) \/ WaitOut(x) \/ Walk(x) \/ Stop(x) \/ Look(x) \/ Die(x)

(* What the code makes happen: a landed relay, a wake taken, a call cut   *)
(* short ending, each step of a lock and of the end. Nothing makes guest  *)
(* code make a call, fault, or a thread exit: those may never come. A     *)
(* call does finite work, the locks it takes among it, so one cut short   *)
(* ends though it takes and lets go of locks meanwhile (strong fairness:  *)
(* its end is taken if it is enabled again and again).                    *)
Fair ==
    /\ WF_vars(\E x \in Threads : Land(x))
    /\ \A x \in Threads :
         /\ WF_vars(WakeInGuest(x))
         /\ SF_vars((woken[x] \/ noted[x]) /\ EndCall(x))
         /\ WF_vars(Check(x)) /\ WF_vars(ExitDone(x))
         /\ WF_vars(TakeInc(x)) /\ WF_vars(TakeCheck(x)) /\ WF_vars(Release(x))
         /\ WF_vars(HoldOutStep(x)) /\ SF_vars(WaitOut(x)) /\ WF_vars(Walk(x))
         /\ WF_vars(Stop(x)) /\ SF_vars(Look(x)) /\ WF_vars(Die(x))

Spec == Init /\ [][Next]_vars /\ Fair

OneEnd == walks <= 1
WalkAlone == ~badWalk
NoHalfChange == dead => \A x \in Threads : t[x] # "holding"
Ends == (relay # "none" \/ \E x \in Threads : t[x] = "ending") ~> dead
=============================================================================
