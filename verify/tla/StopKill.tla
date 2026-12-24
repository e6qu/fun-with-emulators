------------------------------ MODULE StopKill ------------------------------
(***************************************************************************)
(* A guest's `SIGKILL` of a process in a job stop of fwe's                 *)
(* (crates/kernel/src/signal.rs: `job_stop`; crates/kernel/src/host.rs:    *)
(* `kill`, `kill_relay_waits`; crates/kernel/src/thread.rs: `post_kill`;   *)
(* crates/native/src/trap.rs: `on_kill_relay`, `take_async`;               *)
(* crates/kernel/src/signote.rs: `note`, `take`, `nudge_stopped`).         *)
(*                                                                         *)
(* The stopping thread keeps the kernel lock through the stop and sleeps   *)
(* on its mailbox's park word: it reads the word, then looks for a reason  *)
(* to end the stop (the `SIGKILL` pending for the process, or its relay    *)
(* pending on the host with its sender's note), then sleeps until the word *)
(* moves from what it read. Its sleep also ends after a slice of 60 s,     *)
(* which this spec leaves out: a kill seen only as a slice ends is one     *)
(* that took up to a minute, where Linux ends a stopped process at once.   *)
(* The killer leaves its note, sends the relay, and moves the park word on *)
(* (`nudge_stopped`). The relay lands on whichever thread the host picks,  *)
(* the stopper or another (each waits with the program's mask, which does  *)
(* not block it): its handler takes the note, then posts the `SIGKILL` for *)
(* the process, two steps another thread's look can come between. On the  *)
(* stopper, the handler runs as one step and ends its sleep.               *)
(*                                                                         *)
(* Constant (TRUE as the code is):                                         *)
(*   NudgeOnPost - posting the `SIGKILL` moves the park word on and wakes  *)
(*                 the stop (`post_kill`); FALSE, a look between the       *)
(*                 relay's landing and its post sees neither, and the stop *)
(*                 sleeps on with the kill pending.                        *)
(*                                                                         *)
(* Property: once the killer has sent the kill, the stop ends (`Ends`).    *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Others, Stopper, NudgeOnPost

Threads == Others \cup {Stopper}

VARIABLES
    s,        \* the stopper: "read" (about to read the word), "look",
              \* "sleep", "ended"
    seen,     \* the word as the stopper read it
    word,     \* the park word
    k,        \* the killer: "idle", "noted", "sent", "done"
    note,     \* the killer's note in the mailbox
    relay,    \* the relay on the host: "none", "pending", "landed"
    h,        \* each other thread's handler of the relay: "none", "took",
              \* "posted"
    killed    \* the `SIGKILL` pending for the process

vars == <<s, seen, word, k, note, relay, h, killed>>

Init ==
    /\ s = "read" /\ seen = 0 /\ word = 0
    /\ k = "idle" /\ note = FALSE /\ relay = "none"
    /\ h = [x \in Others |-> "none"]
    /\ killed = FALSE

(* The killer: its note, the relay, the park word moved on and woken.    *)
Note ==
    /\ k = "idle" /\ k' = "noted" /\ note' = TRUE
    /\ UNCHANGED <<s, seen, word, relay, h, killed>>

Send ==
    /\ k = "noted" /\ k' = "sent" /\ relay' = "pending"
    /\ UNCHANGED <<s, seen, word, note, h, killed>>

Nudge ==
    /\ k = "sent" /\ k' = "done" /\ word' = word + 1
    /\ UNCHANGED <<s, seen, note, relay, h, killed>>

(* The stopper reads the word, then looks: what it reads before it looks  *)
(* is what its sleep waits to see move.                                   *)
Read ==
    /\ s = "read" /\ s' = "look" /\ seen' = word
    /\ UNCHANGED <<word, k, note, relay, h, killed>>

Look ==
    /\ s = "look"
    /\ s' = IF killed \/ (relay = "pending" /\ note) THEN "ended" ELSE "sleep"
    /\ UNCHANGED <<seen, word, k, note, relay, h, killed>>

Wake ==
    /\ s = "sleep" /\ word # seen /\ s' = "read"
    /\ UNCHANGED <<seen, word, k, note, relay, h, killed>>

(* The relay lands on another thread: its handler takes the note; then   *)
(* it posts the `SIGKILL` for the process.                                *)
LandOther(x) ==
    /\ relay = "pending" /\ h[x] = "none"
    /\ relay' = "landed" /\ note' = FALSE /\ h' = [h EXCEPT ![x] = "took"]
    /\ UNCHANGED <<s, seen, word, k, killed>>

Post(x) ==
    /\ h[x] = "took" /\ h' = [h EXCEPT ![x] = "posted"] /\ killed' = TRUE
    /\ word' = IF NudgeOnPost THEN word + 1 ELSE word
    /\ UNCHANGED <<s, seen, k, note, relay>>

(* The relay lands on the stopper: its handler takes the note and posts  *)
(* the kill, and its sleep, if it sleeps, ends.                          *)
LandStopper ==
    /\ relay = "pending" /\ s # "ended"
    /\ relay' = "landed" /\ note' = FALSE /\ killed' = TRUE
    /\ word' = IF NudgeOnPost THEN word + 1 ELSE word
    /\ s' = IF s = "sleep" THEN "read" ELSE s
    /\ UNCHANGED <<seen, k, h>>

Next ==
    \/ Note \/ Send \/ Nudge \/ Read \/ Look \/ Wake \/ LandStopper
    \/ \E x \in Others : LandOther(x) \/ Post(x)

(* Every step but the killer's first is one nothing keeps from being     *)
(* taken; the relay lands on one thread or another.                       *)
Fair ==
    /\ WF_vars(Send) /\ WF_vars(Nudge)
    /\ WF_vars(Read) /\ WF_vars(Look) /\ WF_vars(Wake)
    /\ WF_vars(LandStopper \/ \E x \in Others : LandOther(x))
    /\ \A x \in Others : WF_vars(Post(x))

Spec == Init /\ [][Next]_vars /\ Fair

Ends == k = "done" ~> s = "ended"
=============================================================================
