------------------------------ MODULE Mailbox ------------------------------
(***************************************************************************)
(* A process's mailbox of queued signals (crates/kernel/src/signote.rs:    *)
(* `put_from`, `drain`, `drain_once`, `busy_sender_gone`).                 *)
(*                                                                         *)
(* A sender takes a ticket, claims an empty entry (marking it busy with    *)
(* its pid), fills it, and publishes it; then it wakes the target. The     *)
(* target's drain takes the published entries ticketed before it began,    *)
(* oldest first, and none younger than an entry still being filled. A busy *)
(* entry whose sender is gone is taken back. A guest's `SIGKILL` kills a   *)
(* sender; a killed one is a zombie until reaped, and its pid can then be  *)
(* taken by another process.                                               *)
(*                                                                         *)
(* `AtomicSend`, as the code is (`send`): the claim, the writes and the    *)
(* wake are one step to a guest's `SIGKILL`, which waits for them (FALSE:  *)
(* it can land between any two). The host's own `SIGKILL`, from outside    *)
(* fwe, is not modeled: a sender it ends mid-send leaves its entry to the  *)
(* drain, which takes a zombie's or a gone sender's back.                  *)
(*                                                                         *)
(* Property: never stuck. No published signal stays in the mailbox with no *)
(* wake to come and no sender left to bring one.                           *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Senders, AtomicSend

VARIABLES
    entry,   \* each sender's entry: "none", "busy", "published", "taken"
    st,      \* each sender: "start", "claimed", "published", "woke", "done"
    life,    \* each sender: "live", "zombie", "reaped", "reused"
    wake     \* the target's wake pending

vars == <<entry, st, life, wake>>

Init ==
    /\ entry = [s \in Senders |-> "none"]
    /\ st = [s \in Senders |-> "start"]
    /\ life = [s \in Senders |-> "live"]
    /\ wake = FALSE

Claim(s) ==
    /\ life[s] = "live" /\ st[s] = "start"
    /\ entry' = [entry EXCEPT ![s] = "busy"]
    /\ st' = [st EXCEPT ![s] = "claimed"]
    /\ UNCHANGED <<life, wake>>

Publish(s) ==
    /\ life[s] = "live" /\ st[s] = "claimed"
    /\ entry' = [entry EXCEPT ![s] = "published"]
    /\ st' = [st EXCEPT ![s] = "published"]
    /\ UNCHANGED <<life, wake>>

Wake(s) ==
    /\ life[s] = "live" /\ st[s] = "published"
    /\ wake' = TRUE
    /\ st' = [st EXCEPT ![s] = "done"]
    /\ UNCHANGED <<entry, life>>

Kill(s) ==
    /\ life[s] = "live" /\ st[s] # "done"
    /\ AtomicSend => st[s] = "start"
    /\ life' = [life EXCEPT ![s] = "zombie"]
    /\ UNCHANGED <<entry, st, wake>>

Reap(s) ==
    /\ life[s] = "zombie"
    /\ life' = [life EXCEPT ![s] = "reaped"]
    /\ UNCHANGED <<entry, st, wake>>

Reuse(s) ==
    /\ life[s] = "reaped"
    /\ life' = [life EXCEPT ![s] = "reused"]
    /\ UNCHANGED <<entry, st, wake>>

(* Whether the drain counts sender `s` of a busy entry as gone: ended (a   *)
(* zombie, or reaped), and not a pid another process took.                *)
Gone(s) == life[s] \in {"zombie", "reaped"}

(* A drain, as one step: busy entries of gone senders taken back; then,    *)
(* if no busy entry is left, every published one taken (the order between *)
(* senders aside: one busy entry holds back every other).                 *)
Drain ==
    /\ wake
    /\ LET cleared == [s \in Senders |->
                         IF entry[s] = "busy" /\ Gone(s) THEN "none" ELSE entry[s]]
           blocked == \E s \in Senders : cleared[s] = "busy"
       IN entry' = [s \in Senders |->
                      IF ~blocked /\ cleared[s] = "published" THEN "taken" ELSE cleared[s]]
    /\ wake' = FALSE
    /\ UNCHANGED <<st, life>>

Next ==
    \/ \E s \in Senders : Claim(s) \/ Publish(s) \/ Wake(s) \/ Kill(s) \/ Reap(s) \/ Reuse(s)
    \/ Drain

Spec == Init /\ [][Next]_vars

(* A sender that will still wake the target: live, not done.              *)
WakeToCome == \E s \in Senders : life[s] = "live" /\ st[s] # "done"

NeverStuck ==
    ~ ( /\ \E s \in Senders : entry[s] = "published"
        /\ ~wake
        /\ ~WakeToCome )
=============================================================================
