----------------------------- MODULE FifoHangUp -----------------------------
(***************************************************************************)
(* A FIFO's read end in an edge-triggered epoll set, its writers' going    *)
(* told by fwe's probe, as the host tells it nothing                       *)
(* (crates/kernel/src/fifo.rs: `probe`, `reading`, `hang_up`;              *)
(* crates/kernel/src/epoll.rs: `pwait_kqueue`, `edge`, `edge_clear`,       *)
(* `read_found_nothing`).                                                  *)
(*                                                                         *)
(* A writer writes once (the host's filter reports that, an event) and     *)
(* closes. The guest waits for an event, then reads until a read finds     *)
(* nothing (`EAGAIN`: it waits again) or the end (it is done). A reader of *)
(* another process takes what it finds too. The poller's probe is three    *)
(* looks, each one step: the count of reads through the descriptor under  *)
(* way and done, the host's `select` (readable for data and for the        *)
(* writers gone alike), and how much is waiting (`FIONREAD`); readable     *)
(* with nothing waiting is a hang-up, reported to the set if it is news    *)
(* (the set's record of the last report is not a hang-up already), and a   *)
(* look that finds the reader not hung up clears the record.               *)
(*                                                                         *)
(* Two choices, each TRUE in the code:                                     *)
(* - Counted: a probe that a read through the descriptor overlapped (under *)
(*   way at its first look, or started since) is unsure and reports        *)
(*   nothing (FALSE: the reads are not looked at);                         *)
(* - Reset: a read that finds nothing clears a hang-up from the set's      *)
(*   record, the writers being there (FALSE: it does not).                 *)
(*                                                                         *)
(* Properties: the guest never waits for good, the writers gone, for a     *)
(* hang-up the record holds already (NeverStuck); and no hang-up is        *)
(* reported for a read of the guest's own taking the data between the      *)
(* probe's looks (NoOwnFalseHangUp). One the other process's read made is  *)
(* told, and the guest's read that finds nothing after it resets the       *)
(* record.                                                                 *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Counted, Reset

VARIABLES
    writer,   \* "there", "gone"
    wrote,    \* whether it has written
    data,     \* bytes waiting
    event,    \* an event reported, not yet taken by the guest
    record,   \* the set's record of its last report: "none", "hup"
    g,        \* the guest: "wait", "ready", "reading", "took", "done"
    got,      \* what its read found: "data", "nothing", "end"
    under,    \* reads through the descriptor under way
    done,     \* and done
    p,        \* the probe: "idle", "counted", "selected"
    before,   \* the counts at its first look
    raced,    \* whose read took the data since its `select`: "none", "own", "other"
    falseBy   \* whose read a hang-up reported with the writer there was for

vars == <<writer, wrote, data, event, record, g, got, under, done, p, before, raced, falseBy>>

TypeOK ==
    /\ writer \in {"there", "gone"} /\ wrote \in BOOLEAN /\ data \in 0..1
    /\ event \in BOOLEAN /\ record \in {"none", "hup"}
    /\ g \in {"wait", "ready", "reading", "took", "done"}
    /\ got \in {"data", "nothing", "end"}
    /\ under \in 0..1 /\ done \in Nat
    /\ p \in {"idle", "counted", "selected"} /\ before[1] \in Nat /\ before[2] \in Nat
    /\ raced \in {"none", "own", "other"} /\ falseBy \in {"none", "own", "other"}

Init ==
    /\ writer = "there" /\ wrote = FALSE /\ data = 0
    /\ event = FALSE /\ record = "none"
    /\ g = "ready" /\ got = "nothing"
    /\ under = 0 /\ done = 0
    /\ p = "idle" /\ before = <<0, 0>>
    /\ raced = "none" /\ falseBy = "none"

(* The writer writes, which the host's filter reports.                     *)
Write ==
    /\ writer = "there" /\ ~wrote
    /\ wrote' = TRUE /\ data' = 1 /\ event' = TRUE
    /\ UNCHANGED <<writer, record, g, got, under, done, p, before, raced, falseBy>>

(* The writer closes.                                                      *)
Close ==
    /\ writer = "there"
    /\ writer' = "gone"
    /\ UNCHANGED <<wrote, data, event, record, g, got, under, done, p, before, raced, falseBy>>

(* The guest takes an event and goes to read.                              *)
Wake ==
    /\ g = "wait" /\ event
    /\ event' = FALSE /\ g' = "ready"
    /\ UNCHANGED <<writer, wrote, data, record, got, under, done, p, before, raced, falseBy>>

(* Its read starts, counted under way (`reading`).                         *)
ReadStart ==
    /\ g = "ready"
    /\ under' = under + 1 /\ g' = "reading"
    /\ UNCHANGED <<writer, wrote, data, event, record, got, done, p, before, raced, falseBy>>

(* The host's read: the data, or nothing (the writer there), or the end.  *)
ReadTake ==
    /\ g = "reading"
    /\ IF data > 0
       THEN /\ data' = 0 /\ got' = "data"
            /\ raced' = IF p = "selected" THEN "own" ELSE raced
       ELSE /\ got' = IF writer = "gone" THEN "end" ELSE "nothing"
            /\ UNCHANGED <<data, raced>>
    /\ g' = "took"
    /\ UNCHANGED <<writer, wrote, event, record, under, done, p, before, falseBy>>

(* The read ends, counted done; one that found nothing resets the record   *)
(* (`read_found_nothing`), and the guest waits again.                     *)
ReadEnd ==
    /\ g = "took"
    /\ under' = under - 1 /\ done' = done + 1
    /\ g' = CASE got = "data" -> "ready" [] got = "nothing" -> "wait" [] got = "end" -> "done"
    /\ record' = IF got = "nothing" /\ Reset THEN "none" ELSE record
    /\ UNCHANGED <<writer, wrote, data, event, got, p, before, raced, falseBy>>

(* Another process's reader takes the data, uncounted.                    *)
OtherTake ==
    /\ data > 0
    /\ data' = 0
    /\ raced' = IF p = "selected" THEN "other" ELSE raced
    /\ UNCHANGED <<writer, wrote, event, record, g, got, under, done, p, before, falseBy>>

(* The probe's first look: the reads' counts.                              *)
ProbeCount ==
    /\ p = "idle"
    /\ before' = <<under, done>> /\ p' = "counted"
    /\ UNCHANGED <<writer, wrote, data, event, record, g, got, under, done, raced, falseBy>>

(* Unsure for a read under way; else `select`: not readable is no hang-up, *)
(* which clears the record.                                                *)
ProbeSelect ==
    /\ p = "counted"
    /\ IF Counted /\ before[1] > 0
       THEN /\ p' = "idle" /\ UNCHANGED <<record, raced>>
       ELSE IF data > 0 \/ writer = "gone"
       THEN /\ p' = "selected" /\ raced' = "none" /\ UNCHANGED record
       ELSE /\ p' = "idle" /\ record' = "none" /\ UNCHANGED raced
    /\ UNCHANGED <<writer, wrote, data, event, g, got, under, done, before, falseBy>>

(* `FIONREAD`: data waiting is no hang-up; none is one, unless the counts  *)
(* moved since the first look (unsure); a hang-up is reported if news.    *)
ProbeWaiting ==
    /\ p = "selected"
    /\ p' = "idle"
    /\ IF data > 0
       THEN /\ record' = "none" /\ UNCHANGED <<event, falseBy>>
       ELSE IF Counted /\ <<under, done>> # before
       THEN UNCHANGED <<record, event, falseBy>>
       ELSE IF record = "none"
       THEN /\ record' = "hup" /\ event' = TRUE
            /\ falseBy' = IF writer = "there" THEN raced ELSE falseBy
       ELSE UNCHANGED <<record, event, falseBy>>
    /\ UNCHANGED <<writer, wrote, data, g, got, under, done, before, raced>>

Next ==
    \/ Write \/ Close \/ Wake \/ ReadStart \/ ReadTake \/ ReadEnd \/ OtherTake
    \/ ProbeCount \/ ProbeSelect \/ ProbeWaiting

Spec == Init /\ [][Next]_vars

\* The writer gone, the guest waits with no event to take, and the record
\* holds a hang-up: no probe reports another, so it waits for good.
NeverStuck == ~(writer = "gone" /\ g = "wait" /\ ~event /\ record = "hup")

\* No hang-up is told for data the guest's own read took between the looks.
NoOwnFalseHangUp == falseBy # "own"
=============================================================================
