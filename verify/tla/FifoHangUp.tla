----------------------------- MODULE FifoHangUp -----------------------------
(***************************************************************************)
(* A FIFO's read end in an edge-triggered epoll set, its writers' going    *)
(* told by fwe's probe, as the host tells it nothing                       *)
(* (crates/kernel/src/fifo.rs: `probe`, `reading`, `enter`, `under_way`,   *)
(* `ended`; crates/kernel/src/epoll.rs: `pwait_kqueue`, `edge`,            *)
(* `edge_clear`, `read_found_nothing`).                                    *)
(*                                                                         *)
(* A writer writes once (the host's filter reports that, an event) and     *)
(* closes. The guest waits for an event, then reads until a read finds     *)
(* nothing (`EAGAIN`: it waits again) or the end (it is done). A reader in *)
(* another fwe process reads the FIFO too, waiting while it is empty and   *)
(* its writer there, and can be killed while it reads; and a process that  *)
(* is not fwe's takes what it finds, untold. Each fwe read is under        *)
(* way in an entry of a table the processes share from before the host's   *)
(* read to after it, and raises the FIFO's count of reads started once its *)
(* entry is there. The poller's probe is three looks, each one step: the   *)
(* count and the entries (freeing the entry of a process that has ended),  *)
(* the host's `select` (readable for data and for the writers gone alike), *)
(* and how much is waiting (`FIONREAD`); readable with nothing waiting, no *)
(* read under way at the first look and the count unmoved since, is a      *)
(* hang-up, reported to the set if it is news (the set's record of the     *)
(* last report is not a hang-up already), and a look that finds the reader *)
(* not hung up clears the record.                                          *)
(*                                                                         *)
(* Four choices, each TRUE in the code:                                    *)
(* - Counted: the guest's own reads are entered (FALSE: they are not);     *)
(* - Shared: the other process's reads are entered (FALSE: they are not,   *)
(*   as when each process counted only its own);                           *)
(* - FreesEnded: the probe frees the entry of a process that has ended     *)
(*   (FALSE: an entry is under way until its read lets it go);             *)
(* - Reset: a read that finds nothing clears a hang-up from the set's      *)
(*   record, the writers being there (FALSE: it does not).                 *)
(*                                                                         *)
(* Properties: the guest never waits for good, the writers gone, for a     *)
(* hang-up the record holds already (NeverStuck); no hang-up is reported   *)
(* for a read of an fwe process taking the data between the probe's looks *)
(* (NoFalseHangUp; NoOwnFalseHangUp for the guest's alone), one the       *)
(* process not fwe's made is told, and the guest's read that finds nothing *)
(* after it resets the record; and, the writers gone, a waiting guest is   *)
(* told, the other reader killed while it read or not (Told).              *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Counted, Shared, FreesEnded, Reset

VARIABLES
    writer,   \* "there", "gone"
    wrote,    \* whether it has written
    data,     \* bytes waiting
    event,    \* an event reported, not yet taken by the guest
    record,   \* the set's record of its last report: "none", "hup"
    g,        \* the guest: "wait", "ready", "reading", "took", "done"
    got,      \* what its read found: "data", "nothing", "end"
    o,        \* the other reader: "idle", "reading", "took", "done", "killed"
    own,      \* the guest's read's entry: "none", "there"
    entry,    \* the other's read's entry: "none", "there"
    started,  \* a read's count raised since the probe's first look
    p,        \* the probe: "idle", "counted", "selected"
    busy,     \* a read under way at its first look
    raced,    \* whose read took the data since its `select`: "none", "own", "other",
              \* "host" (the process not fwe's)
    falseBy   \* whose read a hang-up reported with the writer there was for

vars == <<writer, wrote, data, event, record, g, got, o, own, entry, started, p, busy, raced,
          falseBy>>

TypeOK ==
    /\ writer \in {"there", "gone"} /\ wrote \in BOOLEAN /\ data \in 0..1
    /\ event \in BOOLEAN /\ record \in {"none", "hup"}
    /\ g \in {"wait", "ready", "reading", "took", "done"}
    /\ got \in {"data", "nothing", "end"}
    /\ o \in {"idle", "reading", "took", "done", "killed"}
    /\ own \in {"none", "there"} /\ entry \in {"none", "there"}
    /\ started \in BOOLEAN /\ p \in {"idle", "counted", "selected"} /\ busy \in BOOLEAN
    /\ raced \in {"none", "own", "other", "host"}
    /\ falseBy \in {"none", "own", "other", "host"}

Init ==
    /\ writer = "there" /\ wrote = FALSE /\ data = 0
    /\ event = FALSE /\ record = "none"
    /\ g = "ready" /\ got = "nothing"
    /\ o = "idle" /\ own = "none" /\ entry = "none" /\ started = FALSE
    /\ p = "idle" /\ busy = FALSE
    /\ raced = "none" /\ falseBy = "none"

(* The writer writes, which the host's filter reports.                     *)
Write ==
    /\ writer = "there" /\ ~wrote
    /\ wrote' = TRUE /\ data' = 1 /\ event' = TRUE
    /\ UNCHANGED <<writer, record, g, got, o, own, entry, started, p, busy, raced, falseBy>>

(* The writer closes.                                                      *)
Close ==
    /\ writer = "there"
    /\ writer' = "gone"
    /\ UNCHANGED <<wrote, data, event, record, g, got, o, own, entry, started, p, busy, raced,
                   falseBy>>

(* The guest takes an event and goes to read.                              *)
Wake ==
    /\ g = "wait" /\ event
    /\ event' = FALSE /\ g' = "ready"
    /\ UNCHANGED <<writer, wrote, data, record, got, o, own, entry, started, p, busy, raced,
                   falseBy>>

(* A read's start, if it is entered: its entry, then its count raised,     *)
(* which a probe that has looked sees moved (`enter`).                     *)
Raised(entered) == started' = (started \/ (entered /\ p # "idle"))

(* The guest's read starts.                                                *)
ReadStart ==
    /\ g = "ready"
    /\ g' = "reading"
    /\ own' = IF Counted THEN "there" ELSE own
    /\ Raised(Counted)
    /\ UNCHANGED <<writer, wrote, data, event, record, got, o, entry, p, busy, raced, falseBy>>

(* The host's read: the data, or nothing (the writer there), or the end.  *)
ReadTake ==
    /\ g = "reading"
    /\ IF data > 0
       THEN /\ data' = 0 /\ got' = "data"
            /\ raced' = IF p = "selected" THEN "own" ELSE raced
       ELSE /\ got' = IF writer = "gone" THEN "end" ELSE "nothing"
            /\ UNCHANGED <<data, raced>>
    /\ g' = "took"
    /\ UNCHANGED <<writer, wrote, event, record, o, own, entry, started, p, busy, falseBy>>

(* The read ends, its entry let go; one that found nothing resets the      *)
(* record (`read_found_nothing`), and the guest waits again.              *)
ReadEnd ==
    /\ g = "took"
    /\ own' = "none"
    /\ g' = CASE got = "data" -> "ready" [] got = "nothing" -> "wait" [] got = "end" -> "done"
    /\ record' = IF got = "nothing" /\ Reset THEN "none" ELSE record
    /\ UNCHANGED <<writer, wrote, data, event, got, o, entry, started, p, busy, raced, falseBy>>

(* The other process's read starts.                                        *)
OtherStart ==
    /\ o = "idle"
    /\ o' = "reading"
    /\ entry' = IF Shared THEN "there" ELSE entry
    /\ Raised(Shared)
    /\ UNCHANGED <<writer, wrote, data, event, record, g, got, own, p, busy, raced, falseBy>>

(* Its host read takes what is there, or finds the end; with neither it    *)
(* waits.                                                                  *)
OtherTake ==
    /\ o = "reading" /\ (data > 0 \/ writer = "gone")
    /\ IF data > 0
       THEN /\ data' = 0 /\ raced' = IF p = "selected" THEN "other" ELSE raced
       ELSE UNCHANGED <<data, raced>>
    /\ o' = "took"
    /\ UNCHANGED <<writer, wrote, event, record, g, got, own, entry, started, p, busy, falseBy>>

(* Its read ends, the entry let go; it reads again while the writer is     *)
(* there.                                                                  *)
OtherEnd ==
    /\ o = "took"
    /\ entry' = "none"
    /\ o' = IF writer = "gone" THEN "done" ELSE "idle"
    /\ UNCHANGED <<writer, wrote, data, event, record, g, got, own, started, p, busy, raced,
                   falseBy>>

(* It is killed while it reads: its entry stays, of a process ended.       *)
OtherKilled ==
    /\ o \in {"reading", "took"}
    /\ o' = "killed"
    /\ UNCHANGED <<writer, wrote, data, event, record, g, got, own, entry, started, p, busy,
                   raced, falseBy>>

(* A process that is not fwe's takes what is there, untold.               *)
HostTake ==
    /\ data > 0
    /\ data' = 0
    /\ raced' = IF p = "selected" THEN "host" ELSE raced
    /\ UNCHANGED <<writer, wrote, event, record, g, got, o, own, entry, started, p, busy, falseBy>>

(* The probe's first look: the count, then the entries, an ended           *)
(* process's freed (`under_way`).                                          *)
ProbeCount ==
    /\ p = "idle"
    /\ LET ended == entry = "there" /\ o = "killed" /\ FreesEnded
       IN /\ entry' = IF ended THEN "none" ELSE entry
          /\ busy' = (own = "there" \/ (entry = "there" /\ ~ended))
    /\ started' = FALSE /\ p' = "counted"
    /\ UNCHANGED <<writer, wrote, data, event, record, g, got, o, own, raced, falseBy>>

(* `select`: not readable is no hang-up, which clears the record.          *)
ProbeSelect ==
    /\ p = "counted"
    /\ IF data > 0 \/ writer = "gone"
       THEN /\ p' = "selected" /\ raced' = "none" /\ UNCHANGED record
       ELSE /\ p' = "idle" /\ record' = "none" /\ UNCHANGED raced
    /\ UNCHANGED <<writer, wrote, data, event, g, got, o, own, entry, started, busy, falseBy>>

(* `FIONREAD`: data waiting is no hang-up; none is one, unless a read was  *)
(* under way at the first look or started since (unsure); a hang-up is    *)
(* reported if news.                                                       *)
ProbeWaiting ==
    /\ p = "selected"
    /\ p' = "idle"
    /\ IF data > 0
       THEN /\ record' = "none" /\ UNCHANGED <<event, falseBy>>
       ELSE IF busy \/ started
       THEN UNCHANGED <<record, event, falseBy>>
       ELSE IF record = "none"
       THEN /\ record' = "hup" /\ event' = TRUE
            /\ falseBy' = IF writer = "there" THEN raced ELSE falseBy
       ELSE UNCHANGED <<record, event, falseBy>>
    /\ UNCHANGED <<writer, wrote, data, g, got, o, own, entry, started, busy, raced>>

Probe == ProbeCount \/ ProbeSelect \/ ProbeWaiting
Guest == Wake \/ ReadStart \/ ReadTake \/ ReadEnd
Other == OtherStart \/ OtherTake \/ OtherEnd

Next == Write \/ Close \/ Guest \/ Other \/ OtherKilled \/ HostTake \/ Probe

(* The writer closes in the end; the guest, the other reader (unless       *)
(* killed) and the probe each go on.                                       *)
Spec ==
    /\ Init /\ [][Next]_vars
    /\ WF_vars(Close) /\ WF_vars(Guest) /\ WF_vars(Other) /\ WF_vars(Probe)

\* The writer gone, the guest waits with no event to take, and the record
\* holds a hang-up: no probe reports another, so it waits for good.
NeverStuck == ~(writer = "gone" /\ g = "wait" /\ ~event /\ record = "hup")

\* No hang-up is told for data an fwe process's read took between the looks.
NoFalseHangUp == falseBy \in {"none", "host"}
NoOwnFalseHangUp == falseBy # "own"

\* The writer gone and the guest waiting, an event comes to it.
Told == (writer = "gone" /\ g = "wait") ~> event
=============================================================================
