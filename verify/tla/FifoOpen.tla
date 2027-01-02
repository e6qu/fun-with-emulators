------------------------------ MODULE FifoOpen ------------------------------
(***************************************************************************)
(* Opens of a FIFO's read end while fwe keeps its end-of-file marked       *)
(* (crates/kernel/src/fs.rs: `open_fifo_unlocked`; crates/kernel/src/      *)
(* fifo.rs: `restore`, `restores_before`,                                  *)
(* `let_through_by_restore`, `writer_opening`, `writers_since`,           *)
(* `writers_made_since`, `first_end`, `FirstEnd::came`, `put_back`,       *)
(* `opened_for_reading`, `made`, `hang_up`).                              *)
(*                                                                         *)
(* The host marks a FIFO's end-of-file as its last writer closes, forgets  *)
(* it at a read that returns nothing, and wakes a reader waiting in a      *)
(* blocking `open` as a first writer opens, which lets that open through   *)
(* even if the writer has gone by the time it returns. A holder, a reader  *)
(* of fwe's that keeps the FIFO open, reads it now and then; each read     *)
(* that returns nothing makes the host forget the end, and the holder puts *)
(* it back (FifoHangUp.tla) by opening the FIFO to write and closing it,   *)
(* which marks the end as no writer is left, and lets a waiting open       *)
(* through as any writer's open does. Its read is under way, which leaves  *)
(* a probe unsure, from before the host's read to after the end is put    *)
(* back. A writer of fwe's can come once: it notes its open as under way,  *)
(* opens, notes it made (numbered), may write, and closes.                 *)
(*                                                                         *)
(* A blocking open of fwe's (the opener) notes the opens to write made,    *)
(* opens its first end (non-blocking) and notes what it finds (data, the   *)
(* end marked, or a probe unsure) and the ends put back by then, then      *)
(* takes a writer that came and went (data, or the end marked) as one     *)
(* that let it through, as Linux's open would: not what was there as the   *)
(* first end opened, of writers gone before it, nor an end put back since, *)
(* unless a writer's open was made since. Else it puts back the end        *)
(* itself, so that it is marked if no writer is there, and looks again   *)
(* for one that came; if none, it notes the opens made, the ends put back  *)
(* and whether the end is marked (no data), and waits in the host's open,  *)
(* which returns at once if a writer is there. Let through, it marked as   *)
(* it began, one put back since, no writer's open under way or made since, *)
(* no data waiting and none come, it waits again.                          *)
(* (The check before the wait and the wait are one step here: a writer    *)
(* that comes and goes between them is one the host's open misses, as      *)
(* fwe's open of a FIFO always has.)                                       *)
(*                                                                         *)
(* A non-blocking open of fwe's (the late reader) notes the opens made,    *)
(* puts back the end (so that it is marked if no writer is there), and    *)
(* waits for a writer if a probe finds the end marked, or an end is being  *)
(* put back (a probe unsure, a read of the holder's under way, tells of no *)
(* writer gone); a reader waiting for a writer is not hung up              *)
(* until a look finds one there (the end not marked, no read under way and *)
(* no end being put back, or data) or a writer's open was made since its   *)
(* open.                                                                   *)
(*                                                                         *)
(* Three choices, each TRUE in the code:                                   *)
(* - Discount: what the first end found, or an end put back since, lets   *)
(*   the opener through only if a writer's open was made since (FALSE: any *)
(*   data or end marked does);                                             *)
(* - Retry: an open let through by an end put back waits again (FALSE: it  *)
(*   returns);                                                             *)
(* - Suppress: a reader opened with no writer there waits for one before   *)
(*   it is hung up (FALSE: it is hung up at once).                         *)
(*                                                                         *)
(* Properties: the opener returns only if a writer was there at some time  *)
(* of its open, as Linux's, or one was about to open (its open under way,  *)
(* not yet made), or it began to wait with data waiting (a writer there   *)
(* or gone, the host does not tell), while a read of the holder's could    *)
(* have made the host forget the end, or while an end was being put back   *)
(* (OpenOnlyForWriter); the late reader is hung up only once a writer was *)
(* there since its open, or if data was waiting, or a read of the holder's *)
(* under way, as it opened (the host tells nothing then of a writer gone)  *)
(* (NoEarlyHangUp); a writer that opens during the opener's open lets it   *)
(* through (Opens); and a writer that opens after the late reader's open   *)
(* and goes, the data read, leaves it hung up (LateTold).                  *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Discount, Retry, Suppress

VARIABLES
    writers,      \* the FIFO's writers: the writer's, the holder's and late reader's own
    eof,          \* the host's end-of-file marked
    data,         \* bytes waiting
    w,            \* the writer: "out", "opening", "host", "in", "done"
    wrote,        \* whether it has written
    opened,       \* opens to write of fwe's made (numbered)
    lastOpened,   \* the FIFO's slot's last such open's number
    wOpening,     \* the writer's open under way
    h,            \* the holder: "idle", "forgot", "transient"
    hReads,       \* its reads so far
    restoring,    \* ends being put back
    restored,     \* ends put back
    b,            \* the opener: "out", "noted", "first", "own1", "own2", "snap",
                  \* "waiting", "returned", "opened"
    noted,        \* opens made as it began
    found,        \* data, the end marked, or unsure as its first end opened
    restoredFirst,  \* ends put back as its first end opened
    restoringFirst, \* one being put back then
    writerSnap,   \* opens made as it last began to wait
    restoredSnap, \* ends put back as it last began to wait
    eligible,     \* the end marked (no data) as it last began to wait
    looseWait,    \* data waiting, a probe unsure or an end being put back as it
                  \* last began to wait
    bWoken,       \* a first writer opened while it waited
    metWriter,    \* a writer there at some time of its open
    wCameDuring,  \* the writer opened during its open
    bFalse,       \* it returned with none of the above
    n,            \* the late reader: "out", "t1", "t2", "probe", "opened"
    nNote,        \* opens made as it opened
    nWait,        \* it waits for a writer
    nSawWriter,   \* a writer there at its open or since
    nData,        \* data waiting, or a probe unsure, as it opened
    nCame,        \* the writer opened after its open began
    nHup,         \* it was found hung up
    nHupBad       \* it was found hung up with no writer seen

vars == <<writers, eof, data, w, wrote, opened, lastOpened, wOpening, h, hReads, restoring,
          restored, b, noted, found, restoredFirst, restoringFirst, writerSnap, restoredSnap,
          eligible, looseWait,
          bWoken, metWriter, wCameDuring, bFalse, n, nNote, nWait, nSawWriter, nData, nCame,
          nHup, nHupBad>>

TypeOK ==
    /\ writers \in 0..4 /\ eof \in BOOLEAN /\ data \in 0..1
    /\ w \in {"out", "opening", "host", "in", "done"} /\ wrote \in BOOLEAN
    /\ opened \in 0..1 /\ lastOpened \in 0..1 /\ wOpening \in BOOLEAN
    /\ h \in {"idle", "forgot", "transient"} /\ hReads \in 0..2
    /\ restoring \in 0..3 /\ restored \in 0..4
    /\ b \in {"out", "noted", "first", "own1", "own2", "snap", "waiting", "returned", "opened"}
    /\ noted \in 0..1 /\ found \in BOOLEAN /\ restoredFirst \in 0..4
    /\ restoringFirst \in BOOLEAN /\ writerSnap \in 0..1
    /\ restoredSnap \in 0..4 /\ eligible \in BOOLEAN /\ looseWait \in BOOLEAN
    /\ bWoken \in BOOLEAN /\ metWriter \in BOOLEAN /\ wCameDuring \in BOOLEAN
    /\ bFalse \in BOOLEAN
    /\ n \in {"out", "t1", "t2", "probe", "opened"} /\ nNote \in 0..1 /\ nWait \in BOOLEAN
    /\ nSawWriter \in BOOLEAN /\ nData \in BOOLEAN /\ nCame \in BOOLEAN
    /\ nHup \in BOOLEAN /\ nHupBad \in BOOLEAN

Init ==
    /\ writers = 0 /\ eof = FALSE /\ data = 0
    /\ w = "out" /\ wrote = FALSE /\ opened = 0 /\ lastOpened = 0 /\ wOpening = FALSE
    /\ h = "idle" /\ hReads = 0 /\ restoring = 0 /\ restored = 0
    /\ b = "out" /\ noted = 0 /\ found = FALSE /\ restoredFirst = 0 /\ restoringFirst = FALSE
    /\ writerSnap = 0 /\ restoredSnap = 0
    /\ eligible = FALSE /\ looseWait = FALSE /\ bWoken = FALSE /\ metWriter = FALSE
    /\ wCameDuring = FALSE /\ bFalse = FALSE
    /\ n = "out" /\ nNote = 0 /\ nWait = FALSE /\ nSawWriter = FALSE /\ nData = FALSE
    /\ nCame = FALSE
    /\ nHup = FALSE /\ nHupBad = FALSE

(* The holder's read under way, which leaves a probe unsure.               *)
Busy == h \in {"forgot", "transient"}

(* What a probe finds (`probe`).                                           *)
Data == data > 0
HungUp == eof /\ data = 0 /\ ~Busy
Unsure == data = 0 /\ Busy
Nothing == ~eof /\ data = 0 /\ ~Busy

(* Its open in progress.                                                   *)
Opening == b \in {"noted", "first", "own1", "own2", "snap", "waiting", "returned"}

(* A writer opens: the host forgets the end as a first one does, and wakes *)
(* a waiting open.                                                         *)
OpenW ==
    /\ writers' = writers + 1
    /\ eof' = IF writers = 0 THEN FALSE ELSE eof
    /\ bWoken' = (bWoken \/ (writers = 0 /\ b = "waiting"))

(* A writer closes: the last one marks the end.                            *)
CloseW ==
    /\ writers' = writers - 1
    /\ eof' = IF writers = 1 THEN TRUE ELSE eof

BVars == <<b, noted, found, restoredFirst, restoringFirst, writerSnap, restoredSnap, eligible,
           looseWait, metWriter, wCameDuring, bFalse>>
NVars == <<n, nNote, nWait, nSawWriter, nData, nCame, nHup, nHupBad>>

WStart ==
    /\ w = "out"
    /\ w' = "opening" /\ wOpening' = TRUE
    /\ UNCHANGED <<writers, eof, data, wrote, opened, lastOpened, h, hReads, restoring,
                   restored, bWoken>>
    /\ UNCHANGED BVars /\ UNCHANGED NVars

WOpen ==
    /\ w = "opening"
    /\ OpenW /\ w' = "host"
    /\ metWriter' = (metWriter \/ Opening) /\ wCameDuring' = (wCameDuring \/ Opening)
    /\ nSawWriter' = (nSawWriter \/ n # "out") /\ nCame' = (nCame \/ n # "out")
    /\ UNCHANGED <<data, wrote, opened, lastOpened, wOpening, h, hReads, restoring, restored>>
    /\ UNCHANGED <<b, noted, found, restoredFirst, restoringFirst, writerSnap, restoredSnap,
                   eligible, looseWait, bFalse>>
    /\ UNCHANGED <<n, nNote, nWait, nData, nHup, nHupBad>>

WOpened ==
    /\ w = "host"
    /\ w' = "in" /\ opened' = 1 /\ lastOpened' = 1 /\ wOpening' = FALSE
    /\ UNCHANGED <<writers, eof, data, wrote, h, hReads, restoring, restored, bWoken>>
    /\ UNCHANGED BVars /\ UNCHANGED NVars

WWrite ==
    /\ w = "in" /\ ~wrote
    /\ data' = 1 /\ wrote' = TRUE
    /\ UNCHANGED <<writers, eof, w, opened, lastOpened, wOpening, h, hReads, restoring,
                   restored, bWoken>>
    /\ UNCHANGED BVars /\ UNCHANGED NVars

WClose ==
    /\ w = "in"
    /\ CloseW /\ w' = "done"
    /\ UNCHANGED <<data, wrote, opened, lastOpened, wOpening, h, hReads, restoring, restored,
                   bWoken>>
    /\ UNCHANGED BVars /\ UNCHANGED NVars

(* The holder reads: data it takes; nothing (the end, or `EAGAIN`) makes   *)
(* the host forget the end, to be put back.                                *)
HRead ==
    /\ h = "idle" /\ hReads < 2
    /\ hReads' = hReads + 1
    /\ IF data > 0
       THEN /\ data' = 0 /\ UNCHANGED <<h, eof>>
       ELSE /\ h' = "forgot" /\ eof' = FALSE /\ UNCHANGED data
    /\ UNCHANGED <<writers, w, wrote, opened, lastOpened, wOpening, restoring, restored,
                   bWoken>>
    /\ UNCHANGED BVars /\ UNCHANGED NVars

(* It puts the end back: a writer's open, then its close (`restore`).      *)
HOpenT ==
    /\ h = "forgot"
    /\ OpenW /\ restoring' = restoring + 1 /\ h' = "transient"
    /\ UNCHANGED <<data, w, wrote, opened, lastOpened, wOpening, hReads, restored>>
    /\ UNCHANGED BVars /\ UNCHANGED NVars

HCloseT ==
    /\ h = "transient"
    /\ CloseW /\ restored' = restored + 1 /\ restoring' = restoring - 1 /\ h' = "idle"
    /\ UNCHANGED <<data, w, wrote, opened, lastOpened, wOpening, hReads, bWoken>>
    /\ UNCHANGED BVars /\ UNCHANGED NVars

(* The opener begins: the opens made noted; a writer there now is one at  *)
(* some time of its open.                                                  *)
BNote ==
    /\ b = "out"
    /\ b' = "noted" /\ noted' = opened /\ metWriter' = (w \in {"host", "in"})
    /\ UNCHANGED <<writers, eof, data, w, wrote, opened, lastOpened, wOpening, h, hReads,
                   restoring, restored, bWoken>>
    /\ UNCHANGED <<found, restoredFirst, restoringFirst, writerSnap, restoredSnap, eligible,
                   looseWait, wCameDuring, bFalse>>
    /\ UNCHANGED NVars

(* Its first end opens, and notes what it finds and the ends put back     *)
(* (`first_end`).                                                          *)
BFirst ==
    /\ b = "noted"
    /\ b' = "first" /\ found' = ~Nothing
    /\ restoredFirst' = restored /\ restoringFirst' = (restoring > 0)
    /\ UNCHANGED <<writers, eof, data, w, wrote, opened, lastOpened, wOpening, h, hReads,
                   restoring, restored, bWoken>>
    /\ UNCHANGED <<noted, writerSnap, restoredSnap, eligible, looseWait, metWriter,
                   wCameDuring, bFalse>>
    /\ UNCHANGED NVars

(* It returns ([`bFalse`] if no writer was there, about to open, or the    *)
(* wait begun with data waiting or a probe unsure).                        *)
Returns ==
    /\ b' = "opened"
    /\ bFalse' = (~metWriter /\ w # "opening" /\ ~looseWait)

(* It begins to wait: the opens made, the ends put back and whether the    *)
(* end is marked noted, into the host's open, which returns at once if a  *)
(* writer is there (`restores_before`).                                    *)
Waits ==
    /\ writerSnap' = opened /\ restoredSnap' = restored /\ eligible' = HungUp
    /\ looseWait' = (Unsure \/ Data \/ restoring > 0) /\ bWoken' = FALSE
    /\ b' = IF writers > 0 THEN "returned" ELSE "waiting"
    /\ UNCHANGED bFalse

BKeeps == UNCHANGED <<noted, found, restoredFirst, restoringFirst, metWriter, wCameDuring>>

(* A writer that came and went since its first end opened                 *)
(* (`FirstEnd::came`).                                                     *)
Came ==
    LET made == lastOpened > noted
        moved == restoringFirst \/ restoring > 0 \/ restored # restoredFirst
    IN IF Discount
       THEN \/ Data /\ (~found \/ made)
            \/ HungUp /\ (made \/ (~found /\ ~moved))
       ELSE Data \/ HungUp

(* One came and went, or on to the wait.                                   *)
BCheck ==
    /\ b = "first"
    /\ IF Came
       THEN Returns
       ELSE /\ b' = "own1" /\ UNCHANGED bFalse
    /\ UNCHANGED <<writers, eof, data, w, wrote, opened, lastOpened, wOpening, h, hReads,
                   restoring, restored, bWoken>>
    /\ UNCHANGED <<writerSnap, restoredSnap, eligible, looseWait>> /\ BKeeps
    /\ UNCHANGED NVars

(* It puts back the end itself (`put_back`): a writer's open and close.   *)
BOwnOpen ==
    /\ b = "own1"
    /\ OpenW /\ restoring' = restoring + 1 /\ b' = "own2"
    /\ UNCHANGED <<data, w, wrote, opened, lastOpened, wOpening, h, hReads, restored>>
    /\ UNCHANGED <<writerSnap, restoredSnap, eligible, looseWait, bFalse>> /\ BKeeps
    /\ UNCHANGED NVars

BOwnClose ==
    /\ b = "own2"
    /\ CloseW /\ restored' = restored + 1 /\ restoring' = restoring - 1 /\ b' = "snap"
    /\ UNCHANGED <<data, w, wrote, opened, lastOpened, wOpening, h, hReads, bWoken>>
    /\ UNCHANGED <<writerSnap, restoredSnap, eligible, looseWait, bFalse>> /\ BKeeps
    /\ UNCHANGED NVars

(* Looked for again as it begins to wait: one that came and went meanwhile *)
(* (as it put back the end) lets it through.                               *)
BSnap ==
    /\ b = "snap"
    /\ IF Came
       THEN /\ Returns
            /\ UNCHANGED <<writerSnap, restoredSnap, eligible, looseWait, bWoken>>
       ELSE Waits
    /\ UNCHANGED <<writers, eof, data, w, wrote, opened, lastOpened, wOpening, h, hReads,
                   restoring, restored>>
    /\ BKeeps /\ UNCHANGED NVars

(* The host's open returns: a writer is there, or one opened.             *)
BReturn ==
    /\ b = "waiting" /\ (writers > 0 \/ bWoken)
    /\ b' = "returned"
    /\ UNCHANGED <<writers, eof, data, w, wrote, opened, lastOpened, wOpening, h, hReads,
                   restoring, restored, bWoken>>
    /\ UNCHANGED <<writerSnap, restoredSnap, eligible, looseWait, bFalse>> /\ BKeeps
    /\ UNCHANGED NVars

(* Let through by an end put back, it waits again (`let_through_by_restore`). *)
BDecide ==
    /\ b = "returned"
    /\ LET through == /\ Retry /\ eligible
                      /\ (restoring > 0 \/ restored # restoredSnap)
                      /\ ~(wOpening \/ lastOpened > writerSnap)
                      /\ ~Data
       IN IF through /\ ~Came
          THEN Waits
          ELSE /\ Returns
               /\ UNCHANGED <<writerSnap, restoredSnap, eligible, looseWait, bWoken>>
    /\ UNCHANGED <<writers, eof, data, w, wrote, opened, lastOpened, wOpening, h, hReads,
                   restoring, restored>>
    /\ BKeeps /\ UNCHANGED NVars

(* The late reader opens: the opens made noted, then the end put back.    *)
NOpen ==
    /\ n = "out"
    /\ n' = "t1" /\ nNote' = opened /\ nSawWriter' = (w \in {"host", "in"})
    /\ UNCHANGED <<writers, eof, data, w, wrote, opened, lastOpened, wOpening, h, hReads,
                   restoring, restored, bWoken>>
    /\ UNCHANGED BVars /\ UNCHANGED <<nWait, nData, nCame, nHup, nHupBad>>

NOpenT ==
    /\ n = "t1"
    /\ OpenW /\ restoring' = restoring + 1 /\ n' = "t2"
    /\ UNCHANGED <<data, w, wrote, opened, lastOpened, wOpening, h, hReads, restored>>
    /\ UNCHANGED BVars /\ UNCHANGED <<nNote, nWait, nSawWriter, nData, nCame, nHup, nHupBad>>

NCloseT ==
    /\ n = "t2"
    /\ CloseW /\ restored' = restored + 1 /\ restoring' = restoring - 1 /\ n' = "probe"
    /\ UNCHANGED <<data, w, wrote, opened, lastOpened, wOpening, h, hReads, bWoken>>
    /\ UNCHANGED BVars /\ UNCHANGED <<nNote, nWait, nSawWriter, nData, nCame, nHup, nHupBad>>

(* The end marked, or an end being put back: it waits for a writer      *)
(* (`opened_for_reading`).                                                 *)
NProbe ==
    /\ n = "probe"
    /\ n' = "opened" /\ nWait' = (Suppress /\ (HungUp \/ restoring > 0))
    /\ nData' = (Data \/ Unsure)
    /\ UNCHANGED <<writers, eof, data, w, wrote, opened, lastOpened, wOpening, h, hReads,
                   restoring, restored, bWoken>>
    /\ UNCHANGED BVars /\ UNCHANGED <<nNote, nSawWriter, nCame, nHup, nHupBad>>

(* A wait's look at it (`hang_up`).                                        *)
NPoll ==
    /\ n = "opened"
    /\ LET seen == Data \/ (Nothing /\ restoring = 0) \/ lastOpened > nNote
           waits == nWait /\ ~seen
           hup == ~waits /\ HungUp
       IN /\ nWait' = waits
          /\ nHup' = (nHup \/ hup)
          /\ nHupBad' = (nHupBad \/ (hup /\ ~nSawWriter /\ ~nData))
    /\ UNCHANGED <<writers, eof, data, w, wrote, opened, lastOpened, wOpening, h, hReads,
                   restoring, restored, bWoken>>
    /\ UNCHANGED BVars /\ UNCHANGED <<n, nNote, nSawWriter, nData, nCame>>

Writer == WOpen \/ WOpened \/ WWrite \/ WClose
Holder == HOpenT \/ HCloseT
Opener == BNote \/ BFirst \/ BCheck \/ BOwnOpen \/ BOwnClose \/ BSnap \/ BReturn \/ BDecide
Late == NOpen \/ NOpenT \/ NCloseT \/ NProbe \/ NPoll

Next == WStart \/ Writer \/ HRead \/ Holder \/ Opener \/ Late

(* A writer that has begun goes on, and closes; the holder's end put back  *)
(* is; the opener and the late reader go on (neither the writer nor the   *)
(* holder's reads need come).                                              *)
Spec ==
    /\ Init /\ [][Next]_vars
    /\ WF_vars(WOpen) /\ WF_vars(WOpened) /\ WF_vars(WClose)
    /\ WF_vars(Holder) /\ WF_vars(Opener) /\ WF_vars(Late)

OpenOnlyForWriter == ~bFalse
NoEarlyHangUp == ~nHupBad

\* A writer that opens during the opener's open lets it through.
Opens == wCameDuring ~> b = "opened"

\* A writer that opens after the late reader's open began, and goes, the
\* data read, leaves it hung up.
LateTold == (nCame /\ w = "done" /\ n = "opened" /\ data = 0) ~> nHup
=============================================================================
