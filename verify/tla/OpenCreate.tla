----------------------------- MODULE OpenCreate -----------------------------
(***************************************************************************)
(* A guest's `open` with `O_CREAT` and without `O_EXCL` of a name in a     *)
(* host directory (crates/kernel/src/fsops.rs: the open path's `existing`  *)
(* branches; crates/kernel/src/host.rs: `openat`), while other processes   *)
(* make and unlink the same name (SQLite's processes, their `-wal` and     *)
(* `-shm` files).                                                          *)
(*                                                                         *)
(* fwe looks the name up first. Found, it opens it with `O_CREAT`; missing,*)
(* it makes it with `O_EXCL`, so it knows it made it, and opens it with    *)
(* `O_CREAT` if another made it meanwhile (`EEXIST`). Each host open is    *)
(* `host::openat`'s, which tries again an answer Linux never gives there.  *)
(*                                                                         *)
(* The host, as macOS is (taken on trust; CI's traces show both answers):  *)
(* while another process is partway through making or unlinking the name,  *)
(* an `O_CREAT` open can fail with `ENOENT`, and one without `O_EXCL` with *)
(* `EEXIST`. Otherwise it makes the file or opens the one there, and an    *)
(* `O_EXCL` one fails with `EEXIST` for a name there. The directory is     *)
(* never removed here (fwe's answer then is Linux's `ENOENT`).             *)
(*                                                                         *)
(* Constants, each TRUE as the code is:                                    *)
(*   RetryMissing: `host::openat` tries `ENOENT` again;                    *)
(*   RetryMade: it tries `EEXIST` without `O_EXCL` again;                  *)
(*   OpenIfMade: a make's `EEXIST` is followed by an `O_CREAT` open.       *)
(*                                                                         *)
(* Properties: the open ends as Linux's does, with the file made or opened *)
(* (`LinuxAnswer`); and it ends, the host letting it through at some point *)
(* (`Opens`).                                                              *)
(***************************************************************************)
CONSTANTS RetryMissing, RetryMade, OpenIfMade

VARIABLES
    name,     \* the host's directory entry: "absent" or "present"
    other,    \* another process: "idle", "making" or "unlinking" the name
    pc,       \* fwe's open: "resolve", "make" (O_EXCL), "open" (O_CREAT),
              \* "done"
    result,   \* "none", "ok", "ENOENT" or "EEXIST"
    seen      \* the host's last answer `host::openat` tried again: "none",
              \* "ENOENT" or "EEXIST"

vars == <<name, other, pc, result, seen>>

Init ==
    name = "absent" /\ other = "idle" /\ pc = "resolve" /\ result = "none" /\ seen = "none"

(* The other processes. *)
OtherBeginsMaking ==
    other = "idle" /\ name = "absent" /\ other' = "making" /\ UNCHANGED <<name, pc, result, seen>>
OtherMade ==
    other = "making" /\ other' = "idle" /\ name' = "present" /\ UNCHANGED <<pc, result, seen>>
OtherBeginsUnlinking ==
    other = "idle" /\ name = "present" /\ other' = "unlinking" /\ UNCHANGED <<name, pc, result, seen>>
OtherUnlinked ==
    other = "unlinking" /\ other' = "idle" /\ name' = "absent" /\ UNCHANGED <<pc, result, seen>>

(* macOS's window for an answer Linux never gives. *)
Window == other # "idle"

Finish(r) == pc' = "done" /\ result' = r

(* The host's answer `e`, which Linux never gives here: tried again where  *)
(* `retry`, else fwe's answer.                                             *)
Spurious(e, retry) ==
    IF retry THEN seen' = e /\ UNCHANGED <<pc, result>> ELSE Finish(e) /\ UNCHANGED seen

(* fwe's open: the lookup. *)
Resolve ==
    /\ pc = "resolve"
    /\ pc' = IF name = "present" THEN "open" ELSE "make"
    /\ UNCHANGED <<name, other, result, seen>>

(* The make, O_CREAT | O_EXCL. *)
MakeMakes ==
    /\ pc = "make" /\ name = "absent"
    /\ name' = "present" /\ Finish("ok")
    /\ UNCHANGED <<other, seen>>
MakeFindsMade ==
    /\ pc = "make" /\ name = "present"
    /\ IF OpenIfMade THEN pc' = "open" /\ UNCHANGED result ELSE Finish("EEXIST")
    /\ UNCHANGED <<name, other, seen>>
MakeMissing ==
    /\ pc = "make" /\ Window
    /\ Spurious("ENOENT", RetryMissing)
    /\ UNCHANGED <<name, other>>

(* The open, O_CREAT without O_EXCL. *)
OpenOpens ==
    /\ pc = "open"
    /\ name' = "present" /\ Finish("ok")
    /\ UNCHANGED <<other, seen>>
OpenMissing ==
    /\ pc = "open" /\ Window
    /\ Spurious("ENOENT", RetryMissing)
    /\ UNCHANGED <<name, other>>
OpenMade ==
    /\ pc = "open" /\ Window
    /\ Spurious("EEXIST", RetryMade)
    /\ UNCHANGED <<name, other>>

Others == OtherBeginsMaking \/ OtherMade \/ OtherBeginsUnlinking \/ OtherUnlinked
Fwe == Resolve \/ MakeMakes \/ MakeFindsMade \/ MakeMissing \/ OpenOpens \/ OpenMissing \/ OpenMade

Next == Others \/ Fwe \/ UNCHANGED vars

(* The lookup and the open are fwe's to take; the host lets an open      *)
(* through at some point however the others go on (strong fairness:     *)
(* `MakeMakes` is enabled only while the name is absent); the others     *)
(* might never act, or make and unlink for ever.                         *)
Spec ==
    /\ Init /\ [][Next]_vars
    /\ WF_vars(Resolve) /\ WF_vars(MakeFindsMade) /\ WF_vars(OpenOpens)
    /\ SF_vars(MakeMakes)

LinuxAnswer == pc = "done" => result = "ok"

Opens == <>(pc = "done")
=============================================================================
