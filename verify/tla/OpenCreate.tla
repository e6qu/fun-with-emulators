----------------------------- MODULE OpenCreate -----------------------------
(***************************************************************************)
(* A guest's `open` with `O_CREAT` and without `O_EXCL` of a name in a     *)
(* host directory (crates/kernel/src/fsops.rs: the open path, from its     *)
(* look at the name to its `existing` branches; crates/kernel/src/host.rs: *)
(* `openat`), while other processes make and unlink the same name          *)
(* (SQLite's processes, their `-wal` and `-shm` files).                    *)
(*                                                                         *)
(* fwe looks at the name three times. The first look (`found`) decides     *)
(* what the open changes; `Resolved::prepare` looks again before a make,   *)
(* and finds the name there (`EEXIST`) if another made it meanwhile, as an *)
(* `O_NOFOLLOW` open's lookup keeps no look of its own; then the look of   *)
(* `existing` chooses the branch. Found, the name is opened with `O_CREAT`;*)
(* missing, it is made with `O_EXCL`, so fwe knows it made it, and opened  *)
(* with `O_CREAT` if another made it meanwhile (`EEXIST`). Each host open  *)
(* is `host::openat`'s, which tries macOS's spurious `ENOENT` again.       *)
(*                                                                         *)
(* The host, as macOS is (taken on trust; CI's traces show it): while      *)
(* another process is partway through making or unlinking the name, an     *)
(* `O_CREAT` open can fail with `ENOENT`. Otherwise it makes the file or   *)
(* opens the one there, and an `O_EXCL` one fails with `EEXIST` for a name *)
(* there. The directory is never removed here (fwe's answer then is        *)
(* Linux's `ENOENT`).                                                      *)
(*                                                                         *)
(* Constants, each TRUE as the code is:                                    *)
(*   RetryMissing: `host::openat` tries `ENOENT` again;                    *)
(*   OpenIfThere: `prepare`'s `EEXIST` is followed by the open of what is  *)
(*     there;                                                              *)
(*   OpenIfMade: a make's `EEXIST` is followed by an `O_CREAT` open.       *)
(*                                                                         *)
(* Properties: the open ends as Linux's does, with the file made or opened *)
(* (`LinuxAnswer`); and it ends, the host letting it through at some point *)
(* (`Opens`).                                                              *)
(***************************************************************************)
CONSTANTS RetryMissing, OpenIfThere, OpenIfMade

VARIABLES
    name,     \* the host's directory entry: "absent" or "present"
    other,    \* another process: "idle", "making" or "unlinking" the name
    pc,       \* fwe's open: "look", "prepare", "existing", "make" (O_EXCL),
              \* "open" (O_CREAT), "done"
    found,    \* what the first look saw: "none", "absent" or "present"
    result,   \* "none", "ok", "ENOENT" or "EEXIST"
    seen      \* the host's last answer `host::openat` tried again: "none"
              \* or "ENOENT"

vars == <<name, other, pc, found, result, seen>>

Init ==
    /\ name = "absent" /\ other = "idle" /\ pc = "look" /\ found = "none"
    /\ result = "none" /\ seen = "none"

(* The other processes. *)
OtherBeginsMaking ==
    other = "idle" /\ name = "absent" /\ other' = "making"
    /\ UNCHANGED <<name, pc, found, result, seen>>
OtherMade ==
    other = "making" /\ other' = "idle" /\ name' = "present"
    /\ UNCHANGED <<pc, found, result, seen>>
OtherBeginsUnlinking ==
    other = "idle" /\ name = "present" /\ other' = "unlinking"
    /\ UNCHANGED <<name, pc, found, result, seen>>
OtherUnlinked ==
    other = "unlinking" /\ other' = "idle" /\ name' = "absent"
    /\ UNCHANGED <<pc, found, result, seen>>

(* macOS's window for an answer Linux never gives. *)
Window == other # "idle"

Finish(r) == pc' = "done" /\ result' = r

(* fwe's open: the first look. *)
Look ==
    /\ pc = "look"
    /\ found' = name /\ pc' = "prepare"
    /\ UNCHANGED <<name, other, result, seen>>

(* `prepare`: a make's look again; nothing to look at for an open of what *)
(* was found.                                                             *)
PrepareReady ==
    /\ pc = "prepare" /\ (found = "present" \/ name = "absent")
    /\ pc' = "existing"
    /\ UNCHANGED <<name, other, found, result, seen>>
PrepareFindsMade ==
    /\ pc = "prepare" /\ found = "absent" /\ name = "present"
    /\ IF OpenIfThere THEN pc' = "existing" /\ UNCHANGED result ELSE Finish("EEXIST")
    /\ UNCHANGED <<name, other, found, seen>>
Prepare == PrepareReady \/ PrepareFindsMade

(* The look of `existing`, which chooses the branch. *)
Existing ==
    /\ pc = "existing"
    /\ pc' = IF name = "present" THEN "open" ELSE "make"
    /\ UNCHANGED <<name, other, found, result, seen>>

(* The host's `ENOENT`, which Linux never gives here: tried again where   *)
(* `RetryMissing`, else fwe's answer.                                     *)
Missing ==
    IF RetryMissing
    THEN seen' = "ENOENT" /\ UNCHANGED <<pc, result>>
    ELSE Finish("ENOENT") /\ UNCHANGED seen

(* The make, O_CREAT | O_EXCL. *)
MakeMakes ==
    /\ pc = "make" /\ name = "absent"
    /\ name' = "present" /\ Finish("ok")
    /\ UNCHANGED <<other, found, seen>>
MakeFindsMade ==
    /\ pc = "make" /\ name = "present"
    /\ IF OpenIfMade THEN pc' = "open" /\ UNCHANGED result ELSE Finish("EEXIST")
    /\ UNCHANGED <<name, other, found, seen>>
MakeMissing ==
    /\ pc = "make" /\ Window
    /\ Missing
    /\ UNCHANGED <<name, other, found>>

(* The open, O_CREAT without O_EXCL. *)
OpenOpens ==
    /\ pc = "open"
    /\ name' = "present" /\ Finish("ok")
    /\ UNCHANGED <<other, found, seen>>
OpenMissing ==
    /\ pc = "open" /\ Window
    /\ Missing
    /\ UNCHANGED <<name, other, found>>

Others == OtherBeginsMaking \/ OtherMade \/ OtherBeginsUnlinking \/ OtherUnlinked
Fwe ==
    \/ Look \/ PrepareReady \/ PrepareFindsMade \/ Existing
    \/ MakeMakes \/ MakeFindsMade \/ MakeMissing \/ OpenOpens \/ OpenMissing

Next == Others \/ Fwe \/ UNCHANGED vars

(* The looks and the open are fwe's to take; the host lets an open        *)
(* through at some point however the others go on (strong fairness:      *)
(* `MakeMakes` is enabled only while the name is absent); the others      *)
(* might never act, or make and unlink for ever.                          *)
Spec ==
    /\ Init /\ [][Next]_vars
    /\ WF_vars(Look) /\ WF_vars(Prepare) /\ WF_vars(Existing)
    /\ WF_vars(MakeFindsMade) /\ WF_vars(OpenOpens)
    /\ SF_vars(MakeMakes)

LinuxAnswer == pc = "done" => result = "ok"

Opens == <>(pc = "done")
=============================================================================
