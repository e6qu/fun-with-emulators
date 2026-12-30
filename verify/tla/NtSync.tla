------------------------------- MODULE NtSync --------------------------------
(***************************************************************************)
(* Linux's NT synchronization objects (`/dev/ntsync`) between fwe's       *)
(* processes (crates/kernel/src/ntsync.rs).                               *)
(*                                                                         *)
(* An object's state is a word of its own memory, which every process     *)
(* holding the object maps; its instance's waiters' slots are in the      *)
(* instance's memory, under one lock of it, which a process takes over    *)
(* from a holder that has died (procstore.rs: `hold_word`). Every change  *)
(* of an object is one store under the lock.                              *)
(*                                                                         *)
(* A waiter takes what it waits for under the lock if it can (any one of  *)
(* its objects, or all of them, one store each). Otherwise it marks its   *)
(* slot waiting, still under the lock, lets go, and sleeps while its slot *)
(* says waiting (a shared host address wait on the slot's word). A post   *)
(* (a semaphore released, an event set or pulsed, a mutex let go) serves  *)
(* the waiting slots in turn, under the lock: each whose waiter is alive  *)
(* and can have what it waits for now gets it, taken for it, and is       *)
(* marked done, as Linux's driver hands objects to its waiters; a wait    *)
(* for all of objects the poster's process does not all map is marked    *)
(* woken instead, for its waiter to try again. Asleep,                    *)
(* a waiter looks at its objects again at the end of each slice (without  *)
(* the lock), and tries again under it if what it waits for is there; a  *)
(* waiter that tries again, or whose wait ends (a timeout, a signal),     *)
(* looks at its slot under the lock first: one marked done was served.    *)
(*                                                                         *)
(* Any thread can die at any step (the host's SIGKILL, from outside fwe), *)
(* holding the lock or not: a poster between its store and the end of    *)
(* its serving leaves waiters unserved, which their next slice lets go.   *)
(*                                                                         *)
(* `ArmUnderLock`, `ServeAll`, `Recheck`, `LookFirst`, as the code is;    *)
(* FALSE: the waiter marks its slot after letting go of the lock; a post  *)
(* looks at the first waiting slot only; a sleeper looks again only when  *)
(* served; a waiter trying again takes what is there without looking at   *)
(* its slot.                                                               *)
(*                                                                         *)
(* Properties: no live waiter sleeps unserved while what it waits for is  *)
(* there to take, no one holds the lock and no poster died serving        *)
(* (`Prompt`); each live sleeper whose objects are there to take stops    *)
(* sleeping, or they stop being there (`Eventual`); a wait takes what it  *)
(* waits for once at most (`Once`); each object's count is its posts less *)
(* its takes, within 0 and its maximum (`Conserved`).                     *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS ArmUnderLock, ServeAll, Recheck, LookFirst, Posts

Objs == {"o1", "o2"}
Max == 1
Waiters == {"any", "all"}       \* "any" waits for one of Objs, "all" for both
Poster == "post"
Threads == Waiters \cup {Poster}
Order == <<"o1", "o2">>         \* the order a wait for any looks in
ServeOrder == <<"all", "any">>  \* the order a post serves slots in

VARIABLES
    count,    \* each object's count
    lock,     \* "free", a thread, or "dead" (its holder died holding it)
    slot,     \* each waiter's slot: "free", "waiting", "woken", "done" (served)
    pc,       \* each thread's step
    alive,    \* each thread: not dead
    posted,   \* each object's posts
    taken,    \* each object's takes
    left,     \* posts the poster has yet to make
    target,   \* the object the poster posts now
    seen,     \* how many slots the poster's serving has looked at
    want,     \* each waiter's objects yet to take, once it found them there
    wins      \* each waiter's takes of what it waits for: by itself or served

vars == <<count, lock, slot, pc, alive, posted, taken, left, target, seen, want, wins>>

Init ==
    /\ count = [o \in Objs |-> 0]
    /\ lock = "free"
    /\ slot = [w \in Waiters |-> "free"]
    /\ pc = [t \in Threads |-> IF t = Poster THEN "idle" ELSE "start"]
    /\ alive = [t \in Threads |-> TRUE]
    /\ posted = [o \in Objs |-> 0]
    /\ taken = [o \in Objs |-> 0]
    /\ left = Posts
    /\ target = "o1"
    /\ seen = 0
    /\ want = [w \in Waiters |-> {}]
    /\ wins = [w \in Waiters |-> 0]

(* What waiter `w` can take now, and what it takes. *)
Ready(w) ==
    IF w = "any" THEN \E o \in Objs : count[o] > 0
    ELSE \A o \in Objs : count[o] > 0
FirstReady == IF count[Order[1]] > 0 THEN Order[1] ELSE Order[2]
Takes(w) == IF w = "any" THEN {FirstReady} ELSE Objs

(* A thread takes the lock: free, or over from a dead holder.             *)
TakeLock(t) == alive[t] /\ lock \in {"free", "dead"} /\ lock' = t

(* --- the poster: lock, store, serve, let go ----------------------------- *)

PostLock ==
    /\ pc[Poster] = "idle" /\ left > 0
    /\ TakeLock(Poster)
    /\ \E o \in Objs : target' = o
    /\ pc' = [pc EXCEPT ![Poster] = "locked"]
    /\ UNCHANGED <<count, slot, alive, posted, taken, left, seen, want, wins>>

(* One store: the count up, or nothing for a full object.                 *)
PostStore ==
    /\ pc[Poster] = "locked" /\ alive[Poster] /\ lock = Poster
    /\ IF count[target] < Max
       THEN /\ count' = [count EXCEPT ![target] = @ + 1]
            /\ posted' = [posted EXCEPT ![target] = @ + 1]
            /\ pc' = [pc EXCEPT ![Poster] = "serving"]
       ELSE /\ pc' = [pc EXCEPT ![Poster] = "served"]
            /\ UNCHANGED <<count, posted>>
    /\ seen' = 0
    /\ UNCHANGED <<lock, slot, alive, taken, left, target, want, wins>>

(* The next slot in turn: served if waiting, its waiter alive and what it *)
(* waits for there; a wait for all, which the poster might not see whole, *)
(* marked woken instead. Without `ServeAll`, the first is the last looked *)
(* at.                                                                     *)
Serve(w) ==
    /\ count' = [o \in Objs |-> IF o \in Takes(w) THEN count[o] - 1 ELSE count[o]]
    /\ taken' = [o \in Objs |-> IF o \in Takes(w) THEN taken[o] + 1 ELSE taken[o]]
    /\ slot' = [slot EXCEPT ![w] = "done"]
    /\ wins' = [wins EXCEPT ![w] = @ + 1]

PostServeOne ==
    /\ pc[Poster] = "serving" /\ alive[Poster] /\ lock = Poster
    /\ seen < Len(ServeOrder)
    /\ LET w == ServeOrder[seen + 1] IN
       IF slot[w] = "waiting" /\ alive[w]
       THEN \/ Ready(w) /\ Serve(w)
            \/ /\ ~Ready(w) /\ w = "any"
               /\ UNCHANGED <<count, taken, slot, wins>>
            \/ /\ w = "all"
               /\ slot' = [slot EXCEPT ![w] = "woken"]
               /\ UNCHANGED <<count, taken, wins>>
       ELSE UNCHANGED <<count, taken, slot, wins>>
    /\ seen' = IF ServeAll THEN seen + 1 ELSE Len(ServeOrder)
    /\ UNCHANGED <<lock, pc, alive, posted, left, target, want>>

PostServed ==
    /\ pc[Poster] = "serving" /\ alive[Poster] /\ lock = Poster
    /\ seen = Len(ServeOrder)
    /\ pc' = [pc EXCEPT ![Poster] = "served"]
    /\ UNCHANGED <<count, lock, slot, alive, posted, taken, left, target, seen, want, wins>>

PostLetGo ==
    /\ pc[Poster] = "served" /\ alive[Poster] /\ lock = Poster
    /\ lock' = "free"
    /\ left' = left - 1
    /\ pc' = [pc EXCEPT ![Poster] = "idle"]
    /\ UNCHANGED <<count, slot, alive, posted, taken, target, seen, want, wins>>

(* --- a waiter: lock, take or mark its slot, let go, sleep, again ------- *)

WaitLock(w) ==
    /\ pc[w] \in {"start", "again"}
    /\ TakeLock(w)
    /\ pc' = [pc EXCEPT ![w] = "trying"]
    /\ UNCHANGED <<count, slot, alive, posted, taken, left, target, seen, want, wins>>

(* Served meanwhile (its slot looked at first, with `LookFirst`): done.   *)
WaitServedMeanwhile(w) ==
    /\ pc[w] = "trying" /\ alive[w] /\ lock = w /\ slot[w] = "done" /\ LookFirst
    /\ slot' = [slot EXCEPT ![w] = "free"]
    /\ lock' = "free"
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<count, alive, posted, taken, left, target, seen, want, wins>>

Looked(w) == LookFirst => slot[w] # "done"

(* What it waits for is there: to take, one store each.                   *)
WaitFound(w) ==
    /\ pc[w] = "trying" /\ alive[w] /\ lock = w /\ Looked(w) /\ Ready(w)
    /\ want' = [want EXCEPT ![w] = Takes(w)]
    /\ pc' = [pc EXCEPT ![w] = "taking"]
    /\ UNCHANGED <<count, lock, slot, alive, posted, taken, left, target, seen, wins>>

WaitTakeOne(w) ==
    /\ pc[w] = "taking" /\ alive[w] /\ lock = w
    /\ \E o \in want[w] :
        /\ count' = [count EXCEPT ![o] = @ - 1]
        /\ taken' = [taken EXCEPT ![o] = @ + 1]
        /\ want' = [want EXCEPT ![w] = @ \ {o}]
    /\ UNCHANGED <<lock, slot, pc, alive, posted, left, target, seen, wins>>

WaitDone(w) ==
    /\ pc[w] = "taking" /\ alive[w] /\ lock = w /\ want[w] = {}
    /\ slot' = [slot EXCEPT ![w] = "free"]
    /\ wins' = [wins EXCEPT ![w] = @ + 1]
    /\ lock' = "free"
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<count, alive, posted, taken, left, target, seen, want>>

(* Not there: its slot marked waiting under the lock (`ArmUnderLock`), or *)
(* after letting go.                                                       *)
WaitArm(w) ==
    /\ pc[w] = "trying" /\ alive[w] /\ lock = w /\ Looked(w) /\ ~Ready(w)
    /\ IF ArmUnderLock
       THEN /\ slot' = [slot EXCEPT ![w] = "waiting"]
            /\ pc' = [pc EXCEPT ![w] = "armed"]
       ELSE /\ pc' = [pc EXCEPT ![w] = "toarm"]
            /\ UNCHANGED slot
    /\ lock' = "free"
    /\ UNCHANGED <<count, alive, posted, taken, left, target, seen, want, wins>>

(* Asleep (its slot marked first, without `ArmUnderLock`): served, it is  *)
(* done; woken, or at a slice's end finding what it waits for there       *)
(* (`Recheck`), it tries again.                                            *)
WaitSleep(w) ==
    /\ alive[w]
    /\ \/ /\ pc[w] = "toarm"
          /\ slot' = [slot EXCEPT ![w] = "waiting"]
          /\ pc' = [pc EXCEPT ![w] = "armed"]
       \/ /\ pc[w] = "armed" /\ slot[w] = "done"
          /\ slot' = [slot EXCEPT ![w] = "free"]
          /\ pc' = [pc EXCEPT ![w] = "done"]
       \/ /\ pc[w] = "armed"
          /\ slot[w] = "woken" \/ (slot[w] = "waiting" /\ Recheck /\ Ready(w))
          /\ pc' = [pc EXCEPT ![w] = "again"]
          /\ UNCHANGED slot
    /\ UNCHANGED <<count, lock, alive, posted, taken, left, target, seen, want, wins>>

(* A timeout or a signal: under the lock, served (done), or its slot let  *)
(* go.                                                                     *)
WaitEnds(w) ==
    /\ pc[w] = "armed"
    /\ TakeLock(w)
    /\ pc' = [pc EXCEPT ![w] = "ending"]
    /\ UNCHANGED <<count, slot, alive, posted, taken, left, target, seen, want, wins>>

WaitEnded(w) ==
    /\ pc[w] = "ending" /\ alive[w] /\ lock = w
    /\ slot' = [slot EXCEPT ![w] = "free"]
    /\ lock' = "free"
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<count, alive, posted, taken, left, target, seen, want, wins>>

(* --- deaths -------------------------------------------------------------- *)

Die(t) ==
    /\ alive[t] /\ pc[t] # "done"
    /\ alive' = [alive EXCEPT ![t] = FALSE]
    /\ lock' = IF lock = t THEN "dead" ELSE lock
    /\ UNCHANGED <<count, slot, pc, posted, taken, left, target, seen, want, wins>>

(* A dead waiter's slot, freed by a process that looks (its owner gone).  *)
Reap(w) ==
    /\ ~alive[w] /\ slot[w] # "free"
    /\ slot' = [slot EXCEPT ![w] = "free"]
    /\ UNCHANGED <<count, lock, pc, alive, posted, taken, left, target, seen, want, wins>>

Next ==
    \/ PostLock \/ PostStore \/ PostServeOne \/ PostServed \/ PostLetGo
    \/ \E w \in Waiters :
        \/ WaitLock(w) \/ WaitServedMeanwhile(w) \/ WaitFound(w) \/ WaitTakeOne(w)
        \/ WaitDone(w) \/ WaitArm(w) \/ WaitSleep(w) \/ WaitEnds(w) \/ WaitEnded(w)
        \/ Reap(w)
    \/ \E t \in Threads : Die(t)

(* A live waiter goes on with what it can do: it is never kept waiting by *)
(* the scheduler alone (its timeout is a choice, not a duty).             *)
Fairness ==
    \A w \in Waiters :
        /\ WF_vars(WaitLock(w)) /\ WF_vars(WaitServedMeanwhile(w))
        /\ WF_vars(WaitFound(w)) /\ WF_vars(WaitTakeOne(w)) /\ WF_vars(WaitDone(w))
        /\ WF_vars(WaitArm(w)) /\ WF_vars(WaitSleep(w))

Spec == Init /\ [][Next]_vars /\ Fairness

(* A poster that died between its store and the end of its serving.      *)
PostCut == ~alive[Poster] /\ pc[Poster] = "serving"

Sleeping(w) == alive[w] /\ pc[w] = "armed" /\ slot[w] = "waiting"

Prompt ==
    (lock = "free" /\ ~PostCut) => \A w \in Waiters : Sleeping(w) => ~Ready(w)

Eventual ==
    \A w \in Waiters :
        (Sleeping(w) /\ Ready(w)) ~> (~Sleeping(w) \/ ~Ready(w))

Once == \A w \in Waiters : wins[w] <= 1

Conserved ==
    \A o \in Objs : count[o] \in 0..Max /\ count[o] + taken[o] = posted[o]
=============================================================================
