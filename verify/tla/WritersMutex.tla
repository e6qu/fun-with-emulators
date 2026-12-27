---------------------------- MODULE WritersMutex ----------------------------
(***************************************************************************)
(* The kernel lock's writers' mutex (crates/kernel/src/fairmutex.rs:       *)
(* `FairMutex::lock`, `lock_slow`, `unlock`, the turnstile).               *)
(*                                                                         *)
(* The mutex's word is free, held, or reserved: free for any thread, and   *)
(* let go reserved for the thread at the turnstile's head. A thread that   *)
(* finds it free takes it (`Want`); one that does not counts itself        *)
(* waiting and looks again, sleeping on the word while it holds what the   *)
(* thread saw, until its wait passes the bound (`Bound`, time passing,     *)
(* which ends its timed sleep). It then queues in the turnstile, in turn;  *)
(* at the head it marks itself starving and takes the mutex free or        *)
(* reserved, sleeping on the word while it is held, with no time limit.    *)
(* Its holder lets it go reserved if a thread is starving, free if not,    *)
(* and wakes the threads sleeping on the word if any thread waits.         *)
(*                                                                         *)
(* `KeepOut`, as the code is: a thread within the bound takes the mutex    *)
(* only free; FALSE: reserved too. `WakeAll`, as the code is: a holder     *)
(* that lets it go reserved, or sees a thread starving, wakes every        *)
(* sleeper; FALSE: one.                                                    *)
(*                                                                         *)
(* A thread's own steps that only the mutex's holder reads (`starving` and *)
(* `waiting` are read in `unlock` alone) are one step with the take they   *)
(* follow, made by the thread that is the holder.                          *)
(*                                                                         *)
(* Properties: one holder at a time, and the word held exactly when a      *)
(* thread holds it; every thread that wants the mutex gets it.             *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Threads, KeepOut, WakeAll

VARIABLES
    word,      \* "free", "held", "reserved"
    starving,  \* 1 while the turnstile's head waits for the mutex
    waiting,   \* the threads in the slow path
    queue,     \* the turnstile: its head holds it, the others wait in turn
    pc,        \* each thread's place
    seen,      \* the word as a thread last saw it, which it sleeps on
    next,      \* what a holder letting the mutex go stores
    all        \* whether it wakes every sleeper

vars == <<word, starving, waiting, queue, pc, seen, next, all>>

Holding == {"took", "held", "letgo"}
Asleep == {"early_zz", "late_zz"}

Init ==
    /\ word = "free" /\ starving = 0 /\ waiting = {} /\ queue = <<>>
    /\ pc = [t \in Threads |-> "idle"]
    /\ seen = [t \in Threads |-> "free"]
    /\ next = [t \in Threads |-> "free"]
    /\ all = [t \in Threads |-> FALSE]

(* The fast path: take it free, or go to the slow path.                   *)
Want(t) ==
    /\ pc[t] = "idle"
    /\ IF word = "free"
       THEN word' = "held" /\ pc' = [pc EXCEPT ![t] = "held"]
       ELSE UNCHANGED word /\ pc' = [pc EXCEPT ![t] = "enter"]
    /\ UNCHANGED <<starving, waiting, queue, seen, next, all>>

Enter(t) ==
    /\ pc[t] = "enter"
    /\ waiting' = waiting \cup {t}
    /\ pc' = [pc EXCEPT ![t] = "early"]
    /\ UNCHANGED <<word, starving, queue, seen, next, all>>

(* Within the bound: take it free (reserved too, if not KeepOut), or      *)
(* sleep on what it saw.                                                  *)
Early(t) ==
    /\ pc[t] = "early"
    /\ IF word = "free" \/ (word = "reserved" /\ ~KeepOut)
       THEN /\ word' = "held" /\ waiting' = waiting \ {t}
            /\ pc' = [pc EXCEPT ![t] = "held"]
            /\ UNCHANGED seen
       ELSE /\ seen' = [seen EXCEPT ![t] = word]
            /\ pc' = [pc EXCEPT ![t] = "early_sleep"]
            /\ UNCHANGED <<word, waiting>>
    /\ UNCHANGED <<starving, queue, next, all>>

(* The host's sleep: only while the word holds what the thread saw.       *)
EarlySleep(t) ==
    /\ pc[t] = "early_sleep"
    /\ pc' = [pc EXCEPT ![t] = IF word = seen[t] THEN "early_zz" ELSE "early"]
    /\ UNCHANGED <<word, starving, waiting, queue, seen, next, all>>

(* The bound passes while the thread waits, awake or asleep (its timed    *)
(* sleep ends).                                                           *)
Bound(t) ==
    /\ pc[t] \in {"early", "early_sleep", "early_zz"}
    /\ pc' = [pc EXCEPT ![t] = "ticket"]
    /\ UNCHANGED <<word, starving, waiting, queue, seen, next, all>>

Ticket(t) ==
    /\ pc[t] = "ticket"
    /\ queue' = Append(queue, t)
    /\ pc' = [pc EXCEPT ![t] = "queued"]
    /\ UNCHANGED <<word, starving, waiting, seen, next, all>>

(* Its turn: the turnstile's head, starving.                              *)
Starve(t) ==
    /\ pc[t] = "queued" /\ queue # <<>> /\ Head(queue) = t
    /\ starving' = 1
    /\ pc' = [pc EXCEPT ![t] = "late"]
    /\ UNCHANGED <<word, waiting, queue, seen, next, all>>

(* At the head: take it free or reserved (no longer starving), or sleep   *)
(* while it is held.                                                      *)
Late(t) ==
    /\ pc[t] = "late"
    /\ IF word # "held"
       THEN /\ word' = "held" /\ starving' = 0
            /\ pc' = [pc EXCEPT ![t] = "took"]
            /\ UNCHANGED seen
       ELSE /\ seen' = [seen EXCEPT ![t] = "held"]
            /\ pc' = [pc EXCEPT ![t] = "late_sleep"]
            /\ UNCHANGED <<word, starving>>
    /\ UNCHANGED <<waiting, queue, next, all>>

LateSleep(t) ==
    /\ pc[t] = "late_sleep"
    /\ pc' = [pc EXCEPT ![t] = IF word = seen[t] THEN "late_zz" ELSE "late"]
    /\ UNCHANGED <<word, starving, waiting, queue, seen, next, all>>

(* The turnstile let go, and the thread no longer waiting.                *)
Leave(t) ==
    /\ pc[t] = "took"
    /\ queue' = Tail(queue)
    /\ waiting' = waiting \ {t}
    /\ pc' = [pc EXCEPT ![t] = "held"]
    /\ UNCHANGED <<word, starving, seen, next, all>>

(* Letting it go: reserved if a thread is starving, free if not; then,    *)
(* if a thread waits, wake the sleepers (or one).                         *)
Look(t) ==
    /\ pc[t] = "held"
    /\ next' = [next EXCEPT ![t] = IF starving = 1 THEN "reserved" ELSE "free"]
    /\ pc' = [pc EXCEPT ![t] = "letgo"]
    /\ UNCHANGED <<word, starving, waiting, queue, seen, all>>

Store(t) ==
    /\ pc[t] = "letgo"
    /\ word' = next[t]
    /\ pc' = [pc EXCEPT ![t] = "waiters"]
    /\ UNCHANGED <<starving, waiting, queue, seen, next, all>>

Waiters(t) ==
    /\ pc[t] = "waiters"
    /\ pc' = [pc EXCEPT ![t] = IF waiting = {} THEN "idle" ELSE "whom"]
    /\ UNCHANGED <<word, starving, waiting, queue, seen, next, all>>

Whom(t) ==
    /\ pc[t] = "whom"
    /\ all' = [all EXCEPT ![t] = WakeAll /\ (next[t] = "reserved" \/ starving = 1)]
    /\ pc' = [pc EXCEPT ![t] = "wake"]
    /\ UNCHANGED <<word, starving, waiting, queue, seen, next>>

Awake(p) == IF p = "early_zz" THEN "early" ELSE "late"

Wake(t) ==
    /\ pc[t] = "wake"
    /\ LET sleepers == {u \in Threads : pc[u] \in Asleep}
       IN IF all[t] \/ sleepers = {}
          THEN pc' = [u \in Threads |->
                        IF u = t THEN "idle"
                        ELSE IF u \in sleepers THEN Awake(pc[u]) ELSE pc[u]]
          ELSE \E s \in sleepers :
                 pc' = [pc EXCEPT ![t] = "idle", ![s] = Awake(pc[s])]
    /\ UNCHANGED <<word, starving, waiting, queue, seen, next, all>>

Step(t) ==
    \/ Enter(t) \/ Early(t) \/ EarlySleep(t) \/ Bound(t) \/ Ticket(t)
    \/ Starve(t) \/ Late(t) \/ LateSleep(t) \/ Leave(t)
    \/ Look(t) \/ Store(t) \/ Waiters(t) \/ Whom(t) \/ Wake(t)

Next == \E t \in Threads : Want(t) \/ Step(t)

(* Every step but wanting the mutex, which the program might never do:    *)
(* the host runs each thread, and the bound passes in a wait that lasts.  *)
Fair == \A t \in Threads : WF_vars(Step(t)) /\ WF_vars(Bound(t))

Spec == Init /\ [][Next]_vars /\ Fair

OneHolder ==
    /\ Cardinality({t \in Threads : pc[t] \in Holding}) <= 1
    /\ (word = "held") <=> (\E t \in Threads : pc[t] \in Holding)

Gets == \A t \in Threads : pc[t] = "enter" ~> pc[t] = "held"
=============================================================================
