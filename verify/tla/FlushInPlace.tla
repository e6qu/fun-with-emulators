---------------------------- MODULE FlushInPlace ----------------------------
(***************************************************************************)
(* A translated block kept in step with the program's words it was made    *)
(* from, as the program writes them and flushes their line                 *)
(* (crates/native/src/jit.rs: `drop_on`, `moved_in_place`, `translation`). *)
(*                                                                         *)
(* The program's words are moves (`M0`, `M1`: the same register and half,  *)
(* another immediate) or another instruction (`X`). A block is made from   *)
(* them: its source, the words it read, and its translation, each word     *)
(* copied as it is where it is a move into a register of the program's     *)
(* own (the positions `Copied`) and made into other words (an expansion)   *)
(* otherwise. The translator reads the words with the lock let go, then,   *)
(* holding it, places the block only if they are the same still. A flush   *)
(* of the line, holding the lock, keeps the block where its source is the  *)
(* words; changes it in place where every word that changed is a move's    *)
(* immediate whose translation is its copy: each copy written as the word  *)
(* is now, and the source with it; and drops it otherwise, to be made      *)
(* again.                                                                  *)
(*                                                                         *)
(* `NewSource`, as the code is: a change in place sets the block's source  *)
(* to the words (FALSE: it is left as it was).                             *)
(* `CopyOnly`, as the code is: a word is changed in place only where its   *)
(* translation is its copy (FALSE: any move's).                            *)
(*                                                                         *)
(* Property: once the program has flushed what it wrote, the block, if    *)
(* any, stands for its words as they are, as the processor runs them       *)
(* natively.                                                               *)
(***************************************************************************)
CONSTANTS Positions, Copied, NewSource, CopyOnly

M0 == "m0"
M1 == "m1"
X == "x"
Vals == {M0, M1, X}

IsMove(v) == v \in {M0, M1}

\* A word of a translation: the program's word copied, the first of an
\* expansion of it, or an expansion's word overwritten, which stands for
\* none.
Copy(v) == <<"copy", v>>
Expansion(v) == <<"exp", v>>
Broken == <<"broken", "none">>

\* The block's translation of words `src`, a word per position.
Translate(src) ==
    [k \in Positions |-> IF k \in Copied /\ IsMove(src[k]) THEN Copy(src[k]) ELSE Expansion(src[k])]

\* The program word a translation's word stands for.
Meaning(w) == w[2]

VARIABLES
    mem,     \* the program's words
    dirty,   \* each position written since the line was last flushed
    made,    \* whether there is a block
    source,  \* its source
    trans,   \* its translation
    snap,    \* the words the translator read
    tpc      \* the translator: "idle", "read"

vars == <<mem, dirty, made, source, trans, snap, tpc>>

Init ==
    /\ mem \in [Positions -> Vals]
    /\ dirty = [k \in Positions |-> FALSE]
    /\ made = FALSE
    /\ source = mem
    /\ trans = Translate(mem)
    /\ snap = mem
    /\ tpc = "idle"

(* The program writes a word.                                              *)
Write(k, v) ==
    /\ mem[k] # v
    /\ mem' = [mem EXCEPT ![k] = v]
    /\ dirty' = [dirty EXCEPT ![k] = TRUE]
    /\ UNCHANGED <<made, source, trans, snap, tpc>>

(* The translator reads the words, the lock let go.                        *)
Read ==
    /\ tpc = "idle" /\ ~made
    /\ snap' = mem /\ tpc' = "read"
    /\ UNCHANGED <<mem, dirty, made, source, trans>>

(* Holding the lock: placed if the words are the same still, else read     *)
(* again.                                                                  *)
Place ==
    /\ tpc = "read"
    /\ IF snap = mem
       THEN /\ made' = TRUE /\ source' = snap /\ trans' = Translate(snap)
       ELSE UNCHANGED <<made, source, trans>>
    /\ tpc' = "idle"
    /\ UNCHANGED <<mem, dirty, snap>>

Changed == {k \in Positions : source[k] # mem[k]}

InPlace(k) == IsMove(source[k]) /\ IsMove(mem[k]) /\ (CopyOnly => trans[k] = Copy(source[k]))

(* The program flushes the line: the block kept, changed in place or       *)
(* dropped.                                                                *)
Flush ==
    /\ dirty' = [k \in Positions |-> FALSE]
    /\ IF ~made \/ Changed = {}
       THEN UNCHANGED <<made, source, trans>>
       ELSE IF \A k \in Changed : InPlace(k)
       THEN /\ trans' = [k \in Positions |->
                            IF k \notin Changed THEN trans[k]
                            ELSE IF trans[k] = Copy(source[k]) THEN Copy(mem[k]) ELSE Broken]
            /\ source' = IF NewSource THEN mem ELSE source
            /\ UNCHANGED made
       ELSE /\ made' = FALSE /\ UNCHANGED <<source, trans>>
    /\ UNCHANGED <<mem, snap, tpc>>

Next ==
    \/ Read \/ Place \/ Flush
    \/ \E k \in Positions, v \in Vals : Write(k, v)

Spec == Init /\ [][Next]_vars

\* Once flushed, each word of the block stands for the program's.
InStep ==
    made => \A k \in Positions : ~dirty[k] => Meaning(trans[k]) = mem[k]
=============================================================================
