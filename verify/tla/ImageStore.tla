----------------------------- MODULE ImageStore -----------------------------
(***************************************************************************)
(* Prepared images kept and mapped by processes at once                    *)
(* (crates/kernel/src/prepcache.rs: `store_image`, `open_image`;           *)
(* crates/native/src/prepare.rs: `keep_image`, `map_image`). A process     *)
(* that maps a library's code no image of which is kept prepares it, and   *)
(* keeps its pages and stubs as an image with its layout: where its stub   *)
(* regions are, which each process places where its own memory has room,  *)
(* so two processes preparing the same code at once keep images whose     *)
(* pages branch to stubs in different places. A later process maps the     *)
(* pages of the image it finds and places the stub regions where the       *)
(* layout it finds says: a layout of another image than its pages' leaves  *)
(* their branches going to memory that holds no stub there (the spare      *)
(* room after a region's stubs, whose zeros fault as `udf #0`).            *)
(*                                                                         *)
(* Each writer writes its file aside, under a name of its own, and moves   *)
(* it into place (`rename`, one step for the readers). With two files,     *)
(* the image is moved into place first and the layout, an entry of its     *)
(* own, after it; a reader reads the entry, then opens the image. With one *)
(* file, the layout is in the image's file, after its pages and stubs; a   *)
(* reader opens the file, then reads the layout from the file it opened.   *)
(*                                                                         *)
(* Constants:                                                              *)
(*   Writers: the processes preparing the same code at once;               *)
(*   OneFile: the layout is kept in the image's file (TRUE as the code     *)
(*     is).                                                                *)
(*                                                                         *)
(* Property: every image a reader maps, it maps with the layout kept with  *)
(* it (`Matched`).                                                         *)
(***************************************************************************)
CONSTANTS Writers, OneFile

None == "none"

VARIABLES
    pc,       \* each writer: "write", "rename", "layout" or "done"
    image,    \* the writer whose image's file is in place, or None
    inFile,   \* the layout that file holds (one file), or None
    entry,    \* the writer whose layout entry is in place (two files), or None
    rpc,      \* the reader: "look", "open" or "map"
    pages,    \* the pages the reader has open: a writer's, or None
    opened,   \* the layout the file it opened holds (one file), or None
    layout,   \* the layout the reader read: a writer's, or None
    got       \* the (pages, layout) pairs the reader mapped

vars == <<pc, image, inFile, entry, rpc, pages, opened, layout, got>>

Init ==
    /\ pc = [w \in Writers |-> "write"]
    /\ image = None /\ inFile = None /\ entry = None
    /\ rpc = "look" /\ pages = None /\ opened = None /\ layout = None
    /\ got = {}

(* A writer's file, written aside under its own name: no reader sees it. *)
Write(w) ==
    /\ pc[w] = "write" /\ pc' = [pc EXCEPT ![w] = "rename"]
    /\ UNCHANGED <<image, inFile, entry, rpc, pages, opened, layout, got>>

(* Moved into place: the image's file is this writer's, with its layout  *)
(* in it with one file.                                                   *)
Rename(w) ==
    /\ pc[w] = "rename" /\ pc' = [pc EXCEPT ![w] = "layout"]
    /\ image' = w
    /\ inFile' = IF OneFile THEN w ELSE None
    /\ UNCHANGED <<entry, rpc, pages, opened, layout, got>>

(* Two files: the layout's entry, written aside and moved into place.    *)
(* One file: nothing more to keep.                                        *)
Layout(w) ==
    /\ pc[w] = "layout" /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ entry' = IF OneFile THEN entry ELSE w
    /\ UNCHANGED <<image, inFile, rpc, pages, opened, layout, got>>

(* The reader's first look: two files, the layout's entry read; one file, *)
(* the image's file opened.                                               *)
Look ==
    /\ rpc = "look"
    /\ IF OneFile THEN image # None ELSE entry # None
    /\ rpc' = "open"
    /\ IF OneFile
       THEN pages' = image /\ opened' = inFile /\ layout' = layout
       ELSE layout' = entry /\ pages' = pages /\ opened' = opened
    /\ UNCHANGED <<pc, image, inFile, entry, got>>

(* Then: two files, the image's file opened; one file, the layout read    *)
(* from the file opened (what it held when it was opened).                *)
Open ==
    /\ rpc = "open" /\ rpc' = "map"
    /\ IF OneFile
       THEN layout' = opened /\ pages' = pages
       ELSE pages' = image /\ layout' = layout
    /\ UNCHANGED <<pc, image, inFile, entry, opened, got>>

(* The pages mapped, the stub regions placed as the layout says; the     *)
(* reader then maps again, as the next process does.                      *)
Map ==
    /\ rpc = "map" /\ rpc' = "look"
    /\ got' = got \cup {<<pages, layout>>}
    /\ pages' = None /\ opened' = None /\ layout' = None
    /\ UNCHANGED <<pc, image, inFile, entry>>

Next ==
    \/ \E w \in Writers : Write(w) \/ Rename(w) \/ Layout(w)
    \/ Look \/ Open \/ Map

Spec == Init /\ [][Next]_vars

Matched == \A p \in got : p[1] = p[2]

TypeOK ==
    /\ image \in Writers \cup {None} /\ inFile \in Writers \cup {None}
    /\ entry \in Writers \cup {None} /\ opened \in Writers \cup {None}
    /\ pages \in Writers \cup {None} /\ layout \in Writers \cup {None}
=============================================================================
