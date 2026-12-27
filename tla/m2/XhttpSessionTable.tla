------------------------ MODULE XhttpSessionTable ------------------------
\* State machine of one XHTTP session-table slot
\* (crates/xray-transport/src/xhttp/server.rs, `step`).
\*
\* The slot has three live phases: Unconnected (uploads registered, no GET),
\* Connected (a GET owns the download), and Expired (a GET-end tombstone).
\* Every phase carries the generation it was written under, and every late
\* event names the generation it belongs to.
\*
\* GuardEnd = TRUE models the repaired download-end guard: only the GET that
\* owns the slot may tombstone it. GuardReap = TRUE models the repaired
\* reaper guards: a reaper only deletes the generation it was armed for.
\* Setting either constant to FALSE models the shape before the repair.
EXTENDS Naturals

CONSTANTS GuardEnd, GuardReap

Gens == 1..3
Phases == {"absent", "unconnected", "connected", "expired"}

VARIABLES slot, live, wanted

vars == <<slot, live, wanted>>

TypeOK ==
  /\ slot.phase \in Phases
  /\ slot.gen \in 0..3
  /\ live \in 0..3
  /\ wanted \in 0..3

\* The generation field is zero exactly when the slot is absent.
GenMatchesPhase ==
  (slot.phase = "absent") <=> (slot.gen = 0)

\* The slot the table owes the session is present: a stale reaper that
\* deletes a newer slot leaves `wanted` non-zero with no slot to hold it.
SlotPresentWhenWanted ==
  wanted # 0 => slot.phase # "absent"

\* A tombstone and a live download cannot coexist: a stale GET-end that
\* tombstones a newer download leaves `live` set.
NoTombstoneWithLiveDownload ==
  slot.phase = "expired" => live = 0

\* A connected slot is owned by the live download.
ConnectedOwnsLive ==
  slot.phase = "connected" => live = slot.gen

\* Only a connected slot can carry a live download.
UnconnectedHasNoLive ==
  slot.phase = "unconnected" => live = 0

\* A tombstone is the slot the session is waiting to reap or replace.
ExpiredOwnsWanted ==
  slot.phase = "expired" => wanted = slot.gen

\* Nothing is owed when the slot is absent.
AbsentHasNoWanted ==
  slot.phase = "absent" => wanted = 0

\* --- initial state --------------------------------------------------

Init ==
  /\ slot = [phase |-> "absent", gen |-> 0]
  /\ live = 0
  /\ wanted = 0

\* --- transitions ----------------------------------------------------

\* An upload with no slot creates the Unconnected phase. Later uploads are
\* admitted into the same queue and never rewrite the slot.
Upload(g) ==
  /\ slot.phase = "absent"
  /\ slot' = [phase |-> "unconnected", gen |-> g]
  /\ wanted' = g
  /\ UNCHANGED live

UploadExisting ==
  /\ slot.phase # "absent"
  /\ UNCHANGED vars

\* A download GET always takes ownership: absent becomes Connected,
\* Unconnected becomes Connected, Connected is replaced by the newest GET,
\* and a tombstone is cleared with a fresh queue.
DownloadStarted(g) ==
  /\ slot' = [phase |-> "connected", gen |-> g]
  /\ live' = g
  /\ wanted' = g

\* A download end only tombstones the GET that owns the slot. The broken
\* shape tombstones any Connected slot while leaving the newer download
\* live.
DownloadEnded(g) ==
  /\ slot.phase = "connected"
  /\ (GuardEnd => (slot.gen = g /\ live = g))
  /\ \E h \in Gens:
       /\ slot' = [phase |-> "expired", gen |-> h]
       /\ wanted' = h
  /\ live' = IF slot.gen = g /\ live = g THEN 0 ELSE live

\* The pre-GET reaper only deletes the Unconnected generation it was armed
\* for. The broken shape deletes any Unconnected slot and therefore leaves
\* the slot the session still owes absent.
PreGetReaper(g) ==
  /\ slot.phase = "unconnected"
  /\ (GuardReap => slot.gen = g)
  /\ slot' = [phase |-> "absent", gen |-> 0]
  /\ wanted' = IF slot.gen = g THEN 0 ELSE wanted
  /\ UNCHANGED live

\* The tombstone reaper has the same generation guard.
TombstoneReaper(g) ==
  /\ slot.phase = "expired"
  /\ (GuardReap => slot.gen = g)
  /\ slot' = [phase |-> "absent", gen |-> 0]
  /\ wanted' = IF slot.gen = g THEN 0 ELSE wanted
  /\ UNCHANGED live

Quiesce ==
  /\ slot.phase = "absent"
  /\ live = 0
  /\ wanted = 0
  /\ UNCHANGED vars

Next ==
  \/ \E g \in Gens: Upload(g)
  \/ UploadExisting
  \/ \E g \in Gens: DownloadStarted(g)
  \/ \E g \in Gens: DownloadEnded(g)
  \/ \E g \in Gens: PreGetReaper(g)
  \/ \E g \in Gens: TombstoneReaper(g)
  \/ Quiesce

Spec == Init /\ [][Next]_vars

=============================================================================
