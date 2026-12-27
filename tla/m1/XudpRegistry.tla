------------------------ MODULE XudpRegistry ------------------------
\* State machine of the XUDP upstream registry
\* (crates/xray-proxy/src/handler/xudp_registry.rs, plus the mount path in
\* mux_udp.rs), as repaired: mount tokens and generation-checked detach.
\*
\* Abstraction: a mount token and a route generation are represented by the
\* id of the session slot that owns them. That keeps every discriminator the
\* code tests (entry.mount == mount, route.generation == generation) while
\* staying finite: each slot mounts at most once, so a slot id identifies one
\* mount and one route for the whole run.
\*
\* GuardDetach = TRUE models the repaired detach (only the current route
\* generation may move the entry to Expiring). GuardDetach = FALSE models the
\* shape without that check, to show the repair is what keeps the register
\* consistent.
EXTENDS Naturals

CONSTANT GuardDetach

Slots == {1, 2}

Phases == {"idle", "mounting", "active", "winding", "ended"}
Statuses == {"absent", "init", "active", "expiring"}
Owners == {0} \cup Slots

VARIABLES entry, phase

vars == <<entry, phase>>

TypeOK ==
  /\ entry.status \in Statuses
  /\ entry.mount \in Owners
  /\ entry.route \in Owners
  /\ entry.up \in {0, 1}
  /\ phase \in [Slots -> Phases]

\* --- initial state --------------------------------------------------

Init ==
  /\ entry = [status |-> "absent", mount |-> 0, route |-> 0, up |-> 0]
  /\ phase = [i \in Slots |-> "idle"]

\* --- transitions ----------------------------------------------------

BeginMountNew(s) ==
  \* begin_mount with no entry: insert an Initializing placeholder.
  /\ phase[s] = "idle"
  /\ entry.status = "absent"
  /\ entry' = [status |-> "init", mount |-> s, route |-> 0, up |-> 0]
  /\ phase' = [phase EXCEPT ![s] = "mounting"]

BeginMountInitializing(s) ==
  \* begin_mount while a concurrent mount still dispatches: the session ends.
  /\ phase[s] = "idle"
  /\ entry.status = "init"
  /\ UNCHANGED entry
  /\ phase' = [phase EXCEPT ![s] = "ended"]

BeginMountHit(s) ==
  \* begin_mount on an Active entry: the newcomer takes the route away from
  \* its owner (the owner winds down) and keeps the upstream for reuse.
  /\ phase[s] = "idle"
  /\ entry.status = "active"
  /\ entry' = [status |-> "init", mount |-> s, route |-> 0, up |-> entry.up]
  /\ phase' = [i \in Slots |->
        IF i = s THEN "mounting"
        ELSE IF i = entry.route THEN "winding"
        ELSE phase[i]]

BeginMountRevive(s) ==
  \* begin_mount on an Expiring entry: no route is left to evict.
  /\ phase[s] = "idle"
  /\ entry.status = "expiring"
  /\ entry' = [status |-> "init", mount |-> s, route |-> 0, up |-> entry.up]
  /\ phase' = [phase EXCEPT ![s] = "mounting"]

ActivateOwn(s) ==
  \* activate with a matching token: record the upstream and route.
  /\ phase[s] = "mounting"
  /\ entry.status = "init"
  /\ entry.mount = s
  /\ entry' = [status |-> "active", mount |-> s, route |-> s, up |-> 1]
  /\ phase' = [phase EXCEPT ![s] = "active"]

ActivateRejected(s) ==
  \* activate with a stale token: the placeholder is gone or re-claimed.
  \* A rejected mount never writes the entry.
  /\ phase[s] = "mounting"
  /\ ~(entry.status = "init" /\ entry.mount = s)
  /\ UNCHANGED entry
  /\ phase' = [phase EXCEPT ![s] = "ended"]

MountFailedRemove(s) ==
  \* remove when the dial failed: drop this mount's own placeholder.
  /\ phase[s] = "mounting"
  /\ entry.status = "init"
  /\ entry.mount = s
  /\ entry' = [status |-> "absent", mount |-> 0, route |-> 0, up |-> 0]
  /\ phase' = [phase EXCEPT ![s] = "ended"]

Detach(s) ==
  \* detach_if_owner from the relay that winds down. With GuardDetach only
  \* the generation still holding the route may hand the upstream over;
  \* without it, any straggler clears whatever route is registered.
  /\ phase[s] \in {"active", "winding"}
  /\ entry' = IF GuardDetach
               THEN (IF entry.route = s
                       THEN [entry EXCEPT !.route = 0, !.status = "expiring"]
                       ELSE entry)
               ELSE [entry EXCEPT !.route = 0, !.status = "expiring"]
  /\ phase' = [phase EXCEPT ![s] = "ended"]

Sweep ==
  \* sweep: the Expiring deadline passed, so the entry is dropped.
  /\ entry.status = "expiring"
  /\ entry' = [status |-> "absent", mount |-> 0, route |-> 0, up |-> 0]
  /\ UNCHANGED phase

Quiesce ==
  \* Every session is over and the entry is gone: the run is complete.
  /\ entry.status = "absent"
  /\ \A i \in Slots: phase[i] = "ended"
  /\ UNCHANGED vars

Next ==
  \/ BeginMountNew(1)
  \/ BeginMountNew(2)
  \/ BeginMountInitializing(1)
  \/ BeginMountInitializing(2)
  \/ BeginMountHit(1)
  \/ BeginMountHit(2)
  \/ BeginMountRevive(1)
  \/ BeginMountRevive(2)
  \/ ActivateOwn(1)
  \/ ActivateOwn(2)
  \/ ActivateRejected(1)
  \/ ActivateRejected(2)
  \/ MountFailedRemove(1)
  \/ MountFailedRemove(2)
  \/ Detach(1)
  \/ Detach(2)
  \/ Sweep
  \/ Quiesce

Spec == Init /\ [][Next]_vars

\* --- rules the business relies on -----------------------------------

\* R1: at most one session serves the Global ID at a time, so two relays
\* can never write the same upstream concurrently.
AtMostOneOwner ==
  \A i, j \in Slots: phase[i] = "active" /\ phase[j] = "active" => i = j

\* R2: an entry that carries data always has an upstream to carry it.
LiveHasUpstream ==
  entry.status \in {"active", "expiring"} => entry.up = 1

\* R3: an active session's route is the one registered for the Global ID.
ActiveOwnsRoute ==
  \A i \in Slots:
    phase[i] = "active" => (entry.status = "active" /\ entry.route = i)

\* R4: an Initializing placeholder always belongs to an in-flight mount,
\* so a later New cannot claim it.
PlaceholderOwned ==
  entry.status = "init" =>
    \E i \in Slots: phase[i] = "mounting" /\ entry.mount = i

\* R5: a session that winds down no longer holds the registered route.
WindingDetached ==
  \A i \in Slots: phase[i] = "winding" => entry.route # i

=====================================================================
