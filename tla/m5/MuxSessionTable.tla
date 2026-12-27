------------------------ MODULE MuxSessionTable ------------------------
\* Session-table ownership for one mux tunnel
\* (crates/xray-proxy/src/handler/mux_common.rs, ServerShared).
\*
\* The table maps a client-allocated session ID to the latest registration's
\* owner token. A duplicate New replaces the entry and detaches the previous
\* relay; End and remove-if-owner clear it; kill() clears the table and
\* latches the tunnel dead.
\*
\* GuardFate = TRUE models the repaired register_session guard: a new
\* registration is refused once the tunnel is dead. GuardFate = FALSE models
\* the shape before the repair, where a writer-failure kill() racing a New
\* frame could insert a live entry after the table was cleared.
EXTENDS Naturals

CONSTANTS GuardFate

IDs == {1, 2}
Owners == 0..2
None == 3
Fates == {"alive", "dead", "severed"}

VARIABLES sessions, nextOwner, fate

vars == <<sessions, nextOwner, fate>>

TypeOK ==
  /\ sessions \in [IDs -> Owners \cup {None}]
  /\ nextOwner \in 0..3
  /\ fate \in Fates

\* No session may remain (or be inserted) after teardown completed.
NoSessionWhenDead ==
  fate = "dead" => \A id \in IDs : sessions[id] = None

\* Every live owner token was minted by an earlier registration.
OwnerBelowNext ==
  \A id \in IDs : sessions[id] = None \/ sessions[id] < nextOwner

Init ==
  /\ sessions = [id \in IDs |-> None]
  /\ nextOwner = 0
  /\ fate = "alive"

Register(id) ==
  /\ (GuardFate => fate = "alive")
  /\ nextOwner < 3
  /\ sessions' = [sessions EXCEPT ![id] = nextOwner]
  /\ nextOwner' = nextOwner + 1
  /\ UNCHANGED fate

End(id) ==
  /\ sessions' = [sessions EXCEPT ![id] = None]
  /\ UNCHANGED <<nextOwner, fate>>

RemoveIfOwner(id, owner) ==
  /\ (sessions[id] = owner \/ sessions[id] = None)
  /\ sessions' = [sessions EXCEPT ![id] = None]
  /\ UNCHANGED <<nextOwner, fate>>

Kill ==
  /\ fate' = "dead"
  /\ sessions' = [id \in IDs |-> None]
  /\ UNCHANGED nextOwner

Sever ==
  /\ fate' = "severed"
  /\ UNCHANGED <<sessions, nextOwner>>

Spec ==
  Init
  /\ [][\E id \in IDs :
        Register(id)
        \/ End(id)
        \/ \E owner \in Owners : RemoveIfOwner(id, owner)
        \/ Kill
        \/ Sever]_vars

=============================================================================
