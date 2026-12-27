------------------------ MODULE Tls13ServerHandshake ------------------------
\* State machine of the TLS 1.3 server handshake
\* (crates/xray-tls/src/tls13_server.rs), reduced to the transitions that
\* carry the two security-relevant guards:
\*
\*   Start --derive handshake keys--> HandshakeKeysDerived
\*   HandshakeKeysDerived --generate encrypted flight--> SentEncryptedHandshake
\*   SentEncryptedHandshake --verify client Finished--> VerifiedClientFinished
\*   VerifiedClientFinished --derive application keys--> Connected
\*
\* Key takeout after derivation (the half-drained phases) is excluded:
\* app_keys records that derivation happened, not that the core still
\* stores the keys.
\*
\* GuardFinished = TRUE models the repaired derive_application_keys guard:
\* application keys and Connected require a verified client Finished.
\* Setting it to FALSE models the shape before the repair, where driver
\* call order was the only guard.
\*
\* GuardHandshakeKeys = TRUE models the generate_encrypted_handshake
\* requirement that handshake keys were derived first. Setting it to FALSE
\* models a missing key-schedule gate.
EXTENDS Naturals

CONSTANTS GuardFinished, GuardHandshakeKeys

States == {"start", "derived", "sent", "verified", "connected"}

VARIABLES state, handshake_keys, verified, app_keys

vars == <<state, handshake_keys, verified, app_keys>>

TypeOK ==
  /\ state \in States
  /\ handshake_keys \in BOOLEAN
  /\ verified \in BOOLEAN
  /\ app_keys \in BOOLEAN

\* The encrypted flight exists only after the handshake keys.
SentImpliesHandshakeKeys ==
  state # "start" => handshake_keys

\* Application keys exist only after the client Finished verified.
AppKeysImplyVerified ==
  app_keys => verified

\* Verification happens only after the encrypted flight.
VerifiedImpliesFlight ==
  verified => state # "start"

\* Connected is reached only for an authenticated client.
ConnectedImpliesVerified ==
  state = "connected" => verified

\* Application keys exist exactly in the Connected phase.
AppKeysOnlyWhenConnected ==
  app_keys => state = "connected"

ConnectedImpliesAppKeys ==
  state = "connected" => app_keys

Init ==
  /\ state = "start"
  /\ handshake_keys = FALSE
  /\ verified = FALSE
  /\ app_keys = FALSE

DeriveHandshakeKeys ==
  /\ state = "start"
  /\ state' = "derived"
  /\ handshake_keys' = TRUE
  /\ UNCHANGED <<verified, app_keys>>

GenerateEncryptedFlight ==
  /\ (state = "derived" \/ (state = "start" /\ ~GuardHandshakeKeys))
  \* The second disjunct exists only for the broken knob: with the
  \* guard present the flight is generated solely from "derived".
  /\ state' = "sent"
  /\ UNCHANGED <<handshake_keys, verified, app_keys>>

VerifyClientFinished ==
  /\ state \in {"sent", "verified"}
  \* Re-verifying in "verified" is a successful no-op, as in the code.
  /\ state' = "verified"
  /\ verified' = TRUE
  /\ UNCHANGED <<handshake_keys, app_keys>>

DeriveApplicationKeys ==
  /\ (state = "verified" \/ (state = "sent" /\ ~GuardFinished))
  \* The second disjunct exists only for the broken knob: with the
  \* guard present application keys derive solely from "verified".
  /\ state' = "connected"
  /\ app_keys' = TRUE
  /\ UNCHANGED <<handshake_keys, verified>>

Quiesce ==
  \* A failed verification leaves the handshake in SentEncryptedHandshake;
  \* Connected is terminal.
  /\ state \in {"sent", "verified", "connected"}
  /\ UNCHANGED vars

Next ==
  \/ DeriveHandshakeKeys
  \/ GenerateEncryptedFlight
  \/ VerifyClientFinished
  \/ DeriveApplicationKeys
  \/ Quiesce

Spec == Init /\ [][Next]_vars

=============================================================================
