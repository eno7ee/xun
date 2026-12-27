---------------------- MODULE VisionFilter -----------------------
\* State machine of the Vision inner-TLS detector
\* (crates/xray-proxy/src/handler/vision/filter.rs), fed one read chunk at
\* a time. The ServerHello record starts the stream, and its layout fixes
\* the offsets the filter reads (tests in the same file assert them):
\*   cipher suite        record[76..78]
\*   supported_versions  record[81..87]
\*   cipher parse gate   record length >= 79
\*
\* Cumulative = TRUE models the repair: bytes accumulate across chunks, so
\* the cipher parse and the marker search see the whole record. Cumulative =
\* FALSE models the shape before it, where each chunk was inspected alone.
\*
\* A chunk never crosses the record end here, and the first chunk carries
\* the 6-byte record header: shorter first reads are a documented limit the
\* filter shares with xray-core and are out of this model's scope.
EXTENDS Naturals

CONSTANT Cumulative

RecordLengths == {55, 78, 79, 86, 87, 127}

VARIABLES rl, aead, pos, budget, xtls, frozen, cipherSeen, markerSeen

vars == <<rl, aead, pos, budget, xtls, frozen, cipherSeen, markerSeen>>

TypeOK ==
  /\ rl \in RecordLengths
  /\ aead \in BOOLEAN
  /\ pos \in 0..rl
  /\ budget \in 0..8
  /\ xtls \in BOOLEAN
  /\ frozen \in BOOLEAN
  /\ cipherSeen \in BOOLEAN
  /\ markerSeen \in BOOLEAN

\* --- initial state --------------------------------------------------

Init ==
  /\ rl \in RecordLengths
  /\ aead \in BOOLEAN
  /\ pos = 0
  /\ budget = 8
  /\ xtls = FALSE
  /\ frozen = FALSE
  /\ cipherSeen = FALSE
  /\ markerSeen = FALSE

\* --- transitions ----------------------------------------------------

Feed(k) ==
  \* One read chunk of k bytes, starting at pos.
  /\ ~frozen
  /\ budget > 0
  /\ k \in 1..(rl - pos)
  /\ (pos > 0 \/ k >= 6)
  /\ LET newPos == pos + k
         gate == rl >= 79
         cipherNow == IF Cumulative
                        THEN gate /\ newPos >= 78
                        ELSE gate /\ pos <= 76 /\ newPos >= 78
         markerNow == IF Cumulative
                        THEN newPos >= 87
                        ELSE pos <= 81 /\ newPos >= 87
         cipherAfter == cipherSeen \/ cipherNow
         markerAfter == markerSeen \/ markerNow
         hit == markerAfter
         done == newPos = rl
     IN /\ pos' = newPos
        /\ cipherSeen' = cipherAfter
        /\ markerSeen' = markerAfter
        /\ xtls' = IF hit THEN (aead /\ cipherAfter) ELSE xtls
        /\ frozen' = (hit \/ done)
        /\ budget' = IF (hit \/ done) THEN 0 ELSE budget - 1
        /\ UNCHANGED rl
        /\ UNCHANGED aead

Stall ==
  \* The filter stopped: decided, or out of chunk budget.
  /\ frozen \/ budget = 0
  /\ UNCHANGED vars

Next == (\E k \in 1..rl: Feed(k)) \/ Stall

Spec == Init /\ [][Next]_vars

\* --- rules the business relies on -----------------------------------

\* R1: a decided record is judged the same however the reads split it.
\* A TLS 1.3 AEAD ServerHello enables direct copy; anything else does not.
SplitInvariant ==
  frozen => xtls = (rl >= 87 /\ aead)

\* R2: a decision comes with the inspection budget spent.
DecidedStopsInspection ==
  frozen => budget = 0

\* R3: direct copy is only ever enabled by a decision.
EnableNeedsDecision ==
  xtls => frozen

\* R4: a decided non-TLS-1.3 record never enables direct copy.
EnabledOnlyForAead ==
  frozen /\ ~aead => ~xtls

=====================================================================
