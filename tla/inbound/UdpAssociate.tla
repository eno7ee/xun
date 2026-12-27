-------------------------- MODULE UdpAssociate --------------------------
EXTENDS Naturals, Sequences
CONSTANT Fault
VARIABLES peer, configured, bound, reply
vars == <<peer, configured, bound, reply>>

Local(family) ==
  IF family = 4 THEN <<127, 0, 0, 1>>
  ELSE [i \in 1..16 |-> IF i = 16 THEN 1 ELSE 0]

Mapped(family) == [Local(family) EXCEPT ![1] = 32]
Wildcard(family) == [i \in DOMAIN Local(family) |-> 0]
Family(ip) == IF Len(ip) = 4 THEN 4 ELSE 6

Init ==
  /\ peer \in {4, 6}
  /\ configured \in {<<>>, Wildcard(4), Wildcard(6), Mapped(4), Mapped(6)}
  /\ bound = 0 /\ reply = <<>>

Bind ==
  /\ bound = 0
  /\ bound' = IF Fault = "IPv4" THEN 4 ELSE peer
  /\ UNCHANGED <<peer, configured, reply>>

Override == configured \in {Mapped(4), Mapped(6)}
Advertise ==
  /\ bound # 0 /\ reply = <<>>
  /\ LET ip == CASE Fault = "Wildcard" -> Wildcard(bound)
                  [] Override -> configured
                  [] OTHER -> Local(bound)
     IN reply' = IF Family(ip) # bound /\ Fault # "Cross" THEN <<8>>
                 ELSE <<0, IF Family(ip) = 4 THEN 1 ELSE 4>> \o ip
  /\ UNCHANGED <<peer, configured, bound>>

Next == Bind \/ Advertise \/ (reply # <<>> /\ UNCHANGED vars)

ReachableRelay ==
  reply # <<>> =>
    /\ peer = bound
    /\ IF configured = Mapped(IF peer = 4 THEN 6 ELSE 4)
       THEN reply = <<8>>
       ELSE /\ Head(reply) = 0
            /\ Tail(Tail(reply)) = IF configured = Mapped(peer) THEN configured ELSE Local(peer)
            /\ IF peer = 6 THEN reply[2] = 4 /\ Len(reply) = 18
                           ELSE reply[2] = 1 /\ Len(reply) = 6
========================================================================