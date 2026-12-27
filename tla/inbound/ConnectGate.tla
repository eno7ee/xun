-------------------------- MODULE ConnectGate --------------------------
EXTENDS Naturals, Sequences
CONSTANT Fault
VARIABLES protocol, timing, policy, payload, phase, replies, buffered, stream,
          route, dial, sent
scenario == <<protocol, timing, policy, payload>>
vars == <<scenario, phase, replies, buffered, stream, route, dial, sent>>

Init ==
  /\ protocol \in {"SOCKS5", "HTTP"}
  /\ timing \in {"afterReply", "early"}
  /\ policy \in {"off", "routeOnly", "override"}
  /\ payload \in {<<"host", "b", "c">>, <<"opaque", "b", "c">>}
  /\ phase = "start"
  /\ replies = <<>>
  /\ sent = <<>>
  /\ route = "original"
  /\ dial = "original"
  /\ \E n \in 0..(IF protocol = "HTTP" /\ timing = "early" THEN 3 ELSE 0) :
       /\ buffered = SubSeq(payload, 1, n)
       /\ stream = IF timing = "early" THEN SubSeq(payload, n+1, 3) ELSE <<>>

Start ==
  /\ phase = "start"
  /\ phase' = IF policy = "off" THEN "dispatch" ELSE "probe"
  /\ replies' = IF policy # "off" /\ Fault # "Late" THEN <<"ok">> ELSE <<>>
  /\ UNCHANGED <<scenario, buffered, stream, route, dial, sent>>

ClientSend ==
  /\ timing = "afterReply" /\ replies = <<"ok">>
  /\ phase \in {"probe", "relay"}
  /\ stream = <<>> /\ buffered = <<>>
  /\ stream' = payload
  /\ UNCHANGED <<scenario, phase, replies, buffered, route, dial, sent>>

Probe ==
  /\ phase = "probe"
  /\ \E n \in 0..Len(stream) :
       LET prefix == buffered \o SubSeq(stream, 1, n)
       IN /\ prefix # <<>>
          /\ buffered' = prefix
          /\ stream' = SubSeq(stream, n+1, Len(stream))
          /\ route' = IF Head(prefix) = "host" /\ Fault # "Ignore"
                      THEN "domain" ELSE "original"
          /\ dial' = IF policy = "routeOnly" THEN dial ELSE route'
  /\ phase' = "dispatch"
  /\ UNCHANGED <<scenario, replies, sent>>

Dispatch ==
  /\ phase = "dispatch"
  /\ phase' \in {"relay", "failed"}
  /\ replies' = IF phase' = "relay"
                THEN IF replies = <<>> THEN <<"ok">> ELSE replies
                ELSE IF protocol = "SOCKS5" /\ (replies = <<>> \/ Fault = "Double")
                     THEN Append(replies, "error") ELSE replies
  /\ UNCHANGED <<scenario, buffered, stream, route, dial, sent>>

Relay ==
  /\ phase = "relay" /\ buffered \o stream # <<>>
  /\ sent' = IF Fault = "Drop" THEN stream ELSE buffered \o stream
  /\ phase' = "done"
  /\ UNCHANGED <<scenario, replies, buffered, stream, route, dial>>

Next == Start \/ ClientSend \/ Probe \/ Dispatch \/ Relay
        \/ (phase \in {"failed", "done"} /\ UNCHANGED vars)

ReplyBeforeProbe == phase = "probe" => replies = <<"ok">>
SingleReply ==
  /\ Len(replies) <= 1
  /\ phase = "relay" => replies = <<"ok">>
  /\ phase = "failed" => replies = IF policy # "off" THEN <<"ok">>
                                   ELSE IF protocol = "SOCKS5" THEN <<"error">> ELSE <<>>
ExactRelay ==
  /\ phase = "done" => sent = payload
  /\ phase = "failed" => sent = <<>>
CorrectRoute ==
  phase \in {"dispatch", "relay", "failed", "done"} =>
    LET hit == policy # "off" /\ payload[1] = "host"
    IN /\ route = IF hit THEN "domain" ELSE "original"
       /\ dial = IF hit /\ policy = "override" THEN "domain" ELSE "original"
========================================================================
