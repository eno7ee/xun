-------------------------- MODULE HttpForward --------------------------
EXTENDS Naturals, Sequences
CONSTANT Fault
VARIABLES framing, request, suffix, target, pending, wire, output, phase, left
vars == <<framing, request, suffix, target, pending, wire, output, phase, left>>

Fixed == {[kind |-> "fixed", size |-> n, body |-> SubSeq(<<"a","b","c">>,1,n)]
          : n \in 0..3}
Chunked == {[kind |-> "chunked", size |-> 0, body |-> chunks \o <<0>> \o trailers \o <<"end">>]
            : chunks \in {<<>>, <<1,"a","crlf">>, <<2,"a","b","crlf",1,"c","crlf">>},
              trailers \in {<<>>, <<"trailer">>}}
Targets == {<<>>, <<"?","q">>, <<"/","p">>, <<"/","p","?","q">>}
Normalize(s) ==
  IF s = <<>> THEN <<"/">>
  ELSE IF Head(s) = "?" /\ Fault # "Query" THEN <<"/">> \o s ELSE s

Init ==
  /\ framing = "none"
  /\ request \in Fixed \cup Chunked
  /\ suffix \in Targets
  /\ target = <<>>
  /\ output = <<>>
  /\ phase = "head"
  /\ left = request.size
  /\ LET input == request.body \o <<"next">>
     IN \E n \in 0..Len(input) :
          /\ pending = SubSeq(input, 1, n)
          /\ wire = SubSeq(input, n+1, Len(input))

ForwardHead ==
  /\ framing' = IF Fault = "Header" /\ request.kind = "chunked" THEN "none" ELSE request.kind
  /\ target' = Normalize(suffix)
  /\ phase' = IF Fault = "Tunnel" \/ (Fault = "Chunk" /\ request.kind = "chunked")
              THEN "tunnel"
              ELSE IF request.kind = "chunked" THEN "size"
              ELSE IF request.size = 0 THEN "done" ELSE "fixed"
  /\ UNCHANGED <<request, suffix, pending, wire, output, left>>

Read ==
  /\ pending = <<>>
  /\ \E n \in 1..Len(wire) :
       /\ pending' = SubSeq(wire, 1, n)
       /\ wire' = SubSeq(wire, n+1, Len(wire))
  /\ UNCHANGED <<framing, request, suffix, target, output, phase, left>>

Forward ==
  /\ pending # <<>>
  /\ LET token == Head(pending)
     IN /\ output' = Append(output, token)
        /\ pending' = Tail(pending)
        /\ CASE phase = "size" ->
                  /\ left' = token
                  /\ phase' = IF token = 0 THEN "trailers" ELSE "data"
             [] phase \in {"fixed", "data"} ->
                  /\ left' = left - 1
                  /\ phase' = IF left > 1 THEN phase
                              ELSE IF phase = "fixed" THEN "done" ELSE "delimiter"
             [] phase = "delimiter" ->
                  /\ token = "crlf" /\ phase' = "size" /\ UNCHANGED left
             [] phase = "trailers" ->
                  /\ phase' = IF token = "end" THEN "done" ELSE phase
                  /\ UNCHANGED left
             [] phase = "tunnel" -> UNCHANGED <<phase, left>>
  /\ UNCHANGED <<framing, request, suffix, target, wire>>

Next == CASE phase = "head" -> ForwardHead
          [] phase = "done" -> UNCHANGED vars
          [] OTHER -> Read \/ Forward

Framing ==
  /\ phase \in {"size", "data", "delimiter", "trailers"} => framing = "chunked"
  /\ phase = "fixed" => framing = "fixed"
  /\ phase = "done" => framing = request.kind

BodyBoundary ==
  /\ Len(output) <= Len(request.body) /\ output = SubSeq(request.body, 1, Len(output))
  /\ phase = "done" => output = request.body /\ pending \o wire = <<"next">>
OriginForm ==
  phase # "head" =>
    CASE suffix = <<>> -> target = <<"/">>
      [] suffix = <<"?","q">> -> target = <<"/","?","q">>
      [] OTHER -> target = suffix
========================================================================
