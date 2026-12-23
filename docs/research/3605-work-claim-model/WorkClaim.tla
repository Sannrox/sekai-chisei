----------------------------- MODULE WorkClaim -----------------------------
(* The claim contract of crates/sekai-types/src/work_claim.rs for one work  *)
(* item. Each action is one store transaction. Fences are messages: one may *)
(* arrive late, twice or never, which covers worker crashes, retries and a  *)
(* plane that dies between granting a claim and answering.                  *)
EXTENDS Integers

CONSTANTS
    Workers, Planes,
    MaxGrants,      \* claims granted before the item stops being offered
    MaxTime, TTL,
    MaxSkew,        \* how far a plane's clock may run ahead of true time
    LapseLimit      \* lapsed leases that fail the item

VARIABLES
    \* The contract variant, fixed per behaviour.
    derived,        \* TRUE: token is a function of (generation, owner)
    requeue,        \* "never", "undelivered" (as shipped) or "delivered"
    reissue,        \* TRUE: requeue takes generation 1 back to 0 (as shipped)
    \* The world.
    now, skew,
    row,            \* the stored claim, with the ghost field `grant`
    grants,         \* number of grants so far; names each grant
    held,           \* fences the granting plane has not answered with yet
    sent,           \* fences a worker may present
    accepted        \* ghost: [fence, current] for every accepted write

contract == <<derived, requeue, reissue>>
vars == <<contract, now, skew, row, grants, held, sent, accepted>>

NoToken == <<"none">>
Token(gen, w) == IF derived THEN <<"derived", gen, w>> ELSE <<"random", grants + 1>>
Clock(p) == now + skew[p]

Init ==
    /\ derived \in BOOLEAN
    /\ requeue \in {"never", "undelivered", "delivered"}
    /\ reissue \in BOOLEAN
    /\ now = 0
    /\ skew \in [Planes -> 0..MaxSkew]
    /\ row = [status |-> "open", owner |-> "none", gen |-> 0, token |-> NoToken,
              expires |-> 0, lapses |-> 0, grant |-> 0]
    /\ grants = 0
    /\ held = {}
    /\ sent = {}
    /\ accepted = {}

Tick == now < MaxTime /\ now' = now + 1
        /\ UNCHANGED <<contract, skew, row, grants, held, sent, accepted>>

Matches(f) == /\ row.token # NoToken
              /\ row.owner = f.owner /\ row.gen = f.gen /\ row.token = f.token
Live(f, p) == row.status = "held" /\ Matches(f) /\ row.expires > Clock(p)
Accept(f) == accepted' = accepted \cup {[fence |-> f, current |-> row.grant]}

(* count_lapse, then grant. *)
Claim(w, p) ==
    LET lapsed == row.status = "held" /\ row.expires <= Clock(p)
        lapses == IF lapsed THEN row.lapses + 1 ELSE row.lapses
        gen    == row.gen + 1
        fence  == [owner |-> w, gen |-> gen, token |-> Token(gen, w), grant |-> grants + 1]
    IN  /\ row.status = "open" \/ lapsed
        /\ IF lapsed /\ lapses >= LapseLimit
           THEN /\ row' = [row EXCEPT !.status = "failed", !.lapses = lapses]
                /\ UNCHANGED <<grants, held>>
           ELSE /\ grants < MaxGrants
                /\ grants' = grants + 1
                /\ row' = [status |-> "held", owner |-> w, gen |-> gen, token |-> fence.token,
                           expires |-> Clock(p) + TTL, lapses |-> lapses, grant |-> grants + 1]
                /\ held' = held \cup {fence}
        /\ UNCHANGED <<contract, now, skew, sent, accepted>>

Deliver(f) ==
    /\ held' = held \ {f}
    /\ sent' = sent \cup {f}
    /\ UNCHANGED <<contract, now, skew, row, grants, accepted>>

Requeue(f) ==
    /\ row.status = "held" /\ Matches(f)
    /\ row' = [row EXCEPT !.status = "open", !.owner = "none", !.token = NoToken,
                          !.expires = 0, !.grant = 0,
                          !.gen = IF reissue /\ @ <= 1 THEN 0 ELSE @]
    /\ held' = held \ {f}
    /\ UNCHANGED <<contract, now, skew, grants, sent, accepted>>

Heartbeat(f, p) ==
    /\ Live(f, p)
    /\ row' = [row EXCEPT !.expires = Clock(p) + TTL]
    /\ UNCHANGED <<contract, now, skew, grants, held, sent, accepted>>

(* A write under the claim that does not end it. *)
WriteBack(f, p) ==
    /\ Live(f, p)
    /\ Accept(f)
    /\ UNCHANGED <<contract, now, skew, row, grants, held, sent>>

Acknowledge(f, p) ==
    /\ Live(f, p)
    /\ Accept(f)
    /\ row' = [row EXCEPT !.status = "done", !.expires = 0]
    /\ UNCHANGED <<contract, now, skew, grants, held, sent>>

(* A retried acknowledge, answered as already done. *)
Replay(f) ==
    /\ row.status = "done" /\ Matches(f)
    /\ Accept(f)
    /\ UNCHANGED <<contract, now, skew, row, grants, held, sent>>

(* Export delivery only: an acknowledge without a fence, which clears it. *)
AcknowledgeUnfenced(p) ==
    /\ row.status = "open" \/ (row.status = "held" /\ row.expires <= Clock(p))
    /\ row' = [row EXCEPT !.status = "done", !.token = NoToken, !.expires = 0]
    /\ UNCHANGED <<contract, now, skew, grants, held, sent, accepted>>

Next ==
    \/ Tick
    \/ \E w \in Workers, p \in Planes : Claim(w, p)
    \/ \E f \in held : Deliver(f) \/ (requeue # "never" /\ Requeue(f))
    \/ \E f \in sent : \/ requeue = "delivered" /\ Requeue(f)
                       \/ Replay(f)
                       \/ \E p \in Planes : Heartbeat(f, p) \/ WriteBack(f, p) \/ Acknowledge(f, p)
    \/ \E p \in Planes : AcknowledgeUnfenced(p)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Only the current claim may write back. *)
CurrentOnly == \A a \in accepted : a.fence.grant = a.current
(* One generation never has two fences accepted. *)
OneFencePerGeneration ==
    \A a, b \in accepted : a.fence.gen = b.fence.gen => a.fence.grant = b.fence.grant
Safe == CurrentOnly /\ OneFencePerGeneration

(* Every kind as shipped: transform work, then the kinds that never requeue. *)
Shipped == reissue /\ \/ ~derived /\ requeue = "undelivered"
                      \/ requeue = "never"
ShippedIsSafe == Shipped => Safe
(* Without the reset, safety no longer depends on the token or on when a    *)
(* kind requeues.                                                           *)
NoReissueIsSafe == ~reissue => Safe

(* Expected to fail. Each names what the reset would allow.                 *)
DerivedTokenSurvivesReissue == derived => CurrentOnly
RandomTokenSurvivesReissue == ~derived => OneFencePerGeneration
(* Expected to fail: a plane whose clock runs ahead takes over a claim      *)
(* before the time its holder was promised.                                 *)
NoEarlyTakeover ==
    [][grants' > grants /\ row.status = "held" => row.expires <= now]_vars
=============================================================================
