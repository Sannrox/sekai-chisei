# ADR 0177: Claim generations are never reissued

- Status: proposed
- Date: 2026-12-23
- Owners: @Sannrox
- Issue: https://github.com/Sannrox/sekai-chisei/issues/3605 (#3605)
- Supersedes: none
- Superseded by: none
- Related: [ADR 0129](0129-scheduling-ownership.md), [ADR 0149](0149-one-claimable-work-queue.md)

## Context

Every work kind shares one claim contract (`ClaimRecord` in
`crates/sekai-types/src/work_claim.rs`). A claim is named by its owner,
generation and fencing token, and only the current claim may write back.

`ClaimRecord::requeue` hands a claim back to the queue. It returns a first claim
to generation 0, so the next claim is generation 1 again. Two kinds derive their
token from the work id, generation and runtime id. For them, a reissued
generation given to the same runtime is also a reissued token.

The research in
[`docs/research/3605-work-claim-model.md`](../research/3605-work-claim-model.md)
checked a [bounded model](../research/3605-work-claim-model/WorkClaim.tla) of the
contract: one work item, two workers, two planes, up to three generations, and
clock skew longer than the lease. It found:

- Every kind is safe as shipped. Only transform work hands claims back, before
  the worker has received the fence.
- With the reset, handing back after the worker has the fence is unsafe. A
  derived token lets a stale write in, and a random token lets two claims write
  under one generation.
- Without the reset, both properties hold for every token format and every time
  of handing back.
- Clock skew can end a claim early, but never lets a stale write in.

## Decision

1. **A generation is issued once.** `requeue` clears the owner, token and expiry
   and keeps the generation. The next claim always gets a higher one.
2. **The model's two properties become a property test** over random sequences of
   `ClaimRecord` calls, for random and derived tokens: a write is accepted only
   from the current claim, and one generation never has two accepted fences.
3. **The clock rule stays.** Each plane compares the lease with its own clock.
   The operator documentation states that planes sharing a store need clocks
   that agree to well within the lease, 60 seconds by default.

## Alternatives considered

- **Keep the reset and document when a kind may hand work back.** Rejected. The
  rule would live in a comment, and a new kind that missed it would lose fencing
  without any test failing.
- **Require random tokens.** Rejected. It stops the stale write, but two claims
  could still write under one generation, and the quota hold is keyed by run and
  generation without the token.
- **Take the time from the store.** Rejected for now. It would end early takeover
  between planes, but every claim call would change on both stores to prevent
  duplicate work that fencing already makes harmless to the record.

## Consequences

- Safety no longer depends on when a kind hands work back or how it makes tokens.
- A run that waited for quota starts at a generation above 1. Generations stay
  opaque and increasing; they do not count attempts. Lapses have their own count.
- No schema or wire change. During a rolling deploy an older plane may still
  reset a transform claim, which is today's safe behavior.
- The model stays a research artifact and is not run in CI. The property test
  guards the code.

## Validation

- The property test fails when the reset is put back.
- The claim conformance suite passes for every kind on both stores.
- A run queued behind a full quota is admitted later with the same quota
  accounting as before.
- Revisit the clock rule if early takeovers show up as lapses in a deployment
  whose planes have synchronized clocks.
