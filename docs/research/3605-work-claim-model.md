# Research: a bounded model of the work-claim contract

Issue: [#3605](https://github.com/Sannrox/sekai-chisei/issues/3605)
Date: 2026-12-23
Status: **recommendation complete**; see [ADR 0177](../decisions/0177-claim-generations-are-never-reissued.md) (proposed)

## Decision question

Can the claim contract every work kind shares
([ADR 0129](../decisions/0129-scheduling-ownership.md),
[ADR 0149](../decisions/0149-one-claimable-work-queue.md)) accept a write from
a claim that is no longer current, or accept two fences for one generation of
one work item? If so, what should change?

## Answer

Not as shipped. It holds because the only kind that hands work back
(`transform`) does so before a worker has seen the fence. Nothing in the
contract requires that. A kind that handed work back later would break one of
the two properties, because `requeue` returns generation 1 to 0 and the next
claim issues generation 1 again. Without that reset, both properties hold for
every token format and every time of handing back.

## The model

[`WorkClaim.tla`](3605-work-claim-model/WorkClaim.tla) models one work item as
one stored row, with each call as one atomic store transaction. It follows
`crates/sekai-types/src/work_claim.rs` function by function.

- **Crashes, retries and late messages.** A granted fence is a message that may
  arrive late, repeatedly or never. A plane may die between granting a claim
  and answering. A worker may die, or wake up after its claim was taken over.
- **Clocks.** Each plane reads its own clock. One may run ahead by up to 3 time
  units, longer than the 2-unit lease.
- **Variants.** One run covers every combination of token format (random, or
  derived from generation and owner), handing back (never, before the fence is
  delivered, or at any time while held) and the reset (kept or removed).
- **Ghost state.** Each grant has a number no real call can see. The model uses
  it to tell which claim an accepted write really came from.

| Bound | Value |
| --- | --- |
| Work items | 1 (items share no claim state) |
| Workers, planes | 2, 2 |
| Grants, so generations | at most 3 |
| Time, lease, clock skew | 0 to 4, 2, 0 to 3 |
| Lapses that fail the work | 3 |

It does not model SQL isolation, two planes running different versions of the
contract, or whether work eventually finishes. Coordination leases and the
store writer fence are separate protocols and are not covered.

## Evidence

Checked with TLC 2.19 (release v1.7.4), 2026-12-23:

| Configuration | Property | Result |
| --- | --- | --- |
| `Safe.cfg` | Shipped kinds: only the current claim writes back, and one fence is accepted per generation | Holds, 2,303,536 distinct states, all explored |
| `Safe.cfg` | No reset: the same, for every token format and time of handing back | Holds, same run |
| `DerivedToken.cfg` | With the reset, a derived token still means only the current claim writes back | **Fails** in 5 steps |
| `RandomToken.cfg` | With the reset, a random token still means one fence per generation | **Fails** in 7 steps |
| `EarlyTakeover.cfg` | A claim is never taken over before its lease ends in true time | **Fails** in 2 steps |

The three failures are expected. They show that the model can reach a bad state,
and each gives a trace.

**Derived token.** Worker 1 claims generation 1 and receives its fence. The work
is handed back, so the generation returns to 0. Worker 1 claims again and gets
generation 1 with the same token. A delayed write from the first claim is
accepted as the second.

**Random token.** Worker 1 claims generation 1 and writes under it. The work is
handed back and worker 2 claims it, again as generation 1. Its write is accepted
too. Each write was current when made, but the generation no longer says which
claim made it.

**Early takeover.** Plane 2's clock runs one lease ahead of plane 1's. Worker 1
claims through plane 1, and plane 2 at once sees the lease as lapsed and grants
the work again.

### Which kinds are exposed

- Only transform work calls `ClaimRecord::requeue`, from `ClaimTransformWork`
  handling, when the plane that has just granted the claim cannot admit it. The
  worker has not been answered yet. Transform tokens are random.
- Action effects and external effects derive their token from the work id,
  generation and runtime id. Neither hands work back.

So no shipped path reaches either trace, and there is no bug to file.

### What clock skew does

Skew never lets a stale write in: the fence check compares owner, generation and
token, and the clock only decides whether a lease is live. Skew can end a claim
early. The work then runs twice, one result is refused, and a lapse is counted.
A plane running ahead by a whole lease can use up the lapse limit and fail work
that was healthy. The default lease is 60 seconds.

### What the reset is for

Nothing reads generation 0 as "never claimed". One caller treats generation 1 as
a first claim: quota admission looks for a stored hold only above generation 1.
A first claim is handed back only when its hold was not stored, so without the
reset that lookup finds nothing and admission takes the same path. The admission
itself is keyed by run, not generation. The stored hold is keyed by run and
generation, without the token, so it already assumes that a generation names one
claim. This was read from source, not run.

## Recommendation

1. Remove the reset, so a generation is never issued twice.
2. Check the two properties over random call sequences on `ClaimRecord`.
3. Keep the clock rule as it is, and document that planes sharing a store need
   clocks that agree to well within the lease.

## Rerun the model

The checker is one Java archive, `tla2tools.jar`, from the v1.7.4 release of the
`tlaplus/tlaplus` repository (SHA-256
`936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`). From
`docs/research/3605-work-claim-model`:

```sh
java -XX:+UseParallelGC -jar <path>/tla2tools.jar -workers auto \
  -metadir "$(mktemp -d)" -config Safe.cfg WorkClaim.tla
```

`Safe.cfg` takes about 20 seconds and reports no error. The other three
configurations stop with a trace within seconds.
