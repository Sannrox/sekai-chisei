# ADR 0176: Tenant-published schedules and triggers run as their publisher

- Status: accepted
- Date: 2026-11-30
- Owners: @Sannrox
- Discussion: none, resolved in Issue #3580
- Issue: #3580
- Supersedes: none
- Superseded by: none
- Related: [ADR 0103](0103-transform-schedule-and-dependency-graph.md),
  [ADR 0110](0110-governed-transform-preview.md),
  [ADR 0140](0140-object-set-transform-inputs.md),
  [ADR 0173](0173-interactive-agent-turns-act-as-the-requesting-member.md)

## Context

A tenant member session may publish a governed transform (#1557, ADR 0110),
but a put that names a schedule or an input-commit trigger was refused, so
publication could not arrange later execution. Stored runs then had no
principal to answer for them: a scheduled run starts from the plane's tick,
with no session, and runs with the plane's authority. Tenant sessions cannot
start runs (`RunGovernedTransform` and the other run RPCs stay unadmitted),
so a recurring or input-driven transform needed a credential admin.

The parts already exist. The put records the publisher's tenant as the
transform's quota owner, and the tick admits owned in-process runs against
that tenant's quota; isolated runs are admitted on it at claim. ADR 0140
records the principal that put a definition, bound to its digest. The
identity extension answers, for a stored principal and without a session,
whether it is still enabled, a member, and holds a namespace grant
(`authorize_delegating_principal`). A refused run is recorded on the run
with a code (#1701).

## Decision

1. **The publisher is in charge.** A tenant member session may put a
   definition with a schedule or trigger. The put records the caller as the
   principal its scheduled and triggered runs run as, in the ADR 0140
   record, bound to the definition digest. A republish replaces the record,
   so the last editor is in charge. Only a plain member session of the
   owning tenant may do this: a guest, named-space or delegated (`act`)
   session keeps the refusal, since a run cannot stand in for that context.
2. **Live authority at run time.** Before each scheduled or triggered run,
   the plane checks the recorded principal against live facts: the identity
   extension says it is enabled, a member, and holds namespace write; the
   tenant still holds namespace write; and the principal can read every
   input and the output, as the put required. Any failure, an unavailable
   extension included, refuses the run with code `run_as_refused` and a
   `reason` (`disabled`, `not_member`, `grant_missing`, `namespace_denied`,
   `dataset_unreadable`, `unverified`, `stale`). In-process runs are checked
   on the tick, isolated runs when a worker claims them. A store failure is
   not a refusal: it fails the tick, which retries.
3. **The tenant pays.** Such a run is admitted on the tenant's quota and
   charged to it, as an interactive run is. A spent budget refuses it
   visibly; a full concurrency limit defers it to a later tick.
4. **Refused once.** A refused in-process run is a `refused` run row with
   its refusal, written in the transaction that uses up the due schedule
   bucket or pending trigger. Planes ticking at once record it once, and the
   next bucket or input commit checks again. Isolated refusals use the
   fenced claim refusal of #1701.
5. **Unchanged elsewhere.** Tenant sessions still cannot start runs.
   Definitions without a recorded principal, put by community callers or
   credential admins, run as before. Object-set inputs on a scheduled or
   triggered definition stay refused (ADR 0140).

## Alternatives considered

- Keep the refusal. Rejected: every tenant schedule needs an operator, and
  the run names nobody who asked for it.
- Store the publisher's credential and replay it. Rejected: it outlives the
  session and the run would act with rights frozen at publish time.
- A separate run-as table. Rejected: ADR 0140 already records the putter,
  bound to the digest, in the same transaction as the put.
- Defer a refused run instead of recording it. Rejected: a lost right would
  stall the schedule silently.

## Consequences

Tenant users can own recurring and input-driven transforms, bounded by their
current rights and their tenant's quota. An extension must implement
`authorize_delegating_principal`; one that does not refuses every such run.
No proto, configuration or schema change: the principal reuses
`sekai_transform_reader`, and refusals reuse `sekai_transform_run_refusals`.
During a rolling deploy, an instance without this change never accepts such
a put, but its tick runs a stored one without the run-time check, with the
publisher's rights as of publication, until the roll completes.

## Validation

Through the authenticated server with a live identity extension, on SQLite
and PostgreSQL: a member session publishes a scheduled transform and the
tick runs it and charges the tenant; revoked write, removed membership, an
unreadable input, and a spent budget each refuse the next run once and
visibly; a republish moves the check to the new editor; a triggered run and
an isolated claim are refused the same way; tenant sessions still cannot
call `RunGovernedTransform`.
