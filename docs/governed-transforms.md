# Governed transforms

Sekai hosts an in-process dataset transform class
([ADR 0074](decisions/0074-plane-owned-transforms.md),
[ADR 0097](decisions/0097-in-process-transform-host.md),
[ADR 0101](decisions/0101-analytical-transform-profile.md),
[ADR 0102](decisions/0102-isolated-process-transform-profile.md),
[ADR 0103](decisions/0103-transform-schedule-and-dependency-graph.md),
[ADR 0105](decisions/0105-partitioned-transform-io.md)). A JobSpec
names input and output datasets and a list of `filter` / `project` steps, the
analytical SQL profile with one or more named inputs, or an
`isolated_process` profile that admits work for an external runner. In-process
runs write output rows, record lineage, and store a receipt. Isolated-process
runs return a pending receipt; a claimed worker streams the admitted input
snapshot and writes the output, receipt, and lineage in one fenced
transaction against the admitted JobSpec. Claim, heartbeat, input, and
write-back, and streaming object-apply RPCs require credential admin.
Workers pin `sekai-client::claim` rather than copying those RPCs. Objects
stay Action-written. `ApplyStreamingTransformBatch` commits object edits
and the input checkpoint in one transaction; replay of the same
`(run_id, checkpoint)` returns the original receipt. Checkpoint identity is
opaque and is stored without trimming. Admitted `markings_out` is the
classification floor on every output object; a stricter existing marking is
kept. Updates still run declassify the same as guarded object writes.

Every run receipt pins the version each input dataset was read at
(`input_versions`, dataset id to version id, #1794). The pins are read in the
run's own transaction, so the rows the run read are exactly those versions.
They are part of the receipt signed into the namespace's receipt chain and
verify offline with it. Two runs with the same pins read identical inputs.
Replaying a transform pinned to a receipt's `input_versions` reads those
versions as they were, even after the inputs moved on, and reproduces the
receipt's output digest. Receipts from before the pins carry none and still
read. An input with no version and no rows yet pins as `unversioned`, which a
replay reads as no rows. A populated input with no version history is
snapshotted in the run transaction and pinned to that version; an incremental
run rebuilds from all rows in that case so the snapshot stays inside the load
budget. A skipped run reads nothing and carries no pins. A quarantined run
does not snapshot.

A stored run with object-set inputs keeps the rows it read, keyed by their
digest, so a replay reads them again under `object-set:<alias>`: the digest
pinned in `input_versions`, or else the latest stored run's at `as_of_ms`.
The replay first reads every pinned object again as its caller and is
refused if one, or a pinned property, is no longer readable. A candidate must
read the stored definition's object sets. Ad-hoc runs keep no rows and are
not replayed; shadow runs refuse object-set definitions.

A dataset may declare ordered `partition_keys`. Empty keys keep the
whole-dataset `sha256-sum-v1:` digest. Partitioned datasets use
`sha256-partitions-v1:` over a sorted map of partition identity to that
partition's `sha256-sum-v1:` digest; the prefixes do not fold into each
other. Isolated `ReadTransformRunInputs` stays row maps on gRPC. A page may
name a partition and a byte cap; an unset selector reads every partition and
the empty string selects the empty identity. Resume is `(partition_key, alias,
after_row_id)`. Isolated write-back may replace named output partitions in
the same transaction as the receipt. Incremental in-process projection
appends into partitions whose new rows changed; untouched output partitions
stay on disk and historical output row IDs stay stable. Get/List/run/write-back
replace partition identities and member digests with `redacted` unless the
caller can read the datasets bound by the run's definition. Arrow/Parquet remains out of scope (#879).

The gRPC RPCs `PutGovernedTransform`, `ListGovernedTransforms`,
`PreviewGovernedTransform`, `RunGovernedTransform`, `GetGovernedTransformRun`,
`ListGovernedTransformRuns`, `CancelGovernedTransformRun`,
`GetTransformOutputState`, `TickGovernedTransforms`, `PutTransformChain`,
`RunTransformChain`, and `GetTransformChainRun` are `stable`. Isolated-process
claim, ad-hoc, shadow, replay, on-branch, streaming, and chain list/get RPCs
(`RegisterTransformRuntime`, `ListClaimableTransformWork`, `ClaimTransformWork`,
`HeartbeatTransformClaim`, `ReadTransformRunInputs`, `WriteTransformRunResult`,
`ApplyStreamingTransformBatch`, `ShadowGovernedTransform`, `RunAdHocGovernedTransform`,
`ListTransformChains`, `GetTransformChain`, `ListTransformChainRuns`) are
`experimental`: start the plane with `SEKAI_EXPERIMENTAL_RPCS=1` or the
`experimental-rpcs` feature. See [rpc-maturity.md](rpc-maturity.md).
`TickGovernedTransforms` also admits due site agent schedule wakes (ADR 0137).
`DiscoverCapabilities` reports `sekai.transforms.projection`,
`sekai.transforms.analytical`, and `sekai.transforms.scheduler` as `active`
on the core pack. `sekai.transforms.preview` and `sekai.transforms.chain`
are also `active` (`advanced` and `experimental` product tiers).
`sekai.transforms.isolated_process` stays `disabled` unless experimental
RPCs are enabled. Enterprise-scoped sessions may `PutGovernedTransform` with
namespace Write and read access to the bound datasets; community credentials
still require credential administration. `RunGovernedTransform` stays
unadmitted for scoped sessions. A member session of the owning tenant may
put a schedule or trigger: its runs run as that publisher, or the last
editor to republish, and each one first rechecks the publisher's
membership, namespace write and dataset reads, and is charged to the
tenant's quota. A run that fails a check or finds the budget spent reads
`refused`, with code `run_as_refused` and a `reason` detail, or the budget
refusal (ADR 0176).

A definition may carry a `schedule` interval and an `on_input_commit` trigger.
The plane admits due work on an idempotent replica tick (#3092). Every Sekai
plane instance runs the schedule tick in the background once a minute, as
`system:transform-scheduler`, with no leader and no caller outside the plane.
The tick admits due transform runs (schedule buckets and debounced change
triggers), dataset and ontology health checks, Source sync buckets, export
schedules, site agent schedule and change wakes, scheduled Action bindings
([object-change-subscriptions.md](object-change-subscriptions.md#action-bindings)),
the ad-hoc scratch sweep, retryable quota releases and pending transform
usage. Scheduled bindings key admission by their bucket; every other member
claims its due bucket in the store: SQLite admits transform runs in one
`IMMEDIATE` transaction with the bucket cursor, and PostgreSQL behind a
transaction-scoped advisory lock. So instances ticking at once admit a bucket
once, and an instance that dies before its claim commits leaves the bucket
to the next tick on any instance. A schedule that missed several buckets while
the plane was down admits one run for the current bucket, not one per missed
bucket. A saved export runs after its claim commits, so an instance that dies
between the two loses that one interval rather than running it twice (ADR
0103). Each pass is a `schedule_tick` background job span; a pass that
admitted no transform run is idle and exports none. `TickGovernedTransforms`
runs the same pass on demand; an outside caller still works, and a call
between background passes finds nothing more due. An upstream commit
or `ApplySourceBatch` coalesces into one downstream run inside the debounce
window. Cycles are refused at Put. Failed upstream runs mark downstream
outputs `blocked`; a later success unblocks them. Cancelling a run skips
not-yet-started downstream work and records that on the receipts.

A dataset health check with `every_ms` greater than zero is also a member of
this schedule graph (#2187). The schedule tick runs it once per due
bucket (`now / every_ms`), with no caller outside the plane. The check's
stored `last_run_ms` is the schedule cursor: a run claims the bucket by a
conditional update of `last_run_ms`, and that claim commits together with the
judgment and the alerts. So two planes ticking at once run a due check once,
and a crash before the commit leaves the bucket for the next tick. A run that
starts after a whole bucket passed with no run fires the `late` schedule
alert; the next on-time run resolves it. `RunDatasetHealthChecks` stays the
on-demand call for one dataset and judges against the server clock; it
refuses a non-zero `now_ms` (#2533). It runs every unscheduled check, and runs a
scheduled check only through the same claim, so a cadence caller and the tick
together still run each bucket once. Planes from before #2187 run a scheduled
check when `last_run_ms + every_ms <= now` and write the same field. In a
mixed deploy, each side sees the other's run, and a check runs at most once
per bucket. As with every schedule member, a run late in one bucket and a run
early in the next are both on time.

A namespace's ontology health schedule is a member of the same graph (#2192,
[ontology-health.md](ontology-health.md)). `TickGovernedTransforms` records
the window holding the tick's time once for each schedule that has not
finished that window. The snapshot store keeps one snapshot per namespace and
window, so two planes ticking at once, or a tick racing an on-demand
`RecordOntologyHealthSnapshot`, store a window once. Each schedule keeps a
cursor, `last_window_start_ms`, that moves forward only after the window is
stored. A crash before the cursor moves leaves the window due, and the retry
replays the stored snapshot. A recorder refused at tick time halts the
schedule with `last_error`. A put bumps the schedule's generation, and the
tick moves the cursor or halts only the generation it read. The health
members run last, and both always run, so one failing member fails the tick
without holding back the other or the rest of the tick. Planes from before
#2192 do not read schedules. In a mixed deploy, only upgraded planes record
from them, and every plane can still record on demand.

A Source with `every_ms` greater than zero is a member of the same graph
(ADR 0148, #2185). `TickGovernedTransforms` moves each active Source's due
bucket to `now / every_ms` in one conditional update, so planes ticking at
once raise it once. An unfinished due bucket is `source_sync` work for a
connector runtime whose labels satisfy the Source's placement. The claim
covers the newest due bucket, so a runtime that fell behind syncs once. A
failed bucket waits for the next one instead of retrying. Disabling the
Source raises its claim generation, and a put that changes `every_ms`
restarts the schedule.

An isolated-process definition may declare `requires`, placement labels as
key and value pairs, part of its definition digest when non-empty (#1733,
ADR 0129). A worker registers its labels for its runtime id in a namespace
with `RegisterTransformRuntime`, which replaces the earlier set. Listing and
claiming offer a run only to a runtime whose labels include every required
pair exactly; there is no scoring. The claim reads the labels in its own
transaction, so a stale listing or a claim naming the run cannot bypass the
check, and a relabelled runtime is matched at its next claim. A runtime that
never registered has no labels and gets only runs without requirements, as
before. A run no runtime may claim stays pending. Keys and values are 1 to 63
letters, digits, `-`, `_` or `.` (keys may also use `/`), at most 32 per set,
and a repeated key is refused. Only planes from this release honor
`requires`: an older plane drops it at Put and does not check it at claim, so
declare requirements once every plane serving the store is upgraded.
Definitions without `requires` keep their digest.

An analytical or isolated-process input may name an object set instead of a
dataset (ADR 0140):
`object_set` carries a descriptor as JSON, and `dataset_id` stays empty. The
plane reads the set with `EvaluateObjectSet`'s read policy as the caller for
put, preview and ad-hoc runs, and as the principal that put the definition
for `RunGovernedTransform`. A kind or namespace that principal may not read
refuses the call; objects it may not read are left out. Each object is a row
of `id`, `name` and its readable properties in name order, and the run's
`input_versions` pins a digest of the rows under `object-set:<alias>`. Plain
sets over unindexed kinds are read, beside at least one dataset input, and a
definition with object-set inputs cannot carry a schedule or trigger. With an
enterprise extension, `RunGovernedTransform` refuses such a definition; run it
ad hoc instead.

An isolated-process definition with an object-set input requires the
placement label `sekai.input.object-set=v1`, which the plane adds to its
`requires`: only a runtime that registered the label is offered the work.
The admitted snapshot keeps the set's rows, and `ReadTransformRunInputs`
streams them under the input's alias, with `dataset_id` set to the pin key.
`DiscoverCapabilities` reports `sekai.transforms.object-set-inputs`.

Experimental `RunAdHocGovernedTransform` (ADR 0138) runs an inline analytical
or isolated-process definition once for any caller with read access to the namespace. Inputs pass
the preview read checks; an input whose columns the caller may only partly
read is refused. The run is keyed by namespace, caller, `session_label` and
`idempotency_key`, so a retry returns the same run and the same key with
another definition is refused. The output lands in a scratch dataset named
from that identity, readable only by the caller, kept for 24 hours, and capped
at 10,000 rows and 8 MiB;
an output over either cap fails with `transform_adhoc_output_budget` and
writes nothing. The receipt has trigger cause `adhoc` and the session label as
its trigger reference. The definition is never stored or listed, and scratch
datasets stay out of `ListDatasets`. `TickGovernedTransforms` deletes expired
scratch outputs, their rows and versions; the run and its receipt stay.
An `isolated_process` ad-hoc definition is queued on the transform claim
queue like a stored run; the worker's write-back fills the scratch output, and
an output over the budget fails the run with that code and writes nothing.

The plane's `/metrics` exports the isolated-process queue as three gauges per
`profile` (`isolated_process`; other profiles run in the request) and worker
`pool` (#1732, ADR 0129):

| Gauge | Value |
| --- | --- |
| `sekai_transform_work_queued` | Waiting runs: pending, or claimed with a lapsed lease that may still be reclaimed. Includes runs no registered runtime may claim. |
| `sekai_transform_work_claimable` | Waiting runs without requirements, or whose requirements a runtime registered in the run's namespace meets. |
| `sekai_transform_work_oldest_claimable_age_seconds` | Age of the oldest claimable run since admission; 0 when none. |

A pool is the run's `requires` set: `default` when empty, else the first 16
hex characters of the `sha256:` digest the decision ledger records as
`labels_digest` for a runtime registering an equal set. The digest keeps
tenant-authored label values out of metrics; there are no namespace or tenant
labels. A scrape reports `default`, every pool with waiting runs, and the pool
of every registered label set, which reads 0 when nothing waits, so a pool
scaled to zero stays visible. A pool neither waiting nor registered is absent.
Besides `default`, the first 32 pools in label order are named and the rest
are summed into `other`, which appears only then. Each scrape reads the store
with one aggregate over waiting work and one read of registered label sets,
and the series depend on that state alone, so every plane on one store
reports the same series. Registrations do not expire, so a pool whose workers
were scaled to zero still reads claimable.

The same three gauges carry the site agent turn queue as `profile="agent-turn"`
with one `default` pool (#1950, ADR 0137): queued counts unfinished turns no
live claim holds, claimable those already due, and the age runs from the
oldest claimable turn's due time.

A scaler reads them as follows:

- `claimable` above 0 or a growing oldest age: add workers to that pool.
- `queued` above `claimable`: runs need a pool nothing has registered, so
  deploy one.
- Several plane instances report the same values, so aggregate with `max`, not
  `sum`.

The analytical profile runs SQL in a private in-memory SQLite connection
(bundled rusqlite). Default bounds: 64 MiB and 5 seconds. Over-budget runs
fail with `transform_budget_time` or `transform_budget_memory` and leave the
previous output readable. Example: `cargo run -p sekai-core --example analytical_transform`.

## Shadow runs

Experimental `ShadowGovernedTransform` tries a candidate revision beside
the active one on the inputs the active revision actually ran on (#1795).
For each named run of the active revision, or its newest runs (10 by
default, at most 25, among the transform's newest 500 runs), it replays the candidate pinned to that run's
`input_versions` on a fresh `replay-` branch of the output
([ADR 0120](decisions/0120-transform-replays.md)) and diffs the result with
the output version the run left. A run that writes its output records that
version beside its finish, in its own transaction; runs from before the
record, or whose version no longer has the run's `output_digest`, are
reported skipped rather than compared. An input the candidate
adds reads the version written before the run's admission. The
report lists, per run, rows compared, matched, added, removed and changed
with the changed keys, and sums them into a match rate with up to 10 sample
rows. Cost and latency compare the active run's measured compute and
admission-to-finish time with the candidate replay's time. Runs of another
revision, without pinned inputs, quarantined or not finished are skipped
with a reason, as is a run whose replay fails; earlier replays stay
committed and charged.

A shadow writes only replay branches and replay records. It never writes
the output dataset, objects, checkpoints or run history, and starts no
Actions or downstream runs. Nothing runs on a schedule or trigger: a shadow
runs when it is requested. It is admitted like a replay, under one
transform quota admission. The report is returned, not stored; each
replay's record is stored, and its branch is deleted when it is no longer
needed.

### Promotion

A shadow request may set `require_for_promotion`: from then on the
namespace requires a passing shadow before promoting a transform revision
(#1796). Once set, the requirement stays. Each report is stored by id, with
counts and digests but without changed keys or samples. It passes when at
least one run was compared, and it is evidence for the change, not a
verdict on the differences.

Promotion goes through a definition proposal ([definition
branches](definition-branches.md)). In a namespace that requires shadows, a
proposal that changes a governed transform merges only with a stored passing
report for that candidate. The report is matched by the candidate's member
digest (without schedule or trigger) and against the revision running when
the proposal merges. A refusal is `FAILED_PRECONDITION`
`transform_promotion_requires_shadow_report: <transform id>`, and nothing is
written. The check runs in the merge transaction. New and removed
transforms, and changes a shadow cannot compare (a transform moved to
another output dataset, or an isolated-process one on either side), have no
report to require. A rollback
proposal restores a revision that was already promoted. Neither needs a
report. Every merge, the rollback included, is an entry in the published
revision history.

## Measured usage

A finished run reads back with `finished_at_ms` and `compute_seconds`
(`TransformRun` fields 26 and 27, #1651), so an extension can record usage
once per run id with the transform definition as a label.

- **In-process runs:** compute is measured from the start of compute to the
  moment the run's own output is written. Downstream runs it triggers in
  the same transaction are measured as runs of their own, not counted here.
- **Isolated-process runs:** compute is measured from the latest claim to
  write-back.
- **Never computed:** a failed, refused or cancelled run has
  `finished_at_ms` and no `compute_seconds`.
- **Unfinished:** a pending or claimed run has neither.

The values live beside the run, written in the same transaction, so the
run's receipts are unchanged. Transforms call no model, so runs carry no
token counts.

## Model versions

A model version is a reference to a trained model, not its bytes (#3020).
It records the model name, digest, adapter id and version, the registry
locator, and the adapter contract: named tabular inputs and one output.
The bytes live in a registry outside the plane (`adapters/model_registry.rs`).

- **Registration.** A version is registered against the run receipt that
  trained it. Its id derives from namespace, model name and digest, so
  registering the same digest again returns the stored version and writes
  nothing. A quarantined or unfinished run is refused.
- **Lineage.** `run_id` names the training run receipt, and
  `training_inputs` are the dataset versions that run pinned.
- **Markings.** The version takes the run's output marking, the most
  restrictive of its training inputs. A reader whose clearance does not
  cover it sees the version as missing.
- **Reads.** `GetModelVersion` and `ListModelVersions` are experimental:
  start the plane with `SEKAI_EXPERIMENTAL_RPCS=1` to call them. Both need
  namespace read.

Both community backends persist model versions.

An isolated-process definition may pin model versions in `model_inputs`, a
name to version id map (#3074). Put and ad-hoc runs refuse a version
the caller cannot see as missing. The plane adds the placement label
`sekai.input.model=v1` to `requires`, so only a runtime that registered it is
offered the work. At admission each pin must still exist; the run's
`input_versions` records it under `model:<name>`, and the version's marking
joins the inputs that set `markings_out`. Lineage reaches from the transform
to the model version and on to the datasets that trained it. The worker
resolves the version with `GetModelVersion` and loads the bytes from the
registry itself; the claim does not carry them. A dataset input id may not
start with `model:` beside model inputs.

### Model outputs

An isolated-process definition may declare the models its code trains in
`model_outputs`, a list of model names (#3021). The runner stores each
trained model's bytes in the registry first, then reports one
`TransformModelOutput` per declared name with `WriteTransformRunResult`:
digest, adapter id and version, registry locator, and adapter contract.

- The plane publishes each as a model version in the same transaction that
  commits the run's output. The version names the run, takes the run's
  output marking, and records the run's pinned inputs (except the model
  versions it scored with) as its training inputs.
- A write-back must report exactly the declared models, each once.
  Anything else refuses the whole write, and nothing is published.
- A quarantined run publishes nothing, nor does a run that fails or is
  cancelled before its write-back. A killed host's stale claim cannot write,
  and the retried run publishes exactly one version of each model. A
  repeated write-back of a committed run adds nothing.
- An ad-hoc run publishes no models.

Lineage reaches from a model version to the transform that trained it, as
well as to its training datasets. A newly published version moves the
model's gateless stages to it, as registration does.

### Model stages

A stage such as `staging` or `production` names the version of one model
that consumers use (#3023). `PutModelStage` creates a stage or changes its
gate and needs namespace write; `ListModelStages` needs namespace read. The
stage and review RPCs are experimental and need `SEKAI_EXPERIMENTAL_RPCS=1`.

- **Gated stages.** A stage with an `evaluation_suite_id` moves only through
  `PromoteModelVersion`, and only with an approved review of the version for
  that stage and an evaluation run of that suite whose `config_ref` is the
  version id and in which every case passed. The review is checked first: a
  missing, pending or rejected review refuses with
  `model_stage.review_not_approved`. A missing, dry-run or shadow run refuses
  with `model_stage.suite_missing`, a run of another version with
  `model_stage.evaluation_version_mismatch`, and a failed case with
  `model_stage.suite_failed`.
- **Reviews.** One review exists per stage and version (#3159).
  `SubmitModelStageReview` records it as `pending`; a repeated submission
  returns it as a replay. `DecideModelStageReview` with `approve` or `reject`
  moves it to `approved` or `rejected`. Both need namespace write. The
  submitter can never decide their own review, even as namespace
  administrator, and a decision is final: a rejected version stays rejected,
  and a fixed model is a new version. A submission and a decision each record
  an operation receipt of class `model_stage_review`, and an admitted
  promotion's receipt names the reviewer in `reviewed_by`.
- **Gateless stages.** A stage without a suite follows each newly registered
  version of its model, in the registering transaction.
- **Receipts.** Every promotion records an operation receipt of class
  `model_stage_promotion`. An admitted promotion moves the stage with a
  compare-and-set and writes the receipt in the same transaction; a promotion
  that lost a race refuses with `model_stage.stage_moved`. A refusal leaves
  the stage on its previous version.
- **Stage pins.** A `model_inputs` value of `stage:<model>/<stage>` pins a
  stage instead of a version. Each run admission resolves it to the stage's
  current version and records that version in `input_versions`, so the next
  run after a promotion uses the new version. A stage with no version yet
  refuses the run. A claimed work item names the resolved version.

The worker runs each pinned model in its own process (#3075,
`adapters/model_process.rs`). `ModelProcess::start` resolves the version
through the registry, which refuses bytes that no longer match the digest,
starts the model command with the state directory in
`SEKAI_MODEL_STATE_DIR`, and refuses a model that announces a different
contract. The model side calls `serve_model` with its adapter. Each predict
call must name exactly the contract's inputs and get back rows with exactly
its output columns. Dropping the process ends the model. When a model cannot
score, the worker ends the run with `AckWork` of kind transform, outcome
`failed`, and a reason code (`model_digest_mismatch`,
`model_contract_mismatch`, `model_process_failed`); the client call is
`fail_transform`. The run then reads `refused` with that code, writes no
output, and returns its quota reservation.

A single-table model can be bound to a dataset instead of writing the
transform by hand (#3076). `sekaictl admin transform bind-model` generates an
isolated-process transform with engine `model`, the operator's runtime image,
the version pinned under the contract's input name, and code that is that
name. A runtime that runs engine `model` feeds the input dataset's rows to the
model under that name and writes the rows it returns. The transform is
scheduled like any other with `--every-ms`. Binding refuses a missing version
and a model with more than one input table.

## Model steps

An isolated-process definition with engine `llm-rows` runs one model call
per input row (#3025). Its `code` is a prompt template: `{column}` takes the
row's value, and `{{` and `}}` are literal braces. `llm_step` names the
`model`, the `output_column` each output row carries the reply in, and the
`output_type` the reply must parse as: `string`, `integer`, `number` or
`boolean`. Parsing is strict. The reply, trimmed of surrounding whitespace,
must be exactly a value of the type. The definition takes one input. Put
refuses a step on any other engine, an `llm-rows` definition without one, and
a template that does not parse. The plane adds the placement label
`sekai.step.llm=v1` to `requires`.

- **Egress.** The connector runtime runs the step when it is given a gateway
  route: `gateway_url` in its configuration and the gateway key in
  `CHISEI_GATEWAY_KEY`. It then registers the label. Every call goes to the
  gateway's compatible chat surface as that gateway principal, with the run
  id as `x-chisei-operation-id`. The gateway's own policy (routes, quotas,
  egress) decides each call, and its admission record names the run
  (ADR 0152). The runtime holds no provider key.
- **Refusals before any call.** Every prompt is rendered before the first
  call. A row missing a column fails the run `llm_step_invalid`. A runtime
  offered the work with no route fails it `no_gateway_route`.
- **Typed output.** A reply that does not parse quarantines the run with
  `llm_output_type: row <row id>: <column> is not <type>`. The plane checks
  the rows a runtime writes the same way and quarantines a run whose output
  column is not the type's canonical form, naming the output row.
- **Gateway failures.** A refused call (4xx) fails the run
  `gateway_refused`. An unreachable gateway or a failed call fails it
  `gateway_unavailable`. A plane read error writes nothing, so the lease
  lapses and the run is claimed again.
- **Preview.** `PreviewGovernedTransform` runs the step on the sampled rows
  through the same claim queue (ADR 0110). The calls go through the gateway
  like a run's.

Output datasets are unpartitioned: the runtime digests its output rows as
one set.

## Operator path

```bash
sekaictl admin transform put --file transform.json
sekaictl admin transform run --namespace ops --transform-id t1
sekaictl admin transform run --namespace ops --transform-id t1 --incremental
sekaictl admin transform bind-model --namespace ops --model-version <version> \
  --transform-id score --input customers --output churn-scores \
  --runtime-image model-runner:1 --every-ms 3600000
sekaictl admin transform get --run-id <run>
sekaictl admin transform list --namespace ops
```

Console: `/console/n/{namespace}/transforms` lists definitions and run
receipts. Open a run id for the receipt.

Quality failures quarantine the run and leave the previous output queryable.

Both community backends persist definitions, checkpoints, and runs.

A cluster engine (Spark or similar) is a later JobSpec profile, not this
host.
