# Inbound object sync

Inbound object sync admits bounded source batches and advances
control-plane-owned generation, offset, and cursor state only when every
object, audit, lineage, result, and checkpoint write commits. GitHub
Issue/PullRequest remains the catalog-advertised production profile under
`source_control.object_sync`. A live registered descriptor may also apply
batches with identity `{source}:{instance}#{record_kind}/{immutable_key}`.
See [ADR 0022](decisions/0022-source-batch-transactions.md),
[ADR 0021](decisions/0021-defer-second-object-sync-source.md),
[ADR 0060](decisions/0060-additive-source-type-descriptors.md),
[ADR 0073](decisions/0073-source-and-action-objects.md), and
[ADR 0100](decisions/0100-relational-source-family.md). Inbound sync is one
of the two product write paths for typed objects; versioned Actions are the
other. The sync index is not object authority. The ordered-feed
design rationale is in
[ADR 0023](decisions/0023-generation-fenced-source-change-feeds.md).

## Adapter workflow

An out-of-process adapter follows this loop:

1. Call `GetSourceSyncState` for `namespace`, GitHub `owner/repository`, and the
   exact type-revision digest.
2. Normalize at most 500 Issue/PullRequest records and build
   `sekai.source-batch/v1`.
3. Persist that exact batch to the local source-adapter outbox before sending.
4. Call `ApplySourceBatch` as one authenticated principal with namespace write
   authority, or admit a signed webhook delivery that the plane maps onto the
   same batch contract.
5. Remove the outbox entry only when the response commits the same idempotency
   key, batch digest, and proposed cursor.

An accepted batch commits mapped rows to a dataset version bound to the source
binding (`srcds:{binding_id}:{kind}`). The version is an `append` when every
external id in the batch is new and an `update` otherwise: an update replaces
the earlier row of each external id, so the dataset holds one row per record
while earlier versions keep the rows they held (ADR 0172). The batch then
derives the type through
`RegisterObjectTypeDatasource` plus `ReindexObjectType`. Ordinary dataset RPCs
(`QueryRows`, `AppendRows`, `CreateDataset`, `UpdateDataset`) refuse those
ids; land and reindex use the internal dataset path. The dataset health calls
(`PutDatasetHealthCheck`, `ListDatasetHealthChecks`, `RunDatasetHealthChecks`,
`ListDatasetHealthResults`) accept those ids under the binding namespace's
authorization, the same check `ApplySourceBatch` applies: writes need write
access and the two list calls need read access. Clerk objects and
identities still write in the land transaction so `GetObject` stays on the
existing source-sync ids. The checkpoint advances only after index apply.
Exact replay of an `OPEN` batch after a crash between dataset land and index
apply does not append the rows again. Index derive and commit finalize are
serialized per source instance so a delayed replay cannot overwrite a later
committed batch. SQLite serializes handles in-process and processes through
a sidecar lock next to the store; PostgreSQL uses a session advisory lock
outside the work pool. Abort is refused after dataset land;
replay the stored batch to commit. A mapping change plus `full_rebuild`
rematerializes members and mapped clerk properties from those rows without
another source read. `sekai.source-batch/v3` may retain the original unmapped
payload with each landed row, bounded and digest-checked; a later mapping can
read a previously ignored field from that payload during a full rebuild.
Previous versions stay accepted without a payload. The plane does not interpret
payloads. Existing bindings backfill dataset rows from stored committed
`batch_json` on the next apply, unioning historical columns into the dataset
schema and identity mapping.

The offline helper and reference normalizer live under
[`adapters/`](../adapters/README.md). They contain no source credentials and
perform no GitHub network requests.

Inspect authorized checkpoint age, lag, last success, and failure class without
a second store or a live remote probe. See [source health](source-health.md)
and [ADR 0046](decisions/0046-bounded-source-health.md):

```text
sekaictl admin sync health --namespace ops --source-instance owner/repo \
  --type-digest <github-object-sync-type-digest>
sekaictl admin sync inspect-quarantine --namespace ops --source-instance owner/repo \
  --type-digest <github-object-sync-type-digest>
sekaictl admin sync preview-batch --batch ./repair.json
sekaictl admin sync apply-batch --batch ./repair.json
```

Inspect and preview are observational. Re-admission stays `ApplySourceBatch`.
See [source quarantine](source-quarantine.md) and
[ADR 0061](decisions/0061-quarantine-repair-preview.md).

Signed push deliveries use the same identity. Pin a verifying key, then admit
the bundle. The authenticated producer must match the envelope:

```text
sekaictl admin sync pin-webhook-key \
  --namespace ops --source-instance owner/repo --key-id k1 --public-key-hex <hex>
sekaictl admin sync admit-webhook --bundle ./delivery.json --actor connector/ops
```

## Version 1 checkpointed snapshots

The reference snapshot runner pages a bounded source snapshot through the same
batch contract. It does not add a snapshot RPC or persistence schema, and the
control plane never decodes snapshot cursors:

1. Flush an exact pending outbox page before collecting anything new.
2. Stop as `pending` when delivery is unavailable or ambiguous. A later
   invocation must replay that exact persisted page.
3. Call `GetSourceSyncState` and pass only its committed opaque cursor to the
   page source. Local page counters are not resume authority.
4. Refuse new collection when the plane reports an `OPEN` transaction but the
   outbox has no exact page to replay; this is `recovery_required`.
5. Normalize a non-empty page, persist it, and apply it. Only an exact committed
   response followed by state whose checkpoint cursor and committed batch digest
   match that page permits the next page. A historical exact replay is not
   current checkpoint advancement.
6. Return `in_progress` at the configured page bound. Return `complete` only
   after the final non-empty page commits, or when a restarted source confirms
   that an already committed final cursor has no later page.

One invocation processes at most 32 pages by default, and every page remains
subject to the 500-record batch maximum. The page source may lower either
bound. A next cursor must be non-empty, different from the current cursor, and
pass the existing cursor bounds and secret-like-text checks. Invalid pages fail
before outbox publication. A cursor copied from another binding is still
foreign or stale under the plane's exact binding-local checkpoint comparison.
When one outbox contains multiple bindings, the runner flushes only the exact
pending entry for its configured binding.

The final page commits a non-empty opaque cursor just like every other page;
there is no empty completion batch. An empty source has no durable completion
representation in version 1. Snapshot completion does not imply
tombstone-by-absence: deletions must remain explicit `deleted: true` records.
Across pages, a later revision of the same source identity refreshes the same
derived object id.

## Version 3 retained payloads

`sekai.source-batch/v3` keeps the v2 delivery envelope and lets a record carry
the original unmapped payload, bounded at 64 KiB. When present, `payload_digest`
must be the SHA-256 of those exact bytes; an oversize payload is refused and
never truncated. The plane stores the payload on the binding-owned landed row
under the same hidden/restricted visibility and retention as mapped properties.
A mapping change plus `full_rebuild` may read a previously unmapped field from
that JSON object. v1 and v2 stay accepted and cannot carry a payload. Adapters
still map; the plane does not interpret payloads.

`GetObjectSourceRecord` (experimental, #3058) reads the source record behind
one object: source, source instance, source identity, the source revision that
last wrote it, the payload digest, and the retained payload. The object is read
through `GetObject` first, so a caller refused there is refused here.
`payload_state` is `retained` with the payload, `absent` when none was retained
(a v1 or v2 batch), or `withheld` when the record is hidden or tombstoned or a
property of the object is redacted for the caller. An object no source wrote
returns `source_bound = false`, not an error.

## Version 2 ordered synchronization

`sekai.source-batch/v2` adds a replay-relevant `delivery` window and an optional
`source_sequence` on each record. It retains the v1 source binding, identity,
cursor, authorization, outbox, and atomic-commit rules.

A v2 adapter must use one of two delivery modes:

- `snapshot` establishes a control-plane-owned `sync_generation`. Snapshot
  records have no `source_sequence`. The terminal page sets
  `snapshot_complete`, supplies the stable `source_feed_epoch`, and carries the
  source's consistency-barrier offset. The cursor on that terminal page is
  committed with the barrier; adapter-local page state is not handoff
  authority.
- `change_feed` remains in the same generation and epoch. Its range is
  `(offset_start, offset_end]`: `offset_start` must equal the last committed
  offset, `offset_end` is inclusive, and every record has a strictly increasing
  `source_sequence` that covers every offset in the range exactly once.

Read `GetSourceSyncState` before collection and after every exact commit. Build
the next batch only from the returned cursor, generation, epoch, and committed
offset. Persist the complete normalized batch, including delivery metadata and
source sequences, before calling `ApplySourceBatch`. Do not derive progress from
timestamps, pagination positions, process-local counters, or the order in which
records happened to arrive.

The control plane owns generation transitions. Generation 1 begins with a
snapshot. After the generation enters `RECOVERY_REQUIRED`, only a snapshot for
exactly the next generation may reset ordered progress, and its
`current_cursor` must reference
the last committed cursor. The reset preserves the existing source binding,
type revision, object identity, and lineage. Batches from an older generation
cannot advance the replacement generation.

### Batch history

`ListSourceBatchTransactions` (experimental, #1699; rejected unless
`SEKAI_EXPERIMENTAL_RPCS=1` or the `experimental-rpcs` Cargo feature is
enabled) pages through one binding's batch transactions, newest first by
`opened_at_ms` and then `transaction_id`, so a connector or operator can
reconcile what was committed, denied or quarantined. It returns the
`SourceBatchTransaction` metadata only, never the batch payload. A page holds
at most 100 transactions (`page_size` 0 or above 100 means 100), and
`next_page_token` is an opaque keyset cursor bound to the binding: batches
applied between pages are newer than every page already read, so they neither
repeat nor shift later pages. It is authorized exactly as `GetSourceSyncState`,
and a caller that call refuses is refused here with the same status. Progress
still comes from `GetSourceSyncState`, never from history.

### Ordered-feed failure and recovery

- Exact replay of a committed batch returns the stored result without another
  mutation or checkpoint advance.
- A duplicate, reordered, or noncontiguous sequence inside a declared batch is
  contract-invalid and is rejected before enqueue or durable transaction
  creation. It cannot mutate generation state.
- An overlapping non-replay range durably aborts without changing graph state,
  generation progress, or the checkpoint.
- A stateful missing range, where `offset_start` is ahead of the plane-owned
  committed offset, durably aborts and marks the current generation
  `RECOVERY_REQUIRED`. Do not skip the range or synthesize a replacement
  offset.
- Ambiguous transport progress stays in the outbox. Replay the exact persisted
  batch before collecting another range.
- Once a generation is `RECOVERY_REQUIRED`, only the next-generation snapshot
  flow above can resume collection. Database repair must use authoritative
  evidence and a complete consistent backup.

A source is eligible for `change_feed` only when it provides a stable feed
epoch, a contiguous monotonic sequence, and an authoritative snapshot/feed
handoff offset. If any guarantee is absent, report the source capability as
unsupported. GitHub's public Events API is not a supported gapless feed and
must not be mapped to v2 offsets. A deployment-specific source transport may
use v2 only when it independently provides all three guarantees. The
PostgreSQL-first relational profile (`postgres.table`) may advertise
`change_feed` only when its out-of-process connector maps the logical change
stream onto those three guarantees; source log position is adapter-private
resume state, not the plane-owned offset. Snapshot-only relations stay on
v1 and must not start v2. See
[ADR 0100](decisions/0100-relational-source-family.md). MySQL, SQL Server,
and Oracle connectors map their positions, transactions, schema changes, and
retention loss onto one contract and certify with `assert_change_capture`
([ADR 0118](decisions/0118-relational-change-capture-contract.md)).

Snapshot completion still does not imply tombstone-by-absence. Every deletion
must arrive as an explicit `deleted: true` source record.

## Batch contract

A batch binds one namespace, authenticated producer, source instance, adapter
version, and type revision. `current_cursor` must be empty for the first batch
and must exactly equal the last committed cursor thereafter. The adapter may
propose `proposed_next_cursor`; only the control plane persists it.

A batch names the Source it syncs with `source_id`
([ADR 0148](decisions/0148-sources-and-one-connector-runtime.md)). That Source
must own the batch's `source` and `source_instance`, or the batch fails as
`source_handle_mismatch`. Naming a Source changes no identity: object ids still
derive from `source`, `source_instance` and each record's external id. A batch
without `source_id` keeps the free-form `source_instance` path, which is
deprecated. It stays open for active Sources too, so producers that predate
`source_id` keep working through a rolling deploy. A disabled Source refuses
every batch for its tokens, named or not, as `source_disabled`. The check reads
the Source before the batch transaction: a batch admitted just before a disable
commits can still apply, and a retry of a batch that applied before the disable
is refused rather than replayed.

To move a GitHub repository synced by a standalone adapter under a Source,
put a `github` Source with `source` `github` and the repository as
`source_instance`, then stop the adapter. The connector runtime syncs it
from the same binding, so object ids, versions and history stay. The
binding keeps its producer: the runtime must authenticate as the principal
the adapter used, or every batch is refused as a producer conflict and the
sync fails as `permission_missing`. Its cursor
is its own: a cursor the adapter committed restarts the runtime's scan, and
records it reads again change nothing. The runtime pages issues and pull
requests by update time, oldest first: each page starts at the newest
update the previous one saw, so an item updated mid-scan is read again
later rather than skipped, and later syncs read only what changed. The
items at the newest update time are read again by each sync until that
time is five minutes old, so an update in the same second is not lost. Each
page is one batch naming the Source. A title the GitHub profile refuses,
such as secret-like text, is synced as `#number`.
A `relational` Source pages one table after a live registered type
descriptor: rows are ordered by a monotonic column, then the primary key.
Each page starts after the last `(monotonic, key)` the previous page
committed, so a runtime that dies mid-snapshot resumes without applying a
row twice. A short page completes the scan; later syncs read rows whose
monotonic value is greater, including updates. Credentials stay on the
Source and never appear in a batch, receipt, or log. Connection always
verifies TLS.
A `rest` Source (#3082) pages one record kind from an HTTP API that returns
paged JSON. Its configuration names the `base_url` (a destination the egress
allowlist and the credential handle must both admit), the `list_path` of the
first page, JSON Pointers to the records array (`records_path`), each record's
id (`id_path`), version (`version_path`) and display name (`display_path`),
and how a response names the next page: a link at `next_link_path`, or a
token at `next_cursor_path` sent as the `next_cursor_param` query parameter.
The credential slot `token` is sent as the `auth_header` request header
(default `authorization`), after `auth_scheme` when set. Each response is one
batch under the plane-owned cursor, so a runtime that dies mid-scan resumes
from the committed page. A response without a next page ends the scan; the
next sync starts a new pass from the first page, and re-read records change
nothing. A next link off the origin of `base_url` fails the page; the runtime
follows no redirect or proxy. A response over 8 MiB, or with more records
than a batch holds, fails the page as `invalid` instead of being cut short.
Top-level scalar fields become properties, except fields whose names suggest
credentials or personal data and values that look like a credential. Records
are synced under the registered type named by `type_digest` and the kind in
`record_kind`. An admitted `external_mutate` effect sets `writable_fields` of
the record at `item_path` (`{id}` is the record id) with `PATCH`. With
`conditional_write` the write carries the decided version as `If-Match`;
otherwise the runtime reads the record's version just before writing. A moved
record is a `conflict` and nothing is written. Failures are typed
(`auth_failed`, `permission_missing`, `unreachable`, `conflict`, `invalid`)
and never carry a response body or credential.

An `event_stream` Source (#3014) reads JSON records from one topic of an
event-stream cluster over the broker wire protocol. Its configuration names
the `bootstrap` broker (`host:port`, a destination the egress allowlist and the
credential handle must both admit), the `topic`, the `id_field` of each
record's JSON value, the comma-separated `fields` that become properties,
`record_kind` and `type_digest`, and optionally `partitions` (comma-separated,
at most 64; every partition of the topic when unset). Every broker the
cluster's metadata advertises is checked against the egress allowlist before
the runtime dials it, and TLS (`tls`, on by default, trusting the system
roots) is required for any broker that is not loopback. With `username`, the
credential slot `password` authenticates by SASL/PLAIN. The cursor holds the
next offset of each partition; the runtime commits nothing to the cluster. A
first sync starts at each partition's earliest retained offset. Each page keeps
the latest record per id; a record's version is its partition and offset.
Gzip, snappy, lz4 and zstd batches are decoded. When retention has passed the
committed offset of a partition, the sync resumes at the earliest retained one
and records the skipped range as an `offset_gap` note; a record whose value is
not a JSON object, or has no usable id, is skipped and recorded as a
`skipped_record` note with its partition and offset (see
[source-health.md](source-health.md)). A null value is skipped as not JSON;
objects are not deleted from compaction tombstones. A committed offset past a
partition's end fails the sync as `invalid`. `check` proves the bootstrap
answers, the credential authenticates and the topic has the configured
partitions.

An `object_storage` Source (#3013) mirrors the rows of the objects under one
`prefix` of one `bucket` in a store that speaks the S3-compatible API. Its
configuration names the `endpoint` (the store's origin: `https://`, or
`http://` only on loopback; a destination the egress allowlist and the
credential handle must both admit), the `region`, the `bucket`, the optional
`prefix`, the `id_column` of each row, the comma-separated `fields` that become
properties, `record_kind` and `type_digest`. With `path_style` unset the bucket
is addressed as a subdomain of the endpoint, and that host must be permitted by
the egress allowlist too. The one credential slot `access_key` holds
`<access key id>:<secret key>`; requests are signed with Signature Version 4.
`format` names how every object under the prefix parses:

- `json` (the default): one JSON object, an array of them, or one per line,
  parsed in the runtime.
- `csv`: a header line of distinct column names, then rows of exactly that many
  fields, UTF-8. Every value is text.
- `parquet`: each row's top-level columns, with numbers and booleans kept,
  dates, times and decimals as text, and nested values ignored as properties.
  Uncompressed, Snappy, LZ4 and gzip column chunks decode; other codecs are
  refused.

CSV and Parquet parse in `sekai-object-parser`, a worker process installed
beside `sekai-connector-runtime` (both are built by `cargo build`), never in
the runtime itself. The runtime gives each run an empty environment, kills it
after 30 seconds, and stops reading after 64 MiB of output; the worker caps its
own CPU time and memory where the platform allows. A worker that crashes,
overruns a bound or refuses the object fails the page as `invalid`. A runtime
installed without the worker refuses a `csv` or `parquet` Source as
`unsupported`. The row and object-size caps below apply to every format.

Each row is one record. Its id follows rule `v1`: `v1.`, the first 32 hex
digits of the SHA-256 of the object key, `.`, and the `id_column` value with
every byte other than ASCII letters, digits, `-`, `_`, `.` and `~` written as
`%XX`. Record ids are stored identity, so a later rule gets a new prefix rather
than changing this one. The object key is the record's `object_key` and its
`object_key` property; its version is the object's ETag.

Version `2` of the type (#3573) is version `1` plus an optional `id_rule`:
`v1` (the default) or `k16`. Rule `k16` is the first 16 hex digits of the
SHA-256 of the object key, `.`, and the `id_column` value with only `%`, `#`,
`:` and `/` written as `%25`, `%23`, `%3A` and `%2F`. It lets a Source continue
records that another connector already wrote in its identity: the first pass
fetches each object once, since the stored versions are not its ETag, and
upserts the same ids. Those records must carry their `object_key`; an unkeyed
live record still fails the page. A runtime that does not implement version `2`
never claims its Sources, so a rolling deploy cannot run a `k16` Source under
rule `v1`.

Each page walks the prefix listing and the Source's live records, read from the
plane under the sync's claim (`ListSourceRecordVersions`, ADR 0167), together
in byte order of object key. An object whose live records all carry its current
ETag is not fetched again. Any other object is fetched; its rows not already at
that ETag upsert and its live records it no longer has are tombstoned. A key the
plane holds that the listing no longer returns has all its live records
tombstoned. The cursor is the walk's position in its pass. An object whose
changes do not fit one page resumes at that object, and is always fetched
again. A walk that started mid-pass and finds nothing to apply through the end
of the listing wraps into a new pass from the first key, up to where it
started. A pass that reaches the end completes the sync, and the next sync
starts a new pass, so each sync lists the whole prefix. An object larger than
8 MiB or with more than 50,000 rows, a row without a usable id, an id twice in
one object, or a key with a `.` or `..` segment fails the sync as `invalid`.
An object with no rows is fetched again on every pass. `check` proves the
endpoint answers, the key pair signs and the prefix can be listed, and reports
`auth_failed`, `permission_missing`, `unreachable` or `invalid`.

A `postgres_capture` Source (#3083, ADR 0170) captures row changes of the one
table in a PostgreSQL publication, on PostgreSQL 15 or newer. Its configuration
names the `endpoint`, `database`, `user`, the Source's one replication `slot`
and `publication`, the `record_kind` and `type_digest`; the credential slot is
`password`. It syncs as an ordered feed (ADR 0023): `sekai.source-batch/v2`
snapshot pages of generation 1, whose last page names the feed epoch and the
barrier offset, then change pages whose records carry contiguous
`source_sequence` values after the plane's committed offset. The source's log
position stays in the opaque cursor (ADR 0118). Each sync starts from the
plane's state, so a runtime that dies resumes from the last committed page. A
change page that does not start at the committed offset, skips a sequence, or
is empty without being caught up fails the sync as `invalid` and commits
nothing. A generation in recovery starts the next generation's snapshot.

The snapshot reads the table after the slot's position `P` (ADR 0170): the
first page makes sure the slot exists and takes its confirmed position, each
page reads the next 500 rows in key order after the last committed key, and
the last page hands off to the feed at `P`, which replays every change
committed after it. The plane therefore ends in the source's state, though a
row can briefly show an older value during the hand-off. An empty table fails
the sync as `unavailable` (`table_empty`) until a row exists.

The runtime creates only a slot the plane records. Before a first snapshot
creates a missing slot, the runtime records its name on the Source with
`RecordSourceCreatedSlot` under the sync's claim; the Source shows the names
as `sync.created_slots`, which only grows. A slot that already exists at the
first sync and is not recorded is refused as `invalid`
(`slot_ahead_of_snapshot`) and left in place: drop it or name another slot.
A runtime that dies after recording or creating the slot leaves a recorded
slot that the next sync creates or uses. Every sync reports the log the slot
retains as a `retained_log` note (`slot`, `bytes`, `wal_status`) with its
outcome, completed or failed; a disabled Source keeps showing the last value.

Each snapshot or change page runs one sandboxed capture child over a
connection the runtime dialed after the egress check. A record's `external_id` is its
replica-identity key values in column-name order, percent-encoded and joined
by `~`; its properties are the row's non-null text values. A delete is a
tombstone, and an update that changes the key is a tombstone of the old key
plus the row under the new one. A transaction larger than a page is delivered
across pages, and each page reads it again from the last whole transaction.
A row that changes again starts a new page, because a batch names a record
once. One sync applies at most 100 pages, so a Source whose rows keep repeating
more often than that per sync interval, a minute at the shortest, falls behind.
A row the batch contract cannot carry fails its whole page, and every later
sync, as `invalid`: a value over 4,096 bytes or with control characters
(`text_bounds`) or credential-like text (`secret_like_text`); an empty key
(`key_unusable`); an `external_id` over 512 bytes (`invalid_identifier`); more
than 64 properties (`property_bounds`); or a column name with uppercase letters
(`invalid_property_key`). The runtime writes the reason to stderr. In a
snapshot, correcting the row is enough; a feed needs a new snapshot, since the
change stays in the log.
A child that dies, overruns, or finds the slot still held is restarted with
backoff three times, then the sync fails as `unavailable`; a host whose
sandbox cannot apply fails `unavailable` at once. A refused password is
`auth_failed`, a role without replication permission `permission_missing`, and
every other refusal `invalid`: an unverified certificate, a publication
without exactly one table, a truncate, an update that leaves a large value out
of the stream, and a slot that is missing or confirmed past the cursor once
the feed runs, a publication with a row filter, and a table whose replica
identity is not a key. A runtime offers the type only on Linux, once the
capture child installed beside it passes its sandbox self-test at startup;
otherwise it names the reason on stderr and does not list the type's Sources.
The child trusts the runtime's `relational_ca_file` beside the system roots.

A `mysql_capture` Source (#3597, ADR 0170) captures row changes of one table
from the binary log of a MySQL server, version 8.0 or newer. Its configuration
names the `endpoint` (`host:port`), `database`, `user`, `table`,
`record_kind` and `type_digest`; the credential slot is `password`. Records,
pages, the sandboxed child, its restarts and the Linux requirement are those of
`postgres_capture`. The server must run with these settings, and a refusal
names the one that differs:

| Setting | Value | Server default |
| --- | --- | --- |
| `log_bin` | `ON` | `ON` |
| `binlog_format` | `ROW` | `ROW` |
| `binlog_row_image` | `FULL` | `FULL` |
| `binlog_row_metadata` | `FULL` | `MINIMAL` |
| `binlog_row_value_options` | empty | empty |
| `gtid_mode` | `ON` | `OFF` |
| `log_replica_updates` | `ON` | `ON` |

The account authenticates with `caching_sha2_password` over verified TLS and
needs `SELECT` on the table plus `REPLICATION SLAVE` and `REPLICATION CLIENT`:

```sql
CREATE USER 'sekai_capture'@'%' IDENTIFIED WITH caching_sha2_password BY '...' REQUIRE SSL;
GRANT SELECT ON shop.orders TO 'sekai_capture'@'%';
GRANT REPLICATION SLAVE, REPLICATION CLIENT ON *.* TO 'sekai_capture'@'%';
```

The position is the set of transactions (GTIDs) the plane holds. The runtime
creates nothing on the server, and the Source can continue on another server of
the same replication group. The server does not wait for the Source either: it
purges its log by age (`binlog_expire_logs_seconds`, 30 days by default). A
Source that was away longer fails as `invalid` with `retention_lost` and needs
the next generation's snapshot. So that a table without changes does not fall
behind the purge, a sync that finds unread transactions an hour old and none on
the table reads the last record's row again and commits it, which moves the
position.

The runtime reports a refused sync as `invalid`, `auth_failed`,
`permission_missing` or `unavailable`, and writes the exact reason to stderr.
Capture refuses, before it reads data:

- a server setting that differs from the table above, such as
  `binlog_format_not_row`;
- a server that leaves databases out of its log (`binlog_filtered`), or that
  is not MySQL (`server_unsupported`);
- a table without a primary key, with a column type or character set it cannot
  read exactly (`column_type_unsupported`, `column_charset_unsupported`; text
  must be UTF-8 or ASCII), or whose foreign key cascades, since the server does
  not log the cascaded changes.

It stops, after handing over the transactions before it, at:

- a schema change or truncation of the table (`schema_changed`);
- a distributed (XA) transaction that changes the table (`xa_unsupported`);
- a write any session logged as a statement (`binlog_format_not_row`), on any
  table outside the `mysql` schema, since a trigger or function can carry it to
  the captured one. Tools that set `binlog_format` for their own session, such
  as some checksum and heartbeat tools, cause this;
- a gap the server itself logged (`log_incident`).

The feed cannot pass such a transaction; the next generation's snapshot starts
after it. A session that sets `sql_log_bin=0` hides its changes from every
reader of the log, this one included. A server whose executed set has so many
gaps that the cursor would exceed 4,096 bytes is refused as
`position_too_long`.

The GitHub object-sync profile admits exactly one code-owned type revision:

- contract: `sekai.source-type-revision/v1`;
- family: `source_control.object_sync`;
- source: `github`;
- ordered record types: `Issue`, `PullRequest`;
- digest:
  `sha256:97a329c80d00af0525c6076aef9f8162471eee9c108cefae42f68a8309fb708a`.

The digest is SHA-256 of
`sekai.source-type-revision/v1\nsource_control.object_sync\ngithub\nIssue\nPullRequest\n`.
A GitHub batch whose `type_digest` is not this digest fails as
`unbound_type_revision` before source binding or mutation. v1 does not infer a
revision from caller input. [ADR 0060](decisions/0060-additive-source-type-descriptors.md)
accepts additive registered descriptors beside this profile. A digest that is
not the GitHub profile digest is admitted only when a **live** registered
descriptor authorizes it. Unknown, retired, or unadmitted descriptors fail as
`unbound_type_revision` without disclosure. GitHub identity and discovery stay
unchanged. Register, inspect, and retire one later kind through
`RegisterSourceTypeDescriptor` / `InspectSourceTypeDescriptor` /
`RetireSourceTypeDescriptor` (classified `experimental`; require
`SEKAI_EXPERIMENTAL_RPCS=1` or the `experimental-rpcs` feature; see
[rpc-maturity.md](rpc-maturity.md)) or:

```text
# Start the control plane with SEKAI_EXPERIMENTAL_RPCS=1 (or --features experimental-rpcs).
sekaictl admin sync register-descriptor --namespace ops --descriptor ./pager.json
sekaictl admin sync inspect-descriptor --namespace ops --digest sha256:...
sekaictl admin sync retire-descriptor --namespace ops --digest sha256:...
```

SQLite and PostgreSQL store the catalog. A **live** registered
descriptor may authorize `ApplySourceBatch` with identity
`{source}:{instance}#{record_kind}/{immutable_key}` and the same transactional
lifecycle as GitHub. Apply re-reads live catalog status inside the Immediate
transactions that open and commit a batch. A concurrent retire fails closed as
`unbound_type_revision` before durable advance. Exact replay of an already
committed or quarantined batch is unchanged after retirement. Unknown, retired,
or unadmitted descriptors fail as `unbound_type_revision` without disclosure.
On PostgreSQL the same checks hold under a row lock: apply reads the
descriptor `FOR SHARE` and retire `FOR UPDATE`, so the two serialize. GitHub
is not rewritten as a registered descriptor. See
[research/817-source-type-admission.md](research/817-source-type-admission.md).

The canonical batch digest includes all replay-relevant input, including the
idempotency key and both cursors. For v2 it also includes the complete delivery
window and every source sequence. It excludes `collected_at_ms`, so an exact
retry after restart remains the same batch. The v1 canonical form is unchanged,
so previously committed v1 batches remain exactly replayable. Once a binding
has started v2 ordered synchronization, a new v1 batch cannot advance it. The
server rejects:

- unknown contract or adapter versions;
- mixed sources, repositories, or unsupported record kinds;
- reused idempotency keys with different canonical input;
- stale or foreign cursors;
- source, producer, type-revision, type-kind, or object-id conflicts;
- reuse of one immutable source version with different payload content;
- unbounded identifiers, records, properties, cursors, or secret-like text.

Diagnostics identify the bounded error class without echoing offending
property values, cursors, credentials, or database details.

## Transaction lifecycle and recovery

The control plane first persists `OPEN`. It then applies all records in one
backend transaction and closes the batch as `COMMITTED` or `ABORTED`.

- `COMMITTED` means all graph objects, object-change audit rows, source
  identities, lineage projections, per-record results, and the checkpoint
  committed together.
- `ABORTED` means a post-open ordered-feed conflict was proven. No object or
  checkpoint mutation from that batch committed. Exact replay of an abort
  cannot become success.
- `QUARANTINED` means the batch was schema-incompatible with the admitted
  type identity or immutable source revision. Record results, reason codes,
  and the denial outcome are stored. No object or checkpoint mutation from
  that batch committed. Exact replay returns the stored quarantine.
- A storage failure may leave matching durable `OPEN` evidence. Retrying the
  exact batch resumes it; a different batch cannot overtake it.
- Exact committed replay returns the stored result and does not mutate again.
- For v2, generation state and the committed offset advance in this same
  transaction; no audit row is treated as a substitute for offset continuity.
- Ambiguous transport progress stays pending in the adapter outbox. Neither the
  adapter nor server manufactures `success`, `partial`, or `unknown`.
- The outbox permits only one unresolved batch for a
  namespace/source-instance/type-revision binding. Exact re-enqueue is
  idempotent; a distinct later batch waits until the prior batch resolves.

There is no operator endpoint that force-commits, edits, discards, or skips an
open transaction or ordered range. Recovery is exact replay, an authorized
next-generation snapshot after `recovery_required`, or database repair from
authoritative evidence.

A producer that no longer holds the exact batch replays it from the plane's
copy (#1766). `RuntimeDb::resume_open_source_batch(namespace,
source_instance, type_digest, producer, now_ms)` re-applies the stored body of
the binding's open transaction. It succeeds or fails exactly as replaying the
identical batch would, and with nothing open it is a no-op. Concurrent
resumes commit once. `RuntimeDb::abort_open_source_batch(..., reason, ...)`
closes an open transaction that can no longer become valid as `ABORTED`
(`aborted_by_producer: <reason>`). The checkpoint stays where it was, and the
binding takes a fresh batch again. After dataset land, abort is refused
(`dataset_landed`); the producer replays the stored batch to commit. Both act
only for the producer that opened the transaction
(`open_transaction_producer_mismatch` otherwise), and both are idempotent.
They are library calls for in-process connectors and replacement processes,
not operator endpoints.

## Identity and deletion

Object-sync identity has two admitted grammars. They share the
`{source}:{instance}#…` skeleton, but the plane separates them at admission:
`source=github` cannot be registered, and registered kinds cannot be `Issue` or
`PullRequest`. GitHub identity and discovery stay unchanged.

- GitHub Issue/PullRequest identity is `github:{owner}/{repo}#{number}`. The
  server requires a lowercase canonical two-part GitHub repository and a
  positive canonical decimal number; adapter-side validation is not trusted.
- A live registered descriptor uses
  `{source}:{instance}#{record_kind}/{immutable_key}`.
- The first later system of record under ADR 0021 is the PostgreSQL-first
  relational profile `postgres.table`. One table is one registered record
  kind. Primary keys, composite keys, tables without a key, snapshot to
  change-feed handoff, schema drift, quarantine, and health are
  [ADR 0100](decisions/0100-relational-source-family.md). The connector stays
  out of process and does not share the control-plane PostgreSQL dest.
- Object id is derived from `type_digest` plus source identity.
- Issue and PullRequest share GitHub's repository number space. A pull request
  and its issue number are one identity, and a batch cannot submit both.
- A later observation may refresh properties and source version but cannot
  change type kind, type revision, source binding, or object id.

A record read from keyed object storage may carry `object_key`, the key of the
stored object it came from: non-empty, at most 1 KiB, no control characters
and no credential-like text, or the batch fails as `invalid_object_key` or
`secret_like_text`. Any contract version may carry it. It enters the batch
digest only when set, so batches without it keep their digests; a plane that
predates the field drops it, computes a different digest and refuses the batch.
The plane stores the key beside the record's identity, indexed by namespace,
binding and key in byte order (`COLLATE "C"` on PostgreSQL, `BINARY` on
SQLite), which is the order object storage lists keys in. Each observation
replaces the stored key; identities landed before the column, or by records
without a key, hold none.

The runtime holding a Source's live sync claim reads what the plane holds
for it with `ListSourceRecordVersions`
([ADR 0167](decisions/0167-a-claimed-source-reads-its-live-records-by-object-key.md)):
each live record's `external_id`, `object_key` and `source_version`, ordered
by key and then external id in byte order, at most 500 per page, with no
content. A page starts after a key, or after one record of it, and may end at
an inclusive key. A stale fence is refused, and a live record without a key
refuses the read as `source_records_unkeyed` until a full pass lands it with
its key. A connector reads it through the `PlaneView` the runtime passes to
`Connector::read_page_with_plane`.
- Reusing the same immutable source version with a different payload digest,
  display name, or projected properties, or changing the bound type identity,
  is quarantined as a retained denial. The object and checkpoint remain
  unchanged. Exact replay of that batch returns the stored quarantine result
  and cannot become success. Additive optional properties on a new source
  version still commit. Malformed reserved properties and invalid checkpoints
  fail closed before mutation. The same version and projected content may be
  retried; a different source version may advance normally.
- Generic object update and delete paths reject source-owned projections.
  Refresh and tombstone changes must arrive through `ApplySourceBatch`.
- Delete observations tombstone the same object; they do not mint a new id.
- Additional GitHub kinds remain rejected. Check runs stay evidence
  observations.

Dataset lineage records source → dataset → object. Permit-backed write-back may
extend it through action → external mutate without inventing another object
identity. See [ADR 0020](decisions/0020-shared-type-revisions-and-object-sync.md).

## Authorization and trust boundary

`ApplySourceBatch` requires exactly one authenticated principal. The request's
producer identity must match that principal, and the principal must have write
authority for the canonical namespace. `GetSourceSyncState` requires read
authority. Enterprise tenant context, when present, must agree with the
namespace.

Adapters retain source credentials and transport behavior outside the control
plane. Delivery metadata is progress evidence, not authority; every state read,
batch apply, and recovery snapshot rechecks the authenticated principal and
namespace access. Evidence admission cannot mutate an object-sync identity.
Outbound source mutation remains a governed Action with a permit-backed
`external_mutate` effect.

Diagnostics use bounded reason codes and do not echo source payloads, feed
epochs, cursors, credentials, authorization metadata, database details, or
outbox contents.

## Persistence, retention, and rollback

SQLite and reusable PostgreSQL implement the same binding, replay, generation,
contiguous-range, recovery, identity, tombstone, and checkpoint contract.
Normal CI remains offline and runs both the advertised-adapter lifecycle suite
and SQLite backend conformance:

```sh
cargo test --test object_sync_adapters
cargo test --test it object_sync_backend_conformance
```

The versioned lifecycle fixture covers initial projection, refresh, explicit
tombstone, reversal/reactivation, immutable-revision conflict detection, stable
source/object/type identity, canonical normalized payload digests, snapshot
source-sequence absence, and source → dataset → object lineage. The conflict
reuses the current reversal revision with divergent content so stateful backends
must fail closed against their latest source version. The fixture runs against
the one catalog-advertised GitHub Issue/PullRequest normalizer and an independent
test-only canary implementation of the same fixed profile. The canary is not
catalog-advertised and does not add a source, profile, connector, or adapter
family. Catalog coverage must exactly match the advertised profile set, and
deliberately divergent fixtures must be rejected.

The shared backend exercise verifies reactivation after tombstone with the same
object id, stable projected identity and persisted lineage binding, fail-closed
current-revision and type conflicts, and unchanged checkpoints after denial.
SQLite and the ignored PostgreSQL test invoke that same exercise. PostgreSQL
conformance and concurrency tests require an isolated TLS database through
`SEKAI_TEST_POSTGRES_URL` and are ignored otherwise:

```sh
SEKAI_TEST_POSTGRES_URL=... \
  cargo test --test it object_sync_backend_conformance -- --ignored
```

A partial unique graph index on `(namespace, external_id)` for `github:*`
identities prevents concurrent ordinary object writes from colliding with sync
projections. Existing duplicate GitHub identities must be repaired before the
object-sync migration can apply.

Object-sync migrations are additive and one-way. Existing v1 transactions and
checkpoints remain readable, but a binary that cannot read v2 generation state
cannot safely continue an upgraded binding. There is no automatic down
migration.
Backups must include graph, audit, source binding, transaction, identity,
result, generation, and checkpoint tables from one database snapshot. Rolling
back the binary does not roll back a committed generation, offset, or
checkpoint. Restore the complete atomic backup from before the v2 transition
instead of deleting or editing individual sync rows.

Retain committed batch/result, generation/offset, and identity/lineage evidence
while the projected object or downstream decisions remain retained. Batch and
record-result history is the ordered-feed continuity evidence; object-change
audit may have a different retention window and is not a replacement for it.
The current retention runner does not independently purge object-sync tables.
Snapshot pages have no separate retention or rollback unit. Restore the graph,
source-sync tables, generation state, and final checkpoint from the same
database snapshot, then let the adapter resume from that restored
control-plane-owned cursor and offset.

## Runnable write-back example

`cargo run --locked --example source_writeback` starts an isolated SQLite
control plane and a loopback GitHub Issue/executor fixture. It exercises
initial sync, refresh, one conditional write-back, source-version conflict,
revoked authorization, lost executor response, and restart. The fixture Issue
may describe a service incident; it does not add an Incident source type. See
[source-writeback-example.md](source-writeback-example.md).

## Non-goals

Signed webhook deliveries (`sekai.source-webhook-delivery/v1`) are a collection
transport into this contract; see
[ADR 0035](decisions/0035-source-webhook-transport.md). Pin a verifying key,
then admit the signed bundle. The plane maps it onto one source batch whose
idempotency key is the delivery id. Snapshots and ordered feeds remain the
other collection transports. Ordered synchronization adds no pipeline, transform
language, plugin runtime, connector marketplace, credential store,
tombstone-by-absence, unrestricted write-back, or second adapter family. The
PostgreSQL-first relational profile in
[ADR 0100](decisions/0100-relational-source-family.md) is a registered source
under this family, not a second adapter family and not a Chisei connector.

Governed functions and computed properties do not write derived objects onto a
type revision and must not invent a sync source id. See
[derived-fact admission](research/659-derived-fact-admission.md).
