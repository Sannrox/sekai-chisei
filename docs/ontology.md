# Ontology definitions

Sekai's ontology layer adds semantic definitions above the existing typed
object graph. It does not replace graph objects, links, or schema validation,
and it does not persist inferred facts. The initial reasoning direction is a
fixed, opt-in, query-time profile; see
[ADR 0001](decisions/0001-query-time-ontology-entailment.md).

Portable `sekai import` and `sekaictl ontology apply` share one definition
design (class, relation, property, cardinality, provenance, mapped_kind).
Their I/O differs: a local SQLite file versus authenticated gRPC apply.
Apply-only hints such as `ensure_kind` are not ontology meaning.

The native `SekaiService` API exposes ontology classes and relations.
Create class/relation RPCs are `stable`. List, get, and delete ontology RPCs
are classified `experimental` and are rejected unless
`SEKAI_EXPERIMENTAL_RPCS=1` or the `experimental-rpcs` Cargo feature is
enabled. See [rpc-maturity.md](rpc-maturity.md). Classes
can declare superclasses, equivalent classes, disjoint classes, and typed
properties. Relations declare domain and range classes plus metadata that later
validation and reasoning work can consume. Names are stable external
identifiers suitable for mapping in future RDF or OWL adapters; this release
does not claim RDF, OWL, GraphQL, SPARQL, or Cypher compatibility.
The bounded interoperability research in [#501](research/501-epistemic-rdf-owl-prov-o.md)
defines what a future edge projection may preserve without changing that
boundary. Research [#658](research/658-query-time-entailment-constructs.md)
keeps the ADR 0001 evaluation profile; inverse and disjointness stay
authoring and inspection metadata. Research
[#659](research/659-derived-fact-admission.md) keeps governed functions
read-only; computed properties and other derived views stay query-time
overlays and are not persisted onto a type revision. The function product is
that in-process host API (`CreateFunction` and its read-time pipeline).
`CreateFunction` is classified `experimental` and is rejected unless
`SEKAI_EXPERIMENTAL_RPCS=1` or the `experimental-rpcs` Cargo feature is
enabled. See [rpc-maturity.md](rpc-maturity.md). An LLM function revision
becomes live through the evaluation gate in
[evaluation-execution.md](evaluation-execution.md): fixture outputs are
retained as marked evidence and scored with the existing rubric before
publish. A function may bind a governed document `extracted_text` rendition
and record lineage to the document digest; low confidence parks a
`require_approval` Action. See [documents.md](documents.md).
Customer guest code, if added, runs behind the same host; it is not an agent
run and does not pick an engine here. See
[ADR 0072](decisions/0072-in-process-function-host.md).

## First-run product loop (`sekaictl`)

Research [#383](https://github.com/Sannrox/sekai-chisei/issues/383) defines the
supported product loop as **define ontology → seed facts → plan/execute →
receipt**. The CLI implements that loop without raw gRPC:

```bash
# Start Combined. cargo run does not load .env; export the dest-pair.
SEKAI_INSECURE=1 SEKAI_DB_PATH=./data/sekai.db CHISEI_DB_PATH=./data/chisei.db cargo run

# Optional: create a principal credential when not using insecure mode.
# cargo run -p sekaictl -- admin access credential create operator

# Apply a domain document (classes + relations). Non-builtin mapped_kind values
# are ensured as ObjectTypes before the ontology class is created.
export SEKAI_CREDENTIAL='<token-if-required>'
cargo run -p sekaictl -- ontology apply \
  --file tests/fixtures/product_loop/domain-v1.json

# Seed objects and links (kinds must already exist: builtin or ensure_kind).
cargo run -p sekaictl -- ontology seed \
  --file tests/fixtures/product_loop/seed-v1.json

# One governed operation (lookup-first resolve_ref — no external model required
# when the object is visible to the principal).
cargo run -p sekaictl -- ontology run \
  --namespace demo \
  --task-type sekai.semantic.resolve_ref \
  --spec '{"object_id":"svc-api"}'

# Or chain apply → seed → lookup-first resolve → receipt hint:
cargo run -p sekaictl -- ontology first-run \
  --domain tests/fixtures/product_loop/domain-v1.json \
  --seed tests/fixtures/product_loop/seed-v1.json \
  --resolve-object svc-api

# Inspect receipt (after a run that recorded one):
cargo run -p sekaictl -- receipt <request-id> --request-id
```

**Kind materialization (#387):** creating an ontology class with a non-empty
`mapped_kind` **ensures** the ObjectType when missing (schema admin required;
ontology admin already implies schema admin). Builtin kinds such as `component`
already exist. `sekaictl ontology apply` may still call `CreateSchemaType`
proactively via `ensure_kind` for clarity; the server path is the durable
guarantee. Interface registry CRUD and schema-to-ontology projection are
internal implementation facilities rather than public 1.0 API. Use
ontology-first authoring.

**Series properties (ADR 0161):** an ObjectType property of type `series`
names its samples dataset in `series_dataset`, a dataset whose rows are
`(series_id, timestamp, value)`. Its value on each object is a `series_id`
string. `CreateSchemaType` refuses a `series` property without
`series_dataset`, and any other type that sets it. The field is left out of
stored definition JSON when empty, so existing definitions keep their bytes
and digests. Generated clients type the value as a string. A struct field
cannot be a series, and a local twin cannot generate a required one.

`ReadObjectSeries` (experimental, ADR 0171) reads one object's series over
`[start_ms, end_ms)` for a target point count. Within the target it returns
the samples, oldest first; past it, one bucket per fixed-width slice with
start, count, min, max and mean. The reader needs the property, as
`GetObject` shows it, and the samples dataset: its grant and markings, every
sample column readable, and every sample column released to its egress. A
withheld or unset property fails `NOT_FOUND` "series not found". Every
dataset refusal is the same `PERMISSION_DENIED` "series dataset access
denied". Timestamps are integer milliseconds and values finite numbers;
another stored sample fails `series_sample_invalid`. A target above 10,000
points is lowered to it. A range holding more than 1,000,000 samples fails
`series_scan_cap_exceeded`, and a quarantined samples dataset fails
`series_dataset_quarantined`.

Document versions:

- Domain: `sekai.ontology-product/v1` (`tests/fixtures/product_loop/domain-v1.json`).
  `sekaictl ontology apply` also accepts portable `schema_version: 1` and
  `sekai.ontology-definition/v1` documents with the same class and relation
  fields.
- Seed: `sekai.seed/v1` (`tests/fixtures/product_loop/seed-v1.json`)

### Reference lookup-first domain pack

The maintained reference pack under
`tests/fixtures/lookup_first/reference_domain/` exercises the complete
structured lookup surface with a multi-hop reliability graph. It is loaded
through the same CLI path as any user-owned domain document:

```bash
PACK=tests/fixtures/lookup_first/reference_domain
cargo run -p sekaictl -- ontology apply --file "$PACK/domain-v1.json"
cargo run -p sekaictl -- ontology seed --file "$PACK/seed-v1.json"

cargo run -p sekaictl -- ontology run \
  --namespace reliability-demo \
  --task-type sekai.semantic.resolve_ref \
  --spec '{"external_id":"service:checkout-api"}'
cargo run -p sekaictl -- ontology run \
  --namespace reliability-demo \
  --task-type sekai.semantic.expand_relations \
  --spec '{"root":{"object_id":"svc-checkout-api"},"relations":["service_depends_on","service_owned_by"],"direction":"outgoing","max_depth":2}'
cargo run -p sekaictl -- ontology run \
  --namespace reliability-demo \
  --task-type sekai.context.retrieve \
  --spec '{"roots":[{"object_id":"svc-checkout-api"}],"direction":"both","max_depth":2}'
cargo run -p sekaictl -- ontology run \
  --namespace reliability-demo \
  --task-type sekai.semantic.explain_derivation \
  --spec '{"from":{"object_id":"svc-checkout-api"},"to":{"object_id":"svc-ledger"},"relations":["service_depends_on"],"direction":"outgoing","max_depth":2}'
```

The offline expected-path table is checked by
`ontology_product_cli::tests::reference_domain_pack_validates_versions_graph_and_lookup_paths`
and is also recorded in `lookup-first-v1.json`:

| Step | Expected `answer_path` | Expected refusal |
| --- | --- | --- |
| Resolve `service:checkout-api` | `lookup_hit` | — |
| Expand checkout dependencies to depth 2 | `lookup_hit` | — |
| Retrieve checkout context in both directions | `lookup_hit` | — |
| Explain checkout → ledger derivation | `lookup_hit` | — |
| Resolve unknown service | `model_path` | `incomplete` |

The four complete cases are S1/S2 structured hits with no provider call. The
unknown-service case demonstrates the fail-closed fallback boundary. This is
an example domain, not product ontology: the classes, custom kinds, relations,
and objects exist only in the checked-in pack and are not server built-ins.

This repository also ships a portable `sekai` CLI pack at
`crates/sekai-ontology/ontologies/sekai-chisei-product-v1.json` for contributor
and agent vocabulary (Sekai vs Chisei, portable `.sekai/knowledge.db` vs
control-plane dest-pair `data/sekai.db` + `data/chisei.db`, receipts, governed
Actions, directory facts vs ontology classes). Import it with `sekai --db <tmp> import`. It is not applied through
`sekaictl` ontology commands, not part of `directory init`, and not a server
builtin.

Domain concepts stay in **your** fixtures, not in core protos. ADR 0003
`ontology inspect` remains a separate static HTML snapshot path.

## Schema and interface boundaries

The schema registry remains authoritative for object validation, and its
interface registry remains an internal validation substrate for built-in and
stored schema definitions. The public 1.0 API does not expose interface CRUD or
schema-to-ontology projection. Changing an ontology class does not change an
`ObjectType`, and ontology authoring never rewrites graph objects. For product
onboarding, use ontology-first apply (above).

Domain concepts such as customers, incidents, repositories, or invoices stay
in schemas and adapters rather than becoming built-in ontology concepts.

## Authorization and audit

Ontology calls require an authenticated principal. Definitions use the normal
ACL model with these object identifiers:

- `ontology` for ontology administration;
- `ontology:class:<name>` for one class; and
- `ontology:relation:<name>` for one relation.

Definitions without an ACL entry follow the existing world-readable ACL
default. Once grants exist for a definition, list operations omit it for
unauthorized principals. Mutations require ontology, schema, or definition
administration and append a decision to the tamper-evident audit ledger in the
same transaction as the definition change. Community SQLite and PostgreSQL
share that audited create and apply path. Experimental
`DeleteOntologyClass` and `DeleteOntologyRelation` stay on the shrink-only
SQLite-only list (see [postgres-sekai-parity.md](postgres-sekai-parity.md)).

## Semantic reads

`sekaictl ontology context --object <id>` (`RetrieveContext`),
`sekaictl ontology expand --namespace <ns> --object <id>` (`ExpandRelations`),
and `sekaictl ontology explain --namespace <ns> --from <id> --to <id>`
(`ExplainDerivation`) read bounded, authorized context over declared
relations. Add `--relation <r>` to narrow the relations, `--depth <n>` to
bound traversal, and `--entailment` for query-time ontology entailment. Every
call rechecks namespace, object ACL, object security, and ontology visibility,
so hidden classes, relations, and properties do not appear. Computed
properties stay query-time overlays and are never persisted.

These RPCs are `stable`. Query-time entailment runs on SQLite and community
PostgreSQL (#1320) from the same authorization-filtered ontology snapshot, and
`DiscoverCapabilities` reports `supports_entailment=1` on both. See
[integration-contract.md](integration-contract.md).

## Validation and deletion

Definitions reject missing references, inheritance cycles, invalid
cardinality, and direct equivalence/disjointness contradictions. A class cannot
be deleted while another class or relation references it. A relation cannot be
deleted while another relation names it as an inverse.

Mapped relation domain and range constraints are enforced on new links and
relevant object-kind updates. Existing links are not rewritten.

A relation's maximum cardinality is enforced when a link is admitted, on
SQLite and PostgreSQL alike ([ADR 0087](decisions/0087-enforce-relation-cardinality-maximum.md)).
The count is the number of distinct target objects a source reaches over the
mapped relation, so a duplicate link to an existing target does not count
twice. The count and the insert run in one transaction, so concurrent
admissions cannot exceed the bound. A link over the bound fails with
`FAILED_PRECONDITION` and the reason `relation_cardinality_exceeded`, which
names no counts or hidden links. Publishing a relation whose maximum is below
the existing graph is refused with the number of sources over the bound;
nothing is rewritten, and a source already over the bound cannot gain another
target. The minimum stays advisory metadata: its declaration shape is
validated, but no link admission can prove it. See
[ADR 0018](decisions/0018-ontology-relation-cardinality.md).
Inverse and transitivity metadata do not synthesize links or facts.

## Read-only inspection artifact

Generate a browser-readable snapshot through the same authenticated gRPC path:

```bash
# Default target is ./data/sekai.sock (or CHISEI_GRPC_URL / SEKAI_SOCKET).
# Inspect calls experimental list/get/retrieve RPCs. Start the server with
# SEKAI_EXPERIMENTAL_RPCS=1 (or --features experimental-rpcs).
export SEKAI_CREDENTIAL='<operator token>'
cargo run -p sekaictl -- ontology inspect \
  --root <object-id> \
  --authorization-context '<non-secret access-scope label>' \
  --output ontology-inspection.html
# TCP example: --target https://127.0.0.1:50051
```

The default lifetime is one hour. Use `--ttl-seconds` to select a value from 1
second through 24 hours. Generation refuses to overwrite an existing path and,
on Unix, creates the file with mode `0600`. The generated HTML contains only
ontology definitions and entailment trace data returned by the API to the
current caller. It has no remote assets, service worker, browser storage,
bearer token, or live database connection.

Generation reads the complete authorized ontology lists before and after the
trace, computes a stable revision over both list responses, and fails if they
changed during the snapshot. The artifact labels this authorized snapshot
revision separately from the entailment revision. Retry the command after
concurrent ontology mutations finish.

The command also fails rather than exporting a trace when bounded retrieval is
truncated. Narrow the selected root or reduce the surrounding graph before
retrying; a partial provenance trace is never presented as complete.
An absent, deleted, or unauthorized root returns the same generic unavailable
error and does not create an empty artifact.

The inspection command accepts HTTPS endpoints and Unix sockets. It rejects
plaintext HTTP so the shared client cannot transmit an operator bearer token
without transport encryption.

The file is disclosed data after generation: later grant revocation cannot
remove data already exported. Check the prominent expiry status before relying
on it, choose an authorization-context label that describes the access scope
without containing a credential, and protect or delete the file according to
local handling and retention policy. Local filtering, counts, and detail
expansion operate only over the authorized snapshot and do not refresh it.

This first inspection surface is intentionally not an ontology editor or a
general administration console. See
[ADR 0003](decisions/0003-authenticated-static-ontology-inspection.md) for the
trust-boundary decision.

## Export a namespace as files

```sh
sekaictl ontology export --namespace <ns> --out <dir> [--target <url-or-socket>]
```

Writes the namespace's published definition revision as a file tree for review
in Git. The directory must not exist or must be empty.

- `<member_kind>/<member_id>.json`: one file per member (object types, link
  types, Action types, functions, policies, transforms and the other governed
  member kinds). Path segments are percent-encoded except ASCII letters,
  digits, `-` and `_`.
- `markings/lattice.json`: the classification lattice, when the namespace has
  one, as sorted tokens, parent edges and incomparable pairs.
- `layout.json`: the layout version, `sekai.ontology-export/v1`. The layout is a
  contract; a change gets a new version.

Bodies are pretty-printed with sorted keys and a trailing newline. Digests, the
namespace, actors and times are left out, so the same definitions export to
byte-identical trees from any namespace; exporting, applying the members into an
empty namespace through a definition proposal, and exporting again reproduces
the tree. Export never reads object data or credentials. As a further guard, a
string beneath a credential-shaped key (a word `secret`, `password`,
`credential`, `token` or `apikey`, or `api_key` / `private_key`), at any depth, is
written as `[credential reference omitted]`. Property names in a definition's
`properties` list are strings in an array, so a property called `password`
keeps its name. In an object type's property maps (`property_types`,
`property_markings`, `property_descriptions`, `property_alternative_names`) a
key is a property name, so a string or list of strings under it is kept; any
other value there still follows the credential rule. An id whose encoded name passes 200 bytes is
written under a shortened name with a SHA-256 suffix, and `layout.json` maps that
path to the full id under `long_ids`. Two ids that differ only in case are
refused, because their files would collide on a case-insensitive file system.
The tree is written beside the target and renamed into place, so a failed export
leaves nothing behind.

## Draft a definition tree from a source discovery

```sh
sekaictl ontology draft --discovery <file> --out <dir> [--update] [--namespace <ns>] [--describe [--credential-file <file>]] [--target <url-or-socket>]
```

Writes a definition tree in the export layout from one
`sekai.source-discovery/v1` JSON file. Draft never writes to the plane. Edit
the files, then import them as a proposal.

- one object type per record kind, keyed by the first key candidate, with a
  property per column and the declared type
- one link type per declared reference, and per inferred reference whose
  present-row match is at least 8000 basis points; weaker candidates are listed
  as dropped in the report
- `draft-report.json`: every record kind with its columns, key choice, kept and
  dropped reference, and value-shape finding
- columns flagged `possibly_sensitive` take the namespace's most restrictive
  marking (`--namespace` is required then; the only plane read is the lattice)

Record kind and column names are the discovery's own tokens. Import skips
`draft-report.json` and `draft-decisions.json`. Each drafted object type
carries an `orphan_object_type` suppression until something consumes it.

### Propose descriptions and alternative names

`--describe` (it needs `--namespace`) adds one governed model call before
anything is written. It proposes a one-sentence description and alternative
names for each drafted object type, property and link type. The call is
planned and executed through Chisei (`PlanExecution`, then
`ExecutePlanStream`) in that namespace, so its policy, route, budget and
egress rules decide whether it runs. Some deployments forbid it; the step is
optional.

- The model sees only member ids, property names, declared types and
  value-shape finding codes. Sample counts, ratios, markings and source
  revisions are never sent.
- Every proposed text lands with its path in `unreviewed`, and import lints
  one `unreviewed_text` warning per path. A reviewer accepts a text by
  removing its path, after editing it if needed.
- `draft-report.json` gains a `describe` block: the resolved `model`, the
  `prompt_digest` (SHA-256 over the instructions and the input sent), the
  `request_id` and the `plan_id`.
- The tree is written only after every proposal parsed and passed the
  definition text checks. A call Chisei refuses or plans as not executable
  fails with `describe_no_model_route`; a failed execution with
  `describe_call_failed`; an answer that does not parse, names a member or
  property the draft lacks, or holds refused text with
  `describe_invalid_proposal`. Each leaves the tree untouched.

By default the call runs as the operator. `--credential-file <file>` runs it
as the principal of the scoped credential in that file. `SEKAI_CREDENTIAL` does
not do this: over the local socket it is not read, and the run is the
operator's. With the file:

- A property whose marking that principal is not cleared for is left out of
  the model input and gets no proposal. So is a link on such a property,
  because the link names it, and a link from a type a `keep` decision
  withholds, because the draft does not hold that type's markings.
- The `describe` block also records the principal as `requested_by`.
- An empty, unreadable or refused credential, or a plane that runs without
  authentication, fails with `describe_identity_refused`. Describe never
  falls back to the operator.
- The plane answers which markings are cleared through `ListClearedMarkings`,
  which is `experimental` (see [RPC maturity](rpc-maturity.md)): the plane
  needs `SEKAI_EXPERIMENTAL_RPCS=1`. Without an answer the run fails with
  `describe_clearance_unknown`. A draft with no marked property does not ask.
- Reading the lattice to mark `possibly_sensitive` columns stays an operator
  read.

The file is read again for each request. A session assertion is good for one
request only, so a service that acts for a user's session calls the library
entry point `ontology_describe::describe` with an `Identity` that issues a
fresh one each time.

A redraft rewrites the members it owns, so text in them is proposed again
with `--describe` or dropped without it. Record a `keep` decision for a member
whose reviewed text should stay.

### Redraft without losing review decisions

`--update` redrafts over a previous draft. It rewrites only the members the
previous `draft-report.json` lists, removes the ones it no longer drafts, and
prints what the source gained or lost since that report: new record kinds, new
columns, new or vanished reference candidates, and new findings. A file the
draft does not own is never overwritten unless its content already matches.
An interrupted update finishes when rerun.

Review decisions live next to the tree in `draft-decisions.json`. Each names
its subject by the source, so a rename does not orphan other decisions:

```json
{
  "contract_version": "sekai.ontology-draft-decisions/v1",
  "decisions": [
    {"decision":"keep","record_kind":"Account"},
    {"decision":"reject","record_kind":"Order","column":"legacy_code"},
    {"decision":"reject","reference":{"from":"Order","columns":["contact_id"],"to":"Contact"}},
    {"decision":"rename","record_kind":"Order","id":"SalesOrder"}
  ]
}
```

- `reject`: a record kind, a column (`record_kind` plus `column`), or a
  reference is never drafted again; links through a rejected kind or column go
  with it
- `rename`: the object type (`record_kind`) or link type (`reference`) is
  drafted under `id`; links point at renamed types
- `keep`: the reviewer owns that member's file and a redraft never writes it

A draft rewrites the file with one decision per line in sorted order, so two
reviewers who add different decisions usually merge without a conflict. A
decision whose subject the source no longer has is printed as stale and stays
in the file.

## Find a type or property by name

```sh
sekaictl ontology find --namespace <ns> --name <name> [--target <url-or-socket>]
```

Lists the published object types, link types and properties that go by a
name: a member's id, `name` or `alternative_names`, a declared property, or a
property's `property_alternative_names`. Case is ignored, and `_`, `-` and
spaces count as one separator. The match runs in the client over the same
reads as export; a match on text still awaiting review is marked
`(unreviewed)`.

## Import a file tree as a proposal

```sh
sekaictl ontology import --namespace <ns> --dir <dir> --source-commit <sha> [--target <url-or-socket>]
```

Applies an exported tree to a namespace as one governed proposal (#1618),
through the experimental `ImportDefinitionTree` RPC. Promoting between
environments is the same import run against each one.

- **Exactly the change.** The tree is compared with the namespace's published
  definitions as export renders them. Added and changed files become upserts,
  and published members the tree lacks become removals. An unchanged tree
  opens no branch and no proposal.
- **Credentials stay put.** A file that renders the same as the published
  member is sent with the stored body, so the redaction placeholder never
  overwrites a credential reference. A changed file that still holds
  `[credential reference omitted]` is refused.
- **Provenance.** The branch and proposal are `import-<sha>`, and the
  proposal records `source_commit`. Importing the same commit and tree again
  replays the same proposal; the same commit with other contents conflicts.
- **No silent reverts.** The import names the published revision it compared
  the tree with. If another proposal merged since, it is refused as a failed
  precondition and nothing is written; import again. A retry of the same
  request, for example after a lost response, still replays its proposal.
- **Compatibility before merge.** The command prints each added, changed and
  removed definition and the compatibility class of the published head
  against the candidate (`compatible`, `conditional`, `breaking`, `unknown`)
  with its reasons. The merge gate still decides what may merge.
- **Fails closed.** Every grant (namespace write, and schema, ontology or
  Action admin for each member the import changes or removes) is checked
  before the first write, so a refused import creates no branch.
- **Lint.** The command prints the ontology lint findings the candidate
  introduces (#1619), the same ones `GetDefinitionProposal` shows. An
  unsuppressed error finding, such as a type nothing consumes, blocks the
  merge (`definition_lint_gate`); fix it, or add a `lint_suppressions` entry
  with a reason to the definition file and import again.
- **Never merges.** The proposal goes through the normal review, lint and
  merge gates.
- The marking lattice in `markings/lattice.json` is not imported: it is not
  governed by proposals.

## Evidence-driven definition proposals

The evidence-driven proposal workflow was retired from the 1.0 runtime
contract. Define and review ontology classes and relations directly through
the authenticated ontology mutation APIs; evidence projection remains
available for instance facts.
