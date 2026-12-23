# Research and design history

These documents capture completed investigations, constraints, and design
freezes. They are useful when changing architecture or understanding why a
contract exists. They are not operator guides and do not override current
protocol definitions, implementation, architecture decisions, or maintained
reference pages.

| Topic | Status or current documentation |
| --- | --- |
| [Semantic pattern-query surface](145-semantic-pattern-query.md) | Retired from the 1.0 runtime surface; retained as design history |
| [Governed what-if simulation](148-what-if-simulation.md) | Retired from the 1.0 runtime surface; [#660](660-hypothetical-overlay.md) kept the removal |
| [Governed hybrid retrieval](152-hybrid-retrieval.md) | Retired from the 1.0 runtime surface; retained as design history |
| [Gateway PEP fat-decide](163-gateway-pep-fat-decide.md) | Design freeze; see [Gateway and clients](../gateway.md) |
| [Lookup versus model call](175-lookup-vs-model-call.md) | Recommendation complete; see [Capability catalog](../capability-catalog.md) |
| [Cheap-default routing signals](527-cheap-default-routing.md) | Recommendation accepted; follow-up #529 is lookup-vs-golden only |
| [Gunshi auto-allocation envelope](279-gunshi-auto-allocation-envelope.md) | See [Gunshi auto-allocation](../gunshi-auto-allocation.md) |
| [Operator console information architecture](283-operator-console-ia.md) | See [Operator console](../operator-console.md) |
| [Federation and residency architecture](288-federation-residency-architecture.md) | See [Provider residency](../residency-policy.md) and [Federation profile](../federation-profile.md) |
| [Federation profile freeze](291-federation-profile.md) | See [Federation profile](../federation-profile.md) |
| [Multi-region consistency](292-multi-region-consistency.md) | See [Region pins](../region-pins.md) and [Budget topology](../budget-topology.md) |
| [Core product interface](383-core-product-interface.md) | Product-surface research and shrink shortlist |
| [Action and effect mapping](395-action-effect-mapping.md) | See [Governed action types](../governed-action-types.md) and the linked action lifecycle pages |
| [Parked-work resolution](410-parked-work-resolution.md) | Design for durable continuation input and fenced resumption |
| [External-action permit lifecycle surface](420-external-permit-lifecycle-surface.md) | Retain explicit lifecycle RPCs; consolidation would widen trust boundaries without removing implementation paths |
| [Gateway administration single-source boundary](421-gateway-administration-single-source.md) | Extract shared setup and reporting into a leaf administration-client crate after façade cleanup |
| [`SEKAI_AUTH_TOKEN` root-bootstrap retirement](423-auth-token-root-bootstrap.md) | Superseded by the 1.0 clean break: server bootstrap removed; clients use `SEKAI_CREDENTIAL` with durable principal credentials |
| [`sekaictl` command-surface reduction](442-sekaictl-command-surface.md) | Accepted in ADR 0009/0010; root commands plus grouped expert operations under `admin` |
| [Kernel and extension boundary](443-kernel-extension-boundary.md) | Keep one published governance product, narrow its public facade, and extract only acyclic leaf libraries with a measured independent-consumer dividend |
| [Reference platform boundary research](957-reference-platform-boundary.md) | Implementation guidance: split decision governance from durable semantic and transaction authority behind a narrow authenticated clerk contract |
| [Managed Shikigami routing compatibility](471-managed-shikigami-routing.md) | Existing contract shape retained; #484 completed context-bound provider credentials, streamed tool calls, and situation-specific conformance evidence |
| [Epistemic profiles across federation contracts](500-epistemic-federation.md) | Existing signed receipts, provenance, peer-import, and handoff contracts compose without a new federation adapter; see the conformance fixture |
| [Epistemic RDF/OWL/PROV-O boundary](501-epistemic-rdf-owl-prov-o.md) | Small edge projection with explicit loss metadata; no RDF parser or reasoner in core; see the conformance fixture |
| [Durable `EpistemicAssertion` resource decision](502-epistemic-assertion-resource.md) | Projection remains sufficient; no new core resource, endpoint, or persistence family without independent unmet requirements |
| [Second object-sync source](../decisions/0021-defer-second-object-sync-source.md) | GitHub Issue/PR stays the only code-owned profile; later kinds use registered descriptors ([ADR 0060](../decisions/0060-additive-source-type-descriptors.md)); PostgreSQL-first relational profile is [ADR 0100](../decisions/0100-relational-source-family.md) |
| [Next query-time entailment constructs](658-query-time-entailment-constructs.md) | Keep the ADR 0001 profile; inverse and disjointness stay metadata; reopen only with unmet demand and PostgreSQL advertising the same profile |
| [Governed hypothetical overlay after 1.0](660-hypothetical-overlay.md) | Keep the EvaluateScenario removal; hypothesis remains vocabulary, not a live overlay |
| [Type-bound derived-fact admission](659-derived-fact-admission.md) | Functions stay read-only; derived views stay query-time; no derived-fact kind or digest |
| [Additive source-type admission](817-source-type-admission.md) | Accepted in [ADR 0060](../decisions/0060-additive-source-type-descriptors.md); GitHub profile unchanged; #818 registers descriptors |
| [Object-index envelope at 10⁷](876-object-index-envelope.md) | Membership and incremental hold; two-hop misses 500 ms; #877 unblocked as a projection |
| [Two-hop hop-projection envelope](889-hop-projection-envelope.md) | Product nested-loop misses at 10⁵; on-the-fly join misses at 10⁷; rebuildable hop-projection query holds; #889 unblocked without a vendor pick |
| [Embedded-PostgreSQL envelope](870-embedded-postgres-envelope.md) | Cold start and ≤200 MB footprint hold; #870 closed as keep dual ([ADR 0080](../decisions/0080-dual-community-runtime-storage.md)) |
| [Incremental governed-transform envelope](879-transform-envelope.md) | In-process projection; 1% append processes 2 of 200 rows; #880 landed without an engine pick |
| [Two-store implementation contracts](999-two-store-implementation-contracts.md) | Implementation freeze for dest-pair Combined stores; see [ADR 0082](../decisions/0082-separate-chisei-and-sekai-durable-stores.md) |
| [Integration-test binary consolidation](1304-integration-test-binary-consolidation.md) | Group 117 self-contained `tests/*.rs` files in [#1308](https://github.com/Sannrox/sekai-chisei/issues/1308); keep process-global and `crate::`-coupled binaries separate |
| [Separate `chisei-plane` process](../decisions/0098-keep-chisei-plane-process.md) | Keep the bin and authenticated hop; combined remains the default local binary ([#1300](https://github.com/Sannrox/sekai-chisei/issues/1300)) |
| [Model-call admission](2279-model-call-admission.md) | Recommendation complete; [ADR 0151](../decisions/0151-chisei-admits-every-model-call.md) names Chisei as the single admission point |
| [Failed-case grouping](2631-failed-case-grouping.md) | Recommendation complete; deterministic grouping of a run's failed cases, suggestions stay with clients |
| [Foresight claims](2155-foresight-claims.md) | No native claim kind; scheduled bindings, ObjectSets, governed write-back and the change log cover projections |
| [Landed records in open tables](2411-landed-records-open-tables.md) | Recommendation complete; [ADR 0162](../decisions/0162-landed-source-records-stay-in-the-sql-store.md) (proposed) keeps landed records in the SQL store; the measured limit is full-copy dataset versions (#3475) |
| [Reviewed measures](2299-reviewed-measures.md) | Recommendation complete; [ADR 0165](../decisions/0165-a-measure-is-a-definition-member.md) (proposed) makes a measure a definition member evaluated as at most two ordinary object sets under the caller's rights |
| [Draft example questions](2300-draft-example-questions.md) | Recommendation complete; [ADR 0166](../decisions/0166-example-questions-bind-against-the-tree.md) (proposed) checks a drafted tree by binding named object-set questions client-side, with no data |
| [Work-claim model](3605-work-claim-model.md) | Recommendation complete; [ADR 0177](../decisions/0177-claim-generations-are-never-reissued.md) (proposed) stops reissuing claim generations; a bounded model shows the shipped kinds are safe |

For current usage and operations, return to the [documentation guide](../README.md)
or browse the [reference catalog](../reference.md).
