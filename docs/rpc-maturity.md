# Public RPC maturity

This table is a **projection** of backend and consumer evidence for every
public `SekaiService` and `ChiseiService` RPC. It does not invent invocation
authority. Live authorization, receipts, and dual-backend inventories remain
the system of record.

The **advertised** product catalog is the define → seed → plan → receipt loop
that `sekaictl ontology` and the typed SDK helpers actually call
(`CreateSchemaType`, `CreateOntologyClass`, `CreateOntologyRelation`,
`CreateObject`, `CreateLink`, `PlanExecution`, `ExecutePlanStream`,
`GetOperationReceipt`). Other `stable` RPCs stay invokable on the default
build; they are not “supported” integration sentences unless those callers
exist. Experimental RPCs stay behind `SEKAI_EXPERIMENTAL_RPCS=1` /
`experimental-rpcs`. The ontology apply and seed steps run on both community
backends.

Machine-readable copy: [`tests/fixtures/rpc_maturity/v1.json`](../tests/fixtures/rpc_maturity/v1.json)
(`sekai.rpc-maturity/v1`). A test compares this page and that fixture with
`proto/sekai.proto` and `proto/chisei.proto`. The **Real backend** column is a
projection of RuntimeDb fail-closed evidence and the shrink-only list
[`tests/fixtures/sqlite_only_surfaces/v1.json`](../tests/fixtures/sqlite_only_surfaces/v1.json)
(`sekai.sqlite-only-surfaces/v1`). CI fails when a row disagrees with that
evidence, when a new SQLite-only RPC is missing from the list, or when the
list grows. Port a surface, then remove it and lower `limit`.

## Classification

| Class | Meaning | Default build |
| --- | --- | --- |
| `stable` | Real (non-fixture) backend and at least one SDK, host, or example consumer, or a required sibling of that public loop. | Invokable. |
| `experimental` | Shipped with a real or incomplete backend but not part of the default public loop. | Rejected (`FAILED_PRECONDITION`) unless `SEKAI_EXPERIMENTAL_RPCS=1` or the `experimental-rpcs` Cargo feature is enabled. |
| `remove` | Reserved class for RPCs scheduled for deletion. This table currently has no `remove` rows. | Not served. |

`product_tier` (`core` / `advanced` / `experimental`) on capability catalogs
and RPC inventories is **orthogonal**. Catalog visibility is not a grant.

Admin CLI projections named by the source Issue (connector certification,
capability packages, cross-enterprise federation, lakehouse and warehouse
snapshots, image assets, bounded autonomy envelopes) are not public RPCs.
They stay out of the default RPC surface.

## Gate

`DiscoverCapabilities` always reports `sekai.rpc.experimental` on the core
pack. `lifecycle_state` is `disabled` unless the runtime flag or build
feature is on. Visibility of that entry is not permission to invoke an
experimental RPC. The core pack also reports `sekai.transforms.projection`,
`sekai.transforms.analytical`, and `sekai.transforms.scheduler` as governed
transform profiles; they are `active` on the default build.
`sekai.transforms.preview` and `sekai.transforms.chain` are also `active`
(`advanced` and `experimental` product tiers).
`sekai.transforms.isolated_process`, `sekai.transforms.adhoc`, and
`sekai.transforms.object-set-inputs` stay `disabled` unless the experimental
RPC gate is on. Isolated-process claim, ad-hoc, shadow, replay, on-branch,
streaming, and chain list/get RPCs stay experimental.

SDK generation for the stable set succeeds without a denylist. Experimental
RPCs are omitted automatically.

HTTP/JSON is a generated projection of the same `stable` unary RPCs
([ADR 0075](decisions/0075-http-ontology-projection.md)). Routes are
`POST /sekai.SekaiService/{Method}` and `POST /chisei.ChiseiService/{Method}`
on `SEKAI_HTTP_PORT`. Authorization, cursors, and hidden-row rules match gRPC.
Streaming RPCs stay on gRPC. Experimental RPCs stay behind this gate.

## Promotion criteria

An `experimental` RPC moves to `stable` only when it meets the
`stable` class above and all of these (#2089):

1. **Wire compatibility.** The server trait has a default stub, and request
   and response messages grow through `..Default::default()` (#2035). A
   public enum or trait that will gain variants or methods is
   `#[non_exhaustive]` or has default methods. Request semantics such as
   paging are final, because changing them after promotion breaks callers.
2. **Authorization.** The caller's namespace grant, tenant context, and team
   namespace are checked. Results are filtered by namespace, marking, and
   object policy before ranking and before the limit, so hidden rows never
   take a slot. A test covers restricted objects.
3. **Restartable lifecycle.** Index rebuilds, spec changes, and backfills keep
   their state in the database, are idempotent, and resume or redo after a
   crash. Writes from several instances are fenced. A crash test covers this.
4. **Both backends.** Behavior and RPC-level tests run on SQLite and on
   PostgreSQL through `scripts/postgres-conformance.sh`.
5. **Bounded cost.** List and query RPCs page, and the upper limits on input,
   results, and index size are enforced and documented.

Search (#2243), the governed-document RPCs (#2266), the datasource
index RPCs (#2282), the dataset version and health RPCs (#2415),
`GetLineage` (#2416), the lease RPCs (#3266), and the Action binding RPCs
(#3036) met these criteria and are `stable`. Status of the
remaining experimental embedding-spec RPCs:

| RPCs | Status | Blocked by |
| --- | --- | --- |
| `SekaiService.PutEmbeddingSpec`, `SekaiService.ListEmbeddingSpecs`, `SekaiService.DeleteEmbeddingSpec` | `experimental` | #2089 gaps closed by #2244; no SDK, host, or example consumer yet, which `stable` requires ([ADR 0071](decisions/0071-rpc-maturity.md)) |

When a blocking Issue closes, its RPCs move to `stable` in
`tests/fixtures/rpc_maturity/v1.json` and leave this table.

## Table

**Real backend** is `yes` when the RPC runs on both community runtimes,
`sqlite only` when community PostgreSQL answers `UNAVAILABLE` before doing any
work, and `fixture only` when no production backend exists. `stable` requires a
real backend (`yes` or `sqlite only`); `fixture only` cannot be `stable`. A
`require_approval` policy parks an Action on both community backends;
`DecideActionInstance` grants or denies it on both.

The rows are generated from
[`tests/fixtures/rpc_maturity/v1.json`](../tests/fixtures/rpc_maturity/v1.json).
Edit the fixture, then regenerate with
`RPC_MATURITY_DOCS_UPDATE=1 cargo test -p sekai-chisei --lib rpc_maturity::tests::docs_table`.

<!-- rpc-maturity-rows -->

| RPC | Storage path | Real backend | Known consumer | Classification |
| --- | --- | --- | --- | --- |
| `SekaiService.AcquireLease` | `sekai.leases` | yes | host | `stable` |
| `SekaiService.GetLease` | `sekai.leases` | yes | host | `stable` |
| `SekaiService.RefreshLease` | `sekai.leases` | yes | host | `stable` |
| `SekaiService.ReleaseLease` | `sekai.leases` | yes | host | `stable` |
| `SekaiService.TakeoverExpiredLease` | `sekai.leases` | yes | host | `stable` |
| `SekaiService.ApplySourceBatch` | `sekai.object-sync` | yes | example | `stable` |
| `SekaiService.GetSourceSyncState` | `sekai.object-sync` | yes | example | `stable` |
| `SekaiService.ListSourceBatchTransactions` | `sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.RegisterSourceTypeDescriptor` | `sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.InspectSourceTypeDescriptor` | `sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.RetireSourceTypeDescriptor` | `sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.CreateDefinitionBranch` | `sekai.definition-branch` | yes | mcp, example | `stable` |
| `SekaiService.GetDefinitionBranch` | `sekai.definition-branch` | yes | host | `stable` |
| `SekaiService.ApplyDefinitionBranchEdit` | `sekai.definition-branch` | yes | mcp, example | `stable` |
| `SekaiService.CreateDefinitionProposal` | `sekai.definition-branch` | yes | mcp, example | `stable` |
| `SekaiService.GetDefinitionProposal` | `sekai.definition-branch` | yes | host | `stable` |
| `SekaiService.ApproveDefinitionProposal` | `sekai.definition-branch` | yes | host | `stable` |
| `SekaiService.MergeDefinitionProposal` | `sekai.definition-branch` | yes | host | `stable` |
| `SekaiService.CloseDefinitionProposal` | `sekai.definition-branch` | yes | none | `experimental` |
| `SekaiService.GetDefinitionMember` | `sekai.definition-branch` | yes | host | `stable` |
| `SekaiService.PutDefinitionCertification` | `sekai.definition-branch` | yes | none | `experimental` |
| `SekaiService.GetDefinitionCertificationGate` | `sekai.definition-branch` | yes | host | `stable` |
| `SekaiService.DryRunAgent` | `sekai.definition-branch` | yes | mcp | `experimental` |
| `SekaiService.RunAgentShadow` | `sekai.definition-branch` | yes | none | `experimental` |
| `SekaiService.GetAgentShadowReport` | `sekai.definition-branch` | yes | none | `experimental` |
| `SekaiService.GetPublishedDefinitionRevision` | `sekai.definition-branch` | yes | none | `stable` |
| `SekaiService.ListPublishedDefinitionRevisions` | `sekai.definition-branch` | yes | host | `stable` |
| `SekaiService.ProposeDefinitionRollback` | `sekai.definition-branch` | yes | none | `experimental` |
| `SekaiService.RebaseDefinitionBranch` | `sekai.definition-branch` | yes | none | `experimental` |
| `SekaiService.SetDefinitionBranchArchived` | `sekai.definition-branch` | yes | none | `experimental` |
| `SekaiService.ExportDefinitionPackage` | `sekai.definition-branch` | yes | none | `experimental` |
| `SekaiService.ExportNamespacePackage` | `sekai.definition-branch, sekai.datasets` | yes | none | `experimental` |
| `SekaiService.InstallNamespacePackage` | `sekai.definition-branch, sekai.datasets` | yes | none | `experimental` |
| `SekaiService.GetNamespacePackageInstallation` | `sekai.definition-branch` | yes | none | `experimental` |
| `SekaiService.ImportDefinitionPackage` | `sekai.definition-branch` | yes | none | `experimental` |
| `SekaiService.ImportDefinitionTree` | `sekai.definition-branch` | yes | cli | `experimental` |
| `SekaiService.CompareDefinitionRevisions` | `sekai.definition-branch` | yes | mcp, example | `stable` |
| `SekaiService.ReportDefinitionConsumerImpact` | `sekai.definition-branch, sekai.graph` | yes | mcp, example | `stable` |
| `SekaiService.GetOntologyLintReport` | `sekai.definition-branch, sekai.graph` | yes | none | `experimental` |
| `SekaiService.GetOntologyHealth` | `sekai.definition-branch, sekai.graph, sekai.datasets, sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.RecordOntologyHealthSnapshot` | `sekai.ontology-definitions` | yes | none | `experimental` |
| `SekaiService.ListOntologyHealthTrend` | `sekai.ontology-definitions` | yes | none | `experimental` |
| `SekaiService.PutOntologyHealthSchedule` | `sekai.ontology-definitions` | yes | none | `experimental` |
| `SekaiService.DeleteOntologyHealthSchedule` | `sekai.ontology-definitions` | yes | none | `experimental` |
| `SekaiService.GetSourceHealth` | `sekai.object-sync` | yes | cli | `experimental` |
| `SekaiService.PutSource` | `sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.GetSource` | `sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.ListSources` | `sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.DisableSource` | `sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.RegisterRuntimeFleetKey` | `sekai.object-sync` | yes | cli | `experimental` |
| `SekaiService.GetRuntimeFleetKey` | `sekai.object-sync` | yes | cli | `experimental` |
| `SekaiService.IssueCredentialHandle` | `sekai.object-sync` | yes | cli | `experimental` |
| `SekaiService.RevokeCredentialHandle` | `sekai.object-sync` | yes | cli | `experimental` |
| `SekaiService.ListSourceRecordVersions` | `sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.RecordSourceCreatedSlot` | `sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.RequestSourceDiscovery` | `sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.GetSourceDiscovery` | `sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.GenerateDefinitionChangeBundle` | `sekai.definition-branch, sekai.graph` | yes | none | `experimental` |
| `SekaiService.DryRunDefinitionChangeBundle` | `sekai.definition-branch, sekai.datasets` | yes | mcp | `experimental` |
| `SekaiService.ApplyDefinitionChangeBundle` | `sekai.definition-branch, sekai.datasets` | yes | none | `experimental` |
| `SekaiService.GetDefinitionBundleApply` | `sekai.definition-branch, sekai.datasets` | yes | none | `experimental` |
| `SekaiService.ClassifyDefinitionRevisionCompatibility` | `sekai.definition-branch` | yes | none | `experimental` |
| `SekaiService.ExecuteDefinitionFactMigration` | `sekai.definition-branch` | yes | none | `experimental` |
| `SekaiService.GetDefinitionFactMigration` | `sekai.definition-branch` | yes | none | `experimental` |
| `SekaiService.CreateObject` | `sekai.graph` | yes | sdk, host, cli | `stable` |
| `SekaiService.GetObject` | `sekai.graph` | yes | host, example | `stable` |
| `SekaiService.GetObjectSourceRecord` | `sekai.graph, sekai.object-sync` | yes | none | `experimental` |
| `SekaiService.ReadObjectSeries` | `sekai.datasets, sekai.graph` | yes | none | `experimental` |
| `SekaiService.UpdateObject` | `sekai.graph` | yes | none | `stable` |
| `SekaiService.DeleteObject` | `sekai.graph` | yes | none | `stable` |
| `SekaiService.ListObjects` | `sekai.graph` | yes | none | `stable` |
| `SekaiService.EvaluateObjectSet` | `sekai.graph` | yes | none | `stable` |
| `SekaiService.GrantNamespaceExport` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.RevokeNamespaceExport` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.PublishFederatedAggregateAllowance` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.WithdrawFederatedAggregateAllowance` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.GetFederatedAggregateAllowance` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.FederatedAggregate` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.ExportObjectSet` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.ExportDatasetVersion` | `sekai.dataset, sekai.audit` | yes | none | `experimental` |
| `SekaiService.GetExportReceipt` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.PutExportFingerprintPolicy` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.GetExportFingerprintPolicy` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.TraceExport` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.PutExportDefinition` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.GetExportDefinition` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.DeleteExportDefinition` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.RunExportDefinition` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.ListDeliverableExportArtifacts` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.FetchExportArtifact` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.AcknowledgeExportDelivery` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.RegisterObjectTypeDatasource` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.ReindexObjectType` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.GetObjectTypeIndexStatus` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.Search` | `sekai.graph` | yes | mcp | `stable` |
| `SekaiService.GetSearchIndexStatus` | `sekai.graph` | yes | none | `stable` |
| `SekaiService.PutEmbeddingSpec` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.ListEmbeddingSpecs` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.DeleteEmbeddingSpec` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.PutObjectTypeIndexEdit` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.PutGovernedTransform` | `sekai.datasets` | yes | cli | `stable` |
| `SekaiService.RunGovernedTransform` | `sekai.datasets` | yes | cli | `stable` |
| `SekaiService.RunAdHocGovernedTransform` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.PreviewGovernedTransform` | `sekai.datasets` | yes | mcp | `stable` |
| `SekaiService.GetGovernedTransformRun` | `sekai.datasets` | yes | cli | `stable` |
| `SekaiService.ListGovernedTransforms` | `sekai.datasets` | yes | example | `stable` |
| `SekaiService.ListGovernedTransformRuns` | `sekai.datasets` | yes | example | `stable` |
| `SekaiService.RegisterTransformRuntime` | `sekai.datasets` | yes | example | `experimental` |
| `SekaiService.ListClaimableTransformWork` | `sekai.datasets` | yes | example | `experimental` |
| `SekaiService.WakeSiteAgentInstance` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.AdmitInteractiveAgentTurn` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.ListSiteAgentInstanceTurns` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.ListClaimableAgentTurns` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.ClaimAgentTurn` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.HeartbeatAgentTurnClaim` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.AckAgentTurn` | `sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.AppendAgentTurnTranscript` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.ListClaimableWork` | `sekai.datasets, sekai.graph, sekai.audit` | yes | sdk | `stable` |
| `SekaiService.ClaimWork` | `sekai.datasets, sekai.graph, sekai.audit` | yes | sdk | `stable` |
| `SekaiService.HeartbeatWorkClaim` | `sekai.datasets, sekai.graph, sekai.audit` | yes | sdk | `stable` |
| `SekaiService.AckWork` | `sekai.graph, sekai.audit` | yes | sdk | `stable` |
| `SekaiService.ListSiteAgentWorkingMemory` | `sekai.graph, sekai.audit` | yes | mcp | `experimental` |
| `SekaiService.HeartbeatTransformClaim` | `sekai.datasets` | yes | example | `experimental` |
| `SekaiService.ReadTransformRunInputs` | `sekai.datasets` | yes | example | `experimental` |
| `SekaiService.WriteTransformRunResult` | `sekai.datasets` | yes | example | `experimental` |
| `SekaiService.ApplyStreamingTransformBatch` | `sekai.graph` | yes | example | `experimental` |
| `SekaiService.TickGovernedTransforms` | `sekai.datasets` | yes | example | `stable` |
| `SekaiService.GetTransformOutputState` | `sekai.datasets` | yes | example | `stable` |
| `SekaiService.CancelGovernedTransformRun` | `sekai.datasets` | yes | example | `stable` |
| `SekaiService.PutTransformChain` | `sekai.datasets` | yes | none | `stable` |
| `SekaiService.RunTransformChain` | `sekai.datasets` | yes | none | `stable` |
| `SekaiService.GetTransformChainRun` | `sekai.datasets` | yes | none | `stable` |
| `SekaiService.ListTransformChains` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.GetTransformChain` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.ListTransformChainRuns` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.GetModelVersion` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.ListModelVersions` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.PutModelStage` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.ListModelStages` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.PromoteModelVersion` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.SubmitModelStageReview` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.DecideModelStageReview` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.ClaimTransformWork` | `sekai.datasets` | yes | example | `experimental` |
| `SekaiService.AdmitGovernedDocument` | `sekai.governed-document` | yes | cli, host | `stable` |
| `SekaiService.AttachGovernedDocumentRendition` | `sekai.governed-document` | yes | cli, host | `stable` |
| `SekaiService.GetGovernedDocument` | `sekai.governed-document` | yes | cli, host | `stable` |
| `SekaiService.HoldGovernedDocument` | `sekai.governed-document` | yes | cli, host | `stable` |
| `SekaiService.ReleaseGovernedDocumentHold` | `sekai.governed-document` | yes | cli, host | `stable` |
| `SekaiService.ExpireGovernedDocument` | `sekai.governed-document` | yes | cli, host | `stable` |
| `SekaiService.DeleteGovernedDocument` | `sekai.governed-document` | yes | cli, host | `stable` |
| `SekaiService.ReadObjectChangeSubscription` | `sekai.graph, sekai.audit` | yes | none | `stable` |
| `SekaiService.PutObjectSecurityPolicyRevision` | `sekai.object-security` | yes | none | `stable` |
| `SekaiService.GetObjectSecurityPolicyRevision` | `sekai.object-security` | yes | none | `experimental` |
| `SekaiService.ActivateObjectSecurityPolicies` | `sekai.object-security` | yes | none | `stable` |
| `SekaiService.GetObjectSecurityActivation` | `sekai.object-security` | yes | none | `stable` |
| `SekaiService.PutPurposeAuthorization` | `sekai.object-security` | yes | none | `experimental` |
| `SekaiService.RevokePurposeAuthorization` | `sekai.object-security` | yes | none | `experimental` |
| `SekaiService.PutClassificationLattice` | `sekai.object-security` | yes | none | `experimental` |
| `SekaiService.GetClassificationLattice` | `sekai.object-security` | yes | none | `experimental` |
| `SekaiService.ListClearedMarkings` | `sekai.object-security` | yes | cli | `experimental` |
| `SekaiService.QueryCounterfactualView` | `sekai.object-security` | yes | none | `experimental` |
| `SekaiService.SimulateObjectPolicyChange` | `sekai.object-security` | yes | cli | `experimental` |
| `SekaiService.QueryObjectPolicyAudit` | `sekai.object-security` | yes | none | `experimental` |
| `SekaiService.ExportNamespaceAudit` | `sekai.audit` | yes | cli | `experimental` |
| `SekaiService.ExportComplianceBundle` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.FindByExternalId` | `sekai.graph` | yes | none | `stable` |
| `SekaiService.FindByProperty` | `sekai.graph` | yes | none | `stable` |
| `SekaiService.CreateLink` | `sekai.graph` | yes | sdk, cli | `stable` |
| `SekaiService.DeleteLink` | `sekai.graph` | yes | none | `stable` |
| `SekaiService.ApplyGraphChanges` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.GetLinks` | `sekai.graph` | yes | none | `stable` |
| `SekaiService.GetLinkedObjects` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.Traverse` | `sekai.graph` | yes | none | `stable` |
| `SekaiService.PutTrustScoringRule` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.GetTrustScoringRule` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.ScoreObjectTrust` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.CreateObjectComment` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.UpdateObjectComment` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.ListObjectComments` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.ListCommentMentions` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.GetOntologyChangelog` | `sekai.definitions` | yes | none | `experimental` |
| `SekaiService.RegisterCatalogEntry` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.GetCatalogEntryLineage` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.ListCatalogCriticalityOutbox` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.BeginMediaUpload` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.UploadMediaChunk` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.CompleteMediaUpload` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.GetMediaUpload` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.ReadMedia` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.DeleteMedia` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.PutSyncScope` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.ReadSyncSnapshot` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.ReadSyncDeltas` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.ExpandNeighborhood` | `sekai.graph` | yes | mcp | `stable` |
| `SekaiService.FindPaths` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.RetrieveContext` | `sekai.graph, sekai.authorization, sekai.ontology-definitions` | yes | cli, sdk | `stable` |
| `SekaiService.ExpandRelations` | `sekai.graph, sekai.authorization, sekai.ontology-definitions` | yes | cli, sdk | `stable` |
| `SekaiService.ExplainDerivation` | `sekai.graph, sekai.authorization, sekai.ontology-definitions` | yes | cli, sdk | `stable` |
| `SekaiService.DiscoverCapabilities` | `sekai.graph, sekai.authorization` | yes | host | `stable` |
| `SekaiService.GetGovernedFactVersion` | `sekai.graph` | yes | none | `experimental` |
| `SekaiService.ResolveInvariantSet` | `sekai.graph, sekai.authorization` | yes | none | `experimental` |
| `SekaiService.ListSchemaTypes` | `sekai.graph` | yes | none | `stable` |
| `SekaiService.CreateSchemaType` | `sekai.graph` | yes | sdk, cli | `stable` |
| `SekaiService.ListOntologyClasses` | `sekai.ontology-definitions` | yes | mcp | `experimental` |
| `SekaiService.GetOntologyClass` | `sekai.ontology-definitions` | yes | mcp | `stable` |
| `SekaiService.CreateOntologyClass` | `sekai.ontology-definitions` | yes | cli | `stable` |
| `SekaiService.DeleteOntologyClass` | `sekai.ontology-definitions` | sqlite only | none | `experimental` |
| `SekaiService.ListOntologyRelations` | `sekai.ontology-definitions` | yes | none | `experimental` |
| `SekaiService.GetOntologyRelation` | `sekai.ontology-definitions` | yes | none | `experimental` |
| `SekaiService.CreateOntologyRelation` | `sekai.ontology-definitions` | yes | cli | `stable` |
| `SekaiService.DeleteOntologyRelation` | `sekai.ontology-definitions` | sqlite only | none | `experimental` |
| `SekaiService.CreateFunction` | `sekai.function-definitions` | yes | none | `experimental` |
| `SekaiService.ListFunctions` | `sekai.function-definitions` | yes | none | `experimental` |
| `SekaiService.InvokeFunction` | `sekai.function-definitions` | yes | none | `experimental` |
| `SekaiService.CreateDataset` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.UpdateDataset` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.ListDatasets` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.AppendRows` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.QueryRows` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.ListDatasetVersions` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.GetDatasetVersion` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.RollbackDataset` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.CreateDatasetBranch` | `sekai.datasets` | yes | mcp | `experimental` |
| `SekaiService.ListDatasetBranches` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.DeleteDatasetBranch` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.CompareDatasetBranch` | `sekai.datasets` | yes | mcp | `experimental` |
| `SekaiService.ProposeDatasetBranchMerge` | `sekai.datasets` | yes | mcp | `experimental` |
| `SekaiService.MergeDatasetBranch` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.ProposeDatasetRollback` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.DecideDatasetRollback` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.GetDatasetRollbackProposal` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.ListDatasetRollbackProposals` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.RunGovernedTransformOnBranch` | `sekai.datasets` | yes | mcp | `experimental` |
| `SekaiService.ReplayGovernedTransform` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.GetTransformReplay` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.ShadowGovernedTransform` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.PutDatasetHealthCheck` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.ListDatasetHealthChecks` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.ListDatasetHealthResults` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.RunDatasetHealthChecks` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.ListDatasetAlerts` | `sekai.datasets` | yes | host | `stable` |
| `SekaiService.ListConsumerViolationNotifications` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.AcknowledgeConsumerViolationNotification` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.CreateVirtualTable` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.ListVirtualTables` | `sekai.datasets` | yes | none | `experimental` |
| `SekaiService.CreateGrant` | `sekai.authorization` | yes | host | `stable` |
| `SekaiService.DeleteGrant` | `sekai.authorization` | yes | host | `stable` |
| `SekaiService.ListGrants` | `sekai.authorization` | yes | host | `stable` |
| `SekaiService.CheckAccess` | `sekai.authorization` | yes | host | `stable` |
| `SekaiService.SetWriteFreeze` | `sekai.authorization` | yes | none | `experimental` |
| `SekaiService.ListWriteFreezes` | `sekai.authorization` | yes | none | `experimental` |
| `SekaiService.EnsureTeamNamespace` | `sekai.team-namespaces, sekai.authorization, sekai.graph, sekai.audit` | yes | none | `experimental` |
| `SekaiService.RecordDecision` | `sekai.audit` | yes | host | `stable` |
| `SekaiService.ListDecisions` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.ListObjectChanges` | `sekai.audit, sekai.graph` | yes | none | `experimental` |
| `SekaiService.ExplainValue` | `sekai.audit, sekai.graph` | yes | none | `experimental` |
| `SekaiService.GetAttestation` | `sekai.attestations, sekai.audit` | yes | none | `experimental` |
| `SekaiService.ListAttestations` | `sekai.attestations, sekai.audit` | yes | none | `experimental` |
| `SekaiService.VerifyAttestation` | `sekai.attestations, sekai.audit` | yes | none | `experimental` |
| `SekaiService.PutGovernedActionType` | `sekai.audit` | yes | example | `stable` |
| `SekaiService.GetGovernedActionType` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.ListGovernedActionTypes` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.SetGovernedActionTypeEnabled` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.SubmitActionInstance` | `sekai.audit` | yes | host, example | `stable` |
| `SekaiService.DecideActionInstance` | `sekai.audit` | yes | host, example | `stable` |
| `SekaiService.PreviewActionInstanceEffect` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.PutActionBinding` | `sekai.audit` | yes | sdk | `stable` |
| `SekaiService.RunActionBinding` | `sekai.audit` | yes | sdk | `stable` |
| `SekaiService.GetActionBinding` | `sekai.audit` | yes | sdk | `stable` |
| `SekaiService.ListActionBindings` | `sekai.audit` | yes | sdk | `stable` |
| `SekaiService.ListActionBindingHistory` | `sekai.audit` | yes | sdk | `stable` |
| `SekaiService.DescribeObjectAction` | `sekai.audit` | yes | none | `stable` |
| `SekaiService.PreviewObjectAction` | `sekai.audit` | yes | none | `stable` |
| `SekaiService.CreatePlanIntent` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.ProposePlan` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.SimulatePlan` | `sekai.audit` | yes | mcp | `experimental` |
| `SekaiService.GetPlan` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.SubmitPlanReview` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.DecidePlanReview` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.ExecuteActionPlan` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.GetActionInstance` | `sekai.audit` | yes | example | `stable` |
| `SekaiService.ListActionInstances` | `sekai.audit` | yes | host, example | `stable` |
| `SekaiService.GetDecisionTrend` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.GetAgentAutonomy` | `sekai.audit` | sqlite only | none | `experimental` |
| `SekaiService.SetAgentAutonomy` | `sekai.audit` | sqlite only | none | `experimental` |
| `SekaiService.ListPendingDecisions` | `sekai.audit` | yes | cli | `experimental` |
| `SekaiService.GetActionEffect` | `sekai.audit` | yes | example | `stable` |
| `SekaiService.ListActionEffects` | `sekai.audit` | yes | example | `stable` |
| `SekaiService.ListClaimableActionWork` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.ClaimActionWork` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.HeartbeatActionClaim` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.AckActionWork` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.ReportActionClaimEvent` | `sekai.audit` | yes | none | `experimental` |
| `SekaiService.PutServicePrincipal` | `sekai.credentials` | yes | none | `experimental` |
| `SekaiService.GetServicePrincipal` | `sekai.credentials` | yes | none | `experimental` |
| `SekaiService.DeleteServicePrincipal` | `sekai.credentials` | yes | none | `experimental` |
| `SekaiService.IssueServicePrincipalToken` | `sekai.credentials` | yes | none | `experimental` |
| `SekaiService.SetActionPolicy` | `sekai.action-definitions, sekai.audit` | yes | none | `experimental` |
| `SekaiService.GetActionPolicy` | `sekai.action-definitions, sekai.audit` | yes | none | `experimental` |
| `SekaiService.ListActionPolicies` | `sekai.action-definitions, sekai.audit` | yes | none | `experimental` |
| `SekaiService.DryRunActionPolicy` | `sekai.action-definitions, sekai.audit` | yes | none | `experimental` |
| `SekaiService.GetLineage` | `sekai.graph, sekai.audit` | yes | host, mcp | `stable` |
| `SekaiService.CreateContentionScope` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.UpdateContentionScope` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.GetContentionScope` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.ListContentionScopes` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.CreateWorkUnit` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.GetWorkUnit` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.ListWorkUnits` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.TryAdmitWorkUnit` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.HeartbeatWorkUnit` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.CompleteWorkUnit` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.FailWorkUnit` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.CancelWorkUnit` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.ListReservations` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.ListRunEvents` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.ReconcileWorkUnits` | `sekai.coordination` | yes | none | `experimental` |
| `SekaiService.CreateCredential` | `sekai.credentials` | yes | host | `stable` |
| `SekaiService.RotateCredential` | `sekai.credentials` | yes | host | `stable` |
| `SekaiService.RevokeCredential` | `sekai.credentials` | yes | host | `stable` |
| `SekaiService.ListCredentials` | `sekai.credentials` | yes | host | `stable` |
| `SekaiService.GetProvenanceReport` | `sekai.audit, sekai.evidence, sekai.graph` | yes | none | `experimental` |
| `SekaiService.RegisterEvidenceSchema` | `sekai.evidence` | yes | example | `stable` |
| `SekaiService.ListEvidenceAdapters` | `sekai.evidence` | yes | none | `experimental` |
| `SekaiService.SubmitEvidence` | `sekai.evidence` | yes | example | `stable` |
| `SekaiService.GetEvidenceSubmission` | `sekai.evidence` | yes | none | `experimental` |
| `SekaiService.ListEvidenceSubmissions` | `sekai.evidence` | yes | none | `experimental` |
| `SekaiService.CreateHandoff` | `sekai.handoffs` | yes | none | `experimental` |
| `SekaiService.RevokeHandoff` | `sekai.handoffs` | yes | none | `experimental` |
| `ChiseiService.EvaluateGovernedSubject` | `chisei.execution` | yes | none | `experimental` |
| `ChiseiService.ExportGovernedSubjectProvenance` | `chisei.execution` | yes | none | `experimental` |
| `ChiseiService.ExecuteEvaluationManifest` | `chisei.evaluation` | yes | cli | `stable` |
| `ChiseiService.RunEvalDataset` | `chisei.evaluation` | yes | none | `experimental` |
| `ChiseiService.CompareEvalDatasetRuns` | `chisei.evaluation` | yes | none | `experimental` |
| `ChiseiService.ListEvalDatasetRunTrend` | `chisei.evaluation` | yes | none | `experimental` |
| `ChiseiService.PutEvalDatasetDefinition` | `chisei.evaluation` | yes | none | `experimental` |
| `ChiseiService.GetEvalDatasetDefinition` | `chisei.evaluation` | yes | none | `experimental` |
| `ChiseiService.ListEvalDatasetDefinitions` | `chisei.evaluation` | yes | none | `experimental` |
| `ChiseiService.ListEvalDatasetCases` | `chisei.evaluation` | yes | none | `experimental` |
| `ChiseiService.CancelEvaluationExecution` | `chisei.evaluation` | yes | none | `experimental` |
| `ChiseiService.GetEvaluationRationale` | `chisei.evaluation` | yes | none | `experimental` |
| `ChiseiService.AuthorizeExternalAction` | `chisei.approvals` | yes | example | `stable` |
| `ChiseiService.TransitionExternalAction` | `chisei.approvals` | yes | example | `stable` |
| `ChiseiService.RedeemExternalActionPermit` | `chisei.approvals` | yes | example | `stable` |
| `ChiseiService.SetExternalActionPolicy` | `chisei.approvals` | yes | none | `experimental` |
| `ChiseiService.RecordUsage` | `chisei.budget` | yes | host | `stable` |
| `ChiseiService.AppendUsageEvents` | `chisei.budget` | yes | none | `experimental` |
| `ChiseiService.SetBudgetLimit` | `chisei.budget` | yes | none | `stable` |
| `ChiseiService.GetBudgetUsage` | `chisei.budget` | yes | cli | `experimental` |
| `ChiseiService.SetBudgetWorkUnitDefault` | `chisei.budget` | yes | cli | `experimental` |
| `ChiseiService.SetNamespacePolicy` | `chisei.policy` | yes | none | `stable` |
| `ChiseiService.GetEffectivePolicySummary` | `chisei.policy` | yes | none | `experimental` |
| `ChiseiService.StartPolicyShadow` | `chisei.policy` | yes | none | `experimental` |
| `ChiseiService.GetPolicyShadowReport` | `chisei.policy` | yes | none | `experimental` |
| `ChiseiService.StopPolicyShadow` | `chisei.policy` | yes | none | `experimental` |
| `ChiseiService.ListRoutingProfiles` | `chisei.provider_registry` | yes | none | `experimental` |
| `ChiseiService.PutRoutingProfile` | `chisei.policy` | yes | none | `experimental` |
| `ChiseiService.RevokeRoutingProfile` | `chisei.policy` | yes | none | `experimental` |
| `ChiseiService.SetModelReview` | `chisei.policy` | yes | cli | `experimental` |
| `ChiseiService.RevokeModelReview` | `chisei.policy` | yes | cli | `experimental` |
| `ChiseiService.ListModelReviews` | `chisei.policy` | yes | cli | `experimental` |
| `ChiseiService.SetModelFamilyEnablement` | `chisei.policy` | yes | cli | `experimental` |
| `ChiseiService.RevokeModelFamilyEnablement` | `chisei.policy` | yes | cli | `experimental` |
| `ChiseiService.ListModelFamilyEnablement` | `chisei.policy` | yes | cli | `experimental` |
| `ChiseiService.PutModelReleaseTrust` | `chisei.policy` | yes | cli | `experimental` |
| `ChiseiService.PutModelRuntimeEvidence` | `chisei.policy` | yes | cli | `experimental` |
| `ChiseiService.GetModelRuntimeEvidence` | `chisei.policy` | yes | cli | `experimental` |
| `ChiseiService.ExportModelEvaluationEvidence` | `chisei.policy` | yes | cli | `experimental` |
| `ChiseiService.PutModelReleaseFeedback` | `chisei.policy` | yes | cli | `experimental` |
| `ChiseiService.PlanExecution` | `chisei.policy, chisei.budget, chisei.execution` | yes | sdk, cli | `stable` |
| `ChiseiService.ExecutePlanStream` | `chisei.execution` | yes | sdk, cli | `stable` |
| `ChiseiService.PlanContentExecution` | `chisei.policy, chisei.budget, chisei.execution` | yes | sdk | `stable` |
| `ChiseiService.ExecuteContentPlanStream` | `chisei.execution` | yes | sdk | `stable` |
| `ChiseiService.ReportOperationEvent` | `chisei.execution` | yes | sdk | `stable` |
| `ChiseiService.GetOperationReceipt` | `chisei.execution` | yes | sdk, host, cli | `stable` |
| `ChiseiService.GetQualityTrend` | `chisei.execution` | yes | sdk | `stable` |
| `ChiseiService.GetExecutionTelemetry` | `chisei.execution` | yes | none | `experimental` |
| `ChiseiService.PutEvaluatorDefinition` | `chisei.evaluation` | yes | none | `experimental` |
| `ChiseiService.PutEvaluationPlan` | `chisei.evaluation` | yes | cli, mcp | `stable` |
| `ChiseiService.GetEvaluationPlan` | `chisei.evaluation` | yes | mcp | `experimental` |
| `ChiseiService.ResolveEvaluationPlan` | `chisei.evaluation` | yes | cli | `stable` |
| `ChiseiService.GetEvaluationGateEvidence` | `chisei.evaluation` | yes | none | `experimental` |

<!-- /rpc-maturity-rows -->

## Removed calls

These public RPCs were deleted (#2278, #2701). Internal stores and composition stay
where remaining product paths still use them.

| RPC | Replacement |
| --- | --- |
| `ChiseiService.ListKiokuCandidates` | none; Kioku remains an internal store |
| `ChiseiService.ReviewKiokuMemory` | none; Kioku remains an internal store |
| `ChiseiService.IssueGunshiRecommendations` | none; `sekaictl admin governance gunshi recommend` is local advisory JSON. PlanExecution still binds a durable in-process issuance |
| `ChiseiService.SetGunshiAllocationPolicy` | operator console Gunshi tiles |
| `ChiseiService.GetGunshiAllocationStatus` | operator console Gunshi tiles |
| `ChiseiService.GetSampleObservation` | none; scoring still records observations internally |
| `ChiseiService.RunLookupFirstPromotionGate` | in-process lookup-first composition |
| `ChiseiService.DecideGatewayExecution` | gateway policy mode (`CHISEI_GATEWAY_POLICY_PATH`) |
| `ChiseiService.ClaimGatewayDispatch` | gateway policy mode; dispatch aliases stay local to the gateway |
