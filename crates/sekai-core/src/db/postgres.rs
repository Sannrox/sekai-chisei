use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use native_tls::Certificate;
use native_tls::TlsConnector;
use postgres::{Config as PostgresConfig, config::SslMode};
use postgres_native_tls::MakeTlsConnector;
use r2d2::{Pool, PooledConnection};
use r2d2_postgres::PostgresConnectionManager;
use uuid::Uuid;

use crate::db::schema_plane::SchemaPlane;
use crate::db::sekai::PrincipalCredential;

const MIGRATION_LOCK_ID: i64 = 0x5345_4b41_4948_4101;
const CONTROL_PLANE_SCHEMA: &str = include_str!("postgres/0001_control_plane.sql");
const OPERATION_RECEIPTS_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS chisei_operation_receipts (
    operation_id TEXT PRIMARY KEY,
    request_id TEXT,
    lookup_request_id TEXT,
    initiating_actor TEXT,
    caller_scope TEXT,
    alias_retired BIGINT NOT NULL DEFAULT 0,
    namespace TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    updated_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chisei_operation_receipts_namespace
    ON chisei_operation_receipts(namespace, updated_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_chisei_operation_receipts_request
    ON chisei_operation_receipts(request_id) WHERE request_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_chisei_operation_receipts_lookup
    ON chisei_operation_receipts(caller_scope, lookup_request_id)
    WHERE lookup_request_id IS NOT NULL AND alias_retired = 0;
";
const UNIQUE_GRANT_SCHEMA: &str = include_str!("postgres/0003_unique_grants.sql");
const TENANT_SCHEMA: &str = include_str!("postgres/0005_tenants.sql");
const NAMESPACE_OWNERSHIP_SCHEMA: &str = include_str!("postgres/0006_namespace_ownership.sql");
const TENANT_MEMBERSHIP_SCHEMA: &str = include_str!("postgres/0007_tenant_memberships.sql");
const TENANT_CREDENTIAL_SCHEMA: &str = include_str!("postgres/0008_tenant_credentials.sql");
const GRAPH_PARITY_SCHEMA: &str = include_str!("postgres/0009_graph_parity.sql");
const SEKAI_PARITY_SCHEMA: &str = include_str!("postgres/0010_sekai_parity.sql");
const COORDINATION_PARITY_SCHEMA: &str = include_str!("postgres/0011_coordination_parity.sql");
const EVIDENCE_PARITY_SCHEMA: &str = include_str!("postgres/0012_evidence_parity.sql");
const RETENTION_DEDUPLICATION_PARITY_SCHEMA: &str =
    include_str!("postgres/0013_retention_deduplication_parity.sql");
const ACTION_GOVERNANCE_PARITY_SCHEMA: &str =
    include_str!("postgres/0014_action_governance_parity.sql");
const TEAM_NAMESPACE_PARITY_SCHEMA: &str = include_str!("postgres/0016_team_namespace_parity.sql");
const LEASE_SITE_ID_SCHEMA: &str = include_str!("postgres/0019_lease_site_id.sql");
const GOVERNED_ACTION_TYPES_SCHEMA: &str = include_str!("postgres/0020_governed_action_types.sql");
const GOVERNED_ACTION_INSTANCES_SCHEMA: &str =
    include_str!("postgres/0021_governed_action_instances.sql");
const ACTION_EFFECTS_SCHEMA: &str = include_str!("postgres/0022_action_effects.sql");
const PARKED_WORK_CONTINUATION_SCHEMA: &str =
    include_str!("postgres/0023_parked_work_continuation.sql");
const REMOVE_LEGACY_ACTIONS_SCHEMA: &str = include_str!("postgres/0028_remove_legacy_actions.sql");
const OBJECT_SYNC_SCHEMA: &str = include_str!("postgres/0029_object_sync.sql");
const SOURCE_CHANGE_FEED_SCHEMA: &str = include_str!("postgres/0030_source_change_feed.sql");
const DEFINITION_BRANCHES_SCHEMA: &str = include_str!("postgres/0031_definition_branches.sql");
const OBJECT_SECURITY_SCHEMA: &str = include_str!("postgres/0032_object_security.sql");
const DEFINITION_PROPOSALS_SCHEMA: &str = include_str!("postgres/0033_definition_proposals.sql");
const DEFINITION_PROPOSAL_MERGE_EVIDENCE_SCHEMA: &str =
    include_str!("postgres/0034_definition_proposal_merge_evidence.sql");
const OBJECT_QUERY_CURSOR_SCHEMA: &str = include_str!("postgres/0035_object_query_cursor.sql");
const SOURCE_BATCH_QUARANTINE_SCHEMA: &str =
    include_str!("postgres/0036_source_batch_quarantine.sql");
const FACT_MIGRATION_SCHEMA: &str = include_str!("postgres/0037_fact_migration.sql");
const FACT_MIGRATION_AUDIT_SCHEMA: &str = include_str!("postgres/0038_fact_migration_audit.sql");
const EVENT_STREAMS_SCHEMA: &str = include_str!("postgres/0039_event_streams.sql");
const WORKFLOW_ACTIONS_SCHEMA: &str = include_str!("postgres/0040_workflow_actions.sql");
const POLICY_DECISION_AUDIT_SCHEMA: &str = include_str!("postgres/0041_policy_decision_audit.sql");
const OBJECT_TYPE_INDEX_SCHEMA: &str = include_str!("postgres/0042_object_type_index.sql");
const OBJECT_TYPE_INDEX_JOIN_SCHEMA: &str =
    include_str!("postgres/0043_object_type_index_join.sql");
const OBJECT_TYPE_INDEX_JOIN_VALUE_SCHEMA: &str =
    include_str!("postgres/0044_object_type_index_join_value.sql");
const OBJECT_TYPE_INDEX_JOIN_GENERATION_SCHEMA: &str =
    include_str!("postgres/0045_object_type_index_join_generation.sql");
const STORE_CUTOVER_SCHEMA: &str = include_str!("postgres/0047_store_cutover.sql");
const STORE_CUTOVER_PAIRING_SCHEMA: &str = include_str!("postgres/0048_store_cutover_pairing.sql");
const GOVERNED_TRANSFORMS_SCHEMA: &str = include_str!("postgres/0050_governed_transforms.sql");
const OBSERVATION_EXTERNAL_ID_SCHEMA: &str =
    include_str!("postgres/0051_observation_external_id.sql");
const GOVERNED_DOCUMENTS_SCHEMA: &str = include_str!("postgres/0052_governed_documents.sql");
const TRANSFORM_RUN_MARKINGS_SCHEMA: &str =
    include_str!("postgres/0053_transform_run_markings.sql");
const SOURCE_REGISTRY_SCHEMA: &str = include_str!("postgres/0054_source_registry.sql");
const CONNECTOR_CERTIFICATIONS_SCHEMA: &str =
    include_str!("postgres/0055_connector_certifications.sql");
const FUNCTION_GATE_APPROVALS_SCHEMA: &str =
    include_str!("postgres/0056_function_gate_approvals.sql");
const ISOLATED_TRANSFORM_WORK_SCHEMA: &str =
    include_str!("postgres/0057_isolated_transform_work.sql");
const TRANSFORM_SCHEDULE_SCHEMA: &str = include_str!("postgres/0058_transform_schedule.sql");
const NAMESPACE_OBJECT_GENERATION_SCHEMA: &str =
    include_str!("postgres/0059_namespace_object_generation.sql");
const PARTITIONED_TRANSFORM_IO_SCHEMA: &str =
    include_str!("postgres/0060_partitioned_transform_io.sql");
const AGENT_DEFINITION_CERTIFICATION_SCHEMA: &str =
    include_str!("postgres/0064_agent_definition_certification.sql");
const DEFINITION_PROPOSAL_MERGED_HISTORY_SCHEMA: &str =
    include_str!("postgres/0065_definition_proposal_merged_history.sql");
const SERVICE_PRINCIPALS_SCHEMA: &str = include_str!("postgres/0066_service_principals.sql");
const FEDERATION_NETWORK_AND_PROFILE_SCHEMA: &str =
    include_str!("postgres/0068_federation_network_and_profile.sql");
const FEDERATION_SNAPSHOTS_AND_PROVENANCE_SCHEMA: &str =
    include_str!("postgres/0069_federation_snapshots_and_provenance.sql");
const CLIENT_PACKAGES_SCHEMA: &str = include_str!("postgres/0070_client_packages.sql");
const CAPABILITY_PACKAGES_SCHEMA: &str = include_str!("postgres/0071_capability_packages.sql");
const GOVERNED_IMAGES_AND_OPEN_TABLES_SCHEMA: &str =
    include_str!("postgres/0072_governed_images_and_open_tables.sql");
const DATASET_VERSIONS_SCHEMA: &str = include_str!("postgres/0073_dataset_versions.sql");
const TRANSFORM_QUOTA_HOLD_SCHEMA: &str = include_str!("postgres/0074_transform_quota_hold.sql");
const TRANSFORM_WORK_TENANT_SCHEMA: &str = include_str!("postgres/0075_transform_work_tenant.sql");
const TRANSFORM_QUOTA_OWNER_SCHEMA: &str = include_str!("postgres/0076_transform_quota_owner.sql");
const TRANSFORM_USAGE_PENDING_SCHEMA: &str =
    include_str!("postgres/0078_transform_usage_pending.sql");
const DATASET_HEALTH_CHECKS_SCHEMA: &str = include_str!("postgres/0079_dataset_health_checks.sql");
const SEARCH_INDEX_SCHEMA: &str = include_str!("postgres/0080_search_index.sql");
const GRANT_TERMS_SCHEMA: &str = include_str!("postgres/0082_grant_terms.sql");
const WRITE_FREEZE_SCHEMA: &str = include_str!("postgres/0083_write_freeze.sql");
const DECISION_MEMORY_SCHEMA: &str = include_str!("postgres/0084_decision_memory.sql");
const STREAMING_TRANSFORM_APPLY_SCHEMA: &str =
    include_str!("postgres/0085_streaming_transform_apply.sql");
const EMBEDDING_INDEX_SCHEMA: &str = include_str!("postgres/0086_embedding_index.sql");
const AGENT_CERTIFICATION_SCORE_SCHEMA: &str =
    include_str!("postgres/0087_agent_certification_score.sql");
const DATASET_BRANCHES_SCHEMA: &str = include_str!("postgres/0088_dataset_branches.sql");
const TRANSFORM_REPLAYS_SCHEMA: &str = include_str!("postgres/0089_transform_replays.sql");
const FENCE_BINDINGS_SCHEMA: &str = include_str!("postgres/0091_fence_bindings.sql");
const MEDIA_UPLOADS_SCHEMA: &str = include_str!("postgres/0092_media_uploads.sql");
const OBJECT_CHANGE_OPERATION_SCHEMA: &str =
    include_str!("postgres/0093_object_change_operation.sql");
const SYNC_SCOPES_SCHEMA: &str = include_str!("postgres/0094_sync_scopes.sql");
const EMBEDDING_SPECS_SCHEMA: &str = include_str!("postgres/0095_embedding_specs.sql");
const SYNC_MEMBER_PROPERTIES_SCHEMA: &str =
    include_str!("postgres/0097_sync_member_properties.sql");
const OBJECT_CHANGE_WRITER_SCHEMA: &str = include_str!("postgres/0098_object_change_writer.sql");
const ACTION_PLANS_SCHEMA: &str = include_str!("postgres/0100_sekai_action_plans.sql");
const DEFINITION_BUNDLE_APPLIES_SCHEMA: &str =
    include_str!("postgres/0101_definition_bundle_applies.sql");
const PLAN_REVIEWS_SCHEMA: &str = include_str!("postgres/0102_sekai_plan_reviews.sql");
const ACTION_BINDINGS_SCHEMA: &str = include_str!("postgres/0103_action_bindings.sql");
const PURPOSES_AND_LATTICES_SCHEMA: &str = include_str!("postgres/0104_purposes_and_lattices.sql");
const PLAN_EXECUTIONS_SCHEMA: &str = include_str!("postgres/0105_sekai_plan_executions.sql");
const EXPORT_GRANTS_SCHEMA: &str = include_str!("postgres/0106_sekai_export_grants.sql");
const TRANSFORM_RUN_REFUSALS_SCHEMA: &str =
    include_str!("postgres/0107_transform_run_refusals.sql");
const ONTOLOGY_HEALTH_TRENDS_SCHEMA: &str =
    include_str!("postgres/0108_ontology_health_trends.sql");
const EXPORT_ARTIFACTS_SCHEMA: &str = include_str!("postgres/0109_sekai_export_artifacts.sql");
const TRANSFORM_RUN_FINISH_SCHEMA: &str = include_str!("postgres/0110_transform_run_finish.sql");
const TRANSFORM_RUN_INPUT_VERSIONS_SCHEMA: &str =
    include_str!("postgres/0111_transform_run_input_versions.sql");
const EXPORT_FINGERPRINTS_SCHEMA: &str =
    include_str!("postgres/0112_sekai_export_fingerprints.sql");
const EXPORT_DELIVERY_SCHEMA: &str = include_str!("postgres/0113_sekai_export_delivery.sql");
const CONSUMER_VIOLATION_DELIVERIES_SCHEMA: &str =
    include_str!("postgres/0114_consumer_violation_deliveries.sql");
const CATALOG_CRITICALITY_OUTBOX_SCHEMA: &str =
    include_str!("postgres/0115_catalog_criticality_outbox.sql");
const EXECUTION_EVIDENCE_STATE_SCHEMA: &str =
    include_str!("postgres/0116_execution_evidence_state.sql");
const EZU_GEO_FEEDS_SCHEMA: &str = include_str!("postgres/0117_ezu_geo_feeds.sql");
const EZU_GEO_FEED_BACKFILL_SCHEMA: &str = include_str!("postgres/0118_ezu_geo_feed_backfill.sql");
const TRANSFORM_SHADOW_REPORTS_SCHEMA: &str =
    include_str!("postgres/0120_transform_shadow_reports.sql");
const DROP_LEGACY_TENANT_STATE_SCHEMA: &str =
    include_str!("postgres/0121_drop_legacy_tenant_state.sql");
const TRANSFORM_RUN_OUTPUT_VERSION_SCHEMA: &str =
    include_str!("postgres/0119_transform_run_output_version.sql");
const TRANSFORM_RUNTIME_LABELS_SCHEMA: &str =
    include_str!("postgres/0122_transform_runtime_labels.sql");
const SECURITY_PACKAGE_IDENTITY_SCHEMA: &str =
    include_str!("postgres/0124_security_package_identity.sql");
const SECURITY_DISPOSITION_IDENTITY_SCHEMA: &str =
    include_str!("postgres/0126_security_disposition_identity.sql");
const FEDERATED_ALLOWANCES_SCHEMA: &str = include_str!("postgres/0127_federated_allowances.sql");
const AGENT_TURNS_SCHEMA: &str = include_str!("postgres/0128_agent_turns.sql");
const AGENT_WAKE_CURSORS_SCHEMA: &str = include_str!("postgres/0129_agent_wake_cursors.sql");
const PACKAGE_FEED_CURSORS_SCHEMA: &str = include_str!("postgres/0130_package_feed_cursors.sql");
const ADHOC_TRANSFORM_RUNS_SCHEMA: &str = include_str!("postgres/0131_adhoc_transform_runs.sql");
const TRANSFORM_READERS_SCHEMA: &str = include_str!("postgres/0132_transform_readers.sql");
const FEDERATED_RECEIPTS_SCHEMA: &str = include_str!("postgres/0133_federated_receipts.sql");
const TRANSFORM_OBJECT_SET_PINS_SCHEMA: &str =
    include_str!("postgres/0134_transform_object_set_pins.sql");
const TASK_OBSERVATION_RETENTION_SCHEMA: &str =
    include_str!("postgres/0135_task_observation_retention.sql");
const SERVICE_PRINCIPAL_CAPABILITIES_SCHEMA: &str =
    include_str!("postgres/0136_service_principal_capabilities.sql");
const PARKED_AGENT_TURNS_SCHEMA: &str = include_str!("postgres/0137_parked_agent_turns.sql");
const AGENT_TURN_INSTANCE_INDEX_SCHEMA: &str =
    include_str!("postgres/0138_agent_turn_instance_index.sql");
const SECURITY_REMEDIATION_IDENTITY_SCHEMA: &str =
    include_str!("postgres/0139_security_remediation_identity.sql");
const RETENTION_PREDICATE_INDEXES_SCHEMA: &str =
    include_str!("postgres/0140_retention_predicate_indexes.sql");
const AGENT_TURN_CLAIM_INDEX_SCHEMA: &str =
    include_str!("postgres/0141_agent_turn_claim_index.sql");
const SITE_AGENT_MEMORY_INSTANCE_INDEX_SCHEMA: &str =
    include_str!("postgres/0142_site_agent_memory_instance_index.sql");
const WRITER_MEMORY_OBJECT_INDEXES_SCHEMA: &str =
    include_str!("postgres/0143_writer_memory_object_indexes.sql");
const DROP_EZU_STATE_SCHEMA: &str = include_str!("postgres/0145_drop_ezu_state.sql");
const CONSUMER_VIOLATION_CREATED_INDEX_SCHEMA: &str =
    include_str!("postgres/0146_consumer_violation_created_index.sql");
const CATALOG_CRITICALITY_OUTBOX_CREATED_INDEX_SCHEMA: &str =
    include_str!("postgres/0147_catalog_criticality_outbox_created_index.sql");
const EXPORT_DELIVERY_CLAIM_SCHEMA: &str = include_str!("postgres/0148_export_delivery_claim.sql");
const ONTOLOGY_HEALTH_SCHEDULES_SCHEMA: &str =
    include_str!("postgres/0149_ontology_health_schedules.sql");
const PENDING_DECISION_INDEXES_SCHEMA: &str =
    include_str!("postgres/0150_pending_decision_indexes.sql");
const SOURCES_SCHEMA: &str = include_str!("postgres/0151_sources.sql");
const SOURCE_SYNC_SCHEMA: &str = include_str!("postgres/0152_source_sync.sql");
const SOURCE_DELIVERY_SCHEMA: &str = include_str!("postgres/0153_source_delivery.sql");
const SEARCH_INDEX_V2_SCHEMA: &str = include_str!("postgres/0154_search_index_v2.sql");
const EMBEDDING_REBUILD_CURSOR_SCHEMA: &str =
    include_str!("postgres/0155_embedding_rebuild_cursor.sql");
const OBJECT_TYPE_INDEX_PROPERTY_EDITS_SCHEMA: &str =
    include_str!("postgres/0156_object_type_index_property_edits.sql");
const SOURCE_BATCH_DATASET_SCHEMA: &str = include_str!("postgres/0157_source_batch_dataset.sql");
const TRANSFORM_CHAINS_SCHEMA: &str = include_str!("postgres/0158_transform_chains.sql");
const OBJECT_LOG_INGEST_INTENTS_SCHEMA: &str =
    include_str!("postgres/0159_object_log_ingest_intents.sql");
const ACTION_INSTANCE_DENIAL_INDEX_SCHEMA: &str =
    include_str!("postgres/0160_action_instance_denial_index.sql");
const MODEL_VERSIONS_SCHEMA: &str = include_str!("postgres/0162_model_versions.sql");
const GATEWAY_LOG_CURSORS_SCHEMA: &str = include_str!("postgres/0163_gateway_log_cursors.sql");
const MODEL_STAGES_SCHEMA: &str = include_str!("postgres/0164_model_stages.sql");
const DEFINITION_BRANCH_ARCHIVE_SCHEMA: &str =
    include_str!("postgres/0165_definition_branch_archive.sql");
const FACT_MIGRATION_POST_VALUES_SCHEMA: &str =
    include_str!("postgres/0166_fact_migration_post_values.sql");
const DROP_LEGACY_SEARCH_INDEX_SCHEMA: &str =
    include_str!("postgres/0167_drop_legacy_search_index.sql");
const COORDINATION_REQUEST_OUTCOME_SCHEMA: &str =
    include_str!("postgres/0168_coordination_request_outcome.sql");
const ACTION_BINDING_DATASET_CURSORS_SCHEMA: &str =
    include_str!("postgres/0170_action_binding_dataset_cursors.sql");
const OPERATION_IDENTITY_COLUMNS_SCHEMA: &str =
    include_str!("postgres/0171_operation_identity_columns.sql");
const MODEL_STAGE_REVIEWS_SCHEMA: &str = include_str!("postgres/0172_model_stage_reviews.sql");
const DATASET_ROLLBACK_PROPOSALS_SCHEMA: &str =
    include_str!("postgres/0173_dataset_rollback_proposals.sql");
const AGENT_TURN_TRANSCRIPTS_SCHEMA: &str =
    include_str!("postgres/0174_agent_turn_transcripts.sql");
const SOURCE_DISCOVERIES_SCHEMA: &str = include_str!("postgres/0175_source_discoveries.sql");
const DATASET_SOURCE_KEY_INDEX_SCHEMA: &str =
    include_str!("postgres/0176_dataset_source_key_index.sql");
const OBJECT_SET_MEMBERSHIPS_SCHEMA: &str =
    include_str!("postgres/0178_object_set_memberships.sql");
const EXPORT_RECEIPTS_RECOVERABLE_INDEX_SCHEMA: &str =
    include_str!("postgres/0179_export_receipts_recoverable_index.sql");
const GRAPH_CHANGE_REQUESTS_SCHEMA: &str = include_str!("postgres/0180_graph_change_requests.sql");
const SOURCE_SYNC_NOTES_SCHEMA: &str = include_str!("postgres/0181_source_sync_notes.sql");
const SOURCE_IDENTITY_OBJECT_KEY_SCHEMA: &str =
    include_str!("postgres/0182_source_identity_object_key.sql");
const TRANSFORM_QUOTA_HOLD_SCOPE_SCHEMA: &str =
    include_str!("postgres/0183_transform_quota_hold_scope.sql");
const TRANSFORM_QUOTA_HOLD_COMPUTE_SECONDS_SCHEMA: &str =
    include_str!("postgres/0184_transform_quota_hold_compute_seconds.sql");
const TRANSFORM_WORK_QUEUE_SCOPE_SCHEMA: &str =
    include_str!("postgres/0185_transform_work_queue_scope.sql");
const NAMESPACE_PACKAGE_INSTALLATIONS_SCHEMA: &str =
    include_str!("postgres/0186_namespace_package_installations.sql");
const DATASET_SERIES_INDEX_SCHEMA: &str = include_str!("postgres/0187_dataset_series_index.sql");
const DATASET_ROW_SPANS_SCHEMA: &str = include_str!("postgres/0188_dataset_row_spans.sql");
const INTERACTIVE_AGENT_TURNS_SCHEMA: &str =
    include_str!("postgres/0191_interactive_agent_turns.sql");
const SOURCE_CAPTURE_SLOTS_SCHEMA: &str = include_str!("postgres/0192_source_capture_slots.sql");
const ACTION_BINDING_HISTORY_SCHEMA: &str =
    include_str!("postgres/0193_action_binding_history.sql");
const CONNECTOR_CREDENTIAL_HANDLES_SCHEMA: &str =
    include_str!("postgres/0194_connector_credential_handles.sql");

#[derive(Clone, Copy)]
enum MigrationOwner {
    Sekai,
    Chisei,
    Both,
}

#[derive(Clone, Copy)]
struct Migration {
    version: i64,
    name: &'static str,
    sql: &'static str,
    extra_sql: Option<&'static str>,
    owner: MigrationOwner,
}

const fn mig(
    version: i64,
    name: &'static str,
    sql: &'static str,
    owner: MigrationOwner,
) -> Migration {
    Migration {
        version,
        name,
        sql,
        extra_sql: None,
        owner,
    }
}

impl Migration {
    fn statements(self, plane: SchemaPlane) -> Vec<&'static str> {
        let statements = match (self.owner, self.extra_sql, plane) {
            (MigrationOwner::Sekai, _, SchemaPlane::Chisei) => Vec::new(),
            (MigrationOwner::Chisei, _, SchemaPlane::Sekai) => Vec::new(),
            (MigrationOwner::Both, Some(extra), SchemaPlane::Shared) => {
                vec![self.sql, extra]
            }
            (MigrationOwner::Both, Some(extra), SchemaPlane::Chisei) => vec![extra],
            (MigrationOwner::Both, Some(_), SchemaPlane::Sekai) => vec![self.sql],
            _ => vec![self.sql],
        };
        statements
            .into_iter()
            .filter(|sql| !sql.trim().is_empty())
            .collect()
    }
}

/// Owner-specific SQL the other plane's persist crate applies after open.
/// Version numbers and names must match the history this crate records.
pub struct PlaneSql {
    pub version: i64,
    pub name: &'static str,
    pub sql: &'static str,
    /// Apply `sql` even when `version` is already recorded if this relation is absent.
    pub catch_up_relation: Option<&'static str>,
}

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "control_plane",
        sql: CONTROL_PLANE_SCHEMA,
        extra_sql: Some(""),
        owner: MigrationOwner::Both,
    },
    mig(2, "sample_leases", "", MigrationOwner::Chisei),
    mig(
        3,
        "unique_grants",
        UNIQUE_GRANT_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(4, "portfolio_prompt_variants", "", MigrationOwner::Chisei),
    mig(5, "tenants", TENANT_SCHEMA, MigrationOwner::Sekai),
    mig(
        6,
        "namespace_ownership",
        NAMESPACE_OWNERSHIP_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        7,
        "tenant_memberships",
        TENANT_MEMBERSHIP_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        8,
        "tenant_credentials",
        TENANT_CREDENTIAL_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        9,
        "graph_parity",
        GRAPH_PARITY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        10,
        "sekai_parity",
        SEKAI_PARITY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        11,
        "coordination_parity",
        COORDINATION_PARITY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        12,
        "evidence_parity",
        EVIDENCE_PARITY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        13,
        "retention_deduplication_parity",
        RETENTION_DEDUPLICATION_PARITY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        14,
        "action_governance_parity",
        ACTION_GOVERNANCE_PARITY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        15,
        "team_namespace_parity",
        TEAM_NAMESPACE_PARITY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(16, "chisei_execution_parity", "", MigrationOwner::Chisei),
    mig(17, "budget_topology", "", MigrationOwner::Chisei),
    mig(
        18,
        "lease_site_id",
        LEASE_SITE_ID_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        19,
        "governed_action_types",
        GOVERNED_ACTION_TYPES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        20,
        "governed_action_instances",
        GOVERNED_ACTION_INSTANCES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        21,
        "action_effects",
        ACTION_EFFECTS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        22,
        "parked_work_continuation",
        PARKED_WORK_CONTINUATION_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(23, "evaluation_plans", "", MigrationOwner::Chisei),
    mig(24, "evaluation_manifests", "", MigrationOwner::Chisei),
    mig(25, "evaluation_executions", "", MigrationOwner::Chisei),
    mig(
        26,
        "governed_subject_provenance",
        "",
        MigrationOwner::Chisei,
    ),
    mig(
        27,
        "remove_legacy_actions",
        REMOVE_LEGACY_ACTIONS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(28, "object_sync", OBJECT_SYNC_SCHEMA, MigrationOwner::Sekai),
    mig(
        29,
        "source_change_feed",
        SOURCE_CHANGE_FEED_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        30,
        "definition_branches",
        DEFINITION_BRANCHES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        31,
        "object_security",
        OBJECT_SECURITY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        32,
        "definition_proposals",
        DEFINITION_PROPOSALS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        33,
        "definition_proposal_merge_evidence",
        DEFINITION_PROPOSAL_MERGE_EVIDENCE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        34,
        "object_query_cursor",
        OBJECT_QUERY_CURSOR_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        35,
        "source_batch_quarantine",
        SOURCE_BATCH_QUARANTINE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        36,
        "fact_migration",
        FACT_MIGRATION_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        37,
        "fact_migration_audit",
        FACT_MIGRATION_AUDIT_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        38,
        "event_streams",
        EVENT_STREAMS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        39,
        "workflow_actions",
        WORKFLOW_ACTIONS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        40,
        "policy_decision_audit",
        POLICY_DECISION_AUDIT_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        41,
        "object_type_index",
        OBJECT_TYPE_INDEX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        42,
        "object_type_index_join",
        OBJECT_TYPE_INDEX_JOIN_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        43,
        "object_type_index_join_value",
        OBJECT_TYPE_INDEX_JOIN_VALUE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        44,
        "object_type_index_join_generation",
        OBJECT_TYPE_INDEX_JOIN_GENERATION_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        45,
        "chisei_operation_reservations",
        "",
        MigrationOwner::Chisei,
    ),
    mig(
        46,
        "store_cutover",
        STORE_CUTOVER_SCHEMA,
        MigrationOwner::Both,
    ),
    mig(
        47,
        "store_cutover_pairing",
        STORE_CUTOVER_PAIRING_SCHEMA,
        MigrationOwner::Both,
    ),
    // Versions run one behind the file prefixes: `0049_*.sql` is version 48.
    mig(48, "chisei_routing_profiles", "", MigrationOwner::Chisei),
    mig(
        49,
        "governed_transforms",
        GOVERNED_TRANSFORMS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        50,
        "observation_external_id",
        OBSERVATION_EXTERNAL_ID_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        51,
        "governed_documents",
        GOVERNED_DOCUMENTS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    // Versions run one behind the file prefixes: `0053_*.sql` is version 52.
    mig(
        52,
        "transform_run_markings",
        TRANSFORM_RUN_MARKINGS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        53,
        "source_registry",
        SOURCE_REGISTRY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        54,
        "connector_certifications",
        CONNECTOR_CERTIFICATIONS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        55,
        "function_gate_approvals",
        FUNCTION_GATE_APPROVALS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        56,
        "isolated_transform_work",
        ISOLATED_TRANSFORM_WORK_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        57,
        "transform_schedule",
        TRANSFORM_SCHEDULE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        58,
        "namespace_object_generation",
        NAMESPACE_OBJECT_GENERATION_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        59,
        "partitioned_transform_io",
        PARTITIONED_TRANSFORM_IO_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(60, "chisei_model_review", "", MigrationOwner::Chisei),
    mig(
        61,
        "routing_profile_artifact_digest",
        "",
        MigrationOwner::Chisei,
    ),
    // #1499 shipped version 61 on main. Evidence is 62 so those installs
    // upgrade; this branch never published 61 as evidence.
    mig(
        62,
        "chisei_model_release_evidence",
        "",
        MigrationOwner::Chisei,
    ),
    mig(
        63,
        "agent_definition_certification",
        AGENT_DEFINITION_CERTIFICATION_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        64,
        "definition_proposal_merged_history",
        DEFINITION_PROPOSAL_MERGED_HISTORY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        65,
        "service_principals",
        SERVICE_PRINCIPALS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        66,
        "chisei_gunshi_allocation_state",
        "",
        MigrationOwner::Chisei,
    ),
    mig(
        67,
        "federation_network_and_profile",
        FEDERATION_NETWORK_AND_PROFILE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        68,
        "federation_snapshots_and_provenance",
        FEDERATION_SNAPSHOTS_AND_PROVENANCE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        69,
        "client_packages",
        CLIENT_PACKAGES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        70,
        "capability_packages",
        CAPABILITY_PACKAGES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        71,
        "governed_images_and_open_tables",
        GOVERNED_IMAGES_AND_OPEN_TABLES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        72,
        "dataset_versions",
        DATASET_VERSIONS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        73,
        "transform_quota_hold",
        TRANSFORM_QUOTA_HOLD_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        74,
        "transform_work_tenant",
        TRANSFORM_WORK_TENANT_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        75,
        "transform_quota_owner",
        TRANSFORM_QUOTA_OWNER_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(76, "chisei_usage_events", "", MigrationOwner::Chisei),
    mig(
        77,
        "transform_usage_pending",
        TRANSFORM_USAGE_PENDING_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        78,
        "dataset_health_checks",
        DATASET_HEALTH_CHECKS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        79,
        "search_index",
        SEARCH_INDEX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(80, "receipt_chain", "", MigrationOwner::Chisei),
    mig(81, "grant_terms", GRANT_TERMS_SCHEMA, MigrationOwner::Sekai),
    mig(
        82,
        "write_freeze",
        WRITE_FREEZE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        83,
        "decision_memory",
        DECISION_MEMORY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        84,
        "streaming_transform_apply",
        STREAMING_TRANSFORM_APPLY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        85,
        "embedding_index",
        EMBEDDING_INDEX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        86,
        "agent_certification_score",
        AGENT_CERTIFICATION_SCORE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        87,
        "dataset_branches",
        DATASET_BRANCHES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        88,
        "transform_replays",
        TRANSFORM_REPLAYS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(89, "chisei_policy_shadow", "", MigrationOwner::Chisei),
    mig(
        90,
        "fence_bindings",
        FENCE_BINDINGS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        91,
        "media_uploads",
        MEDIA_UPLOADS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        92,
        "object_change_operation",
        OBJECT_CHANGE_OPERATION_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(93, "sync_scopes", SYNC_SCOPES_SCHEMA, MigrationOwner::Sekai),
    mig(
        94,
        "embedding_specs",
        EMBEDDING_SPECS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(95, "chisei_dataset_runs", "", MigrationOwner::Chisei),
    mig(
        96,
        "sync_member_properties",
        SYNC_MEMBER_PROPERTIES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        97,
        "object_change_writer",
        OBJECT_CHANGE_WRITER_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        98,
        "chisei_dataset_run_artifacts",
        "",
        MigrationOwner::Chisei,
    ),
    mig(
        99,
        "sekai_action_plans",
        ACTION_PLANS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        100,
        "definition_bundle_applies",
        DEFINITION_BUNDLE_APPLIES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        101,
        "sekai_plan_reviews",
        PLAN_REVIEWS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        102,
        "action_bindings",
        ACTION_BINDINGS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        103,
        "purposes_and_lattices",
        PURPOSES_AND_LATTICES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        104,
        "sekai_plan_executions",
        PLAN_EXECUTIONS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        105,
        "sekai_export_grants",
        EXPORT_GRANTS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        106,
        "transform_run_refusals",
        TRANSFORM_RUN_REFUSALS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        107,
        "ontology_health_trends",
        ONTOLOGY_HEALTH_TRENDS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        108,
        "sekai_export_artifacts",
        EXPORT_ARTIFACTS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        109,
        "transform_run_finish",
        TRANSFORM_RUN_FINISH_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        110,
        "transform_run_input_versions",
        TRANSFORM_RUN_INPUT_VERSIONS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        111,
        "sekai_export_fingerprints",
        EXPORT_FINGERPRINTS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        112,
        "sekai_export_delivery",
        EXPORT_DELIVERY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        113,
        "consumer_violation_deliveries",
        CONSUMER_VIOLATION_DELIVERIES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        114,
        "catalog_criticality_outbox",
        CATALOG_CRITICALITY_OUTBOX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        115,
        "execution_evidence_state",
        EXECUTION_EVIDENCE_STATE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        116,
        "ezu_geo_feeds",
        EZU_GEO_FEEDS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        117,
        "ezu_geo_feed_backfill",
        EZU_GEO_FEED_BACKFILL_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        118,
        "transform_run_output_version",
        TRANSFORM_RUN_OUTPUT_VERSION_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        119,
        "transform_shadow_reports",
        TRANSFORM_SHADOW_REPORTS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        120,
        "drop_legacy_tenant_state",
        DROP_LEGACY_TENANT_STATE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        121,
        "transform_runtime_labels",
        TRANSFORM_RUNTIME_LABELS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        122,
        "chisei_reservation_charge_key",
        "",
        MigrationOwner::Chisei,
    ),
    mig(
        123,
        "security_package_identity",
        SECURITY_PACKAGE_IDENTITY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(124, "budget_work_unit_defaults", "", MigrationOwner::Chisei),
    mig(
        125,
        "security_disposition_identity",
        SECURITY_DISPOSITION_IDENTITY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        126,
        "federated_allowances",
        FEDERATED_ALLOWANCES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        127,
        "agent_turns",
        AGENT_TURNS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        128,
        "agent_wake_cursors",
        AGENT_WAKE_CURSORS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        129,
        "package_feed_cursors",
        PACKAGE_FEED_CURSORS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        130,
        "adhoc_transform_runs",
        ADHOC_TRANSFORM_RUNS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        131,
        "transform_readers",
        TRANSFORM_READERS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        132,
        "federated_receipts",
        FEDERATED_RECEIPTS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        133,
        "transform_object_set_pins",
        TRANSFORM_OBJECT_SET_PINS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        134,
        "task_observation_retention",
        TASK_OBSERVATION_RETENTION_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        135,
        "service_principal_capabilities",
        SERVICE_PRINCIPAL_CAPABILITIES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        136,
        "parked_agent_turns",
        PARKED_AGENT_TURNS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        137,
        "agent_turn_instance_index",
        AGENT_TURN_INSTANCE_INDEX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        138,
        "security_remediation_identity",
        SECURITY_REMEDIATION_IDENTITY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        139,
        "retention_predicate_indexes",
        RETENTION_PREDICATE_INDEXES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        140,
        "agent_turn_claim_index",
        AGENT_TURN_CLAIM_INDEX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        141,
        "site_agent_memory_instance_index",
        SITE_AGENT_MEMORY_INSTANCE_INDEX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        142,
        "writer_memory_object_indexes",
        WRITER_MEMORY_OBJECT_INDEXES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        143,
        "external_action_reclaim_index",
        "",
        MigrationOwner::Chisei,
    ),
    mig(
        144,
        "drop_ezu_state",
        DROP_EZU_STATE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        145,
        "consumer_violation_created_index",
        CONSUMER_VIOLATION_CREATED_INDEX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        146,
        "catalog_criticality_outbox_created_index",
        CATALOG_CRITICALITY_OUTBOX_CREATED_INDEX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        147,
        "export_delivery_claim",
        EXPORT_DELIVERY_CLAIM_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        148,
        "ontology_health_schedules",
        ONTOLOGY_HEALTH_SCHEDULES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        149,
        "pending_decision_indexes",
        PENDING_DECISION_INDEXES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(150, "sources", SOURCES_SCHEMA, MigrationOwner::Sekai),
    mig(
        151,
        "source_sync",
        SOURCE_SYNC_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        152,
        "source_delivery",
        SOURCE_DELIVERY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        153,
        "search_index_v2",
        SEARCH_INDEX_V2_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        154,
        "embedding_rebuild_cursor",
        EMBEDDING_REBUILD_CURSOR_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        155,
        "object_type_index_property_edits",
        OBJECT_TYPE_INDEX_PROPERTY_EDITS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        156,
        "source_batch_dataset",
        SOURCE_BATCH_DATASET_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        157,
        "transform_chains",
        TRANSFORM_CHAINS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        158,
        "object_log_ingest_intents",
        OBJECT_LOG_INGEST_INTENTS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        159,
        "action_instance_denial_index",
        ACTION_INSTANCE_DENIAL_INDEX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        160,
        "chisei_eval_dataset_definitions",
        "",
        MigrationOwner::Chisei,
    ),
    mig(
        161,
        "model_versions",
        MODEL_VERSIONS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        162,
        "gateway_log_cursors",
        GATEWAY_LOG_CURSORS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        163,
        "model_stages",
        MODEL_STAGES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        164,
        "chisei_evaluation_rationales",
        "",
        MigrationOwner::Chisei,
    ),
    mig(
        165,
        "definition_branch_archive",
        DEFINITION_BRANCH_ARCHIVE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        166,
        "fact_migration_post_values",
        FACT_MIGRATION_POST_VALUES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        167,
        "drop_legacy_search_index",
        DROP_LEGACY_SEARCH_INDEX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        168,
        "coordination_request_outcome",
        COORDINATION_REQUEST_OUTCOME_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        169,
        "chisei_tenant_concurrency_holds",
        "",
        MigrationOwner::Chisei,
    ),
    mig(
        170,
        "action_binding_dataset_cursors",
        ACTION_BINDING_DATASET_CURSORS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        171,
        "operation_identity_columns",
        OPERATION_IDENTITY_COLUMNS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        172,
        "model_stage_reviews",
        MODEL_STAGE_REVIEWS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        173,
        "dataset_rollback_proposals",
        DATASET_ROLLBACK_PROPOSALS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        174,
        "agent_turn_transcripts",
        AGENT_TURN_TRANSCRIPTS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        175,
        "source_discoveries",
        SOURCE_DISCOVERIES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        176,
        "dataset_source_key_index",
        DATASET_SOURCE_KEY_INDEX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(177, "chisei_usage_attribution", "", MigrationOwner::Chisei),
    mig(
        178,
        "object_set_memberships",
        OBJECT_SET_MEMBERSHIPS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        179,
        "export_receipts_recoverable_index",
        EXPORT_RECEIPTS_RECOVERABLE_INDEX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        180,
        "graph_change_requests",
        GRAPH_CHANGE_REQUESTS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        181,
        "source_sync_notes",
        SOURCE_SYNC_NOTES_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        182,
        "source_identity_object_key",
        SOURCE_IDENTITY_OBJECT_KEY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        183,
        "transform_quota_hold_scope",
        TRANSFORM_QUOTA_HOLD_SCOPE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        184,
        "transform_quota_hold_compute_seconds",
        TRANSFORM_QUOTA_HOLD_COMPUTE_SECONDS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        185,
        "transform_work_queue_scope",
        TRANSFORM_WORK_QUEUE_SCOPE_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        186,
        "namespace_package_installations",
        NAMESPACE_PACKAGE_INSTALLATIONS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        187,
        "dataset_series_index",
        DATASET_SERIES_INDEX_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        188,
        "dataset_row_spans",
        DATASET_ROW_SPANS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(189, "chisei_budget_limit_mode", "", MigrationOwner::Chisei),
    mig(
        190,
        "chisei_eval_recorded_datasets",
        "",
        MigrationOwner::Chisei,
    ),
    mig(
        191,
        "interactive_agent_turns",
        INTERACTIVE_AGENT_TURNS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        192,
        "source_capture_slots",
        SOURCE_CAPTURE_SLOTS_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        193,
        "action_binding_history",
        ACTION_BINDING_HISTORY_SCHEMA,
        MigrationOwner::Sekai,
    ),
    mig(
        194,
        "connector_credential_handles",
        CONNECTOR_CREDENTIAL_HANDLES_SCHEMA,
        MigrationOwner::Sekai,
    ),
];

type Manager = PostgresConnectionManager<MakeTlsConnector>;

/// A pooled PostgreSQL connection that holds a `persistence` stage span until
/// it returns to the pool, so a trace shows each store transaction. Outside a
/// request span it holds none.
pub struct PgConn {
    inner: PooledConnection<Manager>,
    _stage: Option<crate::obs::correlation::StageGuard>,
}

impl std::ops::Deref for PgConn {
    type Target = postgres::Client;

    fn deref(&self) -> &postgres::Client {
        &self.inner
    }
}

impl std::ops::DerefMut for PgConn {
    fn deref_mut(&mut self) -> &mut postgres::Client {
        &mut self.inner
    }
}

fn traced_checkout(
    checkout: impl FnOnce() -> Result<PooledConnection<Manager>, String>,
) -> Result<PgConn, String> {
    use crate::obs::correlation::{Stage, StageGuard};
    let Some(mut stage) = StageGuard::open_nested(Stage::Persistence) else {
        return Ok(PgConn {
            inner: checkout()?,
            _stage: None,
        });
    };
    let result = stage.in_scope(checkout);
    let inner = stage.check(result)?;
    Ok(PgConn {
        inner,
        _stage: Some(stage),
    })
}

fn legacy_tenant_state_message() -> String {
    "legacy PostgreSQL tenant state detected; Sekai owns no tenant state on any backend (ADR 0099). Back up the database and move tenant records to the identity extension (docs/tenant-migration.md) before starting this version; no legacy tenant data was changed".into()
}

/// Runs `work` where the synchronous PostgreSQL client may block.
///
/// That client drives its own runtime and panics when used inside a Tokio
/// runtime context, which is where gRPC handlers run. On the server's
/// multi-threaded runtime, `block_in_place` leaves the runtime context for
/// the duration of `work`. Elsewhere (blocking tasks, tests, the CLI) `work`
/// runs directly.
pub fn off_runtime<T>(work: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}

/// Stable missing-table display for callers that skip Chisei relations on a
/// Sekai-only plane. `postgres::Error` otherwise displays as `db error`.
pub fn missing_relation_or(error: postgres::Error, relation: &str) -> String {
    if error.code() == Some(&postgres::error::SqlState::UNDEFINED_TABLE) {
        format!("{relation} does not exist")
    } else {
        error.to_string()
    }
}

/// Unambiguous text identity for a transaction advisory lock. PostgreSQL
/// text rejects NUL, so parts are length-prefixed rather than NUL-joined.
pub fn advisory_lock_key(parts: &[&str]) -> String {
    parts
        .iter()
        .map(|part| format!("{}:{part}", part.len()))
        .collect::<Vec<_>>()
        .join(",")
}

/// Serializes dataset-row writers with incremental transform reads so a
/// checkpoint cannot skip an identity allocated by an uncommitted append.
/// Serializes an object type's datasource registration with the definition
/// publish that requires it unchanged (#1693). It locks the binding by name,
/// so it also covers a binding that does not exist yet.
pub fn lock_object_type_datasource(
    tx: &mut postgres::Transaction<'_>,
    namespace: &str,
    kind: &str,
) -> Result<(), String> {
    let lock_key = advisory_lock_key(&["object_type_datasource", namespace, kind]);
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 467))",
        &[&lock_key],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

const SOURCE_INDEX_DERIVE_LOCK_SEED: i64 = 668;

/// Session lock plus in-process mutex so a delayed OPEN replay cannot
/// overwrite a later committed batch's index after land releases its txn.
/// The lock client is opened outside the work pool so derive still has
/// every configured slot for registration and rematerialize.
pub(crate) struct SourceIndexDeriveGuard<'a> {
    _local: MutexGuard<'a, ()>,
    connection: postgres::Client,
    key: String,
}

impl Drop for SourceIndexDeriveGuard<'_> {
    fn drop(&mut self) {
        let _ = self.connection.query_one(
            "SELECT pg_advisory_unlock(hashtextextended($1, $2))",
            &[&self.key, &SOURCE_INDEX_DERIVE_LOCK_SEED],
        );
    }
}

impl PostgresDb {
    pub(crate) fn lock_source_index_derive(
        &self,
        namespace: &str,
        source: &str,
        source_instance: &str,
    ) -> Result<SourceIndexDeriveGuard<'_>, String> {
        let local = self
            .source_index_derive
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = format!("{namespace}\n{source}\n{source_instance}");
        let mut connection = self
            .lock_config
            .connect(self.lock_tls.clone())
            .map_err(|error| format!("connect PostgreSQL source-index lock: {error}"))?;
        connection
            .query_one(
                "SELECT pg_advisory_lock(hashtextextended($1, $2))",
                &[&key, &SOURCE_INDEX_DERIVE_LOCK_SEED],
            )
            .map_err(|error| error.to_string())?;
        Ok(SourceIndexDeriveGuard {
            _local: local,
            connection,
            key,
        })
    }
}

pub fn lock_dataset_rows(
    tx: &mut postgres::Transaction<'_>,
    dataset_id: &str,
) -> Result<(), String> {
    let lock_key = advisory_lock_key(&["dataset_rows", dataset_id]);
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 467))",
        &[&lock_key],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

/// Shared PostgreSQL connection pool used by the HA storage backend.
///
/// Construction verifies connectivity and runs forward-only migrations while
/// holding a transaction-scoped advisory lock. Concurrent replicas can start
/// together; only one applies migrations and the others observe the committed
/// schema before serving requests.
pub struct PostgresDb {
    pool: Pool<Manager>,
    plane: std::sync::OnceLock<crate::obs::labels::PoolPlane>,
    schema_plane: SchemaPlane,
    chisei_schema: std::sync::OnceLock<()>,
    pub search_maintenance: Mutex<()>,
    pub(crate) source_index_derive: Mutex<()>,
    lock_config: PostgresConfig,
    lock_tls: MakeTlsConnector,
    /// Identity extension an enterprise assembly injects (#1613), as on
    /// SQLite; `None` on the community runtime.
    enterprise_extension: Option<std::sync::Arc<dyn crate::enterprise::EnterpriseExtension>>,
}

impl std::fmt::Debug for PostgresDb {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PostgresDb")
            .field("pool_state", &self.pool_state())
            .finish()
    }
}

impl PostgresDb {
    pub fn connect(database_url: &str, max_connections: u32) -> Result<Self, String> {
        Self::connect_for_plane(database_url, max_connections, SchemaPlane::Shared)
    }

    pub fn connect_for_plane(
        database_url: &str,
        max_connections: u32,
        schema_plane: SchemaPlane,
    ) -> Result<Self, String> {
        let tls = TlsConnector::builder()
            .build()
            .map(MakeTlsConnector::new)
            .map_err(|error| format!("build PostgreSQL TLS connector: {error}"))?;
        Self::connect_with_tls(database_url, max_connections, tls, schema_plane)
    }

    /// Connect with an explicitly supplied PEM CA certificate.
    ///
    /// This keeps certificate trust explicit for isolated conformance
    /// environments without permitting plaintext or disabled verification.
    pub fn connect_with_ca_certificate(
        database_url: &str,
        max_connections: u32,
        ca_certificate_pem: &[u8],
    ) -> Result<Self, String> {
        let certificate = Certificate::from_pem(ca_certificate_pem)
            .map_err(|error| format!("parse PostgreSQL test CA certificate: {error}"))?;
        let mut builder = TlsConnector::builder();
        builder.add_root_certificate(certificate);
        let tls = builder
            .build()
            .map(MakeTlsConnector::new)
            .map_err(|error| format!("build PostgreSQL test TLS connector: {error}"))?;
        Self::connect_with_tls(database_url, max_connections, tls, SchemaPlane::Shared)
    }

    pub fn connect_with_ca_certificate_for_plane(
        database_url: &str,
        max_connections: u32,
        ca_certificate_pem: &[u8],
        schema_plane: SchemaPlane,
    ) -> Result<Self, String> {
        let certificate = Certificate::from_pem(ca_certificate_pem)
            .map_err(|error| format!("parse PostgreSQL test CA certificate: {error}"))?;
        let mut builder = TlsConnector::builder();
        builder.add_root_certificate(certificate);
        let tls = builder
            .build()
            .map(MakeTlsConnector::new)
            .map_err(|error| format!("build PostgreSQL test TLS connector: {error}"))?;
        Self::connect_with_tls(database_url, max_connections, tls, schema_plane)
    }

    fn connect_with_tls(
        database_url: &str,
        max_connections: u32,
        tls: MakeTlsConnector,
        schema_plane: SchemaPlane,
    ) -> Result<Self, String> {
        if database_url.trim().is_empty() {
            return Err("PostgreSQL database URL must not be empty".into());
        }
        if max_connections == 0 {
            return Err("PostgreSQL pool size must be greater than zero".into());
        }
        let config = secure_config(database_url)?;
        let lock_config = config.clone();
        let lock_tls = tls.clone();
        let manager = PostgresConnectionManager::new(config, tls);
        let pool = Pool::builder()
            .max_size(max_connections)
            // The synchronous postgres client owns an internal Tokio runtime.
            // Establish the configured pool before the application runtime
            // starts so request-time acquisition never initializes a client
            // from an async executor thread.
            .min_idle(Some(max_connections))
            .connection_timeout(Duration::from_secs(10))
            .build(manager)
            .map_err(|error| format!("connect to PostgreSQL: {error}"))?;
        let mut prewarmed = Vec::with_capacity(max_connections as usize);
        for _ in 0..max_connections {
            prewarmed.push(
                pool.get()
                    .map_err(|error| format!("prewarm PostgreSQL pool: {error}"))?,
            );
        }
        drop(prewarmed);
        let db = Self {
            pool,
            plane: std::sync::OnceLock::new(),
            schema_plane,
            chisei_schema: std::sync::OnceLock::new(),
            search_maintenance: Mutex::new(()),
            source_index_derive: Mutex::new(()),
            lock_config,
            lock_tls,
            enterprise_extension: None,
        };
        // Refuse populated legacy tenant state before any migration runs, so
        // it is reported and left as it is.
        db.reject_legacy_tenant_state()?;
        db.migrate()?;
        if schema_plane.includes_sekai() {
            db.backfill_forgotten_memory_action_redaction()?;
        }
        crate::db::schema_plane::reject_populated_foreign_postgres(&db, schema_plane)?;
        Ok(db)
    }

    /// This store with `extension` installed (#1613).
    pub fn with_enterprise_extension(
        mut self,
        extension: Option<std::sync::Arc<dyn crate::enterprise::EnterpriseExtension>>,
    ) -> Self {
        self.enterprise_extension = extension;
        self
    }

    pub fn enterprise_extension(
        &self,
    ) -> Option<&std::sync::Arc<dyn crate::enterprise::EnterpriseExtension>> {
        self.enterprise_extension.as_ref()
    }

    /// Fails when legacy tenant, membership or namespace-ownership rows, or
    /// tenant-bound credentials, are present (ADR 0099). Reads only.
    fn reject_legacy_tenant_state(&self) -> Result<(), String> {
        let mut connection = self.connection()?;
        let tables = [
            "sekai_tenants",
            "sekai_tenant_requests",
            "sekai_tenant_memberships",
            "sekai_namespace_ownership",
        ];
        for table in tables {
            let exists: bool = connection
                .query_one("SELECT to_regclass($1) IS NOT NULL", &[&table])
                .map_err(|error| error.to_string())?
                .get(0);
            if exists {
                // A replica finishing migration 120 can drop the table between
                // the two statements; dropped means it held nothing.
                let populated = match connection
                    .query_one(&format!("SELECT EXISTS (SELECT 1 FROM {table})"), &[])
                {
                    Ok(row) => row.get::<_, bool>(0),
                    Err(error)
                        if error.code() == Some(&postgres::error::SqlState::UNDEFINED_TABLE) =>
                    {
                        false
                    }
                    Err(error) => return Err(error.to_string()),
                };
                if populated {
                    return Err(legacy_tenant_state_message());
                }
            }
        }
        // The columns of the credential table this connection resolves, not
        // of one in another schema.
        let tenant_column_present: bool = connection
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM pg_attribute
                 WHERE attrelid = to_regclass('sekai_principal_credentials')
                   AND attname = 'tenant_id' AND NOT attisdropped)",
                &[],
            )
            .map_err(|error| error.to_string())?
            .get(0);
        if tenant_column_present {
            let populated: bool = connection
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM sekai_principal_credentials WHERE tenant_id <> '')",
                    &[],
                )
                .map_err(|error| error.to_string())?
                .get(0);
            if populated {
                return Err(legacy_tenant_state_message());
            }
        }
        Ok(())
    }

    pub fn ping(&self) -> Result<(), String> {
        self.connection()?
            .simple_query("SELECT 1")
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    pub fn pool_state(&self) -> (u32, u32) {
        let state = self.pool.state();
        (state.connections, state.idle_connections)
    }

    pub fn max_connections(&self) -> u32 {
        self.pool.max_size()
    }

    /// Highest applied forward migration version for capability advertisement.
    pub fn latest_migration_version(&self) -> Result<i64, String> {
        self.connection()?
            .query_opt(
                "SELECT COALESCE(MAX(version), 0) FROM sekai_schema_migrations",
                &[],
            )
            .map_err(|error| error.to_string())?
            .map(|row| row.get(0))
            .ok_or_else(|| "sekai_schema_migrations is unavailable".to_string())
    }

    pub fn get_principal_credential(
        &self,
        token_hash: &str,
    ) -> Result<Option<PrincipalCredential>, String> {
        let mut connection = self.connection()?;
        connection
            .query_opt(
                "SELECT id, principal, token_hash, status, created, rotated_at, revoked_at, tenant_id
                 FROM sekai_principal_credentials
                 WHERE token_hash = $1 AND tenant_id = '' AND status = 'active'
                 ORDER BY created DESC LIMIT 1",
                &[&token_hash],
            )
            .map(|row| row.map(row_to_principal_credential))
            .map_err(|error| error.to_string())
    }

    pub fn principal_credentials_activity_epoch(&self) -> Result<i64, String> {
        let mut connection = self.connection()?;
        connection
            .query_one(
                "SELECT GREATEST(
                    COALESCE(MAX(created), 0),
                    COALESCE(MAX(rotated_at), 0),
                    COALESCE(MAX(revoked_at), 0)
                 ) FROM sekai_principal_credentials",
                &[],
            )
            .map(|row| row.get(0))
            .map_err(|error| error.to_string())
    }

    pub fn create_principal_credential(
        &self,
        principal: &str,
        token_hash: &str,
        now: i64,
    ) -> Result<PrincipalCredential, String> {
        let id = format!("credential-{}", Uuid::new_v4().simple());
        let mut connection = self.connection()?;
        let row = connection
            .query_one(
                "INSERT INTO sekai_principal_credentials
                    (id, principal, token_hash, status, created, rotated_at, revoked_at)
                 VALUES ($1, $2, $3, 'active', $4, $4, 0)
                 RETURNING id, principal, token_hash, status, created, rotated_at, revoked_at, tenant_id",
                &[&id, &principal, &token_hash, &now],
            )
            .map_err(|error| format!("create principal credential: {error}"))?;
        Ok(row_to_principal_credential(row))
    }

    pub fn rotate_principal_credential(
        &self,
        principal: &str,
        token_hash: &str,
    ) -> Result<PrincipalCredential, String> {
        let now = chrono::Utc::now().timestamp_millis();
        let id = format!("credential-{}", Uuid::new_v4().simple());
        let mut connection = self.connection()?;
        let mut transaction = connection
            .transaction()
            .map_err(|error| error.to_string())?;
        transaction
            .query_one(
                "SELECT pg_advisory_xact_lock(hashtext($1)::bigint)",
                &[&principal],
            )
            .map_err(|error| format!("lock credential rotation: {error}"))?;
        transaction
            .execute(
                "UPDATE sekai_principal_credentials
                 SET status = 'revoked', revoked_at = $2
                 WHERE principal = $1 AND tenant_id = '' AND status = 'active'",
                &[&principal, &now],
            )
            .map_err(|error| error.to_string())?;
        let row = transaction
            .query_one(
                "INSERT INTO sekai_principal_credentials
                    (id, principal, token_hash, status, created, rotated_at, revoked_at)
                 VALUES ($1, $2, $3, 'active', $4, $4, 0)
                 RETURNING id, principal, token_hash, status, created, rotated_at, revoked_at, tenant_id",
                &[&id, &principal, &token_hash, &now],
            )
            .map_err(|error| error.to_string())?;
        let credential = row_to_principal_credential(row);
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(credential)
    }

    pub fn revoke_principal_credential(
        &self,
        principal: &str,
    ) -> Result<Option<PrincipalCredential>, String> {
        let now = chrono::Utc::now().timestamp_millis();
        let mut connection = self.connection()?;
        let row = connection
            .query_opt(
                "UPDATE sekai_principal_credentials
                 SET status = 'revoked', revoked_at = $2
                 WHERE id = (
                    SELECT id FROM sekai_principal_credentials
                    WHERE principal = $1 AND tenant_id = '' AND status = 'active'
                    ORDER BY created DESC LIMIT 1 FOR UPDATE
                 )
                 RETURNING id, principal, token_hash, status, created, rotated_at, revoked_at, tenant_id",
                &[&principal, &now],
            )
            .map_err(|error| error.to_string())?;
        Ok(row.map(row_to_principal_credential))
    }

    pub fn list_credentials(
        &self,
        principal: Option<&str>,
        status: Option<&str>,
    ) -> Result<Vec<PrincipalCredential>, String> {
        let mut connection = self.connection()?;
        connection
            .query(
                "SELECT id, principal, token_hash, status, created, rotated_at, revoked_at, tenant_id
                 FROM sekai_principal_credentials
                 WHERE tenant_id = ''
                   AND ($1::text IS NULL OR principal = $1)
                   AND ($2::text IS NULL OR status = $2)
                 ORDER BY created, id",
                &[&principal, &status],
            )
            .map(|rows| rows.into_iter().map(row_to_principal_credential).collect())
            .map_err(|error| error.to_string())
    }

    pub fn list_active_credentials(&self) -> Result<Vec<PrincipalCredential>, String> {
        self.list_credentials(None, Some("active"))
    }

    /// Labels this pool's checkout signals with the store plane it serves.
    /// Unlabeled pools report as Shared.
    pub fn set_pool_plane(&self, plane: crate::obs::labels::PoolPlane) {
        let _ = self.plane.set(plane);
    }

    /// A connection checked out within `deadline`; the wait counts against it.
    pub fn connection_by(&self, deadline: std::time::Instant) -> Result<PgConn, String> {
        traced_checkout(|| {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err("acquire PostgreSQL connection: deadline exceeded".into());
            }
            self.pool
                .get_timeout(remaining)
                .map_err(|error| format!("acquire PostgreSQL connection: {error}"))
        })
    }

    pub fn connection(&self) -> Result<PgConn, String> {
        traced_checkout(|| self.untraced_connection())
    }

    fn untraced_connection(&self) -> Result<PooledConnection<Manager>, String> {
        use crate::obs::labels::{Outcome, PoolPlane};
        let started = std::time::Instant::now();
        let plane = self.plane.get().copied().unwrap_or(PoolPlane::Shared);
        match self.pool.get() {
            Ok(connection) => {
                let state = self.pool.state();
                let in_use = state.connections.saturating_sub(state.idle_connections);
                crate::obs::signals::record_pool_checkout(
                    plane,
                    Outcome::Ok,
                    started.elapsed(),
                    f64::from(in_use) / f64::from(self.pool.max_size().max(1)),
                );
                Ok(connection)
            }
            Err(error) => {
                crate::obs::signals::record_pool_checkout(
                    plane,
                    Outcome::Timeout,
                    started.elapsed(),
                    1.0,
                );
                Err(format!("acquire PostgreSQL connection: {error}"))
            }
        }
    }

    fn migrate(&self) -> Result<(), String> {
        self.migrate_with(MIGRATIONS)
    }

    /// Apply SQL owned by the other plane. History names must match this crate.
    /// Already-recorded versions are skipped unless `catch_up_relation` is absent.
    pub fn apply_plane_sql(&self, migrations: &[PlaneSql]) -> Result<(), String> {
        if matches!(self.schema_plane, SchemaPlane::Sekai) {
            return Ok(());
        }
        if self.chisei_schema.get().is_some() {
            return Ok(());
        }
        let known: HashMap<i64, &Migration> = MIGRATIONS
            .iter()
            .map(|migration| (migration.version, migration))
            .collect();
        let mut connection = self.connection()?;
        let mut transaction = connection
            .transaction()
            .map_err(|error| format!("begin PostgreSQL plane SQL: {error}"))?;
        transaction
            .query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK_ID])
            .map_err(|error| format!("lock PostgreSQL migrations: {error}"))?;
        transaction
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS sekai_schema_migrations (
                    version BIGINT PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at BIGINT NOT NULL
                );",
            )
            .map_err(|error| format!("initialize PostgreSQL migrations: {error}"))?;
        let rows = transaction
            .query(
                "SELECT version, name FROM sekai_schema_migrations ORDER BY version",
                &[],
            )
            .map_err(|error| format!("read PostgreSQL migration state: {error}"))?;
        let mut applied = HashMap::new();
        for row in &rows {
            let version: i64 = row.get(0);
            let name: String = row.get(1);
            applied.insert(version, name);
        }
        for migration in migrations {
            if migration.sql.trim().is_empty() {
                continue;
            }
            match known.get(&migration.version) {
                None => {
                    return Err(format!(
                        "PostgreSQL plane SQL version {} ({}) is not in the supported history",
                        migration.version, migration.name
                    ));
                }
                Some(expected) if expected.name != migration.name => {
                    return Err(format!(
                        "incompatible PostgreSQL plane SQL: version {} ({}) does not match history name {}",
                        migration.version, migration.name, expected.name
                    ));
                }
                Some(_) => {}
            }
            let already = applied.get(&migration.version);
            if let Some(name) = already {
                if name != migration.name {
                    return Err(format!(
                        "incompatible PostgreSQL migration history: found version {} ({name}), expected version {} ({})",
                        migration.version, migration.version, migration.name
                    ));
                }
                let catch_up = match migration.catch_up_relation {
                    Some(relation) => !postgres_relation_exists(&mut transaction, relation)?,
                    None => false,
                };
                if !catch_up {
                    continue;
                }
            }
            tracing::info!(
                version = migration.version,
                name = migration.name,
                "applying PostgreSQL plane SQL"
            );
            transaction.batch_execute(migration.sql).map_err(|error| {
                format!(
                    "apply PostgreSQL plane SQL {} ({}): {error}",
                    migration.version, migration.name
                )
            })?;
            if already.is_none() {
                transaction
                    .execute(
                        "INSERT INTO sekai_schema_migrations (version, name, applied_at) VALUES ($1, $2, $3)",
                        &[
                            &migration.version,
                            &migration.name,
                            &chrono::Utc::now().timestamp_millis(),
                        ],
                    )
                    .map_err(|error| {
                        format!(
                            "record PostgreSQL plane SQL {} ({}): {error}",
                            migration.version, migration.name
                        )
                    })?;
                applied.insert(migration.version, migration.name.to_owned());
            }
        }
        transaction
            .commit()
            .map_err(|error| format!("commit PostgreSQL plane SQL: {error}"))?;
        let _ = self.chisei_schema.set(());
        Ok(())
    }

    fn migrate_with(&self, migrations: &[Migration]) -> Result<(), String> {
        let plane = self.schema_plane;
        let mut connection = self.connection()?;
        let mut transaction = connection
            .transaction()
            .map_err(|error| format!("begin PostgreSQL migration: {error}"))?;
        transaction
            .query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK_ID])
            .map_err(|error| format!("lock PostgreSQL migrations: {error}"))?;
        transaction
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS sekai_schema_migrations (
                    version BIGINT PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at BIGINT NOT NULL
                );",
            )
            .map_err(|error| format!("initialize PostgreSQL migrations: {error}"))?;
        let rows = transaction
            .query(
                "SELECT version, name FROM sekai_schema_migrations ORDER BY version",
                &[],
            )
            .map_err(|error| format!("read PostgreSQL migration state: {error}"))?;
        let known: HashMap<i64, &Migration> = migrations
            .iter()
            .map(|migration| (migration.version, migration))
            .collect();
        let mut applied = HashMap::new();
        for row in &rows {
            let version: i64 = row.get(0);
            let name: String = row.get(1);
            match known.get(&version) {
                None => {
                    return Err(format!(
                        "PostgreSQL schema version {version} is newer than supported version {}; upgrade sekai-chisei before startup",
                        migrations.last().map_or(0, |migration| migration.version)
                    ));
                }
                Some(expected) if expected.name != name => {
                    return Err(format!(
                        "incompatible PostgreSQL migration history: found version {version} ({name}), expected version {} ({}); restore a compatible schema before startup",
                        expected.version, expected.name
                    ));
                }
                Some(_) => {
                    applied.insert(version, name);
                }
            }
        }
        let mut newly_applied = 0usize;
        for migration in migrations {
            if applied.contains_key(&migration.version) {
                catch_up_split_bootstrap(&mut transaction, migration, plane)?;
                continue;
            }
            let statements = migration.statements(plane);
            if statements.is_empty() {
                continue;
            }
            tracing::info!(
                version = migration.version,
                name = migration.name,
                "applying PostgreSQL migration"
            );
            for sql in statements {
                transaction.batch_execute(sql).map_err(|error| {
                    format!(
                        "apply PostgreSQL migration {} ({}): {error}",
                        migration.version, migration.name
                    )
                })?;
            }
            transaction
                .execute(
                    "INSERT INTO sekai_schema_migrations (version, name, applied_at) VALUES ($1, $2, $3)",
                    &[&migration.version, &migration.name, &chrono::Utc::now().timestamp_millis()],
                )
                .map_err(|error| {
                    format!(
                        "record PostgreSQL migration {} ({}): {error}",
                        migration.version, migration.name
                    )
                })?;
            newly_applied += 1;
        }
        if !postgres_relation_exists(&mut transaction, "chisei_operation_receipts")? {
            transaction
                .batch_execute(OPERATION_RECEIPTS_SCHEMA)
                .map_err(|error| format!("ensure PostgreSQL chisei_operation_receipts: {error}"))?;
        }
        transaction
            .commit()
            .map_err(|error| format!("commit PostgreSQL migrations: {error}"))?;
        tracing::info!(
            schema_version = migrations.last().map_or(0, |migration| migration.version),
            newly_applied,
            "PostgreSQL migrations complete"
        );
        Ok(())
    }
}

/// A plane-scoped open records a Both version after applying only its half.
/// Shared (relocate source) still needs the Sekai half. Chisei extra SQL is
/// applied by Chisei persist, not compiled into this crate.
fn catch_up_split_bootstrap(
    transaction: &mut postgres::Transaction<'_>,
    migration: &Migration,
    plane: SchemaPlane,
) -> Result<(), String> {
    if !matches!(migration.owner, MigrationOwner::Both) {
        return Ok(());
    }
    if plane.includes_sekai()
        && !migration.sql.trim().is_empty()
        && !postgres_relation_exists(transaction, "sekai_objects")?
    {
        transaction.batch_execute(migration.sql).map_err(|error| {
            format!(
                "catch up PostgreSQL Sekai bootstrap {} ({}): {error}",
                migration.version, migration.name
            )
        })?;
    }
    Ok(())
}

const EVALUATION_RESOLUTION_SHARE_LOCK_TABLES: &[&str] = &[
    "sekai_objects",
    "sekai_links",
    "sekai_grants",
    "sekai_evidence_submissions",
    "chisei_evaluator_definitions",
    "chisei_evaluator_availability",
    "chisei_evaluation_plans",
];

pub fn evaluation_resolution_share_lock_sql(tables: &[&str]) -> Option<String> {
    if tables.is_empty() {
        None
    } else {
        Some(format!("LOCK TABLE {} IN SHARE MODE", tables.join(", ")))
    }
}

/// SHARE-lock every evaluation-resolution table that exists on this dest.
/// Combined Split Chisei dests omit Sekai graph tables; locking the full
/// historical list would fail with undefined_table.
pub fn lock_existing_evaluation_resolution_tables(
    transaction: &mut postgres::Transaction<'_>,
) -> Result<(), String> {
    let mut existing = Vec::new();
    for table in EVALUATION_RESOLUTION_SHARE_LOCK_TABLES {
        if postgres_relation_exists(transaction, table)? {
            existing.push(*table);
        }
    }
    let Some(sql) = evaluation_resolution_share_lock_sql(&existing) else {
        return Ok(());
    };
    transaction
        .batch_execute(&sql)
        .map_err(|error| error.to_string())
}

fn postgres_relation_exists(
    transaction: &mut postgres::Transaction<'_>,
    table: &str,
) -> Result<bool, String> {
    transaction
        .query_opt(
            "SELECT 1 FROM pg_tables WHERE schemaname = current_schema() AND tablename = $1",
            &[&table],
        )
        .map_err(|error| format!("inspect PostgreSQL relation {table}: {error}"))
        .map(|row| row.is_some())
}

fn row_to_principal_credential(row: postgres::Row) -> PrincipalCredential {
    PrincipalCredential {
        id: row.get(0),
        principal: row.get(1),
        token_hash: row.get(2),
        status: row.get(3),
        created: row.get(4),
        rotated_at: row.get(5),
        revoked_at: row.get(6),
        tenant_id: row.get(7),
    }
}

fn secure_config(database_url: &str) -> Result<PostgresConfig, String> {
    let mut config = PostgresConfig::from_str(database_url).map_err(|error| error.to_string())?;
    config.ssl_mode(SslMode::Require);
    Ok(config)
}

/// A throwaway database on the conformance server named by
/// `SEKAI_TEST_POSTGRES_URL`, dropped when the guard goes out of scope.
pub struct ScratchDatabase {
    admin_url: String,
    ca_certificate: Option<Vec<u8>>,
    name: String,
    url: String,
}

#[expect(
    clippy::expect_used,
    reason = "conformance-test fixture; a missing test server must fail the test"
)]
impl ScratchDatabase {
    pub fn create() -> Self {
        let admin_url = std::env::var("SEKAI_TEST_POSTGRES_URL")
            .expect("SEKAI_TEST_POSTGRES_URL must identify a PostgreSQL test server");
        let ca_certificate = std::env::var("SEKAI_TEST_POSTGRES_CA_CERT")
            .ok()
            .map(|path| std::fs::read(path).expect("read PostgreSQL test CA certificate"));
        let name = format!("sekai_scratch_{}", uuid::Uuid::new_v4().simple());
        let (base, query) = match admin_url.split_once('?') {
            Some((base, query)) => (base, format!("?{query}")),
            None => (admin_url.as_str(), String::new()),
        };
        let prefix = base.rsplit_once('/').expect("database URL path").0;
        let url = format!("{prefix}/{name}{query}");
        let scratch = Self {
            admin_url,
            ca_certificate,
            name,
            url,
        };
        scratch.admin(&format!("CREATE DATABASE {}", scratch.name));
        scratch
    }

    pub fn connect(&self) -> PostgresDb {
        self.connect_for_plane(SchemaPlane::Shared)
            .expect("connect scratch database")
    }

    pub fn connect_for_plane(&self, schema_plane: SchemaPlane) -> Result<PostgresDb, String> {
        off_runtime(|| match &self.ca_certificate {
            Some(pem) => {
                PostgresDb::connect_with_ca_certificate_for_plane(&self.url, 4, pem, schema_plane)
            }
            None => PostgresDb::connect_for_plane(&self.url, 4, schema_plane),
        })
    }

    /// A plain client on the scratch database that runs no migrations and
    /// no startup checks, for inspecting a store that refuses to start.
    #[cfg(test)]
    fn connect_unchecked(&self) -> postgres::Client {
        off_runtime(|| {
            let mut builder = TlsConnector::builder();
            if let Some(pem) = &self.ca_certificate {
                builder.add_root_certificate(Certificate::from_pem(pem).expect("test CA"));
            }
            let tls = MakeTlsConnector::new(builder.build().expect("TLS connector"));
            secure_config(&self.url)
                .expect("scratch URL")
                .connect(tls)
                .expect("connect scratch database")
        })
    }

    fn admin(&self, statement: &str) {
        off_runtime(|| {
            let admin = match &self.ca_certificate {
                Some(pem) => PostgresDb::connect_with_ca_certificate(&self.admin_url, 1, pem),
                None => PostgresDb::connect(&self.admin_url, 1),
            }
            .expect("connect PostgreSQL test server");
            admin
                .connection()
                .expect("admin connection")
                .batch_execute(statement)
                .expect("scratch database statement");
        });
    }
}

impl Drop for ScratchDatabase {
    fn drop(&mut self) {
        self.admin(&format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.name
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier, Mutex};

    const TEST_DATABASE_URL_ENV: &str = "SEKAI_TEST_POSTGRES_URL";
    static POSTGRES_MIGRATION_TEST: Mutex<()> = Mutex::new(());

    fn test_database() -> PostgresDb {
        let database_url = std::env::var(TEST_DATABASE_URL_ENV).unwrap_or_else(|_| {
            panic!("{TEST_DATABASE_URL_ENV} must point to an isolated PostgreSQL test database")
        });
        if let Ok(ca_certificate_path) = std::env::var("SEKAI_TEST_POSTGRES_CA_CERT") {
            let ca_certificate = std::fs::read(&ca_certificate_path).unwrap_or_else(|error| {
                panic!("read PostgreSQL test CA certificate {ca_certificate_path}: {error}")
            });
            PostgresDb::connect_with_ca_certificate(&database_url, 4, &ca_certificate).unwrap()
        } else {
            PostgresDb::connect(&database_url, 4).unwrap()
        }
    }

    fn reset_database(db: &PostgresDb) {
        db.connection()
            .unwrap()
            .batch_execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
            .unwrap();
    }

    fn migration_rows(db: &PostgresDb) -> Vec<(i64, String)> {
        db.connection()
            .unwrap()
            .query(
                "SELECT version, name FROM sekai_schema_migrations ORDER BY version",
                &[],
            )
            .unwrap()
            .into_iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect()
    }

    #[test]
    fn rejects_invalid_configuration_before_connecting() {
        assert!(
            PostgresDb::connect("", 10)
                .unwrap_err()
                .contains("must not be empty")
        );
        assert!(
            PostgresDb::connect("postgresql://localhost/sekai", 0)
                .unwrap_err()
                .contains("greater than zero")
        );
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL"]
    fn prewarms_configured_connections_before_returning() {
        let database = test_database();
        assert_eq!(database.pool_state(), (4, 4));
    }

    #[test]
    fn migration_lock_id_is_stable_and_nonzero() {
        assert_ne!(MIGRATION_LOCK_ID, 0);
        assert_eq!(MIGRATION_LOCK_ID, 0x5345_4b41_4948_4101);
    }

    #[test]
    fn advisory_lock_keys_are_nul_free_and_unambiguous() {
        let key = advisory_lock_key(&["ns", "request", "alice", "k-1"]);
        assert!(!key.contains('\0'));
        assert_ne!(
            advisory_lock_key(&["a,1:b", "c"]),
            advisory_lock_key(&["a", "b,1:c"])
        );
        assert_ne!(
            advisory_lock_key(&["ns", "branch", "published_head"]),
            advisory_lock_key(&["ns", "published_head"])
        );
    }

    #[test]
    fn tls_is_required_even_when_url_requests_plaintext() {
        let config = secure_config("postgresql://localhost/sekai?sslmode=disable").unwrap();
        assert_eq!(config.get_ssl_mode(), SslMode::Require);
    }

    #[test]
    fn control_plane_migration_covers_every_durable_table() {
        for table in [
            "sekai_objects",
            "sekai_principal_credentials",
            "sekai_decisions",
            "sekai_attestations",
            "sekai_work_units",
            "sekai_reservations",
        ] {
            assert!(
                CONTROL_PLANE_SCHEMA.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")),
                "missing PostgreSQL table {table}"
            );
        }
        assert!(
            CONTROL_PLANE_SCHEMA.contains("CREATE TABLE IF NOT EXISTS chisei_operation_receipts"),
            "Sekai-plane v1 must create the per-store receipt table"
        );
        assert!(!CONTROL_PLANE_SCHEMA.contains("chisei_budget_limits"));
        assert!(REMOVE_LEGACY_ACTIONS_SCHEMA.contains("DROP TABLE IF EXISTS sekai_action_types"));
        assert!(
            REMOVE_LEGACY_ACTIONS_SCHEMA.contains("DROP TABLE IF EXISTS sekai_action_approvals")
        );
        assert!(!CONTROL_PLANE_SCHEMA.contains("AUTOINCREMENT"));
        assert!(!CONTROL_PLANE_SCHEMA.contains("INSERT OR"));
        for table in [
            "sekai_source_bindings",
            "sekai_source_batch_transactions",
            "sekai_source_identities",
            "sekai_source_record_results",
            "sekai_source_checkpoints",
        ] {
            assert!(
                OBJECT_SYNC_SCHEMA.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")),
                "missing PostgreSQL object-sync table {table}"
            );
        }
        assert!(
            OBJECT_SYNC_SCHEMA
                .contains("status IN ('OPEN', 'COMMITTED', 'ABORTED', 'QUARANTINED')")
        );
        assert!(SOURCE_BATCH_QUARANTINE_SCHEMA.contains("QUARANTINED"));
        assert!(OBJECT_SYNC_SCHEMA.contains("outcome IN ('success', 'denial', 'unavailable')"));
        assert!(!OBJECT_SYNC_SCHEMA.contains("unknown"));
        for table in [
            "sekai_event_stream_bindings",
            "sekai_event_stream_checkpoints",
            "sekai_event_stream_admitted_events",
            "sekai_event_subscriptions",
        ] {
            assert!(
                EVENT_STREAMS_SCHEMA.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")),
                "missing PostgreSQL event-stream table {table}"
            );
        }
        for table in [
            "sekai_workflow_action_bindings",
            "sekai_workflow_action_callbacks",
            "sekai_workflow_action_commands",
        ] {
            assert!(
                WORKFLOW_ACTIONS_SCHEMA.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")),
                "missing PostgreSQL workflow-action table {table}"
            );
        }
        assert!(WORKFLOW_ACTIONS_SCHEMA.contains("sekai_workflow_action_bindings_identity"));
        for table in [
            "sekai_governed_transform",
            "sekai_governed_transform_run",
            "sekai_governed_transform_checkpoint",
        ] {
            assert!(
                GOVERNED_TRANSFORMS_SCHEMA.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")),
                "missing PostgreSQL governed-transform table {table}"
            );
        }
        for table in ["sekai_source_webhook_keys", "sekai_source_type_descriptors"] {
            assert!(
                SOURCE_REGISTRY_SCHEMA.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")),
                "missing PostgreSQL source-registry table {table}"
            );
        }
        assert!(
            CONNECTOR_CERTIFICATIONS_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_connector_certifications"),
            "missing PostgreSQL connector-certification table"
        );
        assert!(
            CONNECTOR_CERTIFICATIONS_SCHEMA
                .contains("sekai_connector_certifications_live_identity"),
            "missing PostgreSQL live-certification unique index"
        );
        assert!(
            STREAMING_TRANSFORM_APPLY_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_streaming_transform_apply"),
            "missing PostgreSQL streaming transform apply table"
        );
        assert!(
            FUNCTION_GATE_APPROVALS_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_function_gate_approvals"),
            "missing PostgreSQL function-gate approvals table"
        );
        assert!(
            ISOLATED_TRANSFORM_WORK_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_transform_work"),
            "missing PostgreSQL isolated transform work table"
        );
        assert!(
            ISOLATED_TRANSFORM_WORK_SCHEMA.contains("definition_json TEXT NOT NULL DEFAULT ''"),
            "missing PostgreSQL isolated transform admitted JobSpec pin"
        );
        assert!(
            ISOLATED_TRANSFORM_WORK_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_transform_run_input"),
            "missing PostgreSQL isolated transform input snapshot table"
        );
        assert!(
            TRANSFORM_QUOTA_HOLD_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_transform_quota_hold"),
            "missing PostgreSQL transform quota hold table"
        );
        assert!(
            TRANSFORM_WORK_TENANT_SCHEMA.contains("tenant_id TEXT NOT NULL DEFAULT ''"),
            "missing PostgreSQL transform work tenant_id"
        );
        assert!(
            TRANSFORM_QUOTA_OWNER_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_transform_quota_owner"),
            "missing PostgreSQL transform quota owner table"
        );
        assert!(
            TRANSFORM_USAGE_PENDING_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_transform_usage_pending"),
            "missing PostgreSQL transform usage pending table"
        );
        assert!(
            TRANSFORM_USAGE_PENDING_SCHEMA.contains("completed_at_ms BIGINT NOT NULL"),
            "missing PostgreSQL transform usage pending completion time"
        );
        assert!(
            PARTITIONED_TRANSFORM_IO_SCHEMA.contains("partition_keys TEXT NOT NULL DEFAULT '[]'"),
            "missing PostgreSQL dataset partition_keys"
        );
        assert!(
            PARTITIONED_TRANSFORM_IO_SCHEMA.contains("partition_key TEXT NOT NULL DEFAULT ''"),
            "missing PostgreSQL dataset-row partition_key"
        );
        assert!(
            PARTITIONED_TRANSFORM_IO_SCHEMA.contains("input_partitions TEXT NOT NULL DEFAULT '[]'"),
            "missing PostgreSQL transform-run partition receipts"
        );
        for table in ["sekai_governed_documents", "sekai_governed_renditions"] {
            assert!(
                GOVERNED_DOCUMENTS_SCHEMA.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")),
                "missing PostgreSQL governed-document table {table}"
            );
        }
        assert!(
            DEFINITION_PROPOSALS_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_definition_proposals")
        );
        assert!(
            DEFINITION_PROPOSAL_MERGE_EVIDENCE_SCHEMA
                .contains("ADD COLUMN IF NOT EXISTS receipt_id")
        );
        assert!(
            DEFINITION_PROPOSAL_MERGE_EVIDENCE_SCHEMA
                .contains("ADD COLUMN IF NOT EXISTS close_reason_code")
        );
        assert!(!OBJECT_SYNC_SCHEMA.contains("partial"));
        assert!(SOURCE_CHANGE_FEED_SCHEMA.contains("CREATE TABLE sekai_source_sync_generations"));
        assert!(SOURCE_CHANGE_FEED_SCHEMA.contains("ADD COLUMN sync_generation BIGINT"));
        assert!(SOURCE_CHANGE_FEED_SCHEMA.contains("ADD COLUMN source_sequence BIGINT"));
        assert!(TENANT_SCHEMA.contains("CREATE TABLE IF NOT EXISTS sekai_tenants"));
        assert!(TENANT_SCHEMA.contains("CREATE TABLE IF NOT EXISTS sekai_tenant_requests"));
        assert!(
            NAMESPACE_OWNERSHIP_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_namespace_ownership")
        );
        assert!(NAMESPACE_OWNERSHIP_SCHEMA.contains("trg_tenant_object_write"));
        assert!(NAMESPACE_OWNERSHIP_SCHEMA.contains("trg_tenant_link_write"));
        assert!(
            TENANT_MEMBERSHIP_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_tenant_memberships")
        );
        for table in [
            "sekai_action_policies",
            "sekai_action_approvals",
            "sekai_action_blast_radius",
            "sekai_action_governance_audit",
        ] {
            assert!(
                ACTION_GOVERNANCE_PARITY_SCHEMA
                    .contains(&format!("CREATE TABLE IF NOT EXISTS {table}"))
            );
        }
        for excluded in ["tenant", "oauth", "oidc"] {
            assert!(!ACTION_GOVERNANCE_PARITY_SCHEMA.contains(excluded));
        }
        assert!(
            TEAM_NAMESPACE_PARITY_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_team_principals")
        );
        for excluded in ["tenant", "oauth", "oidc", "chisei", "gateway"] {
            assert!(!TEAM_NAMESPACE_PARITY_SCHEMA.contains(excluded));
        }
    }

    #[test]
    fn migration_manifest_is_contiguous_and_named() {
        for (index, migration) in MIGRATIONS.iter().enumerate() {
            assert_eq!(migration.version, index as i64 + 1);
            assert!(!migration.name.is_empty());
            if matches!(migration.owner, MigrationOwner::Chisei) {
                assert!(migration.sql.is_empty());
            } else {
                assert!(!migration.sql.trim().is_empty());
            }
        }
    }

    fn shared_history() -> Vec<(i64, String)> {
        MIGRATIONS
            .iter()
            .filter(|migration| !migration.statements(SchemaPlane::Shared).is_empty())
            .map(|migration| (migration.version, migration.name.to_owned()))
            .collect()
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn fresh_database_applies_every_migration_once() {
        let _guard = POSTGRES_MIGRATION_TEST
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let db = test_database();
        reset_database(&db);

        db.migrate().unwrap();
        db.migrate().unwrap();

        assert_eq!(migration_rows(&db), shared_history());
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn upgrades_every_supported_prior_version_without_reset() {
        let _guard = POSTGRES_MIGRATION_TEST
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let db = test_database();

        for prior_version in 0..MIGRATIONS.len() {
            reset_database(&db);
            db.migrate_with(&MIGRATIONS[..prior_version]).unwrap();
            let marker = format!("upgrade-marker-{prior_version}");
            db.connection()
                .unwrap()
                .execute(
                    "CREATE TABLE migration_upgrade_marker (value TEXT NOT NULL)",
                    &[],
                )
                .unwrap();
            db.connection()
                .unwrap()
                .execute(
                    "INSERT INTO migration_upgrade_marker (value) VALUES ($1)",
                    &[&marker],
                )
                .unwrap();

            db.migrate().unwrap();

            let preserved: String = db
                .connection()
                .unwrap()
                .query_one("SELECT value FROM migration_upgrade_marker", &[])
                .unwrap()
                .get(0);
            assert_eq!(preserved, marker);
            assert_eq!(migration_rows(&db), shared_history());
        }
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn object_key_upgrade_keeps_identities_unkeyed_and_orders_keys_by_byte() {
        let _guard = POSTGRES_MIGRATION_TEST
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let db = test_database();
        reset_database(&db);
        let before = MIGRATIONS
            .iter()
            .position(|migration| migration.name == "source_identity_object_key")
            .unwrap();
        db.migrate_with(&MIGRATIONS[..before]).unwrap();
        db.connection()
            .unwrap()
            .batch_execute(
                "INSERT INTO sekai_source_bindings (
                    binding_id, namespace, producer_identity, source, source_instance, family,
                    adapter_id, adapter_version, type_digest, created_at_ms, active, updated_at_ms
                 ) VALUES
                    ('binding-1', 'acme', 'producer', 'github', 'acme/ops', 'object-sync',
                     'adapter', '1', 'digest', 1, TRUE, 1);
                 INSERT INTO sekai_source_identities (
                    namespace, source_id, binding_id, type_digest, type_name, object_id,
                    source_version, payload_digest, tombstoned, synced_object_json,
                    lineage_json, last_transaction_id, updated_at_ms
                 ) VALUES ('acme', 'landed-before', 'binding-1', 'digest', 'Issue', 'object-1',
                    'v1', 'digest', FALSE, '{}', '{}', 'transaction-1', 1);",
            )
            .unwrap();

        db.migrate().unwrap();

        let mut conn = db.connection().unwrap();
        let unkeyed: Option<String> = conn
            .query_one(
                "SELECT object_key FROM sekai_source_identities WHERE source_id='landed-before'",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(unkeyed, None);
        let collation: String = conn
            .query_one(
                "SELECT collation_name FROM information_schema.columns
                 WHERE table_name='sekai_source_identities' AND column_name='object_key'",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(collation, "C");
        let index: String = conn
            .query_one(
                "SELECT indexdef FROM pg_indexes
                 WHERE indexname='idx_sekai_source_identities_object_key'",
                &[],
            )
            .unwrap()
            .get(0);
        // PostgreSQL omits an index collation equal to the column's, which is
        // "C" as asserted above.
        assert!(
            index.ends_with("(namespace, binding_id, object_key)"),
            "{index}"
        );
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn quota_hold_scope_upgrade_reads_an_older_hold_as_tenant_scoped() {
        let _guard = POSTGRES_MIGRATION_TEST
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let db = test_database();
        reset_database(&db);
        let before = MIGRATIONS
            .iter()
            .position(|migration| migration.name == "transform_quota_hold_scope")
            .unwrap();
        db.migrate_with(&MIGRATIONS[..before]).unwrap();
        db.connection()
            .unwrap()
            .batch_execute(
                "INSERT INTO sekai_transform_quota_hold
                    (run_id, tenant_id, reserved_concurrency, claim_generation, refund_request)
                 VALUES ('held-before', 'tenant-a', 0, 0, 1);",
            )
            .unwrap();

        db.migrate().unwrap();

        let older = db
            .take_transform_quota_hold("held-before", Some(0), false)
            .unwrap()
            .expect("the older hold survives the upgrade");
        assert_eq!(older.quota_scope, "");
        assert_eq!(older.reserved_compute_seconds, 0);
        assert!(older.refund_request);
        let scope = "tenant:tenant-a/namespace:ops";
        assert!(
            db.restore_abandoned_quota_hold("held-after", "tenant-a", scope, false, true, 0, 30)
                .unwrap()
        );
        assert_eq!(
            db.take_transform_quota_hold("held-after", Some(0), false)
                .unwrap()
                .map(|hold| (hold.quota_scope, hold.reserved_compute_seconds)),
            Some((scope.to_string(), 30))
        );
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn search_index_upgrade_drops_the_legacy_index_and_keeps_search_results() {
        let _guard = POSTGRES_MIGRATION_TEST
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let db = test_database();
        reset_database(&db);
        let before = MIGRATIONS
            .iter()
            .position(|migration| migration.name == "drop_legacy_search_index")
            .unwrap();
        db.migrate_with(&MIGRATIONS[..before]).unwrap();
        let db = Arc::new(db);
        let runtime = crate::db::runtime_db::RuntimeDb::Postgres(Arc::clone(&db));
        crate::sekai::search_index::tests::index_into_both_indexes(&runtime);
        db.migrate().unwrap();
        crate::sekai::search_index::tests::assert_legacy_index_dropped_and_hit_kept(&runtime);
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn concurrent_migrators_serialize_and_converge() {
        let _guard = POSTGRES_MIGRATION_TEST
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let db = test_database();
        reset_database(&db);
        let database_url = std::env::var(TEST_DATABASE_URL_ENV).unwrap();
        let ca_certificate = std::env::var("SEKAI_TEST_POSTGRES_CA_CERT")
            .ok()
            .map(|path| std::fs::read(path).unwrap());
        let barrier = Arc::new(Barrier::new(3));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let database_url = database_url.clone();
            let ca_certificate = ca_certificate.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                match ca_certificate {
                    Some(certificate) => {
                        PostgresDb::connect_with_ca_certificate(&database_url, 2, &certificate)
                    }
                    None => PostgresDb::connect(&database_url, 2),
                }
            }));
        }
        barrier.wait();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
        assert_eq!(migration_rows(&db), shared_history());
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn reusable_credentials_exclude_tenant_rows() {
        // Its own database: a tenant-bound credential makes the next
        // connect refuse to start (#1613), so it must not touch the shared one.
        let scratch = ScratchDatabase::create();
        let db = scratch.connect();
        db.connection()
            .unwrap()
            .execute(
                "INSERT INTO sekai_principal_credentials
                    (id,principal,token_hash,status,created,rotated_at,revoked_at,tenant_id)
                 VALUES ('tenant-credential','shared-principal','tenant-hash','active',1,1,0,'tenant-a')",
                &[],
            )
            .unwrap();

        assert!(
            db.get_principal_credential("tenant-hash")
                .unwrap()
                .is_none()
        );
        assert!(
            db.list_credentials(Some("shared-principal"), None)
                .unwrap()
                .is_empty()
        );
    }

    /// #1613: a fresh store drops the legacy tenant tables, and a store that
    /// still holds legacy tenant rows refuses to start, leaving them as they are.
    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn legacy_tenant_tables_are_dropped_and_populated_ones_refuse_startup() {
        let scratch = ScratchDatabase::create();
        let db = scratch.connect();
        let exists = |db: &PostgresDb, table: &str| -> bool {
            db.connection()
                .unwrap()
                .query_one("SELECT to_regclass($1) IS NOT NULL", &[&table])
                .unwrap()
                .get(0)
        };
        for table in [
            "sekai_tenants",
            "sekai_tenant_requests",
            "sekai_tenant_memberships",
            "sekai_namespace_ownership",
        ] {
            assert!(!exists(&db, table), "{table} survived the migration");
        }
        // A database carried over with tenant rows is refused before any
        // migration, and the rows are not changed.
        db.connection()
            .unwrap()
            .batch_execute(
                "CREATE TABLE sekai_tenants (id TEXT PRIMARY KEY);
                 INSERT INTO sekai_tenants (id) VALUES ('tenant-a');",
            )
            .unwrap();
        drop(db);
        let error = scratch.connect_for_plane(SchemaPlane::Shared).unwrap_err();
        assert!(error.contains("legacy PostgreSQL tenant state"), "{error}");
        assert!(error.contains("docs/tenant-migration.md"), "{error}");
        let mut admin = scratch.connect_unchecked();
        let rows: i64 = admin
            .query_one("SELECT count(*) FROM sekai_tenants", &[])
            .unwrap()
            .get(0);
        assert_eq!(rows, 1);
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn failed_migration_rolls_back_schema_and_version() {
        let _guard = POSTGRES_MIGRATION_TEST
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let db = test_database();
        reset_database(&db);
        db.migrate().unwrap();
        let mut migrations = MIGRATIONS.to_vec();
        let failing_version = MIGRATIONS.len() as i64 + 1;
        migrations.push(Migration {
            version: failing_version,
            name: "deliberate_failure_fixture",
            sql: "CREATE TABLE migration_must_roll_back (id BIGINT); SELECT missing_function();",
            extra_sql: None,
            owner: MigrationOwner::Both,
        });

        let error = db.migrate_with(&migrations).unwrap_err();

        assert!(error.contains(&format!(
            "migration {failing_version} (deliberate_failure_fixture)"
        )));
        assert_eq!(migration_rows(&db), shared_history());
        let table: Option<String> = db
            .connection()
            .unwrap()
            .query_one(
                "SELECT to_regclass('public.migration_must_roll_back')::text",
                &[],
            )
            .unwrap()
            .get(0);
        assert!(table.is_none());
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn rejects_future_and_incompatible_migration_history() {
        let _guard = POSTGRES_MIGRATION_TEST
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let db = test_database();
        reset_database(&db);
        db.migrate().unwrap();
        let future_version = MIGRATIONS.len() as i64 + 1;
        db.connection()
            .unwrap()
            .execute(
                "INSERT INTO sekai_schema_migrations (version, name, applied_at) VALUES ($1, $2, $3)",
                &[&future_version, &"future", &0_i64],
            )
            .unwrap();
        let error = db.migrate().unwrap_err();
        assert!(
            error.contains(&format!(
                "newer than supported version {}",
                MIGRATIONS.len()
            )),
            "{error}"
        );

        reset_database(&db);
        db.migrate_with(&MIGRATIONS[..1]).unwrap();
        db.connection()
            .unwrap()
            .execute(
                "UPDATE sekai_schema_migrations SET name = 'operator_modified' WHERE version = 1",
                &[],
            )
            .unwrap();
        let error = db.migrate().unwrap_err();
        assert!(
            error.contains("incompatible PostgreSQL migration history"),
            "{error}"
        );
        assert!(error.contains("restore a compatible schema"), "{error}");

        reset_database(&db);
        db.migrate().unwrap();
    }

    fn postgres_user_tables(db: &PostgresDb) -> Vec<String> {
        db.connection()
            .unwrap()
            .query(
                "SELECT tablename FROM pg_tables
                 WHERE schemaname = current_schema()
                 ORDER BY tablename",
                &[],
            )
            .unwrap()
            .into_iter()
            .map(|row| row.get(0))
            .collect()
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn fresh_sekai_plane_omits_chisei_tables() {
        let scratch = ScratchDatabase::create();
        let db = scratch.connect_for_plane(SchemaPlane::Sekai).unwrap();
        let tables = postgres_user_tables(&db);
        assert!(
            tables.iter().any(|table| table == "sekai_objects"),
            "{tables:?}"
        );
        assert!(
            tables.iter().any(|table| table == "sekai_decisions"),
            "{tables:?}"
        );
        assert!(
            tables
                .iter()
                .any(|table| table == "chisei_operation_receipts"),
            "{tables:?}"
        );
        assert!(
            tables.iter().all(|table| !table.starts_with("chisei_")
                || table == "chisei_relocate_families"
                || table == "chisei_operation_receipts"),
            "{tables:?}"
        );
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn fresh_chisei_plane_omits_sekai_fact_tables() {
        let scratch = ScratchDatabase::create();
        let db = scratch.connect_for_plane(SchemaPlane::Chisei).unwrap();
        let tables = postgres_user_tables(&db);
        assert!(
            tables
                .iter()
                .any(|table| table == "chisei_operation_receipts"),
            "{tables:?}"
        );
        assert!(
            !tables.iter().any(|table| table == "sekai_objects"),
            "{tables:?}"
        );
        assert!(
            !tables.iter().any(|table| table == "chisei_budget_limits"),
            "{tables:?}"
        );
        assert!(
            !tables.iter().any(|table| table == "chisei_usage_events"),
            "{tables:?}"
        );
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn dual_schema_postgres_opens_when_foreign_tables_are_empty() {
        let scratch = ScratchDatabase::create();
        drop(scratch.connect());
        scratch.connect_for_plane(SchemaPlane::Sekai).unwrap();
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn fresh_postgres_store_has_no_retention_policies() {
        let scratch = ScratchDatabase::create();
        let db = scratch.connect();
        assert!(db.list_retention_policies().unwrap().is_empty());
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn dual_schema_postgres_opens_as_chisei_when_only_retention_seeds_exist() {
        let scratch = ScratchDatabase::create();
        let db = scratch.connect();
        db.connection()
            .unwrap()
            .execute(
                "INSERT INTO sekai_retention_policies
                 (dataset, namespace, data_class, retention_days, updated)
                 VALUES ('audit', '', '', 365, 1),
                        ('llm_calls', '', '', 90, 1),
                        ('task_observations', '', '', 90, 1)",
                &[],
            )
            .unwrap();
        drop(db);
        scratch.connect_for_plane(SchemaPlane::Chisei).unwrap();
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn dual_schema_postgres_refuses_as_chisei_when_custom_retention_policy_exists() {
        let scratch = ScratchDatabase::create();
        let db = scratch.connect();
        db.connection()
            .unwrap()
            .execute(
                "INSERT INTO sekai_retention_policies
                 (dataset, namespace, data_class, retention_days, updated)
                 VALUES ('audit', 'legal', '', 30, 1)",
                &[],
            )
            .unwrap();
        drop(db);
        let error = scratch.connect_for_plane(SchemaPlane::Chisei).unwrap_err();
        assert!(error.contains("missed relocation"), "{error}");
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn dual_schema_postgres_refuses_as_chisei_when_retention_days_were_changed() {
        let scratch = ScratchDatabase::create();
        let db = scratch.connect();
        db.connection()
            .unwrap()
            .execute(
                "INSERT INTO sekai_retention_policies
                 (dataset, namespace, data_class, retention_days, updated)
                 VALUES ('audit', '', '', 30, 1)",
                &[],
            )
            .unwrap();
        drop(db);
        let error = scratch.connect_for_plane(SchemaPlane::Chisei).unwrap_err();
        assert!(error.contains("missed relocation"), "{error}");
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn dual_schema_postgres_opens_as_chisei_with_historical_startup_artifacts() {
        let scratch = ScratchDatabase::create();
        let db = scratch.connect();
        db.connection()
            .unwrap()
            .batch_execute(
                "INSERT INTO sekai_object_security_runtime_secrets (name, secret_value)
                 VALUES ('object_query_cursor_hmac', 'historical-hmac');
                 INSERT INTO sekai_principal_credentials
                 (id, principal, token_hash, status, created, rotated_at, revoked_at)
                 VALUES ('cred-gateway', 'chisei-gateway', 'hash', 'active', 1, 1, 0);",
            )
            .unwrap();
        drop(db);
        scratch.connect_for_plane(SchemaPlane::Chisei).unwrap();
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn dual_schema_postgres_refuses_as_chisei_when_other_principal_credential_exists() {
        let scratch = ScratchDatabase::create();
        let db = scratch.connect();
        db.connection()
            .unwrap()
            .execute(
                "INSERT INTO sekai_principal_credentials
                 (id, principal, token_hash, status, created, rotated_at, revoked_at)
                 VALUES ('cred-alice', 'alice', 'hash', 'active', 1, 1, 0)",
                &[],
            )
            .unwrap();
        drop(db);
        let error = scratch.connect_for_plane(SchemaPlane::Chisei).unwrap_err();
        assert!(error.contains("missed relocation"), "{error}");
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn sekai_plane_postgres_then_shared_omits_chisei_families() {
        let scratch = ScratchDatabase::create();
        drop(scratch.connect_for_plane(SchemaPlane::Sekai).unwrap());
        let db = scratch.connect();
        let tables = postgres_user_tables(&db);
        assert!(
            !tables.iter().any(|table| table == "chisei_eval_suites"),
            "{tables:?}"
        );
        assert!(
            !tables.iter().any(|table| table == "chisei_budget_limits"),
            "{tables:?}"
        );
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn dual_schema_postgres_refuses_when_foreign_tables_hold_rows() {
        let scratch = ScratchDatabase::create();
        let db = scratch.connect();
        db.connection()
            .unwrap()
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS chisei_budget_limits (
                    scope_id TEXT NOT NULL,
                    max_amount BIGINT NOT NULL,
                    period_type TEXT NOT NULL
                 );
                 INSERT INTO chisei_budget_limits (scope_id, max_amount, period_type)
                 VALUES ('user:missed', 1, 'daily');",
            )
            .unwrap();
        drop(db);
        let error = scratch.connect_for_plane(SchemaPlane::Sekai).unwrap_err();
        assert!(error.contains("missed relocation"), "{error}");
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn dual_schema_postgres_opens_after_relocate_fence() {
        let scratch = ScratchDatabase::create();
        let db = scratch.connect();
        db.connection()
            .unwrap()
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS chisei_budget_limits (
                    scope_id TEXT NOT NULL,
                    max_amount BIGINT NOT NULL,
                    period_type TEXT NOT NULL
                 );
                 INSERT INTO chisei_budget_limits (scope_id, max_amount, period_type)
                 VALUES ('user:leftover', 1, 'daily');
                 INSERT INTO sekai_store_cutover (id, generation, fence_raised, raised_at_ms)
                 VALUES (1, 1, 1, 0);",
            )
            .unwrap();
        drop(db);
        scratch.connect_for_plane(SchemaPlane::Sekai).unwrap();
    }

    #[test]
    fn store_cutover_migrations_apply_on_every_plane() {
        for name in ["store_cutover", "store_cutover_pairing"] {
            let migration = MIGRATIONS
                .iter()
                .copied()
                .find(|migration| migration.name == name)
                .unwrap_or_else(|| panic!("{name}"));
            assert!(matches!(migration.owner, MigrationOwner::Both));
            assert!(!migration.statements(SchemaPlane::Sekai).is_empty());
            assert!(!migration.statements(SchemaPlane::Chisei).is_empty());
            assert!(!migration.statements(SchemaPlane::Shared).is_empty());
        }
    }

    #[test]
    fn control_plane_chisei_half_is_applied_by_chisei_persist() {
        let migration = MIGRATIONS
            .iter()
            .copied()
            .find(|migration| migration.name == "control_plane")
            .expect("control_plane");
        assert!(matches!(migration.owner, MigrationOwner::Both));
        assert!(!migration.statements(SchemaPlane::Sekai).is_empty());
        assert!(migration.statements(SchemaPlane::Chisei).is_empty());
        assert!(!migration.statements(SchemaPlane::Shared).is_empty());
    }

    #[test]
    fn usage_events_migration_is_chisei_owned() {
        let migration = MIGRATIONS
            .iter()
            .copied()
            .find(|migration| migration.name == "chisei_usage_events")
            .expect("chisei_usage_events");
        assert!(matches!(migration.owner, MigrationOwner::Chisei));
        assert!(migration.statements(SchemaPlane::Sekai).is_empty());
        assert!(migration.statements(SchemaPlane::Chisei).is_empty());
        assert!(migration.statements(SchemaPlane::Shared).is_empty());
    }

    #[test]
    fn execution_evidence_state_migration_is_sekai_owned() {
        let migration = MIGRATIONS
            .iter()
            .copied()
            .find(|migration| migration.name == "execution_evidence_state")
            .expect("execution_evidence_state");
        assert!(matches!(migration.owner, MigrationOwner::Sekai));
        assert!(
            EXECUTION_EVIDENCE_STATE_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_external_action_execution_state")
        );
        assert!(
            EXECUTION_EVIDENCE_STATE_SCHEMA
                .contains("CREATE TABLE IF NOT EXISTS sekai_external_action_execution_alerts")
        );
        assert!(migration.statements(SchemaPlane::Chisei).is_empty());
    }

    #[test]
    fn retention_predicate_indexes_cover_object_changes_and_content_events() {
        let migration = MIGRATIONS
            .iter()
            .copied()
            .find(|migration| migration.name == "retention_predicate_indexes")
            .expect("retention_predicate_indexes");
        assert_eq!(migration.version, 139);
        assert!(matches!(migration.owner, MigrationOwner::Sekai));
        assert!(
            RETENTION_PREDICATE_INDEXES_SCHEMA.contains("ON sekai_object_changes (timestamp, id)")
        );
        assert!(
            RETENTION_PREDICATE_INDEXES_SCHEMA
                .contains("ON sekai_content_events (created_at_ms, id)")
        );
        assert!(migration.statements(SchemaPlane::Chisei).is_empty());
    }

    #[test]
    fn agent_turn_claim_index_skips_finished_history() {
        let migration = MIGRATIONS
            .iter()
            .copied()
            .find(|migration| migration.name == "agent_turn_claim_index")
            .expect("agent_turn_claim_index");
        assert_eq!(migration.version, 140);
        assert!(matches!(migration.owner, MigrationOwner::Sekai));
        assert!(AGENT_TURN_CLAIM_INDEX_SCHEMA.contains("sekai_agent_turn_claim"));
        assert!(
            AGENT_TURN_CLAIM_INDEX_SCHEMA
                .contains("WHERE status IN ('pending', 'claimed', 'parked')")
        );
        assert!(migration.statements(SchemaPlane::Chisei).is_empty());
    }

    #[test]
    fn site_agent_memory_instance_index_matches_the_keyset_query() {
        let migration = MIGRATIONS
            .iter()
            .copied()
            .find(|migration| migration.name == "site_agent_memory_instance_index")
            .expect("site_agent_memory_instance_index");
        assert_eq!(migration.version, 141);
        assert!(matches!(migration.owner, MigrationOwner::Sekai));
        assert!(
            SITE_AGENT_MEMORY_INSTANCE_INDEX_SCHEMA
                .contains("idx_sekai_objects_site_agent_memory_instance")
        );
        assert!(
            SITE_AGENT_MEMORY_INSTANCE_INDEX_SCHEMA
                .contains("sekai_jsonb_object(properties) ->> 'instance_id'")
        );
        assert!(
            SITE_AGENT_MEMORY_INSTANCE_INDEX_SCHEMA.contains("WHERE kind = 'site_agent_memory'")
        );
        assert!(migration.statements(SchemaPlane::Chisei).is_empty());
    }

    #[test]
    fn writer_memory_object_indexes_match_forget_redaction_predicates() {
        let migration = MIGRATIONS
            .iter()
            .copied()
            .find(|migration| migration.name == "writer_memory_object_indexes")
            .expect("writer_memory_object_indexes");
        assert_eq!(migration.version, 142);
        assert!(matches!(migration.owner, MigrationOwner::Sekai));
        for action in [
            "site_agent.memory.create",
            "site_agent.memory.update",
            "site_agent.memory.forget",
        ] {
            assert!(
                WRITER_MEMORY_OBJECT_INDEXES_SCHEMA.contains(action),
                "{action}"
            );
        }
        assert!(WRITER_MEMORY_OBJECT_INDEXES_SCHEMA.contains("idx_action_instances_writer_object"));
        assert!(
            WRITER_MEMORY_OBJECT_INDEXES_SCHEMA.contains("parameters_json::jsonb ->> 'object_id'")
        );
        assert!(
            WRITER_MEMORY_OBJECT_INDEXES_SCHEMA
                .contains("idx_decision_memory_writer_parameters_object")
        );
        assert!(
            WRITER_MEMORY_OBJECT_INDEXES_SCHEMA.contains("idx_decision_memory_writer_facts_object")
        );
        assert!(migration.statements(SchemaPlane::Chisei).is_empty());
    }

    #[test]
    fn external_action_reclaim_index_migration_is_chisei_owned() {
        let migration = MIGRATIONS
            .iter()
            .copied()
            .find(|migration| migration.name == "external_action_reclaim_index")
            .expect("external_action_reclaim_index");
        assert_eq!(migration.version, 143);
        assert!(matches!(migration.owner, MigrationOwner::Chisei));
        assert!(migration.sql.is_empty());
        assert!(migration.statements(SchemaPlane::Sekai).is_empty());
        assert!(migration.statements(SchemaPlane::Chisei).is_empty());
        assert!(migration.statements(SchemaPlane::Shared).is_empty());
    }

    #[test]
    fn usage_attribution_migration_is_chisei_owned() {
        let migration = MIGRATIONS
            .iter()
            .copied()
            .find(|migration| migration.name == "chisei_usage_attribution")
            .expect("chisei_usage_attribution");
        assert_eq!(migration.version, 177);
        assert!(matches!(migration.owner, MigrationOwner::Chisei));
        assert!(migration.sql.is_empty());
    }

    #[test]
    fn tenant_concurrency_holds_migration_is_chisei_owned() {
        let migration = MIGRATIONS
            .iter()
            .copied()
            .find(|migration| migration.name == "chisei_tenant_concurrency_holds")
            .expect("chisei_tenant_concurrency_holds");
        assert_eq!(migration.version, 169);
        assert!(matches!(migration.owner, MigrationOwner::Chisei));
        assert!(migration.sql.is_empty());
        assert!(migration.statements(SchemaPlane::Sekai).is_empty());
        assert!(migration.statements(SchemaPlane::Chisei).is_empty());
        assert!(migration.statements(SchemaPlane::Shared).is_empty());
    }

    #[test]
    fn sample_leases_migration_is_chisei_owned() {
        let migration = MIGRATIONS
            .iter()
            .copied()
            .find(|migration| migration.name == "sample_leases")
            .expect("sample_leases");
        assert!(matches!(migration.owner, MigrationOwner::Chisei));
        assert!(migration.statements(SchemaPlane::Sekai).is_empty());
        assert!(migration.statements(SchemaPlane::Chisei).is_empty());
        assert!(migration.statements(SchemaPlane::Shared).is_empty());
    }

    #[test]
    fn evaluation_resolution_share_lock_sql_omits_missing_tables() {
        assert_eq!(super::evaluation_resolution_share_lock_sql(&[]), None);
        let sql = super::evaluation_resolution_share_lock_sql(&[
            "chisei_evaluator_definitions",
            "chisei_evaluator_availability",
            "chisei_evaluation_plans",
        ])
        .expect("chisei dest still has evaluator tables");
        assert_eq!(
            sql,
            "LOCK TABLE chisei_evaluator_definitions, chisei_evaluator_availability, chisei_evaluation_plans IN SHARE MODE"
        );
        assert!(!sql.contains("sekai_objects"));
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn chisei_plane_evaluation_snapshot_locks_without_sekai_tables() {
        let scratch = ScratchDatabase::create();
        let db = scratch.connect_for_plane(SchemaPlane::Chisei).unwrap();
        let mut connection = db.connection().unwrap();
        let mut transaction = connection.transaction().unwrap();
        super::lock_existing_evaluation_resolution_tables(&mut transaction).unwrap();
        transaction.commit().unwrap();
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for an isolated TLS PostgreSQL database"]
    fn postgres_list_all_objects_returns_matching_kind() {
        let scratch = ScratchDatabase::create();
        let db = scratch.connect();
        let object = |id: &str, kind: &str| crate::domain::Object {
            id: id.into(),
            kind: kind.into(),
            name: id.into(),
            namespace: "demo".into(),
            external_id: format!("{kind}:{id}"),
            properties: HashMap::new(),
            created: 1,
            updated: 1,
        };
        db.create_object(&object("policy-a", "policy")).unwrap();
        db.create_object(&object("policy-b", "policy")).unwrap();
        db.create_object(&object("widget", "widget")).unwrap();
        let objects = db
            .list_all_objects(&crate::domain::ListFilter {
                kind: Some("policy".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(objects.len(), 2);
    }
}
