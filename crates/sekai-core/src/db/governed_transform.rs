use crate::db::sekai::SekaiDb;
use crate::sekai::classification_lattice::ClassificationLattice;
use crate::sekai::dataset::DatasetRowRecord;
use crate::sekai::governed_transform::{
    ClaimTransformWorkOutcome, DEFAULT_TRANSFORM_TENANT_CONCURRENCY, DueOwnedInProcessTransform,
    GovernedTransform, InputLoadBudget, MAX_TRANSFORM_LEASE_EXPIRIES, PREVIEW_AUTH_ALIAS,
    PREVIEW_RESULT_ALIAS, PreviewGovernedTransformResult, PreviewInputStat, STALE_TRANSFORM_CLAIM,
    TRANSFORM_DEFINITION_CHANGED, TRANSFORM_DIGEST_MISMATCH, TRANSFORM_OUTPUT_BLOCKED,
    TRANSFORM_OUTPUT_FRESH, TRANSFORM_OUTPUT_STALE, TRANSFORM_RUN_REFUSED,
    TRANSFORM_TRIGGER_CANCELLED, TRANSFORM_TRIGGER_MANUAL, TRANSFORM_TRIGGER_SCHEDULE,
    TRANSFORM_TRIGGER_UPSTREAM, TRANSFORM_WORK_CANCELLED, TRANSFORM_WORK_CLAIMED,
    TRANSFORM_WORK_COMPLETED, TRANSFORM_WORK_FAILED, TRANSFORM_WORK_HELD, TRANSFORM_WORK_PENDING,
    TransformInputRows, TransformOutputState, TransformPoolDepth, TransformQueueGroup,
    TransformRun, TransformRunInputRow, TransformRuntime, TransformWork, WriteTransformRunCommand,
    admit_isolated_run, apply_preview_column_allowlist, bind_checkpoint,
    bind_isolated_write_lineage, bind_receipts_to_dataset, budget_quarantined_run,
    checkpoint_after_id, compute_preview_tables, compute_run_tables_until, dataset_digest,
    derive_transform_markings, evaluate_quality, fold_live_output_marking, fold_output_digest,
    input_partition_receipts, is_preview_id, llm_step_output_error, new_preview_id,
    partition_records, partition_value, placement_admits, prepare_partition_commit,
    preview_output_schema_json, preview_result_from_writeback, preview_schema_from_rows,
    preview_writeback_run, receipts_for_touched_partitions, redact_run_partition_receipts,
    refuse_dependency_cycle, registered_transform_runtime, require_bound_output_for_markings,
    rows_digest, schedule_due_bucket, transform_claim_fence_matches, transform_claim_is_current,
    transform_completed_write_matches, transform_pool_depths, transform_quota_hold_status_allows,
    transform_runtime_decision, transform_work_is_claimable, trigger_is_due, trim_page_to_bytes,
};
use crate::sekai::markings::OBJECT_CLASSIFICATION_PROPERTY;
use crate::sekai::work_claim::{ClaimError, Takeable};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

/// One unused-reservation hold of a transform run: whose quota it holds,
/// whether it holds a concurrency unit, and what an abandoned admission still
/// has to refund.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransformQuotaHold {
    pub tenant_id: String,
    /// Budget scope the admission reserved on (#3044): the tenant scope, a
    /// namespace scope under it, or empty on a hold an older plane wrote.
    pub quota_scope: String,
    pub reserved_concurrency: bool,
    pub claim_generation: i64,
    pub refund_request: bool,
    pub refund_tokens: i32,
    /// Compute seconds the claim reserved (#3044, ADR 0168 part 2b), settled
    /// to the measured seconds when the run finishes and refunded otherwise.
    /// Zero on a hold an older plane wrote.
    pub reserved_compute_seconds: i32,
}

/// Columns every hold read returns, in [`TransformQuotaHold`] order.
pub(crate) const QUOTA_HOLD_COLUMNS: &str = "tenant_id, quota_scope, reserved_concurrency, claim_generation, refund_request, refund_tokens, \
     reserved_compute_seconds";

fn quota_hold_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TransformQuotaHold> {
    Ok(TransformQuotaHold {
        tenant_id: row.get(0)?,
        quota_scope: row.get(1)?,
        reserved_concurrency: row.get::<_, i64>(2)? != 0,
        claim_generation: row.get(3)?,
        refund_request: row.get::<_, i64>(4)? != 0,
        refund_tokens: i32::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
        reserved_compute_seconds: i32::try_from(row.get::<_, i64>(6)?).unwrap_or(0),
    })
}

impl SekaiDb {
    pub fn migrate_governed_transforms(&self) -> Result<(), String> {
        self.conn()
            .execute_batch(
                "
                CREATE TABLE IF NOT EXISTS sekai_governed_transform (
                    namespace TEXT NOT NULL,
                    transform_id TEXT NOT NULL,
                    definition_json TEXT NOT NULL,
                    definition_digest TEXT NOT NULL,
                    input_dataset_id TEXT NOT NULL,
                    output_dataset_id TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (namespace, transform_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_governed_transform_run (
                    run_id TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    transform_id TEXT NOT NULL,
                    definition_digest TEXT NOT NULL,
                    input_digest TEXT NOT NULL,
                    output_digest TEXT NOT NULL,
                    last_input_row_id INTEGER NOT NULL,
                    incremental INTEGER NOT NULL,
                    quarantined INTEGER NOT NULL,
                    quality_rule TEXT NOT NULL,
                    rows_in INTEGER NOT NULL,
                    rows_out INTEGER NOT NULL,
                    lineage_parent TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    markings_in TEXT NOT NULL DEFAULT '',
                    markings_out TEXT NOT NULL DEFAULT '',
                    profile TEXT NOT NULL DEFAULT '',
                    engine TEXT NOT NULL DEFAULT '',
                    runtime_image TEXT NOT NULL DEFAULT '',
                    dispatch_status TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_work (
                    run_id TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    transform_id TEXT NOT NULL,
                    definition_digest TEXT NOT NULL,
                    definition_json TEXT NOT NULL DEFAULT '',
                    engine TEXT NOT NULL,
                    runtime_image TEXT NOT NULL,
                    status TEXT NOT NULL,
                    claim_owner TEXT NOT NULL DEFAULT '',
                    claim_generation INTEGER NOT NULL DEFAULT 0,
                    fencing_token TEXT NOT NULL DEFAULT '',
                    claim_expires_at_ms INTEGER NOT NULL DEFAULT 0,
                    lease_expiries INTEGER NOT NULL DEFAULT 0,
                    created_at_ms INTEGER NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_run_finish (
                    run_id TEXT PRIMARY KEY,
                    claimed_at_ms INTEGER,
                    finished_at_ms INTEGER,
                    compute_ms INTEGER
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_run_refusals (
                    run_id TEXT PRIMARY KEY,
                    refusal_json TEXT NOT NULL,
                    refused_at_ms INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_run_input (
                    run_id TEXT NOT NULL,
                    alias TEXT NOT NULL,
                    dataset_id TEXT NOT NULL,
                    row_id INTEGER NOT NULL,
                    values_json TEXT NOT NULL,
                    PRIMARY KEY (run_id, alias, row_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_governed_transform_checkpoint (
                    namespace TEXT NOT NULL,
                    transform_id TEXT NOT NULL,
                    definition_digest TEXT NOT NULL DEFAULT '',
                    last_input_row_id INTEGER NOT NULL,
                    live_run_id TEXT NOT NULL,
                    live_output_digest TEXT NOT NULL,
                    PRIMARY KEY (namespace, transform_id)
                );
                ",
            )
            .map_err(|error| error.to_string())?;
        {
            let conn = self.conn();
            for statement in [
                "ALTER TABLE sekai_governed_transform_checkpoint
             ADD COLUMN definition_digest TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE sekai_governed_transform_run
             ADD COLUMN markings_in TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE sekai_governed_transform_run
             ADD COLUMN markings_out TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE sekai_governed_transform_run
             ADD COLUMN profile TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE sekai_governed_transform_run
             ADD COLUMN engine TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE sekai_governed_transform_run
             ADD COLUMN runtime_image TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE sekai_governed_transform_run
             ADD COLUMN dispatch_status TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE sekai_transform_work
             ADD COLUMN definition_json TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE sekai_transform_work
             ADD COLUMN tenant_id TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE sekai_governed_transform_run
             ADD COLUMN trigger_cause TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE sekai_governed_transform_run
             ADD COLUMN trigger_ref TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE sekai_transform_run_input
             ADD COLUMN partition_key TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE sekai_governed_transform_run
             ADD COLUMN input_partitions TEXT NOT NULL DEFAULT '[]'",
                "ALTER TABLE sekai_governed_transform_run
             ADD COLUMN output_partitions TEXT NOT NULL DEFAULT '[]'",
                "ALTER TABLE sekai_governed_transform_checkpoint
             ADD COLUMN input_partition_digests TEXT NOT NULL DEFAULT '{}'",
                "ALTER TABLE sekai_governed_transform_run
             ADD COLUMN input_versions TEXT NOT NULL DEFAULT '{}'",
                "ALTER TABLE sekai_transform_run_finish ADD COLUMN output_version_id TEXT",
                // #3044 part 3: the concurrency queue a held run waits in.
                "ALTER TABLE sekai_transform_work
             ADD COLUMN queue_scope TEXT NOT NULL DEFAULT ''",
            ] {
                crate::db::add_sqlite_column(&conn, statement)?;
            }
            conn.execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_sekai_transform_work_queue
                    ON sekai_transform_work(queue_scope, created_at_ms, run_id)
                    WHERE status = 'held'",
            )
            .map_err(|error| error.to_string())?;
        }
        self.conn()
            .execute_batch(
                "
                CREATE TABLE IF NOT EXISTS sekai_transform_schedule_cursor (
                    namespace TEXT NOT NULL,
                    transform_id TEXT NOT NULL,
                    last_bucket INTEGER NOT NULL,
                    PRIMARY KEY (namespace, transform_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_trigger_pending (
                    namespace TEXT NOT NULL,
                    transform_id TEXT NOT NULL,
                    cause TEXT NOT NULL,
                    cause_ref TEXT NOT NULL,
                    first_seen_ms INTEGER NOT NULL,
                    PRIMARY KEY (namespace, transform_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_output_state (
                    namespace TEXT NOT NULL,
                    dataset_id TEXT NOT NULL,
                    freshness TEXT NOT NULL,
                    upstream_version TEXT NOT NULL DEFAULT '',
                    blocked_run_id TEXT NOT NULL DEFAULT '',
                    updated_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (namespace, dataset_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_namespace_limit (
                    namespace TEXT PRIMARY KEY,
                    max_concurrent INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_quota_hold (
                    run_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    reserved_concurrency INTEGER NOT NULL,
                    claim_generation INTEGER NOT NULL,
                    refund_request INTEGER NOT NULL DEFAULT 0,
                    refund_tokens INTEGER NOT NULL DEFAULT 0,
                    quota_scope TEXT NOT NULL DEFAULT '',
                    reserved_compute_seconds INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (run_id, claim_generation)
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_quota_owner (
                    namespace TEXT NOT NULL,
                    transform_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    PRIMARY KEY (namespace, transform_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_usage_pending (
                    run_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    completed_at_ms INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sekai_streaming_transform_apply (
                    run_id TEXT NOT NULL,
                    checkpoint TEXT NOT NULL,
                    claim_generation INTEGER NOT NULL,
                    transform_version TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (run_id, checkpoint)
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_reader (
                    namespace TEXT NOT NULL,
                    transform_id TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    definition_digest TEXT NOT NULL,
                    PRIMARY KEY (namespace, transform_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_object_set_pin (
                    namespace TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    descriptor TEXT NOT NULL,
                    columns_json TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (namespace, digest)
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_object_set_pin_row (
                    namespace TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    row_id INTEGER NOT NULL,
                    object_id TEXT NOT NULL,
                    values_json TEXT NOT NULL,
                    marking TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (namespace, digest, row_id)
                );
                CREATE INDEX IF NOT EXISTS sekai_transform_object_set_pin_row_object
                    ON sekai_transform_object_set_pin_row (namespace, object_id);
                CREATE TABLE IF NOT EXISTS sekai_adhoc_transform_run (
                    identity TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    caller TEXT NOT NULL,
                    session_label TEXT NOT NULL,
                    definition_digest TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    dataset_id TEXT NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    created_at_ms INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_runtime (
                    namespace TEXT NOT NULL,
                    runtime_id TEXT NOT NULL,
                    labels_json TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (namespace, runtime_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_chain (
                    namespace TEXT NOT NULL,
                    chain_id TEXT NOT NULL,
                    definition_json TEXT NOT NULL,
                    definition_digest TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (namespace, chain_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_chain_run (
                    run_id TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    chain_id TEXT NOT NULL,
                    definition_digest TEXT NOT NULL,
                    definition_json TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT '',
                    identity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    failed_step TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '',
                    created_at_ms INTEGER NOT NULL,
                    completed_at_ms INTEGER NOT NULL DEFAULT 0,
                    input_digest TEXT NOT NULL DEFAULT '',
                    output_digest TEXT NOT NULL DEFAULT '',
                    UNIQUE (namespace, chain_id, identity)
                );
                CREATE TABLE IF NOT EXISTS sekai_transform_chain_step_run (
                    chain_run_id TEXT NOT NULL,
                    step_name TEXT NOT NULL,
                    transform_run_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    claimed_at_ms INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (chain_run_id, step_name)
                );
                CREATE INDEX IF NOT EXISTS sekai_transform_chain_step_run_transform
                    ON sekai_transform_chain_step_run (transform_run_id);
                ",
            )
            .map_err(|error| error.to_string())?;
        // #3044: the budget scope a hold's refund reaches. Empty on holds an
        // older plane wrote, which refund the tenant scope only.
        crate::db::add_sqlite_column(
            &self.conn(),
            "ALTER TABLE sekai_transform_quota_hold
             ADD COLUMN quota_scope TEXT NOT NULL DEFAULT ''",
        )?;
        // #3044 part 2b: compute seconds the hold still owns.
        crate::db::add_sqlite_column(
            &self.conn(),
            "ALTER TABLE sekai_transform_quota_hold
             ADD COLUMN reserved_compute_seconds INTEGER NOT NULL DEFAULT 0",
        )?;
        Ok(())
    }

    /// Replaces the placement labels of `runtime_id` in `namespace` and, in
    /// the same transaction, records the change on the decision ledger as
    /// `actor`. The next list or claim by that runtime reads the new labels.
    pub fn register_transform_runtime(
        &self,
        namespace: &str,
        runtime_id: &str,
        labels: &BTreeMap<String, String>,
        actor: &str,
        now_ms: i64,
    ) -> Result<TransformRuntime, String> {
        let runtime = registered_transform_runtime(namespace, runtime_id, labels, now_ms)?;
        let labels_json =
            serde_json::to_string(&runtime.labels).map_err(|error| error.to_string())?;
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let previous = load_registered_runtime_labels(&tx, namespace, runtime_id)?;
        let decision = transform_runtime_decision(&runtime, previous.as_ref(), actor);
        crate::sekai::audit::validate_decision(&decision)?;
        tx.execute(
            "INSERT INTO sekai_transform_runtime (namespace, runtime_id, labels_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(namespace, runtime_id) DO UPDATE SET
                labels_json = excluded.labels_json,
                updated_at_ms = excluded.updated_at_ms",
            params![runtime.namespace, runtime.runtime_id, labels_json, now_ms],
        )
        .map_err(|error| error.to_string())?;
        crate::sekai::ledger::insert_chained_decision(&tx, &decision)?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(runtime)
    }

    pub fn put_governed_transform(
        &self,
        transform: &GovernedTransform,
        created_at_ms: i64,
    ) -> Result<(), String> {
        self.put_governed_transform_owned(transform, created_at_ms, "")
    }

    pub fn put_governed_transform_owned(
        &self,
        transform: &GovernedTransform,
        created_at_ms: i64,
        tenant_id: &str,
    ) -> Result<(), String> {
        self.put_governed_transform_read_as(transform, created_at_ms, tenant_id, None)
    }

    /// Puts `transform` and, in the same transaction, records `reader` as
    /// the principal its object-set inputs are read as, bound to this
    /// definition's digest (ADR 0140). `None` clears any recorded reader.
    pub fn put_governed_transform_read_as(
        &self,
        transform: &GovernedTransform,
        created_at_ms: i64,
        tenant_id: &str,
        reader: Option<&str>,
    ) -> Result<(), String> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let published = list_all_transforms_tx(&tx)?;
        refuse_dependency_cycle(&published, transform).map_err(|error| error.message())?;
        let json = serde_json::to_string(transform).map_err(|error| error.to_string())?;
        tx.execute(
            "INSERT OR REPLACE INTO sekai_governed_transform
             (namespace, transform_id, definition_json, definition_digest, input_dataset_id, output_dataset_id, created_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                transform.namespace,
                transform.transform_id,
                json,
                transform.definition_digest,
                transform.input_dataset_id,
                transform.output_dataset_id,
                created_at_ms
            ],
        )
        .map_err(|error| error.to_string())?;
        persist_transform_quota_owner_tx(
            &tx,
            &transform.namespace,
            &transform.transform_id,
            tenant_id,
        )?;
        write_transform_reader_tx(
            &tx,
            &transform.namespace,
            &transform.transform_id,
            reader,
            &transform.definition_digest,
        )?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(())
    }

    pub fn get_governed_transform(
        &self,
        namespace: &str,
        transform_id: &str,
    ) -> Result<Option<GovernedTransform>, String> {
        self.conn()
            .query_row(
                "SELECT definition_json FROM sekai_governed_transform
                 WHERE namespace = ?1 AND transform_id = ?2",
                params![namespace, transform_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|error| error.to_string())?
            .map(|json| serde_json::from_str(&json).map_err(|error| error.to_string()))
            .transpose()
    }

    pub fn admitted_isolated_transform(
        &self,
        run_id: &str,
    ) -> Result<Option<GovernedTransform>, String> {
        let row = self
            .conn()
            .query_row(
                "SELECT definition_json, definition_digest FROM sekai_transform_work
                 WHERE run_id = ?1",
                params![run_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let Some((json, digest)) = row else {
            return Ok(None);
        };
        parse_admitted_definition(&json, &digest).map(Some)
    }

    /// Reference-platform analog: governed dataset writes are one transaction. SQLite
    /// `BEGIN IMMEDIATE` serializes writers on the file the way PostgreSQL
    /// uses `pg_advisory_xact_lock` plus a transaction.
    pub fn run_governed_transform(
        &self,
        namespace: &str,
        transform_id: &str,
        incremental: bool,
        now_ms: i64,
    ) -> Result<TransformRun, String> {
        self.run_governed_transform_owned(namespace, transform_id, incremental, now_ms, "", "")
    }

    pub fn run_governed_transform_owned(
        &self,
        namespace: &str,
        transform_id: &str,
        incremental: bool,
        now_ms: i64,
        tenant_id: &str,
        expected_definition_digest: &str,
    ) -> Result<TransformRun, String> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let run = run_governed_transform_tx(
            &tx,
            namespace,
            transform_id,
            incremental,
            TRANSFORM_TRIGGER_MANUAL,
            "",
            now_ms,
            tenant_id,
            expected_definition_digest,
            &[],
        )?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(run)
    }

    /// Records `principal` as the one a stored definition's object-set
    /// inputs are read as (ADR 0140).
    pub fn set_transform_reader(
        &self,
        namespace: &str,
        transform_id: &str,
        principal: &str,
        definition_digest: &str,
    ) -> Result<(), String> {
        write_transform_reader_tx(
            &self.conn(),
            namespace,
            transform_id,
            Some(principal),
            definition_digest,
        )
    }

    /// The object set a stored run pinned as `digest`, read back for a
    /// replay under `alias` and charged to `budget` row by row (ADR 0140).
    /// `None` when no run kept it. Rows that no longer hash to their digest
    /// are refused, not read.
    pub fn load_object_set_pin(
        &self,
        namespace: &str,
        alias: &str,
        digest: &str,
        budget: &mut crate::sekai::governed_transform::InputLoadBudget,
    ) -> Result<Option<crate::sekai::object_set_input::PinnedObjectSet>, String> {
        let conn = self.conn();
        let head: Option<(String, String)> = conn
            .query_row(
                "SELECT descriptor, columns_json FROM sekai_transform_object_set_pin
                 WHERE namespace = ?1 AND digest = ?2",
                params![namespace, digest],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let Some((descriptor, columns)) = head else {
            return Ok(None);
        };
        let mut statement = conn
            .prepare(
                "SELECT values_json, marking FROM sekai_transform_object_set_pin_row
                 WHERE namespace = ?1 AND digest = ?2 ORDER BY row_id",
            )
            .map_err(|error| error.to_string())?;
        let mut rows = Vec::new();
        for row in statement
            .query_map(params![namespace, digest], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|error| error.to_string())?
        {
            let (values, marking) = row.map_err(|error| error.to_string())?;
            rows.push(crate::sekai::object_set_input::decode_pin_row(
                &values, marking, budget,
            )?);
        }
        crate::sekai::object_set_input::PinnedObjectSet::from_pin(
            alias,
            digest,
            &descriptor,
            &columns,
            rows,
        )
        .map(Some)
    }

    /// The digest the latest stored run of a transform at or before
    /// `as_of_ms` (the latest when 0) pinned for object-set input `alias`.
    pub fn object_set_pin_at(
        &self,
        namespace: &str,
        transform_id: &str,
        alias: &str,
        as_of_ms: i64,
    ) -> Result<Option<String>, String> {
        let key = format!("{}{alias}", crate::sekai::object_set_input::PIN_PREFIX);
        let conn = self.conn();
        let mut statement = conn
            .prepare(
                "SELECT input_versions FROM sekai_governed_transform_run
                 WHERE namespace = ?1 AND transform_id = ?2
                   AND (?3 = 0 OR created_at_ms <= ?3)
                   AND instr(input_versions, ?4) > 0
                 ORDER BY created_at_ms DESC, run_id DESC
                 LIMIT 1",
            )
            .map_err(|error| error.to_string())?;
        let quoted = format!("\"{key}\"");
        let versions = statement
            .query_map(params![namespace, transform_id, as_of_ms, quoted], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|error| error.to_string())?;
        for versions in versions {
            let versions = versions.map_err(|error| error.to_string())?;
            let pins: BTreeMap<String, String> =
                serde_json::from_str(&versions).map_err(|error| error.to_string())?;
            if let Some(digest) = pins.get(&key) {
                return Ok(Some(digest.clone()));
            }
        }
        Ok(None)
    }

    /// The principal a stored definition's object-set inputs are read as,
    /// with the digest of the definition it put.
    pub fn transform_reader(
        &self,
        namespace: &str,
        transform_id: &str,
    ) -> Result<Option<(String, String)>, String> {
        self.conn()
            .query_row(
                "SELECT principal, definition_digest FROM sekai_transform_reader
                 WHERE namespace = ?1 AND transform_id = ?2",
                params![namespace, transform_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|error| error.to_string())
    }

    /// Runs a stored definition whose object-set inputs the plane evaluated
    /// as the run's principal (ADR 0140). Never incremental: the sets are
    /// read whole for each run.
    pub fn run_governed_transform_with_object_sets(
        &self,
        namespace: &str,
        transform_id: &str,
        object_sets: &[crate::sekai::object_set_input::PinnedObjectSet],
        now_ms: i64,
        tenant_id: &str,
        expected_definition_digest: &str,
    ) -> Result<TransformRun, String> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let run = run_governed_transform_tx(
            &tx,
            namespace,
            transform_id,
            false,
            TRANSFORM_TRIGGER_MANUAL,
            "",
            now_ms,
            tenant_id,
            expected_definition_digest,
            object_sets,
        )?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(run)
    }

    /// See [`crate::sekai::adhoc_transform::sweep`].
    pub(crate) fn sweep_adhoc_scratch(
        &self,
        now_ms: i64,
        limit: i64,
    ) -> Result<Vec<String>, String> {
        let due: Vec<(String, String, String)> = {
            let conn = self.conn();
            let mut stmt = conn
                .prepare(
                    "SELECT identity, dataset_id, namespace FROM sekai_adhoc_transform_run
                     WHERE expires_at_ms <= ?1 AND dataset_id != ''
                       AND NOT EXISTS (SELECT 1 FROM sekai_transform_work work
                            WHERE work.run_id = sekai_adhoc_transform_run.run_id
                              AND work.status IN ('pending', 'claimed'))
                     ORDER BY expires_at_ms, identity LIMIT ?2",
                )
                .map_err(|error| error.to_string())?;
            stmt.query_map(params![now_ms, limit.max(0)], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(|error| error.to_string())?
            .collect::<Result<_, _>>()
            .map_err(|error| error.to_string())?
        };
        let mut swept = Vec::new();
        for (identity, dataset_id, namespace) in due {
            let mut conn = self.conn();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| error.to_string())?;
            let claimed = tx
                .execute(
                    "UPDATE sekai_adhoc_transform_run SET dataset_id = ''
                     WHERE identity = ?1 AND dataset_id = ?2",
                    params![identity, dataset_id],
                )
                .map_err(|error| error.to_string())?;
            if claimed != 1 {
                continue;
            }
            let object_id = format!("{dataset_id}-object");
            // The search index's full-text tables are kept by hand.
            let indexed: bool = tx
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM sqlite_master
                     WHERE type = 'table' AND name = 'sekai_search_dataset_text_v2')",
                    [],
                    |row| row.get(0),
                )
                .map_err(|error| error.to_string())?;
            if indexed {
                SekaiDb::clear_dataset_text_on(&tx, &namespace, &dataset_id)?;
                SekaiDb::clear_object_text_on(&tx, &namespace, &object_id)?;
            }
            for statement in crate::sekai::adhoc_transform::SWEEP_STATEMENTS {
                let parameter = if statement.contains("{object}") {
                    &object_id
                } else {
                    &dataset_id
                };
                // Some tables are created on first use of their feature.
                let table = statement
                    .split_whitespace()
                    .nth(2)
                    .ok_or("sweep statement names no table")?;
                let present: bool = tx
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
                        params![table],
                        |row| row.get(0),
                    )
                    .map_err(|error| error.to_string())?;
                if !present {
                    continue;
                }
                let sql = statement
                    .replace("{dataset}", "?1")
                    .replace("{object}", "?1");
                tx.execute(&sql, params![parameter])
                    .map_err(|error| error.to_string())?;
            }
            tx.commit().map_err(|error| error.to_string())?;
            swept.push(dataset_id);
        }
        Ok(swept)
    }

    /// The stored record of an ad-hoc run identity.
    pub(crate) fn adhoc_transform_record(
        &self,
        identity: &str,
    ) -> Result<Option<crate::sekai::adhoc_transform::AdHocRecord>, String> {
        self.conn()
            .query_row(
                "SELECT definition_digest, run_id, dataset_id, expires_at_ms
                 FROM sekai_adhoc_transform_run WHERE identity = ?1",
                params![identity],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|error| error.to_string())
    }

    /// Runs an ad-hoc definition into its scratch dataset in one
    /// transaction (ADR 0138): a repeated identity returns its run, another
    /// definition under it is refused, and an over-budget output writes
    /// nothing.
    pub fn run_adhoc_transform(
        &self,
        submission: &crate::sekai::adhoc_transform::AdHocSubmission<'_>,
        now_ms: i64,
    ) -> Result<crate::sekai::adhoc_transform::AdHocRun, String> {
        let crate::sekai::adhoc_transform::AdHocSubmission {
            request,
            transform,
            budget,
            column_allowlists,
            expires_at_ms,
            tenant_id,
            object_sets,
        } = *submission;
        use crate::sekai::adhoc_transform::{
            ADHOC_IDENTITY_CONFLICT, AdHocRun, TRANSFORM_TRIGGER_ADHOC, scratch_columns,
            scratch_grant, scratch_object,
        };
        let identity = request.identity();
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let existing = tx
            .query_row(
                "SELECT definition_digest, run_id, dataset_id, expires_at_ms
                 FROM sekai_adhoc_transform_run WHERE identity = ?1",
                params![identity],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| error.to_string())?;
        if let Some((digest, run_id, dataset_id, expires_at_ms)) = existing {
            if digest != transform.definition_digest {
                return Err(ADHOC_IDENTITY_CONFLICT.into());
            }
            let run = load_transform_run(&tx, &run_id)?.ok_or("ad-hoc run not found")?;
            return Ok(AdHocRun {
                run,
                scratch_dataset_id: dataset_id,
                expires_at_ms,
                replayed: true,
            });
        }
        let object = scratch_object(request, now_ms);
        crate::sekai::audit::insert_created_object_in(
            &tx,
            &object,
            &request.caller,
            None,
            &crate::sekai::audit::ChangeAttribution::default(),
        )?;
        // Only the caller reads the scratch output: an object without an
        // ACL is open to everyone.
        let grant = scratch_grant(request, now_ms);
        tx.execute(
            "INSERT INTO sekai_grants (id, object_id, principal, role, created)
             VALUES (?1,?2,?3,?4,?5)",
            params![
                grant.id,
                grant.object_id,
                grant.principal,
                grant.role.as_str(),
                grant.created
            ],
        )
        .map_err(|error| error.to_string())?;
        tx.execute(
            "INSERT INTO sekai_datasets (id,name,columns,object_id,created,partition_keys)
             VALUES (?1,?1,'[]',?2,?3,?4)",
            params![
                transform.output_dataset_id,
                object.id,
                now_ms,
                crate::sekai::dataset::encode_partition_keys(&[])?
            ],
        )
        .map_err(|error| error.to_string())?;
        let run = if transform.is_isolated_process() {
            // Queued for a worker; write-back checks the budget and fills
            // the scratch output (#1966).
            // A caller holds a bounded number of queued runs, each with a
            // stored input snapshot.
            let queued: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM sekai_adhoc_transform_run run
                     JOIN sekai_transform_work work ON work.run_id = run.run_id
                     WHERE run.namespace = ?1 AND run.caller = ?2
                       AND work.status IN ('pending', 'claimed')",
                    params![request.namespace, request.caller],
                    |row| row.get(0),
                )
                .map_err(|error| error.to_string())?;
            if queued >= crate::sekai::adhoc_transform::MAX_QUEUED_PER_CALLER {
                return Err(crate::sekai::adhoc_transform::ADHOC_QUEUE_FULL.into());
            }
            let mut run = admit_isolated_process_tx(
                &tx,
                transform,
                now_ms,
                tenant_id,
                Some(column_allowlists),
                object_sets,
            )?;
            run.stamp_trigger(TRANSFORM_TRIGGER_ADHOC, &request.session_label);
            persist_transform_run(&tx, &run)?;
            run
        } else {
            let run = run_in_process_tx(
                &tx,
                transform,
                &InProcessRun {
                    incremental: false,
                    trigger_cause: TRANSFORM_TRIGGER_ADHOC,
                    trigger_ref: &request.session_label,
                    now_ms,
                    tenant_id,
                    stored: false,
                    output_budget: Some(budget),
                    column_allowlists: Some(column_allowlists),
                    object_sets,
                },
            )?;
            let output = live_output_rows(&tx, &transform.output_dataset_id)?;
            tx.execute(
                "UPDATE sekai_datasets SET columns = ?2 WHERE id = ?1",
                params![transform.output_dataset_id, scratch_columns(&output)],
            )
            .map_err(|error| error.to_string())?;
            run
        };
        tx.execute(
            "INSERT INTO sekai_adhoc_transform_run
             (identity, namespace, caller, session_label, definition_digest, run_id, dataset_id,
              expires_at_ms, created_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                identity,
                request.namespace,
                request.caller,
                request.session_label,
                transform.definition_digest,
                run.run_id,
                transform.output_dataset_id,
                expires_at_ms,
                now_ms
            ],
        )
        .map_err(|error| error.to_string())?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(AdHocRun {
            run,
            scratch_dataset_id: transform.output_dataset_id.clone(),
            expires_at_ms,
            replayed: false,
        })
    }

    /// Admits unowned in-process work inside this transform transaction.
    ///
    /// Transforms with a Put quota owner stay queued:
    /// [`list_due_owned_in_process_transforms`]. Admission for those runs
    /// belongs on `quota_runtime()`, which may be a different store.
    pub fn tick_governed_transforms(&self, now_ms: i64) -> Result<Vec<TransformRun>, String> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let runs = tick_governed_transforms_tx(&tx, now_ms)?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(runs)
    }

    pub fn list_due_owned_in_process_transforms(
        &self,
        now_ms: i64,
    ) -> Result<Vec<DueOwnedInProcessTransform>, String> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let due = list_due_owned_in_process_tx(&tx, now_ms)?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(due)
    }

    pub fn commit_due_owned_in_process_transform(
        &self,
        namespace: &str,
        transform_id: &str,
        now_ms: i64,
        expected_tenant_id: &str,
    ) -> Result<Option<TransformRun>, String> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let run = commit_due_owned_in_process_tx(
            &tx,
            namespace,
            transform_id,
            now_ms,
            expected_tenant_id,
        )?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(run)
    }

    /// Refuses the due scheduled or triggered run of an owned in-process
    /// transform before it starts (#3580): records a `refused` run with
    /// `refusal` and consumes what made it due, in one transaction, so planes
    /// refusing at once record it once. `None` when it is no longer due
    /// (another plane ran or refused it) or its owner changed.
    pub fn refuse_due_owned_in_process_transform(
        &self,
        namespace: &str,
        transform_id: &str,
        now_ms: i64,
        expected_tenant_id: &str,
        refusal: &crate::enterprise::IsolatedProcessRefusal,
    ) -> Result<Option<TransformRun>, String> {
        refusal.validate()?;
        let refusal_json = serde_json::to_string(refusal).map_err(|error| error.to_string())?;
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let Some(transform) = load_transform(&tx, namespace, transform_id)? else {
            return Ok(None);
        };
        let Some(item) = due_owned_in_process_tx(&tx, &transform, now_ms)? else {
            return Ok(None);
        };
        if item.tenant_id != expected_tenant_id {
            return Ok(None);
        }
        let run = TransformRun::refused(&transform, &item.cause, &item.cause_ref, now_ms);
        insert_transform_run(&tx, &run)?;
        tx.execute(
            "INSERT INTO sekai_transform_run_refusals (run_id, refusal_json, refused_at_ms)
             VALUES (?1, ?2, ?3)",
            params![run.run_id, refusal_json, now_ms],
        )
        .map_err(|error| error.to_string())?;
        record_run_finish(&tx, &run.run_id, now_ms, None)?;
        if item.cause == TRANSFORM_TRIGGER_SCHEDULE
            && let Ok(bucket) = item.cause_ref.parse::<i64>()
        {
            store_schedule_bucket(&tx, namespace, transform_id, bucket)?;
        }
        clear_pending_for_transform(&tx, namespace, transform_id)?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(Some(run))
    }

    pub fn get_transform_output_state(
        &self,
        namespace: &str,
        dataset_id: &str,
    ) -> Result<Option<TransformOutputState>, String> {
        self.conn()
            .query_row(
                "SELECT namespace, dataset_id, freshness, upstream_version, blocked_run_id, updated_at_ms
                 FROM sekai_transform_output_state
                 WHERE namespace = ?1 AND dataset_id = ?2",
                params![namespace, dataset_id],
                map_output_state,
            )
            .optional()
            .map_err(|error| error.to_string())
    }

    pub fn set_transform_namespace_concurrency(
        &self,
        namespace: &str,
        max_concurrent: i64,
    ) -> Result<(), String> {
        if max_concurrent <= 0 {
            return Err("max_concurrent must be positive".into());
        }
        self.conn()
            .execute(
                "INSERT OR REPLACE INTO sekai_transform_namespace_limit (namespace, max_concurrent)
                 VALUES (?1,?2)",
                params![namespace, max_concurrent],
            )
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    pub fn note_source_change(
        &self,
        namespace: &str,
        object_or_dataset_ids: &[String],
        cause: &str,
        cause_ref: &str,
        now_ms: i64,
    ) -> Result<Vec<TransformRun>, String> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let datasets = resolve_changed_datasets(&tx, object_or_dataset_ids)?;
        let mut runs = Vec::new();
        for dataset_id in datasets {
            runs.extend(enqueue_change_triggers_tx(
                &tx,
                namespace,
                &dataset_id,
                cause,
                cause_ref,
                now_ms,
                false,
            )?);
        }
        tx.commit().map_err(|error| error.to_string())?;
        Ok(runs)
    }

    pub fn cancel_governed_transform_run(
        &self,
        run_id: &str,
        now_ms: i64,
    ) -> Result<TransformRun, String> {
        let run = {
            let mut conn = self.conn();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| error.to_string())?;
            let run = cancel_governed_transform_run_tx(&tx, run_id, now_ms)?;
            tx.commit().map_err(|error| error.to_string())?;
            run
        };
        // Transform write already committed. Run/Get reconcile chain state.
        let _ = crate::db::transform_chain::on_transform_run_written(self, &run, now_ms);
        Ok(run)
    }

    pub fn get_governed_transform_run(&self, run_id: &str) -> Result<Option<TransformRun>, String> {
        self.conn()
            .query_row(
                "SELECT run_id, namespace, transform_id, definition_digest, input_digest, output_digest,
                        last_input_row_id, incremental, quarantined, quality_rule, rows_in, rows_out,
                        lineage_parent, created_at_ms, markings_in, markings_out,
                        profile, engine, runtime_image, dispatch_status, trigger_cause, trigger_ref,
                        input_partitions, output_partitions, input_versions
                 FROM sekai_governed_transform_run WHERE run_id = ?1",
                params![run_id],
                map_transform_run,
            )
            .optional()
            .map_err(|error| error.to_string())
    }

    pub fn list_governed_transforms(
        &self,
        namespace: &str,
    ) -> Result<Vec<GovernedTransform>, String> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT definition_json FROM sekai_governed_transform
                 WHERE namespace = ?1 ORDER BY transform_id",
            )
            .map_err(|error| error.to_string())?;
        let rows = stmt
            .query_map(params![namespace], |row| row.get::<_, String>(0))
            .map_err(|error| error.to_string())?;
        rows.map(|row| {
            let json = row.map_err(|error| error.to_string())?;
            serde_json::from_str(&json).map_err(|error| error.to_string())
        })
        .collect()
    }

    pub fn list_governed_transform_runs(
        &self,
        namespace: &str,
        limit: i64,
    ) -> Result<Vec<TransformRun>, String> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT run_id, namespace, transform_id, definition_digest, input_digest, output_digest,
                        last_input_row_id, incremental, quarantined, quality_rule, rows_in, rows_out,
                        lineage_parent, created_at_ms, markings_in, markings_out,
                        profile, engine, runtime_image, dispatch_status, trigger_cause, trigger_ref,
                        input_partitions, output_partitions, input_versions
                 FROM sekai_governed_transform_run
                 WHERE namespace = ?1
                 ORDER BY created_at_ms DESC, run_id DESC
                 LIMIT ?2",
            )
            .map_err(|error| error.to_string())?;
        let rows = stmt
            .query_map(params![namespace, limit], map_transform_run)
            .map_err(|error| error.to_string())?;
        rows.map(|row| row.map_err(|error| error.to_string()))
            .collect()
    }

    /// Queue depth per worker pool across every namespace (#1732): one
    /// aggregate over waiting work, grouped by namespace and admitted
    /// definition, and every registered label set, read in one transaction. Reads only, so claims never wait on it.
    pub fn transform_pool_depths(&self, now_ms: i64) -> Result<Vec<TransformPoolDepth>, String> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(|error| error.to_string())?;
        // An expired claim counts only if reclaiming it, which first counts
        // the lapse, leaves it under the limit the claim enforces.
        let waiting = "(w.status IN (?1, ?5) OR (w.status = ?2 AND w.claim_expires_at_ms <= ?3
                        AND w.lease_expiries + 1 < ?4))";
        let args = params![
            TRANSFORM_WORK_PENDING,
            TRANSFORM_WORK_CLAIMED,
            now_ms,
            MAX_TRANSFORM_LEASE_EXPIRIES,
            TRANSFORM_WORK_HELD
        ];
        let groups = tx
            .prepare(&format!(
                "SELECT w.namespace, w.definition_json, COUNT(*), MIN(w.created_at_ms)
                 FROM sekai_transform_work w WHERE {waiting}
                 GROUP BY w.namespace, w.definition_json"
            ))
            .map_err(|error| error.to_string())?
            .query_map(args, |row| {
                Ok(TransformQueueGroup {
                    namespace: row.get(0)?,
                    definition_json: row.get(1)?,
                    runs: row.get::<_, i64>(2)?.max(0) as u64,
                    oldest_created_at_ms: row.get(3)?,
                })
            })
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        let registered = tx
            .prepare("SELECT DISTINCT namespace, labels_json FROM sekai_transform_runtime")
            .map_err(|error| error.to_string())?
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|error| error.to_string())?
            .map(|row| {
                let (namespace, labels) = row.map_err(|error| error.to_string())?;
                serde_json::from_str(&labels)
                    .map(|labels| (namespace, labels))
                    .map_err(|error| error.to_string())
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(transform_pool_depths(&groups, &registered))
    }

    /// Claimable runs whose placement requirements the registered labels of
    /// `runtime_id` meet. An unregistered runtime sees only unconstrained runs.
    pub fn list_claimable_transform_work(
        &self,
        namespace: &str,
        runtime_id: &str,
        now_ms: i64,
        limit: i64,
    ) -> Result<Vec<TransformWork>, String> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(|error| error.to_string())?;
        let labels = load_transform_runtime_labels(&tx, namespace, runtime_id)?;
        let mut stmt = tx
            .prepare(
                "SELECT run_id, namespace, transform_id, definition_digest, engine, runtime_image,
                        status, claim_owner, claim_generation, fencing_token, claim_expires_at_ms,
                        lease_expiries, created_at_ms, tenant_id, definition_json
                 FROM sekai_transform_work
                 WHERE namespace = ?1
                 ORDER BY created_at_ms, run_id",
            )
            .map_err(|error| error.to_string())?;
        let rows = stmt
            .query_map(params![namespace], |row| {
                Ok((map_transform_work(row)?, row.get::<_, String>(14)?))
            })
            .map_err(|error| error.to_string())?;
        let cap = if limit <= 0 { 50 } else { limit.min(500) };
        let mut out = Vec::new();
        for row in rows {
            let (work, definition_json) = row.map_err(|error| error.to_string())?;
            if transform_work_is_claimable(&work, now_ms)
                && placement_admits(&definition_json, &labels)
            {
                out.push(work);
                if out.len() as i64 >= cap {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub fn claim_transform_work(
        &self,
        namespace: &str,
        runtime_id: &str,
        run_id: &str,
        ttl_ms: i64,
        now_ms: i64,
    ) -> Result<Option<(TransformWork, GovernedTransform)>, String> {
        self.claim_transform_work_outcome(namespace, runtime_id, run_id, ttl_ms, now_ms, &[])
            .map(|outcome| outcome.claimed)
    }

    pub fn claim_transform_work_outcome(
        &self,
        namespace: &str,
        runtime_id: &str,
        run_id: &str,
        ttl_ms: i64,
        now_ms: i64,
        skip_run_ids: &[String],
    ) -> Result<ClaimTransformWorkOutcome, String> {
        if runtime_id.trim().is_empty() {
            return Err("runtime_id required".into());
        }
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let outcome = claim_transform_work_tx(
            &tx,
            namespace,
            runtime_id,
            run_id,
            ttl_ms,
            now_ms,
            skip_run_ids,
        )?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(outcome)
    }

    pub fn heartbeat_transform_work(
        &self,
        run_id: &str,
        runtime_id: &str,
        claim_generation: i64,
        fencing_token: &str,
        ttl_ms: i64,
        now_ms: i64,
    ) -> Result<TransformWork, String> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let mut work = load_transform_work(&tx, run_id)?.ok_or("transform work not found")?;
        work.heartbeat_claim(runtime_id, claim_generation, fencing_token, ttl_ms, now_ms)
            .map_err(|_| STALE_TRANSFORM_CLAIM.to_string())?;
        persist_transform_work(&tx, &work)?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(work)
    }

    /// Refuses the claimed run for good (#1701), fenced by its claim: the
    /// work fails, the run reads `refused` with `refusal`, and its input
    /// snapshot goes, in one transaction. The caller then releases quota as
    /// for any failed run.
    pub fn refuse_transform_claim(
        &self,
        run_id: &str,
        runtime_id: &str,
        claim_generation: i64,
        fencing_token: &str,
        refusal: &crate::enterprise::IsolatedProcessRefusal,
        now_ms: i64,
    ) -> Result<(), String> {
        refusal.validate()?;
        let refusal_json = serde_json::to_string(refusal).map_err(|error| error.to_string())?;
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let mut work = load_transform_work(&tx, run_id)?.ok_or("transform work not found")?;
        if !transform_claim_is_current(&work, runtime_id, claim_generation, fencing_token) {
            return Err(STALE_TRANSFORM_CLAIM.into());
        }
        work.status = TRANSFORM_WORK_FAILED.into();
        work.claim_owner = String::new();
        work.fencing_token = String::new();
        work.claim_expires_at_ms = 0;
        persist_transform_work(&tx, &work)?;
        tx.execute(
            "INSERT INTO sekai_transform_run_refusals (run_id, refusal_json, refused_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(run_id) DO NOTHING",
            params![run_id, refusal_json, now_ms],
        )
        .map_err(|error| error.to_string())?;
        stamp_run_dispatch(&tx, run_id, TRANSFORM_RUN_REFUSED)?;
        record_run_finish(&tx, run_id, now_ms, None)?;
        delete_run_input_snapshot(&tx, run_id)?;
        tx.commit().map_err(|error| error.to_string())
    }

    /// When the run finished and how long it computed (#1651); `None` while
    /// it has not finished.
    pub fn transform_run_finish(&self, run_id: &str) -> Result<Option<(i64, Option<i64>)>, String> {
        self.conn()
            .query_row(
                "SELECT finished_at_ms, compute_ms FROM sekai_transform_run_finish
                 WHERE run_id = ?1 AND finished_at_ms IS NOT NULL",
                params![run_id],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?)),
            )
            .optional()
            .map_err(|error| error.to_string())
    }

    /// The output version the run left, when it wrote its output (#1795).
    pub fn transform_run_output_version(&self, run_id: &str) -> Result<Option<String>, String> {
        self.conn()
            .query_row(
                "SELECT output_version_id FROM sekai_transform_run_finish WHERE run_id = ?1",
                params![run_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(|error| error.to_string())
    }

    /// The newest runs of one transform, newest first.
    pub fn list_runs_of_governed_transform(
        &self,
        namespace: &str,
        transform_id: &str,
        limit: i64,
    ) -> Result<Vec<TransformRun>, String> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT run_id, namespace, transform_id, definition_digest, input_digest, output_digest,
                        last_input_row_id, incremental, quarantined, quality_rule, rows_in, rows_out,
                        lineage_parent, created_at_ms, markings_in, markings_out,
                        profile, engine, runtime_image, dispatch_status, trigger_cause, trigger_ref,
                        input_partitions, output_partitions, input_versions
                 FROM sekai_governed_transform_run
                 WHERE namespace = ?1 AND transform_id = ?2
                 ORDER BY created_at_ms DESC, run_id DESC
                 LIMIT ?3",
            )
            .map_err(|error| error.to_string())?;
        let rows = stmt
            .query_map(params![namespace, transform_id, limit], map_transform_run)
            .map_err(|error| error.to_string())?;
        rows.map(|row| row.map_err(|error| error.to_string()))
            .collect()
    }

    /// Why the run was refused, when it was (#1701).
    pub fn transform_run_refusal(
        &self,
        run_id: &str,
    ) -> Result<Option<crate::enterprise::IsolatedProcessRefusal>, String> {
        self.conn()
            .query_row(
                "SELECT refusal_json FROM sekai_transform_run_refusals WHERE run_id = ?1",
                params![run_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|error| error.to_string())?
            .map(|json| serde_json::from_str(&json).map_err(|error| error.to_string()))
            .transpose()
    }

    pub fn release_transform_claim(
        &self,
        run_id: &str,
        runtime_id: &str,
        claim_generation: i64,
        fencing_token: &str,
        _now_ms: i64,
        restore_lease_expiry: bool,
    ) -> Result<(), String> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let mut work = load_transform_work(&tx, run_id)?.ok_or("transform work not found")?;
        work.requeue_claim(
            runtime_id,
            claim_generation,
            fencing_token,
            restore_lease_expiry,
        )
        .map_err(|_| STALE_TRANSFORM_CLAIM.to_string())?;
        persist_transform_work(&tx, &work)?;
        stamp_run_dispatch(&tx, &work.run_id, TRANSFORM_WORK_PENDING)?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Releases the fenced claim into the concurrency queue of `queue_scope`
    /// (#3044, ADR 0168 part 3). The work keeps its `created_at_ms`, so it
    /// keeps its place; the run's dispatch status stays `pending`.
    pub fn hold_transform_claim(
        &self,
        run_id: &str,
        runtime_id: &str,
        claim_generation: i64,
        fencing_token: &str,
        queue_scope: &str,
        restore_lease_expiry: bool,
    ) -> Result<(), String> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let mut work = load_transform_work(&tx, run_id)?.ok_or("transform work not found")?;
        work.hold_claim(
            runtime_id,
            claim_generation,
            fencing_token,
            restore_lease_expiry,
        )
        .map_err(|_| STALE_TRANSFORM_CLAIM.to_string())?;
        persist_transform_work(&tx, &work)?;
        tx.execute(
            "UPDATE sekai_transform_work SET queue_scope = ?2 WHERE run_id = ?1",
            params![run_id, queue_scope],
        )
        .map_err(|error| error.to_string())?;
        stamp_run_dispatch(&tx, &work.run_id, TRANSFORM_WORK_PENDING)?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Held runs queued in `queue_scope` before `(created_at_ms, run_id)`.
    pub fn transform_queue_ahead(
        &self,
        queue_scope: &str,
        created_at_ms: i64,
        run_id: &str,
    ) -> Result<i64, String> {
        self.conn()
            .query_row(
                "SELECT COUNT(*) FROM sekai_transform_work
                 WHERE status = 'held' AND queue_scope = ?1
                   AND (created_at_ms < ?2 OR (created_at_ms = ?2 AND run_id < ?3))",
                params![queue_scope, created_at_ms, run_id],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())
    }

    /// The 1-based place of a held run in its queue; `None` when it is not
    /// held.
    pub fn transform_queue_position(&self, run_id: &str) -> Result<Option<i64>, String> {
        let held = self
            .conn()
            .query_row(
                "SELECT queue_scope, created_at_ms FROM sekai_transform_work
                 WHERE run_id = ?1 AND status = 'held'",
                params![run_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        held.map(|(scope, created_at_ms)| {
            self.transform_queue_ahead(&scope, created_at_ms, run_id)
                .map(|ahead| ahead + 1)
        })
        .transpose()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put_transform_quota_hold(
        &self,
        run_id: &str,
        tenant_id: &str,
        quota_scope: &str,
        reserved_concurrency: bool,
        reserved_compute_seconds: i32,
        claim_generation: i64,
        fencing_token: &str,
    ) -> Result<bool, String> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let current = tx
            .query_row(
                "SELECT claim_generation, fencing_token, status FROM sekai_transform_work
                 WHERE run_id = ?1",
                params![run_id],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let Some((generation, token, status)) = current else {
            tx.commit().map_err(|error| error.to_string())?;
            return Ok(false);
        };
        if !transform_quota_hold_status_allows(&status, false)
            || generation != claim_generation
            || token != fencing_token
        {
            tx.commit().map_err(|error| error.to_string())?;
            return Ok(false);
        }
        let changed = tx
            .execute(
                "INSERT INTO sekai_transform_quota_hold
                    (run_id, tenant_id, reserved_concurrency, claim_generation, quota_scope,
                     reserved_compute_seconds)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(run_id, claim_generation) DO UPDATE SET
                    tenant_id = excluded.tenant_id,
                    quota_scope = excluded.quota_scope,
                    reserved_concurrency = excluded.reserved_concurrency,
                    reserved_compute_seconds = excluded.reserved_compute_seconds,
                    claim_generation = excluded.claim_generation
                 WHERE excluded.claim_generation >= sekai_transform_quota_hold.claim_generation",
                params![
                    run_id,
                    tenant_id,
                    i64::from(reserved_concurrency),
                    claim_generation,
                    quota_scope,
                    reserved_compute_seconds
                ],
            )
            .map_err(|error| error.to_string())?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(changed > 0)
    }

    pub fn restore_transform_quota_hold(
        &self,
        run_id: &str,
        tenant_id: &str,
        quota_scope: &str,
        reserved_concurrency: bool,
        reserved_compute_seconds: i32,
        claim_generation: i64,
    ) -> Result<bool, String> {
        let changed = self
            .conn()
            .execute(
                "INSERT INTO sekai_transform_quota_hold
                    (run_id, tenant_id, reserved_concurrency, claim_generation, quota_scope,
                     reserved_compute_seconds)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(run_id, claim_generation) DO UPDATE SET
                    tenant_id = excluded.tenant_id,
                    quota_scope = excluded.quota_scope,
                    reserved_concurrency = excluded.reserved_concurrency,
                    reserved_compute_seconds = excluded.reserved_compute_seconds",
                params![
                    run_id,
                    tenant_id,
                    i64::from(reserved_concurrency),
                    claim_generation,
                    quota_scope,
                    reserved_compute_seconds
                ],
            )
            .map_err(|error| error.to_string())?;
        Ok(changed > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn restore_abandoned_quota_hold(
        &self,
        run_id: &str,
        tenant_id: &str,
        quota_scope: &str,
        reserved_concurrency: bool,
        refund_request: bool,
        refund_tokens: i32,
        reserved_compute_seconds: i32,
    ) -> Result<bool, String> {
        let changed = self
            .conn()
            .execute(
                "INSERT INTO sekai_transform_quota_hold
                    (run_id, tenant_id, reserved_concurrency, claim_generation, refund_request, refund_tokens, quota_scope,
                     reserved_compute_seconds)
                 VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7)
                 ON CONFLICT(run_id, claim_generation) DO UPDATE SET
                    tenant_id = excluded.tenant_id,
                    quota_scope = excluded.quota_scope,
                    reserved_concurrency = excluded.reserved_concurrency,
                    refund_request = excluded.refund_request,
                    refund_tokens = excluded.refund_tokens,
                    reserved_compute_seconds = excluded.reserved_compute_seconds",
                params![
                    run_id,
                    tenant_id,
                    i64::from(reserved_concurrency),
                    i64::from(refund_request),
                    refund_tokens,
                    quota_scope,
                    reserved_compute_seconds
                ],
            )
            .map_err(|error| error.to_string())?;
        Ok(changed > 0)
    }

    pub fn reclaim_transform_quota_hold(
        &self,
        run_id: &str,
        claim_generation: i64,
        fencing_token: &str,
    ) -> Result<Option<TransformQuotaHold>, String> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let held = tx
            .query_row(
                &format!(
                    "DELETE FROM sekai_transform_quota_hold
                     WHERE rowid IN (
                        SELECT rowid FROM sekai_transform_quota_hold
                        WHERE run_id = ?1 AND claim_generation < ?2
                        ORDER BY reserved_concurrency DESC, claim_generation ASC
                        LIMIT 1
                     )
                     RETURNING {QUOTA_HOLD_COLUMNS}"
                ),
                params![run_id, claim_generation],
                quota_hold_row,
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let Some(held) = held else {
            tx.commit().map_err(|error| error.to_string())?;
            return Ok(None);
        };
        let still_claimed = tx
            .query_row(
                "SELECT 1 FROM sekai_transform_work
                 WHERE run_id = ?1 AND claim_generation = ?2 AND fencing_token = ?3 AND status = ?4",
                params![
                    run_id,
                    claim_generation,
                    fencing_token,
                    TRANSFORM_WORK_CLAIMED
                ],
                |_| Ok(()),
            )
            .optional()
            .map_err(|error| error.to_string())?
            .is_some();
        if still_claimed {
            tx.execute(
                "INSERT INTO sekai_transform_quota_hold
                    (run_id, tenant_id, reserved_concurrency, claim_generation, quota_scope)
                 VALUES (?1, ?2, 0, ?3, ?4)
                 ON CONFLICT(run_id, claim_generation) DO UPDATE SET
                    tenant_id = excluded.tenant_id,
                    quota_scope = excluded.quota_scope,
                    reserved_concurrency = 0,
                    claim_generation = excluded.claim_generation
                 WHERE excluded.claim_generation >= sekai_transform_quota_hold.claim_generation",
                params![run_id, held.tenant_id, claim_generation, held.quota_scope],
            )
            .map_err(|error| error.to_string())?;
        }
        tx.commit().map_err(|error| error.to_string())?;
        Ok(Some(held))
    }

    pub fn take_transform_quota_hold(
        &self,
        run_id: &str,
        claim_generation: Option<i64>,
        older_than: bool,
    ) -> Result<Option<TransformQuotaHold>, String> {
        let held = match (claim_generation, older_than) {
            (Some(generation), true) => self.conn().query_row(
                &format!(
                    "DELETE FROM sekai_transform_quota_hold
                     WHERE rowid IN (
                        SELECT rowid FROM sekai_transform_quota_hold
                        WHERE run_id = ?1 AND claim_generation < ?2
                        ORDER BY reserved_concurrency DESC, claim_generation ASC
                        LIMIT 1
                     )
                     RETURNING {QUOTA_HOLD_COLUMNS}"
                ),
                params![run_id, generation],
                quota_hold_row,
            ),
            (Some(generation), false) => self.conn().query_row(
                &format!(
                    "DELETE FROM sekai_transform_quota_hold
                     WHERE run_id = ?1 AND claim_generation = ?2
                     RETURNING {QUOTA_HOLD_COLUMNS}"
                ),
                params![run_id, generation],
                quota_hold_row,
            ),
            (None, _) => self.conn().query_row(
                &format!(
                    "DELETE FROM sekai_transform_quota_hold
                     WHERE rowid IN (
                        SELECT rowid FROM sekai_transform_quota_hold WHERE run_id = ?1 LIMIT 1
                     )
                     RETURNING {QUOTA_HOLD_COLUMNS}"
                ),
                params![run_id],
                quota_hold_row,
            ),
        };
        held.optional().map_err(|error| error.to_string())
    }

    pub fn take_retryable_quota_hold(
        &self,
        run_id: &str,
        claim_generation: i64,
    ) -> Result<Option<TransformQuotaHold>, String> {
        self.conn()
            .query_row(
                &format!(
                    "DELETE FROM sekai_transform_quota_hold
                     WHERE rowid IN (
                        SELECT h.rowid
                        FROM sekai_transform_quota_hold h
                        LEFT JOIN sekai_transform_work w ON w.run_id = h.run_id
                        WHERE h.run_id = ?1 AND h.claim_generation = ?2
                          AND (
                            w.run_id IS NULL
                            OR w.status IN (?3, ?4, ?5)
                            OR h.claim_generation != w.claim_generation
                          )
                        LIMIT 1
                     )
                     RETURNING {QUOTA_HOLD_COLUMNS}"
                ),
                params![
                    run_id,
                    claim_generation,
                    TRANSFORM_WORK_COMPLETED,
                    TRANSFORM_WORK_CANCELLED,
                    TRANSFORM_WORK_FAILED
                ],
                quota_hold_row,
            )
            .optional()
            .map_err(|error| error.to_string())
    }

    pub fn list_retryable_quota_holds(&self) -> Result<Vec<(String, String, bool, i64)>, String> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT h.run_id, h.tenant_id, h.reserved_concurrency, h.claim_generation
                 FROM sekai_transform_quota_hold h
                 LEFT JOIN sekai_transform_work w ON w.run_id = h.run_id
                 WHERE w.run_id IS NULL
                    OR w.status IN (?1, ?2, ?3)
                    OR h.claim_generation != w.claim_generation",
            )
            .map_err(|error| error.to_string())?;
        let rows = stmt
            .query_map(
                params![
                    TRANSFORM_WORK_COMPLETED,
                    TRANSFORM_WORK_CANCELLED,
                    TRANSFORM_WORK_FAILED
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)? != 0,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .map_err(|error| error.to_string())?;
        rows.map(|row| row.map_err(|error| error.to_string()))
            .collect()
    }

    pub fn peek_transform_quota_hold(
        &self,
        run_id: &str,
        claim_generation: i64,
    ) -> Result<Option<TransformQuotaHold>, String> {
        self.conn()
            .query_row(
                &format!(
                    "SELECT {QUOTA_HOLD_COLUMNS} FROM sekai_transform_quota_hold
                     WHERE run_id = ?1 AND claim_generation = ?2"
                ),
                params![run_id, claim_generation],
                quota_hold_row,
            )
            .optional()
            .map_err(|error| error.to_string())
    }

    pub fn defer_transform_work(&self, run_id: &str, now_ms: i64) -> Result<(), String> {
        self.conn()
            .execute(
                "UPDATE sekai_transform_work SET created_at_ms = ?1
                 WHERE run_id = ?2 AND status = ?3",
                params![now_ms, run_id, TRANSFORM_WORK_PENDING],
            )
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    pub fn bind_transform_work_tenant(
        &self,
        run_id: &str,
        tenant_id: &str,
        claim_generation: i64,
        fencing_token: &str,
    ) -> Result<Option<String>, String> {
        let tenant_id = tenant_id.trim();
        if tenant_id.is_empty() {
            return Ok(None);
        }
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let current = tx
            .query_row(
                "SELECT status, claim_generation, fencing_token, tenant_id
                 FROM sekai_transform_work WHERE run_id = ?1",
                params![run_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let Some((status, generation, token, existing)) = current else {
            tx.commit().map_err(|error| error.to_string())?;
            return Ok(None);
        };
        if status != TRANSFORM_WORK_CLAIMED
            || generation != claim_generation
            || token != fencing_token
        {
            tx.commit().map_err(|error| error.to_string())?;
            return Ok(None);
        }
        if !existing.trim().is_empty() {
            tx.commit().map_err(|error| error.to_string())?;
            return Ok(Some(existing));
        }
        let changed = tx
            .execute(
                "UPDATE sekai_transform_work SET tenant_id = ?1
                 WHERE run_id = ?2 AND claim_generation = ?3 AND fencing_token = ?4
                   AND status = ?5 AND tenant_id = ''",
                params![
                    tenant_id,
                    run_id,
                    claim_generation,
                    fencing_token,
                    TRANSFORM_WORK_CLAIMED
                ],
            )
            .map_err(|error| error.to_string())?;
        if changed == 0 {
            tx.commit().map_err(|error| error.to_string())?;
            return Ok(None);
        }
        tx.commit().map_err(|error| error.to_string())?;
        Ok(Some(tenant_id.to_string()))
    }

    pub fn list_transform_usage_pending(&self) -> Result<Vec<(String, String, i64)>, String> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare("SELECT run_id, tenant_id, completed_at_ms FROM sekai_transform_usage_pending")
            .map_err(|error| error.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())
    }

    pub fn transform_usage_pending(&self, run_id: &str) -> Result<Option<(String, i64)>, String> {
        self.conn()
            .query_row(
                "SELECT tenant_id, completed_at_ms FROM sekai_transform_usage_pending
                 WHERE run_id = ?1",
                params![run_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(|error| error.to_string())
    }

    pub fn take_transform_usage_pending(&self, run_id: &str) -> Result<Option<String>, String> {
        self.conn()
            .query_row(
                "DELETE FROM sekai_transform_usage_pending WHERE run_id = ?1
                 RETURNING tenant_id",
                params![run_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|error| error.to_string())
    }

    pub fn transform_work_tenant(&self, run_id: &str) -> Result<Option<String>, String> {
        self.conn()
            .query_row(
                "SELECT tenant_id FROM sekai_transform_work WHERE run_id = ?1",
                params![run_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map(|value| value.filter(|tenant_id| !tenant_id.is_empty()))
            .map_err(|error| error.to_string())
    }

    pub fn transform_quota_owner(
        &self,
        namespace: &str,
        transform_id: &str,
    ) -> Result<Option<String>, String> {
        self.conn()
            .query_row(
                "SELECT tenant_id FROM sekai_transform_quota_owner
                 WHERE namespace = ?1 AND transform_id = ?2",
                params![namespace, transform_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map(|value| value.filter(|tenant_id| !tenant_id.is_empty()))
            .map_err(|error| error.to_string())
    }

    pub fn read_transform_run_input(
        &self,
        command: &WriteTransformRunCommand,
        alias: &str,
        after_alias: &str,
        after_row_id: i64,
        limit: i64,
        now_ms: i64,
    ) -> Result<Vec<TransformRunInputRow>, String> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(|error| error.to_string())?;
        let work = load_transform_work(&tx, &command.run_id)?.ok_or("transform work not found")?;
        if !transform_claim_fence_matches(
            &work,
            &command.runtime_id,
            command.claim_generation,
            &command.fencing_token,
            now_ms,
        ) {
            return Err(STALE_TRANSFORM_CLAIM.into());
        }
        let _transform = load_admitted_transform(&tx, &work)?;
        load_run_input_snapshot(
            &tx,
            &command.run_id,
            alias,
            after_alias,
            after_row_id,
            limit,
            command.partition_key.as_deref(),
            command.max_bytes,
        )
    }

    pub fn preview_governed_transform(
        &self,
        transform: &GovernedTransform,
        row_cap: usize,
        now_ms: i64,
        tenant_id: &str,
        column_allowlists: &HashMap<String, Vec<String>>,
        object_sets: &[crate::sekai::object_set_input::PinnedObjectSet],
    ) -> Result<PreviewGovernedTransformResult, String> {
        crate::sekai::object_set_input::require_evaluated(transform, object_sets)?;
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let result = preview_governed_transform_tx(
            &tx,
            transform,
            row_cap,
            now_ms,
            tenant_id,
            column_allowlists,
            object_sets,
        )?;
        tx.commit().map_err(|error| error.to_string())?;
        Ok(result)
    }

    pub fn get_preview_governed_transform(
        &self,
        preview_id: &str,
    ) -> Result<Option<PreviewGovernedTransformResult>, String> {
        load_preview_result(&self.conn(), preview_id)
    }

    pub fn get_preview_column_allowlists(
        &self,
        preview_id: &str,
    ) -> Result<HashMap<String, Vec<String>>, String> {
        load_preview_auth(&self.conn(), preview_id)
    }

    pub fn write_transform_run(
        &self,
        command: WriteTransformRunCommand,
        now_ms: i64,
    ) -> Result<TransformRun, String> {
        let run = {
            let mut conn = self.conn();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| error.to_string())?;
            let run = write_transform_run_tx(&tx, &command, now_ms)?;
            tx.commit().map_err(|error| error.to_string())?;
            run
        };
        // Transform write already committed. Run/Get reconcile chain state.
        let _ = crate::db::transform_chain::on_transform_run_written(self, &run, now_ms);
        Ok(run)
    }

    pub fn peek_streaming_transform_apply(
        &self,
        run_id: &str,
        runtime_id: &str,
        claim_generation: i64,
        fencing_token: &str,
        checkpoint: &str,
        now_ms: i64,
    ) -> Result<
        Option<crate::sekai::streaming_transform_apply::StreamingTransformApplyReceipt>,
        crate::sekai::streaming_transform_apply::StreamingApplyError,
    > {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(|error| {
            crate::sekai::streaming_transform_apply::StreamingApplyError::Internal(
                error.to_string(),
            )
        })?;
        let receipt = load_streaming_apply_receipt_tx(
            &tx,
            run_id,
            runtime_id,
            claim_generation,
            fencing_token,
            checkpoint,
            now_ms,
        )?;
        tx.commit().map_err(|error| {
            crate::sekai::streaming_transform_apply::StreamingApplyError::Internal(
                error.to_string(),
            )
        })?;
        Ok(receipt)
    }

    pub fn apply_streaming_transform_batch(
        &self,
        batch: crate::sekai::streaming_transform_apply::StreamingTransformApplyBatch,
        actor: &str,
        now_ms: i64,
    ) -> Result<
        crate::sekai::streaming_transform_apply::StreamingTransformApplyReceipt,
        crate::sekai::streaming_transform_apply::StreamingApplyError,
    > {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| {
                crate::sekai::streaming_transform_apply::StreamingApplyError::Internal(
                    error.to_string(),
                )
            })?;
        let receipt = apply_streaming_transform_batch_tx(&tx, &batch, actor, now_ms)?;
        tx.commit().map_err(|error| {
            crate::sekai::streaming_transform_apply::StreamingApplyError::Internal(
                error.to_string(),
            )
        })?;
        Ok(receipt)
    }
}

#[allow(clippy::too_many_arguments)]
fn run_governed_transform_tx(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
    incremental: bool,
    trigger_cause: &str,
    trigger_ref: &str,
    now_ms: i64,
    tenant_id: &str,
    expected_definition_digest: &str,
    object_sets: &[crate::sekai::object_set_input::PinnedObjectSet],
) -> Result<TransformRun, String> {
    let transform =
        load_transform(tx, namespace, transform_id)?.ok_or("governed transform not found")?;
    if !expected_definition_digest.is_empty()
        && transform.definition_digest != expected_definition_digest
    {
        return Err(TRANSFORM_DEFINITION_CHANGED.into());
    }
    if transform.is_isolated_process() {
        // Operator RunGovernedTransform is not the scheduler cap; ticks and
        // change triggers consult can_admit_namespace.
        let mut run =
            admit_isolated_process_tx(tx, &transform, now_ms, tenant_id, None, object_sets)?;
        run.stamp_trigger(trigger_cause, trigger_ref);
        persist_transform_run(tx, &run)?;
        clear_pending_for_transform(tx, &transform.namespace, &transform.transform_id)?;
        return Ok(run);
    }
    run_in_process_tx(
        tx,
        &transform,
        &InProcessRun {
            incremental,
            trigger_cause,
            trigger_ref,
            now_ms,
            tenant_id,
            stored: true,
            output_budget: None,
            column_allowlists: None,
            object_sets,
        },
    )
}

/// How one in-process run of a loaded definition commits. A stored
/// definition keeps its incremental checkpoint and fires its downstream
/// triggers; an ad-hoc one (ADR 0138) does neither and may carry an output
/// budget, checked before anything is written.
#[derive(Clone, Copy)]
pub(crate) struct InProcessRun<'a> {
    pub incremental: bool,
    pub trigger_cause: &'a str,
    pub trigger_ref: &'a str,
    pub now_ms: i64,
    pub tenant_id: &'a str,
    pub stored: bool,
    pub output_budget: Option<&'a crate::sekai::adhoc_transform::OutputBudget>,
    /// Per input dataset, the columns the caller may read; a loaded row
    /// with any other key refuses the run (ad-hoc runs, ADR 0138).
    pub column_allowlists: Option<&'a HashMap<String, Vec<String>>>,
    /// Object-set inputs the plane evaluated as the run's principal.
    pub object_sets: &'a [crate::sekai::object_set_input::PinnedObjectSet],
}

/// Runs `transform` in process inside `tx` and records the run.
pub(crate) fn run_in_process_tx(
    tx: &Transaction<'_>,
    transform: &GovernedTransform,
    options: &InProcessRun<'_>,
) -> Result<TransformRun, String> {
    let InProcessRun {
        incremental,
        trigger_cause,
        trigger_ref,
        now_ms,
        tenant_id,
        stored,
        output_budget,
        column_allowlists,
        object_sets,
    } = *options;
    crate::sekai::object_set_input::require_evaluated(transform, object_sets)?;
    let namespace = transform.namespace.as_str();
    let transform_id = transform.transform_id.as_str();
    // In-process compute is measured from here until this run's output is
    // written, before downstream triggers run (#1651).
    let started = std::time::Instant::now();
    let bindings = transform.input_bindings();
    for (_, dataset_id) in &bindings {
        if !dataset_exists(tx, dataset_id)? {
            return Err("dataset not found".into());
        }
    }
    if !dataset_exists(tx, &transform.output_dataset_id)? {
        return Err("dataset not found".into());
    }
    let checkpoint_row = if stored {
        load_checkpoint(tx, namespace, transform_id)?
    } else {
        None
    };
    let output_keys = load_dataset_partition_keys(tx, &transform.output_dataset_id)?;
    let (mut incremental, checkpoint) = bind_checkpoint(
        incremental && stored,
        checkpoint_row,
        &transform.definition_digest,
        &output_keys,
    );
    if !transform.allows_incremental() {
        incremental = false;
    }
    if incremental && unversioned_input(tx, &bindings)? {
        // A pin is a full dataset version. Incremental would load a delta,
        // then snapshot the rest unbounded; rebuild fully while there is no version.
        incremental = false;
    }
    let after_id = checkpoint_after_id(incremental, checkpoint.as_ref());
    let mut load_budget = InputLoadBudget::for_transform(transform);
    let mut loaded: Vec<(String, Vec<String>, Vec<DatasetRowRecord>)> = Vec::new();
    let mut input_object_tokens: Vec<Option<String>> = Vec::new();
    for (alias, dataset_id) in &bindings {
        let records = list_row_records_after(tx, dataset_id, after_id, load_budget.as_mut())?;
        crate::sekai::adhoc_transform::require_allowed_columns(
            column_allowlists.and_then(|allowlists| allowlists.get(dataset_id)),
            &records,
        )?;
        loaded.push((
            alias.clone(),
            load_dataset_column_names(tx, dataset_id)?,
            records,
        ));
        let object_id = load_dataset_object_id(tx, dataset_id)?;
        input_object_tokens.push(load_object_marking_token(tx, &object_id)?);
        if load_budget
            .as_ref()
            .is_some_and(|budget| budget.exceeded.is_some())
        {
            break;
        }
    }
    // Object-set inputs follow the datasets, read under the same budget;
    // none join once the budget is spent (ADR 0140).
    if load_budget
        .as_ref()
        .is_none_or(|budget| budget.exceeded.is_none())
    {
        for set in object_sets {
            if let Some(budget) = load_budget.as_mut()
                && !set.rows.iter().all(|row| budget.charge(row))
            {
                break;
            }
            loaded.push((set.alias.clone(), set.columns.clone(), set.records()));
            input_object_tokens.extend(set.marking_tokens.iter().cloned());
        }
    }
    if let Some(budget) = load_budget.as_mut() {
        budget.expire_if_past();
    }
    let lattice = load_lattice(tx, namespace)?;
    let output_object_id = load_dataset_object_id(tx, &transform.output_dataset_id)?;
    let prior_token = load_object_marking_token(tx, &output_object_id)?;
    let marking_rows: Vec<&HashMap<String, String>> = loaded
        .iter()
        .flat_map(|(_, _, records)| records.iter().map(|(_, row)| row))
        .collect();
    let (markings_in, markings_out) = derive_transform_markings(
        lattice.as_ref(),
        input_object_tokens.iter().map(|token| token.as_deref()),
        prior_token.as_deref(),
        marking_rows,
    )?;
    if let Some(budget) = load_budget.as_mut() {
        budget.expire_if_past();
    }
    let tables: Vec<TransformInputRows<'_>> = loaded
        .iter()
        .map(|(alias, columns, records)| TransformInputRows {
            alias,
            records,
            columns,
        })
        .collect();
    let deadline = load_budget.as_ref().map(|budget| budget.deadline());
    let (mut run, output_rows) =
        if let Some(reason) = load_budget.and_then(|budget| budget.exceeded) {
            (
                budget_quarantined_run(
                    transform,
                    checkpoint.as_ref(),
                    incremental,
                    now_ms,
                    Uuid::new_v4().to_string(),
                    loaded
                        .iter()
                        .map(|(_, _, records)| records.len() as i32)
                        .sum(),
                    reason,
                ),
                Vec::new(),
            )
        } else {
            compute_run_tables_until(
                transform,
                checkpoint.as_ref(),
                &tables,
                incremental,
                now_ms,
                Uuid::new_v4().to_string(),
                deadline,
            )
        };
    run.markings_in = markings_in;
    run.markings_out = markings_out;
    run.stamp_trigger(trigger_cause, trigger_ref);
    run.input_partitions = input_receipts_from_loaded(tx, &bindings, &loaded)?;
    run.input_versions = input_version_pins(tx, &bindings, now_ms, !run.quarantined)?;
    if run.quarantined {
        if !incremental {
            run.output_digest = live_output_digest(tx, &transform.output_dataset_id)?;
        }
        // A quarantined run keeps its pins, not the rows (it does not snapshot).
        pin_object_sets(tx, &mut run, object_sets, false, now_ms)?;
        insert_transform_run(tx, &run)?;
        record_in_process_finish(tx, &run.run_id, started)?;
        if stored {
            after_run_committed_tx(tx, transform, &run, now_ms)?;
        }
        persist_transform_usage_pending_tx(tx, &run.run_id, tenant_id, now_ms)?;
        return Ok(run);
    }
    if let Some(budget) = output_budget {
        budget.admit(&output_rows)?;
    }
    require_bound_output_for_markings(&output_object_id, &run.markings_out)?;
    persist_computed_output(
        tx,
        transform,
        &bindings,
        &loaded,
        incremental,
        checkpoint.as_ref(),
        &output_rows,
        &mut run,
    )?;
    stamp_object_marking(tx, &output_object_id, &run, now_ms)?;
    pin_object_sets(tx, &mut run, object_sets, stored, now_ms)?;
    insert_transform_run(tx, &run)?;
    if stored {
        tx.execute(
        "INSERT OR REPLACE INTO sekai_governed_transform_checkpoint
         (namespace, transform_id, definition_digest, last_input_row_id, live_run_id, live_output_digest)
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            namespace,
            transform_id,
            transform.definition_digest,
            run.last_input_row_id,
            run.run_id,
            run.output_digest
        ],
    )
    .map_err(|error| error.to_string())?;
    }
    record_in_process_finish(tx, &run.run_id, started)?;
    record_run_output_version(tx, &run.run_id, &transform.output_dataset_id)?;
    if stored {
        after_run_committed_tx(tx, transform, &run, now_ms)?;
    }
    persist_transform_usage_pending_tx(tx, &run.run_id, tenant_id, now_ms)?;
    Ok(run)
}

fn persist_transform_usage_pending_tx(
    tx: &Transaction<'_>,
    run_id: &str,
    tenant_id: &str,
    completed_at_ms: i64,
) -> Result<(), String> {
    let tenant_id = tenant_id.trim();
    if tenant_id.is_empty() {
        return Ok(());
    }
    tx.execute(
        "INSERT OR IGNORE INTO sekai_transform_usage_pending
            (run_id, tenant_id, completed_at_ms)
         VALUES (?1, ?2, ?3)",
        params![run_id, tenant_id, completed_at_ms],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

/// Records each object set's digest among the run's pins and, with
/// `keep_rows` (a stored run that read them), keeps its rows so a replay
/// reads them again (ADR 0140). Rows are
/// keyed by digest: an unchanged set is kept once, and a retry rewrites
/// nothing.
fn pin_object_sets(
    tx: &Transaction<'_>,
    run: &mut TransformRun,
    object_sets: &[crate::sekai::object_set_input::PinnedObjectSet],
    keep_rows: bool,
    now_ms: i64,
) -> Result<(), String> {
    for set in object_sets {
        let digest = set.digest();
        run.input_versions.insert(set.pin_key(), digest.clone());
        if !keep_rows {
            continue;
        }
        let columns = serde_json::to_string(&set.columns).map_err(|error| error.to_string())?;
        tx.execute(
            "INSERT OR IGNORE INTO sekai_transform_object_set_pin
             (namespace, digest, descriptor, columns_json, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![run.namespace, digest, set.descriptor, columns, now_ms],
        )
        .map_err(|error| error.to_string())?;
        for ((row_id, row), marking) in set.records().iter().zip(&set.marking_tokens) {
            let values = serde_json::to_string(row).map_err(|error| error.to_string())?;
            tx.execute(
                "INSERT OR IGNORE INTO sekai_transform_object_set_pin_row
                 (namespace, digest, row_id, object_id, values_json, marking)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    run.namespace,
                    digest,
                    row_id,
                    row.get("id").map(String::as_str).unwrap_or_default(),
                    values,
                    marking.as_deref().unwrap_or_default()
                ],
            )
            .map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

/// Admits an isolated run: its inputs are read now, as a snapshot the
/// claiming worker streams. Object sets were evaluated by the caller and
/// follow the datasets in the snapshot under their pin key (ADR 0140).
fn admit_isolated_process_tx(
    tx: &Transaction<'_>,
    transform: &GovernedTransform,
    now_ms: i64,
    tenant_id: &str,
    column_allowlists: Option<&HashMap<String, Vec<String>>>,
    object_sets: &[crate::sekai::object_set_input::PinnedObjectSet],
) -> Result<TransformRun, String> {
    crate::sekai::object_set_input::require_evaluated(transform, object_sets)?;
    let bindings = transform.input_bindings();
    for (_, dataset_id) in &bindings {
        if !dataset_exists(tx, dataset_id)? {
            return Err("dataset not found".into());
        }
    }
    if !dataset_exists(tx, &transform.output_dataset_id)? {
        return Err("dataset not found".into());
    }
    let mut loaded: Vec<(String, Vec<String>, Vec<DatasetRowRecord>)> = Vec::new();
    let mut input_object_tokens: Vec<Option<String>> = Vec::new();
    // An ad-hoc admission reads under the default input budget: a reader
    // may submit it, and the snapshot is materialized here (ADR 0138).
    let mut load_budget = column_allowlists
        .map(|_| crate::sekai::governed_transform::InputLoadBudget::for_preview(transform));
    for (alias, dataset_id) in &bindings {
        let records = list_row_records_after(tx, dataset_id, 0, load_budget.as_mut())?;
        if let Some(reason) = load_budget.as_ref().and_then(|budget| budget.exceeded) {
            return Err(reason.into());
        }
        crate::sekai::adhoc_transform::require_allowed_columns(
            column_allowlists.and_then(|allowlists| allowlists.get(dataset_id)),
            &records,
        )?;
        loaded.push((
            alias.clone(),
            load_dataset_column_names(tx, dataset_id)?,
            records,
        ));
        let object_id = load_dataset_object_id(tx, dataset_id)?;
        input_object_tokens.push(load_object_marking_token(tx, &object_id)?);
    }
    for set in object_sets {
        if let Some(budget) = load_budget.as_mut()
            && !set.rows.iter().all(|row| budget.charge(row))
        {
            return Err(budget.exceeded.unwrap_or_default().into());
        }
        loaded.push((set.alias.clone(), set.columns.clone(), set.records()));
        input_object_tokens.extend(set.marking_tokens.iter().cloned());
    }
    // The output carries the marking of every model version it is scored with.
    let model_pins = crate::db::model_version_store::resolve_model_input_pins(tx, transform)?;
    input_object_tokens.extend(model_pins.markings);
    let lattice = load_lattice(tx, &transform.namespace)?;
    let output_object_id = load_dataset_object_id(tx, &transform.output_dataset_id)?;
    let prior_token = load_object_marking_token(tx, &output_object_id)?;
    let marking_rows: Vec<&HashMap<String, String>> = loaded
        .iter()
        .flat_map(|(_, _, records)| records.iter().map(|(_, row)| row))
        .collect();
    let (markings_in, markings_out) = derive_transform_markings(
        lattice.as_ref(),
        input_object_tokens.iter().map(|token| token.as_deref()),
        prior_token.as_deref(),
        marking_rows,
    )?;
    let tables: Vec<TransformInputRows<'_>> = loaded
        .iter()
        .map(|(alias, columns, records)| TransformInputRows {
            alias,
            records,
            columns,
        })
        .collect();
    let mut run = admit_isolated_run(transform, &tables, now_ms, Uuid::new_v4().to_string())
        .map_err(|error| error.message())?;
    run.markings_in = markings_in;
    run.markings_out = markings_out;
    run.input_partitions = input_receipts_from_loaded(tx, &bindings, &loaded)?;
    run.input_versions = input_version_pins(tx, &bindings, now_ms, true)?;
    for set in object_sets {
        run.input_versions.insert(set.pin_key(), set.digest());
    }
    run.input_versions.extend(model_pins.pins);
    insert_transform_run(tx, &run)?;
    persist_run_input_snapshot(tx, &run.run_id, &bindings, &loaded)?;
    let spec = transform
        .isolated_process
        .as_ref()
        .ok_or("isolated_process profile required")?;
    persist_admitted_transform_work(
        tx,
        &TransformWork {
            run_id: run.run_id.clone(),
            namespace: transform.namespace.clone(),
            transform_id: transform.transform_id.clone(),
            definition_digest: transform.definition_digest.clone(),
            engine: spec.engine.clone(),
            runtime_image: spec.runtime_image.clone(),
            status: TRANSFORM_WORK_PENDING.into(),
            claim_owner: String::new(),
            claim_generation: 0,
            fencing_token: String::new(),
            claim_expires_at_ms: 0,
            lease_expiries: 0,
            created_at_ms: now_ms,
            tenant_id: tenant_id.trim().to_string(),
        },
        transform,
    )?;
    Ok(run)
}

fn claim_transform_work_tx(
    tx: &Transaction<'_>,
    namespace: &str,
    runtime_id: &str,
    run_id: &str,
    ttl_ms: i64,
    now_ms: i64,
    skip_run_ids: &[String],
) -> Result<ClaimTransformWorkOutcome, String> {
    let candidates: Vec<TransformWork> = {
        let mut stmt = tx
            .prepare(
                "SELECT run_id, namespace, transform_id, definition_digest, engine, runtime_image,
                        status, claim_owner, claim_generation, fencing_token, claim_expires_at_ms,
                        lease_expiries, created_at_ms, tenant_id
                 FROM sekai_transform_work
                 WHERE namespace = ?1
                 ORDER BY created_at_ms, run_id",
            )
            .map_err(|error| error.to_string())?;
        let rows = stmt
            .query_map(params![namespace], map_transform_work)
            .map_err(|error| error.to_string())?;
        rows.map(|row| row.map_err(|error| error.to_string()))
            .collect::<Result<Vec<_>, _>>()?
    };
    // Read in the claim transaction, so the claim checks the labels it
    // commits against and a stale listing cannot widen them.
    let labels = load_transform_runtime_labels(tx, namespace, runtime_id)?;
    let wanted = run_id.trim();
    let mut chosen: Option<(TransformWork, GovernedTransform, bool)> = None;
    let mut failed_run_ids = Vec::new();
    for mut work in candidates {
        if !wanted.is_empty() && work.run_id != wanted {
            continue;
        }
        if skip_run_ids.iter().any(|skipped| skipped == &work.run_id) {
            continue;
        }
        // Before lease-expiry accounting: a runtime that may not claim the run
        // leaves it untouched for one that may.
        if transform_work_is_claimable(&work, now_ms)
            && !placement_admits(&load_work_definition_json(tx, &work.run_id)?, &labels)
        {
            continue;
        }
        let counted_lease_expiry = match work.count_lapse(now_ms) {
            Ok(Takeable::Lapsed) => {
                persist_transform_work(tx, &work)?;
                true
            }
            Ok(_) => false,
            Err(ClaimError::LeaseLimit) => {
                work.status = TRANSFORM_WORK_FAILED.into();
                persist_transform_work(tx, &work)?;
                stamp_run_dispatch(tx, &work.run_id, TRANSFORM_WORK_FAILED)?;
                record_run_finish(tx, &work.run_id, now_ms, None)?;
                delete_run_input_snapshot(tx, &work.run_id)?;
                failed_run_ids.push(work.run_id);
                continue;
            }
            Err(_) => continue,
        };
        let transform = match load_admitted_transform(tx, &work) {
            Ok(transform) => transform,
            Err(error) if error == TRANSFORM_DEFINITION_CHANGED => {
                work.status = TRANSFORM_WORK_FAILED.into();
                persist_transform_work(tx, &work)?;
                stamp_run_dispatch(tx, &work.run_id, TRANSFORM_WORK_FAILED)?;
                record_run_finish(tx, &work.run_id, now_ms, None)?;
                delete_run_input_snapshot(tx, &work.run_id)?;
                failed_run_ids.push(work.run_id);
                continue;
            }
            Err(error) => return Err(error),
        };
        chosen = Some((work, transform, counted_lease_expiry));
        break;
    }
    let Some((mut work, transform, counted_lease_expiry)) = chosen else {
        return Ok(ClaimTransformWorkOutcome {
            claimed: None,
            failed_run_ids,
            counted_lease_expiry: false,
        });
    };
    work.grant_claim(runtime_id, ttl_ms, now_ms);
    persist_transform_work(tx, &work)?;
    carry_transform_quota_request_admission(tx, &work.run_id, work.claim_generation)?;
    stamp_run_dispatch(tx, &work.run_id, TRANSFORM_WORK_CLAIMED)?;
    record_run_claimed(tx, &work.run_id, now_ms)?;
    Ok(ClaimTransformWorkOutcome {
        claimed: Some((work, transform)),
        failed_run_ids,
        counted_lease_expiry,
    })
}

fn preview_governed_transform_tx(
    tx: &Transaction<'_>,
    transform: &GovernedTransform,
    row_cap: usize,
    now_ms: i64,
    tenant_id: &str,
    column_allowlists: &HashMap<String, Vec<String>>,
    object_sets: &[crate::sekai::object_set_input::PinnedObjectSet],
) -> Result<PreviewGovernedTransformResult, String> {
    let bindings = transform.input_bindings();
    let mut loaded: Vec<(String, Vec<String>, Vec<DatasetRowRecord>)> = Vec::new();
    let mut inputs = Vec::new();
    let mut load_budget = InputLoadBudget::for_preview(transform);
    for (alias, dataset_id) in &bindings {
        if !dataset_exists(tx, dataset_id)? {
            return Err("dataset not found".into());
        }
        let columns = load_dataset_column_names(tx, dataset_id)?;
        let mut records =
            list_preview_row_records(tx, dataset_id, row_cap, Some(&mut load_budget))?;
        apply_preview_column_allowlist(
            records.as_mut_slice(),
            column_allowlists.get(dataset_id).map(Vec::as_slice),
        );
        inputs.push(PreviewInputStat {
            alias: alias.clone(),
            dataset_id: dataset_id.clone(),
            rows_read: i32::try_from(records.len()).unwrap_or(i32::MAX),
        });
        loaded.push((alias.clone(), columns, records));
        if load_budget.exceeded.is_some() {
            break;
        }
    }
    // Object-set inputs, sampled like datasets (ADR 0140).
    if load_budget.exceeded.is_none() {
        for set in object_sets {
            let records: Vec<DatasetRowRecord> = set.records().into_iter().take(row_cap).collect();
            if !records.iter().all(|(_, row)| load_budget.charge(row)) {
                break;
            }
            inputs.push(PreviewInputStat {
                alias: set.alias.clone(),
                dataset_id: set.pin_key(),
                rows_read: i32::try_from(records.len()).unwrap_or(i32::MAX),
            });
            loaded.push((set.alias.clone(), set.columns.clone(), records));
        }
    }
    load_budget.expire_if_past();
    if let Some(reason) = load_budget.exceeded {
        return Err(reason.into());
    }
    if transform.is_isolated_process() {
        let spec = transform
            .isolated_process
            .as_ref()
            .ok_or_else(|| "isolated_process required".to_string())?;
        let preview_id = new_preview_id();
        // Isolated preview reuses the existing claim queue. Pending-work
        // bounds stay with that queue's claim, lease, and quota path.
        persist_admitted_transform_work(
            tx,
            &TransformWork {
                run_id: preview_id.clone(),
                namespace: transform.namespace.clone(),
                transform_id: transform.transform_id.clone(),
                definition_digest: transform.definition_digest.clone(),
                engine: spec.engine.clone(),
                runtime_image: spec.runtime_image.clone(),
                status: TRANSFORM_WORK_PENDING.into(),
                claim_owner: String::new(),
                claim_generation: 0,
                fencing_token: String::new(),
                claim_expires_at_ms: 0,
                lease_expiries: 0,
                created_at_ms: now_ms,
                tenant_id: tenant_id.trim().to_string(),
            },
            transform,
        )?;
        persist_run_input_snapshot(tx, &preview_id, &bindings, &loaded)?;
        persist_preview_auth(tx, &preview_id, column_allowlists)?;
        return Ok(PreviewGovernedTransformResult {
            preview_id,
            output_schema_json: preview_output_schema_json(&[]),
            rows: Vec::new(),
            inputs,
            error: String::new(),
        });
    }
    let preview_id = new_preview_id();
    let engine_inputs: Vec<TransformInputRows<'_>> = loaded
        .iter()
        .map(|(alias, columns, records)| TransformInputRows {
            alias: alias.as_str(),
            records: records.as_slice(),
            columns: columns.as_slice(),
        })
        .collect();
    let (rows, error) =
        compute_preview_tables(transform, &engine_inputs, now_ms, preview_id.clone())?;
    Ok(PreviewGovernedTransformResult {
        preview_id,
        output_schema_json: preview_schema_from_rows(&rows),
        rows,
        inputs,
        error,
    })
}

fn write_preview_transform_run_tx(
    tx: &Transaction<'_>,
    command: &WriteTransformRunCommand,
    work: TransformWork,
    now_ms: i64,
) -> Result<TransformRun, String> {
    let mut done = work;
    done.status = TRANSFORM_WORK_COMPLETED.into();
    persist_transform_work(tx, &done)?;
    let inputs = snapshot_input_stats(tx, &command.run_id)?;
    let admitted_auth = load_preview_auth(tx, &command.run_id)?;
    let transform = load_admitted_transform(tx, &done)?;
    let quality_error = llm_step_output_error(&transform, &command.rows)
        .or_else(|| {
            evaluate_quality(&command.rows, &transform.quality_rule)
                .err()
                .map(|error| error.message())
        })
        .unwrap_or_default();
    delete_run_input_snapshot(tx, &command.run_id)?;
    let mut result = preview_result_from_writeback(&command.run_id, command, inputs);
    if result.error.is_empty() {
        result.error = quality_error;
    }
    persist_preview_result(tx, &result)?;
    persist_preview_auth(tx, &command.run_id, &admitted_auth)?;
    Ok(preview_writeback_run(&done, command, now_ms))
}

fn apply_streaming_transform_batch_tx(
    tx: &Transaction<'_>,
    batch: &crate::sekai::streaming_transform_apply::StreamingTransformApplyBatch,
    actor: &str,
    now_ms: i64,
) -> Result<
    crate::sekai::streaming_transform_apply::StreamingTransformApplyReceipt,
    crate::sekai::streaming_transform_apply::StreamingApplyError,
> {
    use crate::sekai::streaming_transform_apply::{
        StreamingApplyError, decode_receipt, encode_receipt, map_persist_error, receipt_from_batch,
    };
    if let Some(receipt) = load_streaming_apply_receipt_tx(
        tx,
        &batch.run_id,
        &batch.runtime_id,
        batch.claim_generation,
        &batch.fencing_token,
        &batch.checkpoint,
        now_ms,
    )? {
        return Ok(receipt);
    }
    let receipt = receipt_from_batch(batch, false);
    let receipt_json = encode_receipt(&receipt).map_err(StreamingApplyError::Internal)?;
    match tx.execute(
        "INSERT INTO sekai_streaming_transform_apply
         (run_id, checkpoint, claim_generation, transform_version, receipt_json, created_at_ms)
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            batch.run_id,
            batch.checkpoint,
            batch.claim_generation,
            batch.transform_version,
            receipt_json,
            now_ms
        ],
    ) {
        Ok(_) => {}
        Err(error) if error.to_string().contains("UNIQUE constraint failed") => {
            let raw: String = tx
                .query_row(
                    "SELECT receipt_json FROM sekai_streaming_transform_apply
                     WHERE run_id = ?1 AND checkpoint = ?2",
                    params![batch.run_id, batch.checkpoint],
                    |row| row.get(0),
                )
                .map_err(|error| StreamingApplyError::Internal(error.to_string()))?;
            let mut stored = decode_receipt(&raw).map_err(StreamingApplyError::Internal)?;
            stored.replay = true;
            return Ok(stored);
        }
        Err(error) => return Err(StreamingApplyError::Internal(error.to_string())),
    }
    // Each edit is attributed to the run at this checkpoint (#1690).
    let attribution = crate::sekai::audit::ChangeAttribution::transform(
        &batch.run_id,
        &batch.checkpoint.to_string(),
    );
    let policy_generation = Some(batch.policy_generation.as_str());
    for edit in &batch.edits {
        if edit.create {
            crate::sekai::audit::insert_created_object_in(
                tx,
                &edit.object,
                actor,
                policy_generation,
                &attribution,
            )
            .map_err(map_persist_error)?;
        } else {
            let previous = crate::sekai::audit::update_object_in(
                tx,
                &edit.object,
                edit.expected.as_ref(),
                actor,
                policy_generation,
                &attribution,
            )
            .map_err(map_persist_error)?;
            if previous.is_none() {
                return Err(StreamingApplyError::FailedPrecondition(format!(
                    "object {} not found",
                    edit.object.id
                )));
            }
        }
    }
    Ok(receipt)
}

fn load_streaming_apply_receipt_tx(
    tx: &Transaction<'_>,
    run_id: &str,
    runtime_id: &str,
    claim_generation: i64,
    fencing_token: &str,
    checkpoint: &str,
    now_ms: i64,
) -> Result<
    Option<crate::sekai::streaming_transform_apply::StreamingTransformApplyReceipt>,
    crate::sekai::streaming_transform_apply::StreamingApplyError,
> {
    use crate::sekai::streaming_transform_apply::{StreamingApplyError, decode_receipt};
    let work = load_transform_work(tx, run_id)
        .map_err(StreamingApplyError::Internal)?
        .ok_or_else(|| StreamingApplyError::NotFound("transform work not found".into()))?;
    if !transform_claim_fence_matches(&work, runtime_id, claim_generation, fencing_token, now_ms) {
        return Err(StreamingApplyError::FailedPrecondition(
            STALE_TRANSFORM_CLAIM.into(),
        ));
    }
    tx.query_row(
        "SELECT receipt_json FROM sekai_streaming_transform_apply
         WHERE run_id = ?1 AND checkpoint = ?2",
        params![run_id, checkpoint],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(|error| StreamingApplyError::Internal(error.to_string()))?
    .map(|raw| {
        let mut receipt = decode_receipt(&raw).map_err(StreamingApplyError::Internal)?;
        receipt.replay = true;
        Ok(receipt)
    })
    .transpose()
}

fn write_transform_run_tx(
    tx: &Transaction<'_>,
    command: &WriteTransformRunCommand,
    now_ms: i64,
) -> Result<TransformRun, String> {
    let work = load_transform_work(tx, &command.run_id)?.ok_or("transform work not found")?;
    if work.status == TRANSFORM_WORK_COMPLETED {
        if !transform_completed_write_matches(
            &work,
            &command.runtime_id,
            command.claim_generation,
            &command.fencing_token,
        ) {
            return Err(STALE_TRANSFORM_CLAIM.into());
        }
        if is_preview_id(&command.run_id) {
            return Ok(preview_writeback_run(&work, command, now_ms));
        }
        return load_transform_run(tx, &command.run_id)?
            .ok_or_else(|| "transform run not found".into());
    }
    if !transform_claim_fence_matches(
        &work,
        &command.runtime_id,
        command.claim_generation,
        &command.fencing_token,
        now_ms,
    ) {
        return Err(STALE_TRANSFORM_CLAIM.into());
    }
    if is_preview_id(&command.run_id) {
        return write_preview_transform_run_tx(tx, command, work, now_ms);
    }
    let transform = load_admitted_transform(tx, &work)?;
    let mut run = load_transform_run(tx, &command.run_id)?.ok_or("transform run not found")?;
    let keys = load_dataset_partition_keys(tx, &transform.output_dataset_id)?;
    let partition_commit = if command.quarantined {
        None
    } else if command.replaced_partitions.is_empty() {
        if dataset_digest(&keys, &command.rows) != command.output_digest {
            return Err(TRANSFORM_DIGEST_MISMATCH.into());
        }
        None
    } else {
        let live_rows = live_output_rows(tx, &transform.output_dataset_id)?;
        Some(prepare_partition_commit(
            &keys,
            &live_rows,
            &command.replaced_partitions,
            &command.output_digest,
        )?)
    };
    let quality_rows = partition_commit
        .as_ref()
        .map(|commit| commit.merged_rows.as_slice())
        .unwrap_or(command.rows.as_slice());
    // A model step's reply that is not its declared type quarantines the
    // run before any quality rule (#3025).
    let quality_error = llm_step_output_error(&transform, &command.rows).or_else(|| {
        evaluate_quality(quality_rows, &transform.quality_rule)
            .err()
            .map(|error| error.message())
    });
    // An ad-hoc run's output over the plane budget fails the run and writes
    // nothing; it keeps no checkpoint and fires nothing downstream (ADR 0138).
    let adhoc = run.trigger_cause == crate::sekai::adhoc_transform::TRANSFORM_TRIGGER_ADHOC;
    let quality_error = quality_error.or_else(|| {
        (adhoc && !command.quarantined)
            .then(|| {
                crate::sekai::adhoc_transform::OutputBudget::default()
                    .admit(quality_rows)
                    .err()
            })
            .flatten()
    });
    let quarantined = command.quarantined || quality_error.is_some();
    let output_object_id = load_dataset_object_id(tx, &transform.output_dataset_id)?;
    if quarantined {
        run.quarantined = true;
        run.quality_rule = quality_error.unwrap_or_else(|| {
            if command.quality_rule.trim().is_empty() {
                transform.quality_rule.clone()
            } else {
                command.quality_rule.clone()
            }
        });
        run.rows_out = 0;
        run.output_digest = live_output_digest(tx, &transform.output_dataset_id)?;
        let lattice = load_lattice(tx, &transform.namespace)?;
        let live_output = load_object_marking_token(tx, &output_object_id)?;
        run.markings_out =
            fold_live_output_marking(lattice.as_ref(), &run.markings_out, live_output.as_deref())?;
        require_bound_output_for_markings(&output_object_id, &run.markings_out)?;
        run.dispatch_status = TRANSFORM_WORK_COMPLETED.into();
        run.engine = work.engine.clone();
        run.runtime_image = work.runtime_image.clone();
        persist_transform_run(tx, &run)?;
        let mut done = work;
        done.status = TRANSFORM_WORK_COMPLETED.into();
        persist_transform_work(tx, &done)?;
        persist_transform_usage_pending_tx(tx, &run.run_id, &done.tenant_id, now_ms)?;
        let compute_ms = compute_since_claim(tx, &run.run_id, now_ms)?;
        record_run_finish(tx, &run.run_id, now_ms, compute_ms)?;
        delete_run_input_snapshot(tx, &run.run_id)?;
        if !adhoc {
            after_run_committed_tx(tx, &transform, &run, now_ms)?;
        }
        return Ok(run);
    }
    let live = match load_checkpoint(tx, &transform.namespace, &transform.transform_id)? {
        Some(((_, live_run_id, _), _)) if !adhoc && !live_run_id.is_empty() => {
            load_transform_run(tx, &live_run_id)?
        }
        _ => None,
    };
    bind_isolated_write_lineage(&mut run, live.as_ref())?;
    let lattice = load_lattice(tx, &transform.namespace)?;
    let live_output = load_object_marking_token(tx, &output_object_id)?;
    run.markings_out =
        fold_live_output_marking(lattice.as_ref(), &run.markings_out, live_output.as_deref())?;
    require_bound_output_for_markings(&output_object_id, &run.markings_out)?;
    // Each model the run trained is published with the output it commits,
    // under its final marking (#3021); an ad-hoc run publishes none.
    if !adhoc {
        for version in
            crate::db::model_version_store::run_model_outputs(&transform, &run, command, now_ms)?
        {
            crate::db::model_version_store::insert_model_version_sqlite(tx, &version)?;
        }
    }
    if let Some(commit) = partition_commit {
        replace_output_partitions(tx, &transform.output_dataset_id, &commit.replacements)?;
        run.output_digest = commit.envelope_digest.clone();
        run.rows_out = commit.merged_rows.len() as i32;
        run.output_partitions = commit.written;
        bind_receipts_to_dataset(&mut run.output_partitions, &transform.output_dataset_id);
    } else {
        tx.execute(
            "DELETE FROM sekai_dataset_rows WHERE dataset_id = ?1",
            params![transform.output_dataset_id],
        )
        .map_err(|error| error.to_string())?;
        append_output_rows(tx, &transform.output_dataset_id, &command.rows)?;
        run.output_digest = dataset_digest(&keys, &command.rows);
        run.rows_out = command.rows.len() as i32;
        run.output_partitions = if keys.is_empty() {
            Vec::new()
        } else {
            partition_records(&keys, &command.rows, &transform.output_dataset_id)
        };
    }
    run.quarantined = false;
    run.dispatch_status = TRANSFORM_WORK_COMPLETED.into();
    run.engine = work.engine.clone();
    run.runtime_image = work.runtime_image.clone();
    stamp_object_marking(tx, &output_object_id, &run, now_ms)?;
    persist_transform_run(tx, &run)?;
    let compute_ms = compute_since_claim(tx, &run.run_id, now_ms)?;
    record_run_finish(tx, &run.run_id, now_ms, compute_ms)?;
    record_run_output_version(tx, &run.run_id, &transform.output_dataset_id)?;
    if adhoc {
        tx.execute(
            "UPDATE sekai_datasets SET columns = ?2 WHERE id = ?1",
            params![
                transform.output_dataset_id,
                crate::sekai::adhoc_transform::scratch_columns(&command.rows)
            ],
        )
        .map_err(|error| error.to_string())?;
    } else {
        tx.execute(
        "INSERT OR REPLACE INTO sekai_governed_transform_checkpoint
         (namespace, transform_id, definition_digest, last_input_row_id, live_run_id, live_output_digest)
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            transform.namespace,
            transform.transform_id,
            transform.definition_digest,
            run.last_input_row_id,
            run.run_id,
            run.output_digest
        ],
    )
    .map_err(|error| error.to_string())?;
    }
    let mut done = work;
    done.status = TRANSFORM_WORK_COMPLETED.into();
    persist_transform_work(tx, &done)?;
    persist_transform_usage_pending_tx(tx, &run.run_id, &done.tenant_id, now_ms)?;
    delete_run_input_snapshot(tx, &run.run_id)?;
    if !adhoc {
        after_run_committed_tx(tx, &transform, &run, now_ms)?;
    }
    Ok(run)
}

fn map_transform_work(row: &rusqlite::Row<'_>) -> rusqlite::Result<TransformWork> {
    Ok(TransformWork {
        run_id: row.get(0)?,
        namespace: row.get(1)?,
        transform_id: row.get(2)?,
        definition_digest: row.get(3)?,
        engine: row.get(4)?,
        runtime_image: row.get(5)?,
        status: row.get(6)?,
        claim_owner: row.get(7)?,
        claim_generation: row.get(8)?,
        fencing_token: row.get(9)?,
        claim_expires_at_ms: row.get(10)?,
        lease_expiries: row.get(11)?,
        created_at_ms: row.get(12)?,
        tenant_id: row.get(13)?,
    })
}

fn load_transform_work(
    tx: &Transaction<'_>,
    run_id: &str,
) -> Result<Option<TransformWork>, String> {
    tx.query_row(
        "SELECT run_id, namespace, transform_id, definition_digest, engine, runtime_image,
                status, claim_owner, claim_generation, fencing_token, claim_expires_at_ms,
                lease_expiries, created_at_ms, tenant_id
         FROM sekai_transform_work WHERE run_id = ?1",
        params![run_id],
        map_transform_work,
    )
    .optional()
    .map_err(|error| error.to_string())
}

fn load_transform_run(tx: &Transaction<'_>, run_id: &str) -> Result<Option<TransformRun>, String> {
    tx.query_row(
        "SELECT run_id, namespace, transform_id, definition_digest, input_digest, output_digest,
                last_input_row_id, incremental, quarantined, quality_rule, rows_in, rows_out,
                lineage_parent, created_at_ms, markings_in, markings_out,
                profile, engine, runtime_image, dispatch_status, trigger_cause, trigger_ref,
                        input_partitions, output_partitions, input_versions
         FROM sekai_governed_transform_run WHERE run_id = ?1",
        params![run_id],
        map_transform_run,
    )
    .optional()
    .map_err(|error| error.to_string())
}

fn persist_admitted_transform_work(
    tx: &Transaction<'_>,
    work: &TransformWork,
    transform: &GovernedTransform,
) -> Result<(), String> {
    let json = serde_json::to_string(transform).map_err(|error| error.to_string())?;
    upsert_transform_work(tx, work, &json)
}

fn persist_transform_work(tx: &Transaction<'_>, work: &TransformWork) -> Result<(), String> {
    upsert_transform_work(tx, work, "")
}

fn carry_transform_quota_request_admission(
    tx: &Transaction<'_>,
    run_id: &str,
    claim_generation: i64,
) -> Result<(), String> {
    tx.execute(
        "INSERT INTO sekai_transform_quota_hold
            (run_id, tenant_id, reserved_concurrency, claim_generation, quota_scope)
         SELECT run_id, tenant_id, 0, ?2, quota_scope
         FROM sekai_transform_quota_hold
         WHERE run_id = ?1 AND claim_generation < ?2
         ORDER BY reserved_concurrency DESC, claim_generation DESC
         LIMIT 1
         ON CONFLICT(run_id, claim_generation) DO NOTHING",
        params![run_id, claim_generation],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

fn upsert_transform_work(
    tx: &Transaction<'_>,
    work: &TransformWork,
    definition_json: &str,
) -> Result<(), String> {
    tx.execute(
        "INSERT INTO sekai_transform_work
         (run_id, namespace, transform_id, definition_digest, definition_json, engine, runtime_image, status,
          claim_owner, claim_generation, fencing_token, claim_expires_at_ms, lease_expiries, created_at_ms, tenant_id)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
         ON CONFLICT(run_id) DO UPDATE SET
            status = excluded.status,
            claim_owner = excluded.claim_owner,
            claim_generation = excluded.claim_generation,
            fencing_token = excluded.fencing_token,
            claim_expires_at_ms = excluded.claim_expires_at_ms,
            lease_expiries = excluded.lease_expiries",
        params![
            work.run_id,
            work.namespace,
            work.transform_id,
            work.definition_digest,
            definition_json,
            work.engine,
            work.runtime_image,
            work.status,
            work.claim_owner,
            work.claim_generation,
            work.fencing_token,
            work.claim_expires_at_ms,
            work.lease_expiries,
            work.created_at_ms,
            work.tenant_id
        ],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

/// Records `reader` for a definition, or clears it when `None`.
fn write_transform_reader_tx(
    conn: &rusqlite::Connection,
    namespace: &str,
    transform_id: &str,
    reader: Option<&str>,
    definition_digest: &str,
) -> Result<(), String> {
    match reader {
        Some(principal) => conn.execute(
            "INSERT INTO sekai_transform_reader (namespace, transform_id, principal, definition_digest)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (namespace, transform_id) DO UPDATE SET
                principal = excluded.principal, definition_digest = excluded.definition_digest",
            params![namespace, transform_id, principal, definition_digest],
        ),
        None => conn.execute(
            "DELETE FROM sekai_transform_reader WHERE namespace = ?1 AND transform_id = ?2",
            params![namespace, transform_id],
        ),
    }
    .map(|_| ())
    .map_err(|error| error.to_string())
}

fn persist_transform_quota_owner_tx(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
    tenant_id: &str,
) -> Result<(), String> {
    let tenant_id = tenant_id.trim();
    // Community/admin Put has no tenant. Keep the submitting owner so later
    // ticks, runs, and isolated enqueue still meter that tenant.
    if tenant_id.is_empty() {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO sekai_transform_quota_owner (namespace, transform_id, tenant_id)
         VALUES (?1,?2,?3)
         ON CONFLICT(namespace, transform_id) DO UPDATE SET tenant_id = excluded.tenant_id",
        params![namespace, transform_id, tenant_id],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

fn load_transform_quota_owner_tx(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
) -> Result<String, String> {
    tx.query_row(
        "SELECT tenant_id FROM sekai_transform_quota_owner
         WHERE namespace = ?1 AND transform_id = ?2",
        params![namespace, transform_id],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map(|value| value.unwrap_or_default())
    .map_err(|error| error.to_string())
}

fn snapshot_input_stats(
    tx: &Transaction<'_>,
    run_id: &str,
) -> Result<Vec<PreviewInputStat>, String> {
    let mut stmt = tx
        .prepare(
            "SELECT alias, dataset_id, COUNT(*)
             FROM sekai_transform_run_input
             WHERE run_id = ?1
               AND alias != ?2
               AND alias != ?3
             GROUP BY alias, dataset_id
             ORDER BY alias",
        )
        .map_err(|error| error.to_string())?;
    let mapped = stmt
        .query_map(
            params![run_id, PREVIEW_RESULT_ALIAS, PREVIEW_AUTH_ALIAS],
            |row| {
                Ok(PreviewInputStat {
                    alias: row.get(0)?,
                    dataset_id: row.get(1)?,
                    rows_read: row.get(2)?,
                })
            },
        )
        .map_err(|error| error.to_string())?;
    mapped
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())
}

fn persist_preview_auth(
    tx: &Transaction<'_>,
    preview_id: &str,
    column_allowlists: &HashMap<String, Vec<String>>,
) -> Result<(), String> {
    let values_json =
        serde_json::to_string(column_allowlists).map_err(|error| error.to_string())?;
    tx.execute(
        "INSERT INTO sekai_transform_run_input
         (run_id, alias, dataset_id, row_id, values_json, partition_key)
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![preview_id, PREVIEW_AUTH_ALIAS, "", 0i64, values_json, ""],
    )
    .map_err(|error| error.to_string())?;
    Ok(())
}

fn load_preview_auth(
    conn: &rusqlite::Connection,
    preview_id: &str,
) -> Result<HashMap<String, Vec<String>>, String> {
    let json: Result<String, rusqlite::Error> = conn.query_row(
        "SELECT values_json FROM sekai_transform_run_input
         WHERE run_id = ?1 AND alias = ?2 AND row_id = 0",
        params![preview_id, PREVIEW_AUTH_ALIAS],
        |row| row.get(0),
    );
    match json {
        Ok(values_json) => serde_json::from_str(&values_json).map_err(|error| error.to_string()),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(HashMap::new()),
        Err(error) => Err(error.to_string()),
    }
}

fn persist_preview_result(
    tx: &Transaction<'_>,
    result: &PreviewGovernedTransformResult,
) -> Result<(), String> {
    let meta = serde_json::json!({
        "output_schema_json": result.output_schema_json,
        "error": result.error,
        "inputs": result.inputs,
    });
    let meta_json = serde_json::to_string(&meta).map_err(|error| error.to_string())?;
    tx.execute(
        "INSERT INTO sekai_transform_run_input
         (run_id, alias, dataset_id, row_id, values_json, partition_key)
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            result.preview_id,
            PREVIEW_RESULT_ALIAS,
            "",
            0i64,
            meta_json,
            ""
        ],
    )
    .map_err(|error| error.to_string())?;
    for (idx, row) in result.rows.iter().enumerate() {
        let values_json = serde_json::to_string(row).map_err(|error| error.to_string())?;
        let row_id = i64::try_from(idx + 1).unwrap_or(i64::MAX);
        tx.execute(
            "INSERT INTO sekai_transform_run_input
             (run_id, alias, dataset_id, row_id, values_json, partition_key)
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                result.preview_id,
                PREVIEW_RESULT_ALIAS,
                "",
                row_id,
                values_json,
                ""
            ],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn load_preview_result(
    conn: &rusqlite::Connection,
    preview_id: &str,
) -> Result<Option<PreviewGovernedTransformResult>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT row_id, values_json FROM sekai_transform_run_input
             WHERE run_id = ?1 AND alias = ?2
             ORDER BY row_id",
        )
        .map_err(|error| error.to_string())?;
    let mapped = stmt
        .query_map(params![preview_id, PREVIEW_RESULT_ALIAS], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|error| error.to_string())?;
    let collected = mapped
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    if collected.is_empty() {
        return Ok(None);
    }
    let mut output_schema_json = String::new();
    let mut error = String::new();
    let mut inputs = Vec::new();
    let mut rows = Vec::new();
    for (row_id, values_json) in collected {
        if row_id == 0 {
            let meta: serde_json::Value =
                serde_json::from_str(&values_json).map_err(|error| error.to_string())?;
            output_schema_json = meta
                .get("output_schema_json")
                .and_then(|value| value.as_str())
                .unwrap_or_default()
                .to_string();
            error = meta
                .get("error")
                .and_then(|value| value.as_str())
                .unwrap_or_default()
                .to_string();
            if let Some(value) = meta.get("inputs") {
                inputs = serde_json::from_value(value.clone()).unwrap_or_default();
            }
        } else {
            rows.push(serde_json::from_str(&values_json).map_err(|error| error.to_string())?);
        }
    }
    Ok(Some(PreviewGovernedTransformResult {
        preview_id: preview_id.to_string(),
        output_schema_json,
        rows,
        inputs,
        error,
    }))
}

fn persist_run_input_snapshot(
    tx: &Transaction<'_>,
    run_id: &str,
    bindings: &[(String, String)],
    loaded: &[(String, Vec<String>, Vec<DatasetRowRecord>)],
) -> Result<(), String> {
    // Snapshot is the admitted pin: persist the full loaded set, not a stream.
    // Datasets come first, one per binding; object sets follow, recorded
    // under their pin key and unpartitioned (ADR 0140).
    for (index, (alias, _, records)) in loaded.iter().enumerate() {
        let (dataset_id, keys) = match bindings.get(index) {
            Some((_, dataset_id)) => (
                dataset_id.clone(),
                load_dataset_partition_keys(tx, dataset_id)?,
            ),
            None => (
                format!("{}{alias}", crate::sekai::object_set_input::PIN_PREFIX),
                Vec::new(),
            ),
        };
        for (row_id, values) in records {
            let values_json = serde_json::to_string(values).map_err(|error| error.to_string())?;
            let partition_key = partition_value(&keys, values);
            tx.execute(
                "INSERT INTO sekai_transform_run_input
                 (run_id, alias, dataset_id, row_id, values_json, partition_key)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    run_id,
                    alias,
                    dataset_id,
                    row_id,
                    values_json,
                    partition_key
                ],
            )
            .map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

/// Registered labels; an unregistered runtime has none.
fn load_transform_runtime_labels(
    tx: &Transaction<'_>,
    namespace: &str,
    runtime_id: &str,
) -> Result<BTreeMap<String, String>, String> {
    Ok(load_registered_runtime_labels(tx, namespace, runtime_id)?.unwrap_or_default())
}

fn load_registered_runtime_labels(
    tx: &Transaction<'_>,
    namespace: &str,
    runtime_id: &str,
) -> Result<Option<BTreeMap<String, String>>, String> {
    let json: Option<String> = tx
        .query_row(
            "SELECT labels_json FROM sekai_transform_runtime
             WHERE namespace = ?1 AND runtime_id = ?2",
            params![namespace, runtime_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| error.to_string())?;
    json.map(|json| serde_json::from_str(&json).map_err(|error| error.to_string()))
        .transpose()
}

fn load_work_definition_json(tx: &Transaction<'_>, run_id: &str) -> Result<String, String> {
    tx.query_row(
        "SELECT definition_json FROM sekai_transform_work WHERE run_id = ?1",
        params![run_id],
        |row| row.get(0),
    )
    .map_err(|error| error.to_string())
}

fn load_admitted_transform(
    tx: &Transaction<'_>,
    work: &TransformWork,
) -> Result<GovernedTransform, String> {
    let json: String = tx
        .query_row(
            "SELECT definition_json FROM sekai_transform_work WHERE run_id = ?1",
            params![work.run_id],
            |row| row.get(0),
        )
        .map_err(|error| error.to_string())?;
    parse_admitted_definition(&json, &work.definition_digest)
}

fn parse_admitted_definition(
    json: &str,
    definition_digest: &str,
) -> Result<GovernedTransform, String> {
    if json.trim().is_empty() {
        return Err(TRANSFORM_DEFINITION_CHANGED.into());
    }
    let transform: GovernedTransform =
        serde_json::from_str(json).map_err(|_| TRANSFORM_DEFINITION_CHANGED.to_string())?;
    if transform.definition_digest != definition_digest {
        return Err(TRANSFORM_DEFINITION_CHANGED.into());
    }
    Ok(transform)
}

#[allow(clippy::too_many_arguments)]
fn load_run_input_snapshot(
    tx: &Transaction<'_>,
    run_id: &str,
    alias: &str,
    after_alias: &str,
    after_row_id: i64,
    limit: i64,
    partition_key: Option<&str>,
    max_bytes: i64,
) -> Result<Vec<TransformRunInputRow>, String> {
    let cap = if limit <= 0 { 1_000 } else { limit.min(5_000) };
    let wanted = alias.trim();
    if wanted == PREVIEW_RESULT_ALIAS || wanted == PREVIEW_AUTH_ALIAS {
        return Ok(Vec::new());
    }
    let (wanted_partition, has_selector) = match partition_key {
        Some(key) => (key, 1i64),
        None => ("", 0i64),
    };
    // Empty alias walks every input in (alias, row_id) order. Continue with
    // after_alias + after_row_id from the last row. Named alias stays per input.
    // Unset selector (?6 = 0) reads every partition; empty string is an identity.
    let mut stmt = if wanted.is_empty() {
        tx.prepare(
            "SELECT alias, dataset_id, row_id, values_json, partition_key
             FROM sekai_transform_run_input
             WHERE run_id = ?1
               AND alias != ?7
               AND alias != ?8
               AND (?6 = 0 OR partition_key = ?5)
               AND (alias > ?2 OR (alias = ?2 AND row_id > ?3))
             ORDER BY alias, row_id
             LIMIT ?4",
        )
        .map_err(|error| error.to_string())?
    } else {
        tx.prepare(
            "SELECT alias, dataset_id, row_id, values_json, partition_key
             FROM sekai_transform_run_input
             WHERE run_id = ?1 AND alias = ?2 AND row_id > ?3
               AND (?6 = 0 OR partition_key = ?5)
             ORDER BY row_id
             LIMIT ?4",
        )
        .map_err(|error| error.to_string())?
    };
    let mapped = if wanted.is_empty() {
        stmt.query_map(
            params![
                run_id,
                after_alias.trim(),
                after_row_id,
                cap,
                wanted_partition,
                has_selector,
                PREVIEW_RESULT_ALIAS,
                PREVIEW_AUTH_ALIAS
            ],
            map_snapshot_row,
        )
        .map_err(|error| error.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?
    } else {
        stmt.query_map(
            params![
                run_id,
                wanted,
                after_row_id,
                cap,
                wanted_partition,
                has_selector
            ],
            map_snapshot_row,
        )
        .map_err(|error| error.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?
    };
    let rows = mapped
        .into_iter()
        .map(parse_snapshot_row)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(trim_page_to_bytes(rows, max_bytes))
}

fn map_snapshot_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(String, String, i64, String, String)> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get::<_, String>(4).unwrap_or_default(),
    ))
}

fn parse_snapshot_row(
    row: (String, String, i64, String, String),
) -> Result<TransformRunInputRow, String> {
    let (alias, dataset_id, row_id, values_json, partition_key) = row;
    Ok(TransformRunInputRow {
        alias,
        dataset_id,
        row_id,
        values: serde_json::from_str(&values_json).map_err(|error| error.to_string())?,
        partition_key,
    })
}

fn delete_run_input_snapshot(tx: &Transaction<'_>, run_id: &str) -> Result<(), String> {
    tx.execute(
        "DELETE FROM sekai_transform_run_input WHERE run_id = ?1",
        params![run_id],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

fn persist_transform_run(tx: &Transaction<'_>, run: &TransformRun) -> Result<(), String> {
    let output_partitions = encode_partition_json(&run.output_partitions)?;
    tx.execute(
        "UPDATE sekai_governed_transform_run SET
            output_digest = ?2, last_input_row_id = ?3, incremental = ?4, quarantined = ?5,
            quality_rule = ?6, rows_in = ?7, rows_out = ?8, lineage_parent = ?9,
            markings_in = ?10, markings_out = ?11, profile = ?12, engine = ?13,
            runtime_image = ?14, dispatch_status = ?15, trigger_cause = ?16, trigger_ref = ?17,
            output_partitions = ?18
         WHERE run_id = ?1",
        params![
            run.run_id,
            run.output_digest,
            run.last_input_row_id,
            i64::from(run.incremental),
            i64::from(run.quarantined),
            run.quality_rule,
            run.rows_in,
            run.rows_out,
            run.lineage_parent,
            run.markings_in,
            run.markings_out,
            run.profile,
            run.engine,
            run.runtime_image,
            run.dispatch_status,
            run.trigger_cause,
            run.trigger_ref,
            output_partitions
        ],
    )
    .map_err(|error| error.to_string())?;
    crate::db::receipt_chain::append_transform_run_chain(tx, run)
}

/// When an isolated run's latest claim began (#1651), for its compute time.
fn record_run_claimed(
    tx: &Transaction<'_>,
    run_id: &str,
    claimed_at_ms: i64,
) -> Result<(), String> {
    tx.execute(
        "INSERT INTO sekai_transform_run_finish (run_id, claimed_at_ms) VALUES (?1, ?2)
         ON CONFLICT(run_id) DO UPDATE SET claimed_at_ms = excluded.claimed_at_ms",
        params![run_id, claimed_at_ms],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

/// Records that a run finished at `finished_at_ms` (#1651), with its
/// measured compute time, or `None` when it never computed (failed,
/// refused, cancelled).
fn record_run_finish(
    tx: &Transaction<'_>,
    run_id: &str,
    finished_at_ms: i64,
    compute_ms: Option<i64>,
) -> Result<(), String> {
    tx.execute(
        "INSERT INTO sekai_transform_run_finish (run_id, finished_at_ms, compute_ms)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(run_id) DO UPDATE SET
            finished_at_ms = excluded.finished_at_ms,
            compute_ms = excluded.compute_ms",
        params![run_id, finished_at_ms, compute_ms],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

/// Records the output version a run that wrote its output left (#1795): the
/// output's latest version, read in the run's transaction after the write,
/// so it is the run's own. A shadow diffs against it.
fn record_run_output_version(
    tx: &Transaction<'_>,
    run_id: &str,
    output_dataset_id: &str,
) -> Result<(), String> {
    tx.execute(
        "UPDATE sekai_transform_run_finish SET output_version_id = (
            SELECT version_id FROM sekai_dataset_versions
            WHERE dataset_id = ?2 ORDER BY seq DESC LIMIT 1)
         WHERE run_id = ?1",
        params![run_id, output_dataset_id],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

/// An in-process run that started computing at `started` finishes now, by
/// the wall clock, after the measured compute time.
fn record_in_process_finish(
    tx: &Transaction<'_>,
    run_id: &str,
    started: std::time::Instant,
) -> Result<(), String> {
    let compute_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let finished_at_ms = chrono::Utc::now().timestamp_millis();
    record_run_finish(tx, run_id, finished_at_ms, Some(compute_ms))
}

/// Compute time of an isolated run finishing at `now_ms`: since its claim.
fn compute_since_claim(
    tx: &Transaction<'_>,
    run_id: &str,
    now_ms: i64,
) -> Result<Option<i64>, String> {
    tx.query_row(
        "SELECT claimed_at_ms FROM sekai_transform_run_finish WHERE run_id = ?1",
        params![run_id],
        |row| row.get::<_, Option<i64>>(0),
    )
    .optional()
    .map(|claimed| {
        claimed
            .flatten()
            .map(|claimed| now_ms.saturating_sub(claimed).max(0))
    })
    .map_err(|error| error.to_string())
}

pub fn stamp_run_dispatch(tx: &Transaction<'_>, run_id: &str, status: &str) -> Result<(), String> {
    tx.execute(
        "UPDATE sekai_governed_transform_run SET dispatch_status = ?2 WHERE run_id = ?1",
        params![run_id, status],
    )
    .map_err(|error| error.to_string())?;
    let Some(run) = load_transform_run(tx, run_id)? else {
        return Ok(());
    };
    crate::db::receipt_chain::append_transform_run_chain(tx, &run)
}

pub fn load_transform(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
) -> Result<Option<GovernedTransform>, String> {
    tx.query_row(
        "SELECT definition_json FROM sekai_governed_transform
         WHERE namespace = ?1 AND transform_id = ?2",
        params![namespace, transform_id],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(|error| error.to_string())?
    .map(|json| serde_json::from_str(&json).map_err(|error| error.to_string()))
    .transpose()
}

pub fn dataset_exists(tx: &Transaction<'_>, dataset_id: &str) -> Result<bool, String> {
    tx.query_row(
        "SELECT 1 FROM sekai_datasets WHERE id = ?1",
        params![dataset_id],
        |_| Ok(()),
    )
    .optional()
    .map(|row| row.is_some())
    .map_err(|error| error.to_string())
}

pub fn load_checkpoint(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
) -> Result<
    Option<(
        crate::sekai::governed_transform::TransformCheckpoint,
        String,
    )>,
    String,
> {
    tx.query_row(
        "SELECT last_input_row_id, live_run_id, live_output_digest, definition_digest
         FROM sekai_governed_transform_checkpoint
         WHERE namespace = ?1 AND transform_id = ?2",
        params![namespace, transform_id],
        |row| Ok(((row.get(0)?, row.get(1)?, row.get(2)?), row.get(3)?)),
    )
    .optional()
    .map_err(|error| error.to_string())
}

fn list_preview_row_records(
    tx: &Transaction<'_>,
    dataset_id: &str,
    cap: usize,
    mut budget: Option<&mut InputLoadBudget>,
) -> Result<Vec<DatasetRowRecord>, String> {
    let limit = i64::try_from(cap).unwrap_or(i64::MAX);
    let mut stmt = tx
        .prepare(
            "SELECT id, data FROM sekai_dataset_rows
             WHERE dataset_id = ?1
             ORDER BY id
             LIMIT ?2",
        )
        .map_err(|error| error.to_string())?;
    let mut rows_iter = stmt
        .query(params![dataset_id, limit])
        .map_err(|error| error.to_string())?;
    let mut results = Vec::new();
    while let Some(row) = rows_iter.next().map_err(|error| error.to_string())? {
        let id: i64 = row.get(0).map_err(|error| error.to_string())?;
        let data = match row.get_ref(1).map_err(|error| error.to_string())? {
            rusqlite::types::ValueRef::Text(bytes) | rusqlite::types::ValueRef::Blob(bytes) => {
                bytes
            }
            rusqlite::types::ValueRef::Null => b"{}",
            other => {
                return Err(format!("corrupt dataset row for {dataset_id:?}: {other:?}"));
            }
        };
        if let Some(budget) = budget.as_mut()
            && !budget.allow_encoded(data.len() as u64)
        {
            break;
        }
        let map: HashMap<String, String> = serde_json::from_slice(data)
            .map_err(|error| format!("corrupt dataset row for {dataset_id:?}: {error}"))?;
        if let Some(budget) = budget.as_mut()
            && !budget.charge(&map)
        {
            break;
        }
        results.push((id, map));
    }
    Ok(results)
}

pub fn list_row_records_after(
    tx: &Transaction<'_>,
    dataset_id: &str,
    after_id: i64,
    mut budget: Option<&mut InputLoadBudget>,
) -> Result<Vec<DatasetRowRecord>, String> {
    let mut stmt = tx
        .prepare(
            "SELECT id, data FROM sekai_dataset_rows
             WHERE dataset_id = ?1 AND id > ?2
             ORDER BY id",
        )
        .map_err(|error| error.to_string())?;
    let mut rows_iter = stmt
        .query(params![dataset_id, after_id])
        .map_err(|error| error.to_string())?;
    let mut results = Vec::new();
    while let Some(row) = rows_iter.next().map_err(|error| error.to_string())? {
        let id: i64 = row.get(0).map_err(|error| error.to_string())?;
        let data = match row.get_ref(1).map_err(|error| error.to_string())? {
            rusqlite::types::ValueRef::Text(bytes) | rusqlite::types::ValueRef::Blob(bytes) => {
                bytes
            }
            rusqlite::types::ValueRef::Null => b"{}",
            other => {
                return Err(format!("corrupt dataset row for {dataset_id:?}: {other:?}"));
            }
        };
        if let Some(budget) = budget.as_mut()
            && !budget.allow_encoded(data.len() as u64)
        {
            break;
        }
        let map: HashMap<String, String> = serde_json::from_slice(data)
            .map_err(|error| format!("corrupt dataset row for {dataset_id:?}: {error}"))?;
        if let Some(budget) = budget.as_mut()
            && !budget.charge(&map)
        {
            break;
        }
        results.push((id, map));
    }
    Ok(results)
}

#[allow(clippy::too_many_arguments)]
fn persist_computed_output(
    tx: &Transaction<'_>,
    transform: &GovernedTransform,
    bindings: &[(String, String)],
    loaded: &[(String, Vec<String>, Vec<DatasetRowRecord>)],
    incremental: bool,
    checkpoint: Option<&crate::sekai::governed_transform::TransformCheckpoint>,
    output_rows: &[HashMap<String, String>],
    run: &mut TransformRun,
) -> Result<(), String> {
    let keys = load_dataset_partition_keys(tx, &transform.output_dataset_id)?;
    run.input_partitions = input_receipts_from_loaded(tx, bindings, loaded)?;
    run.input_versions = input_version_pins(tx, bindings, run.created_at_ms, true)?;
    if keys.is_empty() {
        if !incremental {
            tx.execute(
                "DELETE FROM sekai_dataset_rows WHERE dataset_id = ?1",
                params![transform.output_dataset_id],
            )
            .map_err(|error| error.to_string())?;
        }
        append_output_rows(tx, &transform.output_dataset_id, output_rows)?;
        run.output_digest = if incremental {
            checkpoint
                .and_then(|checkpoint| fold_output_digest(&checkpoint.2, output_rows))
                .ok_or_else(|| "checkpoint digest encoding is not current".to_string())?
        } else {
            rows_digest(output_rows)
        };
        return Ok(());
    }
    if incremental {
        append_output_rows(tx, &transform.output_dataset_id, output_rows)?;
    } else {
        tx.execute(
            "DELETE FROM sekai_dataset_rows WHERE dataset_id = ?1",
            params![transform.output_dataset_id],
        )
        .map_err(|error| error.to_string())?;
        append_output_rows(tx, &transform.output_dataset_id, output_rows)?;
        run.output_partitions = partition_records(&keys, output_rows, &transform.output_dataset_id);
    }
    let live = live_output_rows(tx, &transform.output_dataset_id)?;
    if incremental {
        run.output_partitions = receipts_for_touched_partitions(
            &keys,
            &live,
            output_rows,
            &transform.output_dataset_id,
        );
    }
    run.output_digest = dataset_digest(&keys, &live);
    Ok(())
}

/// The version each input dataset is at, read in the run's transaction: the
/// rows the run read are exactly that version's (#1794). A populated dataset
/// with no version history (upgrade before versioning) is snapshotted here so
/// the pin is replayable; an empty unversioned input stays `unversioned`.
fn input_version_pins(
    tx: &Transaction<'_>,
    bindings: &[(String, String)],
    now_ms: i64,
    snapshot_legacy: bool,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    bindings
        .iter()
        .map(|(_, dataset_id)| {
            let version = tx
                .query_row(
                    "SELECT version_id FROM sekai_dataset_versions
                     WHERE dataset_id = ?1 ORDER BY seq DESC LIMIT 1",
                    params![dataset_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(|error| error.to_string())?;
            let version = match version {
                Some(version) => version,
                None => pin_unversioned_input(tx, dataset_id, now_ms, snapshot_legacy)?,
            };
            Ok((dataset_id.clone(), version))
        })
        .collect()
}

fn dataset_has_version(tx: &Transaction<'_>, dataset_id: &str) -> Result<bool, String> {
    tx.query_row(
        "SELECT 1 FROM sekai_dataset_versions WHERE dataset_id = ?1 LIMIT 1",
        params![dataset_id],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .map_err(|error| error.to_string())
    .map(|row| row.is_some())
}

fn unversioned_input(tx: &Transaction<'_>, bindings: &[(String, String)]) -> Result<bool, String> {
    for (_, dataset_id) in bindings {
        if !dataset_has_version(tx, dataset_id)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn pin_unversioned_input(
    tx: &Transaction<'_>,
    dataset_id: &str,
    now_ms: i64,
    snapshot_legacy: bool,
) -> Result<String, String> {
    if !snapshot_legacy {
        // Quarantined runs already stopped at the load budget. Snapshotting a
        // legacy input would reread every remaining row unbounded.
        return Ok(crate::sekai::governed_transform::INPUT_UNVERSIONED.to_string());
    }
    let populated = tx
        .query_row(
            "SELECT 1 FROM sekai_dataset_rows WHERE dataset_id = ?1 LIMIT 1",
            params![dataset_id],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(|error| error.to_string())?
        .is_some();
    if !populated {
        return Ok(crate::sekai::governed_transform::INPUT_UNVERSIONED.to_string());
    }
    Ok(
        crate::sekai::dataset::snapshot_dataset_version_tx(tx, dataset_id, "", "", "", "", now_ms)?
            .version_id,
    )
}

fn input_receipts_from_loaded(
    tx: &Transaction<'_>,
    bindings: &[(String, String)],
    loaded: &[(String, Vec<String>, Vec<DatasetRowRecord>)],
) -> Result<Vec<crate::sekai::governed_transform::TransformPartition>, String> {
    let mut inputs = Vec::new();
    for ((_, dataset_id), (_, _, records)) in bindings.iter().zip(loaded.iter()) {
        let keys = load_dataset_partition_keys(tx, dataset_id)?;
        let rows = records.iter().map(|(_, row)| row.clone()).collect();
        inputs.push((dataset_id.clone(), keys, rows));
    }
    Ok(input_partition_receipts(inputs))
}

fn live_output_digest(tx: &Transaction<'_>, dataset_id: &str) -> Result<String, String> {
    let live = live_output_rows(tx, dataset_id)?;
    let keys = load_dataset_partition_keys(tx, dataset_id)?;
    Ok(dataset_digest(&keys, &live))
}

pub fn append_output_rows(
    tx: &Transaction<'_>,
    dataset_id: &str,
    rows: &[HashMap<String, String>],
) -> Result<(), String> {
    if rows.is_empty() {
        crate::sekai::dataset::snapshot_dataset_version_tx(
            tx,
            dataset_id,
            "",
            "",
            "",
            "",
            crate::sekai::dataset_version::now_ms(),
        )?;
        return Ok(());
    }
    let keys = load_dataset_partition_keys(tx, dataset_id)?;
    if keys.is_empty() {
        let payloads: Vec<String> = rows
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<_, _>>()
            .map_err(|error| error.to_string())?;
        let json = serde_json::to_string(&payloads).map_err(|error| error.to_string())?;
        tx.execute(
            "INSERT INTO sekai_dataset_rows (dataset_id, data)
         SELECT ?1, value FROM json_each(?2)",
            params![dataset_id, json],
        )
        .map_err(|error| error.to_string())?;
        crate::sekai::dataset::snapshot_dataset_version_tx(
            tx,
            dataset_id,
            "",
            "",
            "",
            "",
            crate::sekai::dataset_version::now_ms(),
        )?;
        Ok(())
    } else {
        for row in rows {
            let data = serde_json::to_string(row).map_err(|error| error.to_string())?;
            tx.execute(
                "INSERT INTO sekai_dataset_rows (dataset_id, data, partition_key)
                 VALUES (?1, ?2, ?3)",
                params![dataset_id, data, partition_value(&keys, row)],
            )
            .map_err(|error| error.to_string())?;
        }
        crate::sekai::dataset::snapshot_dataset_version_tx(
            tx,
            dataset_id,
            "",
            "",
            "",
            "",
            crate::sekai::dataset_version::now_ms(),
        )?;
        Ok(())
    }
}

fn load_dataset_partition_keys(
    tx: &Transaction<'_>,
    dataset_id: &str,
) -> Result<Vec<String>, String> {
    let json: String = tx
        .query_row(
            "SELECT partition_keys FROM sekai_datasets WHERE id = ?1",
            params![dataset_id],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| error.to_string())?
        .unwrap_or_else(|| "[]".into());
    crate::sekai::dataset::parse_partition_keys(&json)
}

fn live_output_rows(
    tx: &Transaction<'_>,
    dataset_id: &str,
) -> Result<Vec<HashMap<String, String>>, String> {
    Ok(list_row_records_after(tx, dataset_id, 0, None)?
        .into_iter()
        .map(|(_, row)| row)
        .collect())
}

fn replace_output_partitions(
    tx: &Transaction<'_>,
    dataset_id: &str,
    replacements: &[(String, Vec<HashMap<String, String>>)],
) -> Result<(), String> {
    for (partition_key, rows) in replacements {
        tx.execute(
            "DELETE FROM sekai_dataset_rows WHERE dataset_id = ?1 AND partition_key = ?2",
            params![dataset_id, partition_key],
        )
        .map_err(|error| error.to_string())?;
        for row in rows {
            let data = serde_json::to_string(row).map_err(|error| error.to_string())?;
            tx.execute(
                "INSERT INTO sekai_dataset_rows (dataset_id, data, partition_key)
                 VALUES (?1, ?2, ?3)",
                params![dataset_id, data, partition_key],
            )
            .map_err(|error| error.to_string())?;
        }
    }
    crate::sekai::dataset::snapshot_dataset_version_tx(
        tx,
        dataset_id,
        "",
        "",
        "",
        "",
        crate::sekai::dataset_version::now_ms(),
    )?;
    Ok(())
}

fn map_transform_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<TransformRun> {
    Ok(TransformRun {
        run_id: row.get(0)?,
        namespace: row.get(1)?,
        transform_id: row.get(2)?,
        definition_digest: row.get(3)?,
        input_digest: row.get(4)?,
        output_digest: row.get(5)?,
        last_input_row_id: row.get(6)?,
        incremental: row.get::<_, i64>(7)? != 0,
        quarantined: row.get::<_, i64>(8)? != 0,
        quality_rule: row.get(9)?,
        rows_in: row.get(10)?,
        rows_out: row.get(11)?,
        lineage_parent: row.get(12)?,
        created_at_ms: row.get(13)?,
        markings_in: row.get(14).unwrap_or_default(),
        markings_out: row.get(15).unwrap_or_default(),
        profile: row.get(16).unwrap_or_default(),
        engine: row.get(17).unwrap_or_default(),
        runtime_image: row.get(18).unwrap_or_default(),
        dispatch_status: row.get(19).unwrap_or_default(),
        trigger_cause: row.get(20).unwrap_or_default(),
        trigger_ref: row.get(21).unwrap_or_default(),
        input_partitions: parse_partition_json(row.get(22).unwrap_or_else(|_| "[]".into())),
        output_partitions: parse_partition_json(row.get(23).unwrap_or_else(|_| "[]".into())),
        input_versions: row
            .get::<_, String>(24)
            .ok()
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default(),
    })
}

fn parse_partition_json(json: String) -> Vec<crate::sekai::governed_transform::TransformPartition> {
    serde_json::from_str(&json).unwrap_or_default()
}

fn encode_partition_json(
    partitions: &[crate::sekai::governed_transform::TransformPartition],
) -> Result<String, String> {
    serde_json::to_string(partitions).map_err(|error| error.to_string())
}

pub fn redact_transform_partition_receipts(
    tx: &Transaction<'_>,
    dataset_id: &str,
    redact_snapshots: bool,
) -> Result<(), String> {
    if redact_snapshots {
        tx.execute(
            "UPDATE sekai_transform_run_input SET partition_key = '[redacted]'
             WHERE dataset_id = ?1 AND partition_key != '' AND partition_key != '[redacted]'",
            params![dataset_id],
        )
        .map_err(|error| error.to_string())?;
    }
    let rows = {
        let mut stmt = tx
            .prepare(
                "SELECT run_id, input_partitions, output_partitions, input_versions
                 FROM sekai_governed_transform_run",
            )
            .map_err(|error| error.to_string())?;
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(|error| error.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?
    };
    for (run_id, input_json, output_json) in rows {
        let mut input_partitions = parse_partition_json(input_json);
        let mut output_partitions = parse_partition_json(output_json);
        if !redact_run_partition_receipts(dataset_id, &mut input_partitions, &mut output_partitions)
        {
            continue;
        }
        tx.execute(
            "UPDATE sekai_governed_transform_run
             SET input_partitions = ?1, output_partitions = ?2
             WHERE run_id = ?3",
            params![
                encode_partition_json(&input_partitions)?,
                encode_partition_json(&output_partitions)?,
                run_id
            ],
        )
        .map_err(|error| error.to_string())?;
    }
    crate::db::receipt_chain::redact_transform_run_chain(tx, dataset_id)
}

pub fn insert_transform_run(tx: &Transaction<'_>, run: &TransformRun) -> Result<(), String> {
    let input_partitions = encode_partition_json(&run.input_partitions)?;
    let output_partitions = encode_partition_json(&run.output_partitions)?;
    tx.execute(
        "INSERT INTO sekai_governed_transform_run
         (run_id, namespace, transform_id, definition_digest, input_digest, output_digest,
          last_input_row_id, incremental, quarantined, quality_rule, rows_in, rows_out,
          lineage_parent, created_at_ms, markings_in, markings_out,
          profile, engine, runtime_image, dispatch_status, trigger_cause, trigger_ref, input_partitions, output_partitions,
          input_versions)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25)",
        params![
            run.run_id,
            run.namespace,
            run.transform_id,
            run.definition_digest,
            run.input_digest,
            run.output_digest,
            run.last_input_row_id,
            i64::from(run.incremental),
            i64::from(run.quarantined),
            run.quality_rule,
            run.rows_in,
            run.rows_out,
            run.lineage_parent,
            run.created_at_ms,
            run.markings_in,
            run.markings_out,
            run.profile,
            run.engine,
            run.runtime_image,
            run.dispatch_status,
            run.trigger_cause,
            run.trigger_ref,
            input_partitions,
            output_partitions,
            serde_json::to_string(&run.input_versions).map_err(|error| error.to_string())?
        ],
    )
    .map_err(|error| error.to_string())?;
    crate::db::receipt_chain::append_transform_run_chain(tx, run)
}

pub fn load_lattice(
    tx: &Transaction<'_>,
    namespace: &str,
) -> Result<Option<ClassificationLattice>, String> {
    match tx.query_row(
        "SELECT lattice_json FROM sekai_classification_lattices WHERE namespace = ?1",
        params![namespace],
        |row| row.get::<_, String>(0),
    ) {
        Ok(json) => {
            let lattice: ClassificationLattice =
                serde_json::from_str(&json).map_err(|error| error.to_string())?;
            lattice.prepare().map(Some)
        }
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(error) => {
            let message = error.to_string();
            if message.contains("no such table") {
                Ok(None)
            } else {
                Err(message)
            }
        }
    }
}

pub fn load_dataset_column_names(
    tx: &Transaction<'_>,
    dataset_id: &str,
) -> Result<Vec<String>, String> {
    let json: String = tx
        .query_row(
            "SELECT columns FROM sekai_datasets WHERE id = ?1",
            params![dataset_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "dataset not found".to_string())?;
    dataset_column_names(&json)
}

pub fn dataset_column_names(json: &str) -> Result<Vec<String>, String> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|error| format!("corrupt dataset columns: {error}"))?;
    let Some(items) = value.as_array() else {
        return Ok(Vec::new());
    };
    let mut names = Vec::new();
    for item in items {
        if let Some(name) = item.get(0).and_then(serde_json::Value::as_str) {
            names.push(name.to_string());
        } else if let Some(name) = item
            .as_array()
            .and_then(|pair| pair.first())
            .and_then(|value| value.as_str())
        {
            names.push(name.to_string());
        }
    }
    Ok(names)
}

pub fn load_dataset_object_id(tx: &Transaction<'_>, dataset_id: &str) -> Result<String, String> {
    tx.query_row(
        "SELECT object_id FROM sekai_datasets WHERE id = ?1",
        params![dataset_id],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(|error| error.to_string())?
    .ok_or_else(|| "dataset not found".into())
}

pub fn load_object_marking_token(
    tx: &Transaction<'_>,
    object_id: &str,
) -> Result<Option<String>, String> {
    if object_id.trim().is_empty() {
        return Ok(None);
    }
    let properties = tx
        .query_row(
            "SELECT properties FROM sekai_objects WHERE id = ?1",
            params![object_id],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("input markings unresolvable: object {object_id} not found"))?;
    let map: HashMap<String, String> =
        serde_json::from_str(&properties).map_err(|error| error.to_string())?;
    Ok(map
        .get(OBJECT_CLASSIFICATION_PROPERTY)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty()))
}

/// Stamps the run's output marking on the object, with a change row
/// attributed to the run when the marking changes (#1690).
pub fn stamp_object_marking(
    tx: &Transaction<'_>,
    object_id: &str,
    run: &TransformRun,
    now_ms: i64,
) -> Result<(), String> {
    let token = run.markings_out.as_str();
    if object_id.trim().is_empty() {
        return Ok(());
    }
    let properties = tx
        .query_row(
            "SELECT properties FROM sekai_objects WHERE id = ?1",
            params![object_id],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("output markings unresolvable: object {object_id} not found"))?;
    let mut map: HashMap<String, String> =
        serde_json::from_str(&properties).map_err(|error| error.to_string())?;
    let before = map.get(OBJECT_CLASSIFICATION_PROPERTY).cloned();
    if token.trim().is_empty() {
        map.remove(OBJECT_CLASSIFICATION_PROPERTY);
    } else {
        map.insert(
            OBJECT_CLASSIFICATION_PROPERTY.to_string(),
            token.to_string(),
        );
    }
    let json = serde_json::to_string(&map).map_err(|error| error.to_string())?;
    let changed = tx
        .execute(
            "UPDATE sekai_objects SET properties = ?1, updated = ?2 WHERE id = ?3",
            params![json, now_ms, object_id],
        )
        .map_err(|error| error.to_string())?;
    if changed != 1 {
        return Err(format!(
            "output markings unresolvable: object {object_id} not found"
        ));
    }
    if let Some(change) = crate::sekai::audit::transform_marking_change(
        object_id,
        before.as_deref(),
        map.get(OBJECT_CLASSIFICATION_PROPERTY).map(String::as_str),
        run,
        now_ms,
    ) {
        crate::sekai::audit::insert_object_changes(tx, &[change])?;
    }
    Ok(())
}

pub(crate) fn apply_transform_store_edits_sqlite(
    tx: &Transaction<'_>,
    namespace: &str,
    previous: &[crate::sekai::definition_branch::DefinitionMember],
    next: &[crate::sekai::definition_branch::DefinitionMember],
    shadow_gated: bool,
    now_ms: i64,
) -> Result<(), String> {
    let mut published = list_all_transforms_tx(tx)?;
    let edits = crate::sekai::definition_package::transform_store_edits(
        namespace, previous, next, &published,
    )?;
    if edits.upserts.is_empty() && edits.deletions.is_empty() {
        return Ok(());
    }
    // #1796: in a namespace that requires shadows, changing a transform
    // needs a passing shadow report for this candidate against the revision
    // being replaced, checked here so it is atomic with publication.
    if shadow_gated {
        let required = tx
            .query_row(
                "SELECT 1 FROM sekai_transform_shadow_requirements WHERE namespace = ?1",
                params![namespace],
                |_| Ok(()),
            )
            .optional()
            .map_err(|error| error.to_string())?
            .is_some();
        for transform in edits.upserts.iter().filter(|_| required) {
            // A change a shadow cannot compare (another output, or an
            // isolated-process side) has no report to require, as for a new
            // transform.
            let Some(active) = published.iter().find(|existing| {
                existing.namespace == namespace
                    && existing.transform_id == transform.transform_id
                    && crate::sekai::transform_shadow::shadow_can_compare(existing, transform)
            }) else {
                continue;
            };
            let passing = tx
                .query_row(
                    "SELECT 1 FROM sekai_transform_shadow_reports
                     WHERE namespace = ?1 AND transform_id = ?2
                       AND active_definition_digest = ?3 AND candidate_member_digest = ?4
                       AND passing = 1 LIMIT 1",
                    params![
                        namespace,
                        transform.transform_id,
                        active.definition_digest,
                        crate::db::transform_shadow::member_digest(transform)
                    ],
                    |_| Ok(()),
                )
                .optional()
                .map_err(|error| error.to_string())?
                .is_some();
            if !passing {
                return Err(format!(
                    "{}: {}",
                    crate::sekai::transform_shadow::REFUSAL_TRANSFORM_SHADOW,
                    transform.transform_id
                ));
            }
        }
    }
    published.retain(|transform| {
        transform.namespace != namespace || !edits.deletions.contains(&transform.transform_id)
    });
    for transform in &edits.upserts {
        published.retain(|existing| {
            existing.namespace != transform.namespace
                || existing.transform_id != transform.transform_id
        });
        published.push(transform.clone());
    }
    if let Some(transform) = edits.upserts.first() {
        refuse_dependency_cycle(&published, transform).map_err(|error| error.message())?;
    }
    for transform_id in &edits.deletions {
        clear_pending_for_transform(tx, namespace, transform_id)?;
        tx.execute(
            "DELETE FROM sekai_governed_transform
             WHERE namespace = ?1 AND transform_id = ?2",
            params![namespace, transform_id],
        )
        .map_err(|error| error.to_string())?;
    }
    for transform in &edits.upserts {
        clear_pending_for_transform(tx, namespace, &transform.transform_id)?;
        let json = serde_json::to_string(transform).map_err(|error| error.to_string())?;
        tx.execute(
            "INSERT OR REPLACE INTO sekai_governed_transform
             (namespace, transform_id, definition_json, definition_digest, input_dataset_id, output_dataset_id, created_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                transform.namespace,
                transform.transform_id,
                json,
                transform.definition_digest,
                transform.input_dataset_id,
                transform.output_dataset_id,
                now_ms
            ],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

pub(crate) fn list_all_transforms_tx(
    tx: &Transaction<'_>,
) -> Result<Vec<GovernedTransform>, String> {
    let mut stmt = tx
        .prepare(
            "SELECT definition_json FROM sekai_governed_transform
             ORDER BY namespace, transform_id",
        )
        .map_err(|error| error.to_string())?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| error.to_string())?;
    rows.map(|row| {
        let json = row.map_err(|error| error.to_string())?;
        serde_json::from_str(&json).map_err(|error| error.to_string())
    })
    .collect()
}

fn map_output_state(row: &rusqlite::Row<'_>) -> rusqlite::Result<TransformOutputState> {
    Ok(TransformOutputState {
        namespace: row.get(0)?,
        dataset_id: row.get(1)?,
        freshness: row.get(2)?,
        upstream_version: row.get(3)?,
        blocked_run_id: row.get(4)?,
        updated_at_ms: row.get(5)?,
    })
}

fn after_run_committed_tx(
    tx: &Transaction<'_>,
    transform: &GovernedTransform,
    run: &TransformRun,
    now_ms: i64,
) -> Result<Vec<TransformRun>, String> {
    consume_pending_covered_by_run(
        tx,
        &transform.namespace,
        &transform.transform_id,
        run.created_at_ms,
    )?;
    if run.quarantined {
        upsert_output_state(
            tx,
            &transform.namespace,
            &transform.output_dataset_id,
            TRANSFORM_OUTPUT_BLOCKED,
            &run.run_id,
            &run.run_id,
            now_ms,
        )?;
        block_downstream_tx(
            tx,
            &transform.namespace,
            &transform.output_dataset_id,
            run,
            now_ms,
        )?;
        return Ok(Vec::new());
    }
    mark_output_after_success_tx(tx, transform, run, now_ms)?;
    enqueue_change_triggers_tx(
        tx,
        &transform.namespace,
        &transform.output_dataset_id,
        TRANSFORM_TRIGGER_UPSTREAM,
        &run.run_id,
        now_ms,
        true,
    )
}

fn consume_pending_covered_by_run(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
    created_at_ms: i64,
) -> Result<(), String> {
    tx.execute(
        "DELETE FROM sekai_transform_trigger_pending
         WHERE namespace = ?1 AND transform_id = ?2 AND first_seen_ms <= ?3",
        params![namespace, transform_id, created_at_ms],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

fn clear_pending_for_transform(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
) -> Result<(), String> {
    tx.execute(
        "DELETE FROM sekai_transform_trigger_pending
         WHERE namespace = ?1 AND transform_id = ?2",
        params![namespace, transform_id],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

fn mark_output_after_success_tx(
    tx: &Transaction<'_>,
    transform: &GovernedTransform,
    run: &TransformRun,
    now_ms: i64,
) -> Result<(), String> {
    if let Some((_, _, cause_ref)) =
        load_pending(tx, &transform.namespace, &transform.transform_id)?
    {
        upsert_output_state(
            tx,
            &transform.namespace,
            &transform.output_dataset_id,
            TRANSFORM_OUTPUT_STALE,
            &cause_ref,
            "",
            now_ms,
        )
    } else {
        upsert_output_state(
            tx,
            &transform.namespace,
            &transform.output_dataset_id,
            TRANSFORM_OUTPUT_FRESH,
            &run.output_digest,
            "",
            now_ms,
        )
    }
}

fn upsert_output_state(
    tx: &Transaction<'_>,
    namespace: &str,
    dataset_id: &str,
    freshness: &str,
    upstream_version: &str,
    blocked_run_id: &str,
    now_ms: i64,
) -> Result<(), String> {
    tx.execute(
        "INSERT OR REPLACE INTO sekai_transform_output_state
         (namespace, dataset_id, freshness, upstream_version, blocked_run_id, updated_at_ms)
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            namespace,
            dataset_id,
            freshness,
            upstream_version,
            blocked_run_id,
            now_ms
        ],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

fn block_downstream_tx(
    tx: &Transaction<'_>,
    namespace: &str,
    dataset_id: &str,
    run: &TransformRun,
    now_ms: i64,
) -> Result<(), String> {
    for transform in list_all_transforms_tx(tx)? {
        if transform.namespace != namespace || !transform.consumes_dataset(dataset_id) {
            continue;
        }
        if transform.change_trigger().is_none() {
            continue;
        }
        upsert_output_state(
            tx,
            &transform.namespace,
            &transform.output_dataset_id,
            TRANSFORM_OUTPUT_BLOCKED,
            &run.run_id,
            &run.run_id,
            now_ms,
        )?;
        tx.execute(
            "DELETE FROM sekai_transform_trigger_pending
             WHERE namespace = ?1 AND transform_id = ?2",
            params![transform.namespace, transform.transform_id],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn enqueue_change_triggers_tx(
    tx: &Transaction<'_>,
    namespace: &str,
    dataset_id: &str,
    cause: &str,
    cause_ref: &str,
    now_ms: i64,
    admit_now: bool,
) -> Result<Vec<TransformRun>, String> {
    let mut admitted = Vec::new();
    for transform in list_all_transforms_tx(tx)? {
        if transform.namespace != namespace || !transform.consumes_dataset(dataset_id) {
            continue;
        }
        let Some(trigger) = transform.change_trigger() else {
            continue;
        };
        if cause == TRANSFORM_TRIGGER_UPSTREAM
            && remaining_blocked_inputs(tx, &transform, dataset_id)?
        {
            continue;
        }
        if output_blocked_by_upstream(tx, &transform)? && cause != TRANSFORM_TRIGGER_UPSTREAM {
            continue;
        }
        upsert_output_state(
            tx,
            &transform.namespace,
            &transform.output_dataset_id,
            TRANSFORM_OUTPUT_STALE,
            cause_ref,
            "",
            now_ms,
        )?;
        let first_seen =
            load_pending_first_seen(tx, &transform.namespace, &transform.transform_id)?
                .unwrap_or(now_ms);
        tx.execute(
            "INSERT INTO sekai_transform_trigger_pending
             (namespace, transform_id, cause, cause_ref, first_seen_ms)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT (namespace, transform_id) DO UPDATE SET
                cause = excluded.cause,
                cause_ref = excluded.cause_ref",
            params![
                transform.namespace,
                transform.transform_id,
                cause,
                cause_ref,
                first_seen
            ],
        )
        .map_err(|error| error.to_string())?;
        // Source-batch bursts pass admit_now=false and wait for debounce.
        // Unowned DAG hops admit here. Owned in-process work stays pending
        // until Tick admits on quota_runtime(), which may be another store.
        if (admit_now || trigger_is_due(first_seen, trigger.debounce_ms, now_ms))
            && can_admit_namespace(tx, &transform.namespace)?
            && !has_owned_in_process_quota(tx, &transform)?
            && let Some(run) = admit_pending_transform_tx(tx, &transform, cause, cause_ref, now_ms)?
        {
            admitted.push(run);
        }
    }
    Ok(admitted)
}

fn load_output_state(
    tx: &Transaction<'_>,
    namespace: &str,
    dataset_id: &str,
) -> Result<Option<TransformOutputState>, String> {
    tx.query_row(
        "SELECT namespace, dataset_id, freshness, upstream_version, blocked_run_id, updated_at_ms
         FROM sekai_transform_output_state
         WHERE namespace = ?1 AND dataset_id = ?2",
        params![namespace, dataset_id],
        map_output_state,
    )
    .optional()
    .map_err(|error| error.to_string())
}

fn load_pending_first_seen(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
) -> Result<Option<i64>, String> {
    tx.query_row(
        "SELECT first_seen_ms FROM sekai_transform_trigger_pending
         WHERE namespace = ?1 AND transform_id = ?2",
        params![namespace, transform_id],
        |row| row.get(0),
    )
    .optional()
    .map_err(|error| error.to_string())
}

fn namespace_limit(tx: &Transaction<'_>, namespace: &str) -> Result<i64, String> {
    Ok(tx
        .query_row(
            "SELECT max_concurrent FROM sekai_transform_namespace_limit WHERE namespace = ?1",
            params![namespace],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(|error| error.to_string())?
        .unwrap_or(DEFAULT_TRANSFORM_TENANT_CONCURRENCY)
        .max(1))
}

fn in_flight_count(tx: &Transaction<'_>, namespace: &str) -> Result<i64, String> {
    tx.query_row(
        "SELECT COUNT(*) FROM sekai_transform_work
         WHERE namespace = ?1 AND status IN (?2, ?3, ?4)",
        params![
            namespace,
            TRANSFORM_WORK_PENDING,
            TRANSFORM_WORK_CLAIMED,
            TRANSFORM_WORK_HELD
        ],
        |row| row.get(0),
    )
    .map_err(|error| error.to_string())
}

fn can_admit_namespace(tx: &Transaction<'_>, namespace: &str) -> Result<bool, String> {
    Ok(in_flight_count(tx, namespace)? < namespace_limit(tx, namespace)?)
}

fn remaining_blocked_inputs(
    tx: &Transaction<'_>,
    transform: &GovernedTransform,
    recovered_dataset_id: &str,
) -> Result<bool, String> {
    for (_, dataset_id) in transform.input_bindings() {
        if dataset_id == recovered_dataset_id {
            continue;
        }
        if load_output_state(tx, &transform.namespace, &dataset_id)?
            .is_some_and(|state| state.freshness == TRANSFORM_OUTPUT_BLOCKED)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn output_blocked_by_upstream(
    tx: &Transaction<'_>,
    transform: &GovernedTransform,
) -> Result<bool, String> {
    let Some(state) = load_output_state(tx, &transform.namespace, &transform.output_dataset_id)?
    else {
        return Ok(false);
    };
    if state.freshness != TRANSFORM_OUTPUT_BLOCKED || state.blocked_run_id.is_empty() {
        return Ok(false);
    }
    Ok(
        load_transform_run(tx, &state.blocked_run_id)?.is_some_and(|run| {
            run.namespace != transform.namespace || run.transform_id != transform.transform_id
        }),
    )
}

fn tick_governed_transforms_tx(
    tx: &Transaction<'_>,
    now_ms: i64,
) -> Result<Vec<TransformRun>, String> {
    let transforms = list_all_transforms_tx(tx)?;
    let mut by_namespace: BTreeMap<String, Vec<(GovernedTransform, String, String)>> =
        BTreeMap::new();
    for transform in transforms {
        if let Some(schedule) = &transform.schedule
            && !output_blocked_by_upstream(tx, &transform)?
        {
            let last = load_schedule_bucket(tx, &transform.namespace, &transform.transform_id)?;
            if let Some(bucket) = schedule_due_bucket(last, schedule.every_ms, now_ms) {
                by_namespace
                    .entry(transform.namespace.clone())
                    .or_default()
                    .push((
                        transform.clone(),
                        TRANSFORM_TRIGGER_SCHEDULE.into(),
                        bucket.to_string(),
                    ));
            }
        }
        if let Some(pending) = load_pending(tx, &transform.namespace, &transform.transform_id)? {
            let debounce = transform
                .change_trigger()
                .map(|trigger| trigger.debounce_ms)
                .unwrap_or(0);
            if trigger_is_due(pending.0, debounce, now_ms) {
                let items = by_namespace.entry(transform.namespace.clone()).or_default();
                if !items
                    .iter()
                    .any(|(queued, _, _)| queued.transform_id == transform.transform_id)
                {
                    items.push((transform, pending.1, pending.2));
                }
            }
        }
    }
    let mut due: Vec<Vec<(GovernedTransform, String, String)>> =
        by_namespace.into_values().collect();
    let mut admitted = Vec::new();
    loop {
        let mut progress = false;
        for items in &mut due {
            while !items.is_empty() {
                let namespace = items[0].0.namespace.clone();
                if !can_admit_namespace(tx, &namespace)? {
                    items.clear();
                    break;
                }
                let (transform, cause, cause_ref) = items.remove(0);
                // Quota/usage may live on another store; do not admit here.
                if has_owned_in_process_quota(tx, &transform)? {
                    continue;
                }
                if let Some(run) =
                    admit_pending_transform_tx(tx, &transform, &cause, &cause_ref, now_ms)?
                {
                    if cause == TRANSFORM_TRIGGER_SCHEDULE
                        && let Ok(bucket) = cause_ref.parse::<i64>()
                    {
                        store_schedule_bucket(
                            tx,
                            &transform.namespace,
                            &transform.transform_id,
                            bucket,
                        )?;
                    }
                    admitted.push(run);
                    progress = true;
                    break;
                }
            }
        }
        if !progress {
            break;
        }
    }
    Ok(admitted)
}

fn list_due_owned_in_process_tx(
    tx: &Transaction<'_>,
    now_ms: i64,
) -> Result<Vec<DueOwnedInProcessTransform>, String> {
    let mut due = Vec::new();
    for transform in list_all_transforms_tx(tx)? {
        if let Some(item) = due_owned_in_process_tx(tx, &transform, now_ms)?
            && can_admit_namespace(tx, &item.namespace)?
        {
            due.push(item);
        }
    }
    Ok(due)
}

fn commit_due_owned_in_process_tx(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
    now_ms: i64,
    expected_tenant_id: &str,
) -> Result<Option<TransformRun>, String> {
    let Some(transform) = load_transform(tx, namespace, transform_id)? else {
        return Ok(None);
    };
    let Some(item) = due_owned_in_process_tx(tx, &transform, now_ms)? else {
        return Ok(None);
    };
    if !expected_tenant_id.is_empty() && item.tenant_id != expected_tenant_id {
        return Ok(None);
    }
    if !can_admit_namespace(tx, namespace)? {
        return Ok(None);
    }
    let Some(run) =
        admit_pending_transform_tx(tx, &transform, &item.cause, &item.cause_ref, now_ms)?
    else {
        return Ok(None);
    };
    if item.cause == TRANSFORM_TRIGGER_SCHEDULE
        && let Ok(bucket) = item.cause_ref.parse::<i64>()
    {
        store_schedule_bucket(tx, namespace, transform_id, bucket)?;
    }
    persist_transform_usage_pending_tx(tx, &run.run_id, &item.tenant_id, now_ms)?;
    Ok(Some(run))
}

fn has_owned_in_process_quota(
    tx: &Transaction<'_>,
    transform: &GovernedTransform,
) -> Result<bool, String> {
    if transform.is_isolated_process() {
        return Ok(false);
    }
    Ok(
        !load_transform_quota_owner_tx(tx, &transform.namespace, &transform.transform_id)?
            .is_empty(),
    )
}

fn due_owned_in_process_tx(
    tx: &Transaction<'_>,
    transform: &GovernedTransform,
    now_ms: i64,
) -> Result<Option<DueOwnedInProcessTransform>, String> {
    if !has_owned_in_process_quota(tx, transform)? {
        return Ok(None);
    }
    let owner = load_transform_quota_owner_tx(tx, &transform.namespace, &transform.transform_id)?;
    let Some((cause, cause_ref)) = due_transform_cause_tx(tx, transform, now_ms)? else {
        return Ok(None);
    };
    Ok(Some(DueOwnedInProcessTransform {
        namespace: transform.namespace.clone(),
        transform_id: transform.transform_id.clone(),
        tenant_id: owner,
        cause,
        cause_ref,
    }))
}

fn due_transform_cause_tx(
    tx: &Transaction<'_>,
    transform: &GovernedTransform,
    now_ms: i64,
) -> Result<Option<(String, String)>, String> {
    if output_blocked_by_upstream(tx, transform)? {
        return Ok(None);
    }
    if let Some(schedule) = &transform.schedule {
        let last = load_schedule_bucket(tx, &transform.namespace, &transform.transform_id)?;
        if let Some(bucket) = schedule_due_bucket(last, schedule.every_ms, now_ms) {
            return Ok(Some((
                TRANSFORM_TRIGGER_SCHEDULE.into(),
                bucket.to_string(),
            )));
        }
    }
    if let Some(pending) = load_pending(tx, &transform.namespace, &transform.transform_id)? {
        let debounce = transform
            .change_trigger()
            .map(|trigger| trigger.debounce_ms)
            .unwrap_or(0);
        if trigger_is_due(pending.0, debounce, now_ms) {
            return Ok(Some((pending.1, pending.2)));
        }
    }
    Ok(None)
}

fn load_schedule_bucket(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
) -> Result<Option<i64>, String> {
    tx.query_row(
        "SELECT last_bucket FROM sekai_transform_schedule_cursor
         WHERE namespace = ?1 AND transform_id = ?2",
        params![namespace, transform_id],
        |row| row.get(0),
    )
    .optional()
    .map_err(|error| error.to_string())
}

fn store_schedule_bucket(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
    bucket: i64,
) -> Result<(), String> {
    tx.execute(
        "INSERT OR REPLACE INTO sekai_transform_schedule_cursor
         (namespace, transform_id, last_bucket) VALUES (?1,?2,?3)",
        params![namespace, transform_id, bucket],
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

fn load_pending(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
) -> Result<Option<(i64, String, String)>, String> {
    tx.query_row(
        "SELECT first_seen_ms, cause, cause_ref FROM sekai_transform_trigger_pending
         WHERE namespace = ?1 AND transform_id = ?2",
        params![namespace, transform_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .optional()
    .map_err(|error| error.to_string())
}

fn admit_pending_transform_tx(
    tx: &Transaction<'_>,
    transform: &GovernedTransform,
    cause: &str,
    cause_ref: &str,
    now_ms: i64,
) -> Result<Option<TransformRun>, String> {
    if transform.is_isolated_process()
        && has_open_work(tx, &transform.namespace, &transform.transform_id)?
    {
        return Ok(None);
    }
    let owner = load_transform_quota_owner_tx(tx, &transform.namespace, &transform.transform_id)?;
    let run = run_governed_transform_tx(
        tx,
        &transform.namespace,
        &transform.transform_id,
        false,
        cause,
        cause_ref,
        now_ms,
        &owner,
        "",
        &[],
    )?;
    Ok(Some(run))
}

fn has_open_work(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
) -> Result<bool, String> {
    let count: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM sekai_transform_work
             WHERE namespace = ?1 AND transform_id = ?2 AND status IN (?3, ?4, ?5)",
            params![
                namespace,
                transform_id,
                TRANSFORM_WORK_PENDING,
                TRANSFORM_WORK_CLAIMED,
                TRANSFORM_WORK_HELD
            ],
            |row| row.get(0),
        )
        .map_err(|error| error.to_string())?;
    Ok(count > 0)
}

fn resolve_changed_datasets(
    tx: &Transaction<'_>,
    object_or_dataset_ids: &[String],
) -> Result<Vec<String>, String> {
    let mut datasets = Vec::new();
    for id in object_or_dataset_ids {
        if id.trim().is_empty() {
            continue;
        }
        let found: Vec<String> = {
            let mut stmt = tx
                .prepare("SELECT id FROM sekai_datasets WHERE id = ?1 OR object_id = ?1")
                .map_err(|error| error.to_string())?;
            let rows = stmt
                .query_map(params![id], |row| row.get(0))
                .map_err(|error| error.to_string())?;
            rows.map(|row| row.map_err(|error| error.to_string()))
                .collect::<Result<Vec<_>, _>>()?
        };
        for dataset_id in found {
            if !datasets.contains(&dataset_id) {
                datasets.push(dataset_id);
            }
        }
        if datasets.iter().all(|dataset_id| dataset_id != id) && dataset_exists(tx, id)? {
            datasets.push(id.clone());
        }
    }
    Ok(datasets)
}

fn cancel_governed_transform_run_tx(
    tx: &Transaction<'_>,
    run_id: &str,
    now_ms: i64,
) -> Result<TransformRun, String> {
    let mut run = load_transform_run(tx, run_id)?.ok_or("governed transform run not found")?;
    if let Some(mut work) = load_transform_work(tx, run_id)?
        && matches!(
            work.status.as_str(),
            TRANSFORM_WORK_PENDING | TRANSFORM_WORK_CLAIMED | TRANSFORM_WORK_HELD
        )
    {
        work.status = TRANSFORM_WORK_CANCELLED.into();
        persist_transform_work(tx, &work)?;
        run.dispatch_status = TRANSFORM_WORK_CANCELLED.into();
        run.quarantined = true;
        run.quality_rule = TRANSFORM_TRIGGER_CANCELLED.into();
        run.stamp_trigger(TRANSFORM_TRIGGER_CANCELLED, run_id);
        persist_transform_run(tx, &run)?;
        record_run_finish(tx, run_id, now_ms, None)?;
        delete_run_input_snapshot(tx, run_id)?;
    }
    let transform = load_transform(tx, &run.namespace, &run.transform_id)?;
    if let Some(transform) = transform {
        skip_downstream_pending_tx(tx, &transform, &run, now_ms)?;
    }
    Ok(run)
}

fn pending_work_run_id(
    tx: &Transaction<'_>,
    namespace: &str,
    transform_id: &str,
) -> Result<Option<String>, String> {
    tx.query_row(
        "SELECT run_id FROM sekai_transform_work
         WHERE namespace = ?1 AND transform_id = ?2 AND status IN (?3, ?4)",
        params![
            namespace,
            transform_id,
            TRANSFORM_WORK_PENDING,
            TRANSFORM_WORK_HELD
        ],
        |row| row.get(0),
    )
    .optional()
    .map_err(|error| error.to_string())
}

fn cancel_pending_downstream_work_tx(
    tx: &Transaction<'_>,
    run_id: &str,
    cancelled_run_id: &str,
    now_ms: i64,
) -> Result<(), String> {
    let Some(mut work) = load_transform_work(tx, run_id)? else {
        return Ok(());
    };
    if work.status != TRANSFORM_WORK_PENDING && work.status != TRANSFORM_WORK_HELD {
        return Ok(());
    }
    work.status = TRANSFORM_WORK_CANCELLED.into();
    persist_transform_work(tx, &work)?;
    let mut run = load_transform_run(tx, run_id)?.ok_or("governed transform run not found")?;
    run.dispatch_status = TRANSFORM_WORK_CANCELLED.into();
    run.quarantined = true;
    run.quality_rule = TRANSFORM_TRIGGER_CANCELLED.into();
    run.stamp_trigger(TRANSFORM_TRIGGER_CANCELLED, cancelled_run_id);
    persist_transform_run(tx, &run)?;
    record_run_finish(tx, run_id, now_ms, None)?;
    delete_run_input_snapshot(tx, run_id)
}

fn skip_downstream_pending_tx(
    tx: &Transaction<'_>,
    transform: &GovernedTransform,
    cancelled: &TransformRun,
    now_ms: i64,
) -> Result<(), String> {
    for downstream in list_all_transforms_tx(tx)? {
        if downstream.namespace != transform.namespace
            || !downstream.consumes_dataset(&transform.output_dataset_id)
        {
            continue;
        }
        let pending_work =
            pending_work_run_id(tx, &downstream.namespace, &downstream.transform_id)?;
        let had_trigger =
            load_pending(tx, &downstream.namespace, &downstream.transform_id)?.is_some();
        if pending_work.is_none() && !had_trigger {
            continue;
        }
        clear_pending_for_transform(tx, &downstream.namespace, &downstream.transform_id)?;
        if let Some(work_run_id) = pending_work {
            cancel_pending_downstream_work_tx(tx, &work_run_id, &cancelled.run_id, now_ms)?;
            continue;
        }
        let skip = TransformRun {
            input_versions: Default::default(),
            run_id: Uuid::new_v4().to_string(),
            namespace: downstream.namespace.clone(),
            transform_id: downstream.transform_id.clone(),
            definition_digest: downstream.definition_digest.clone(),
            input_digest: String::new(),
            output_digest: String::new(),
            last_input_row_id: 0,
            incremental: false,
            quarantined: true,
            quality_rule: TRANSFORM_TRIGGER_CANCELLED.into(),
            rows_in: 0,
            rows_out: 0,
            lineage_parent: cancelled.run_id.clone(),
            created_at_ms: now_ms,
            markings_in: String::new(),
            markings_out: String::new(),
            profile: String::new(),
            engine: String::new(),
            runtime_image: String::new(),
            dispatch_status: TRANSFORM_WORK_CANCELLED.into(),
            trigger_cause: TRANSFORM_TRIGGER_CANCELLED.into(),
            trigger_ref: cancelled.run_id.clone(),
            input_partitions: Vec::new(),
            output_partitions: Vec::new(),
        };
        insert_transform_run(tx, &skip)?;
        record_run_finish(tx, &skip.run_id, now_ms, None)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sekai::dataset::{ColumnDef, Dataset};
    use crate::sekai::governed_transform::{
        AnalyticalSpec, CONTRACT_VERSION, DEFAULT_TRANSFORM_POOL, GovernedTransform,
        ISOLATED_CLASS, IsolatedProcessSpec, PARTITIONED_DIGEST_PREFIX, STALE_TRANSFORM_ADMISSION,
        TRANSFORM_DEPENDENCY_CYCLE, TRANSFORM_OUTPUT_BLOCKED, TRANSFORM_OUTPUT_FRESH,
        TRANSFORM_OUTPUT_STALE, TRANSFORM_TRIGGER_CANCELLED, TRANSFORM_TRIGGER_MANUAL,
        TRANSFORM_TRIGGER_SCHEDULE, TRANSFORM_TRIGGER_SOURCE_BATCH, TRANSFORM_TRIGGER_UPSTREAM,
        TRANSFORM_WORK_CANCELLED, TransformInput, TransformSchedule, TransformStep,
        TransformTrigger, transform_pool,
    };

    fn db() -> SekaiDb {
        SekaiDb::new(":memory:").unwrap()
    }

    fn dataset(id: &str) -> Dataset {
        Dataset {
            id: id.into(),
            name: id.into(),
            columns: vec![
                ColumnDef {
                    name: "id".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
                ColumnDef {
                    name: "keep".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
            ],
            object_id: String::new(),
            created: 1,
            partition_keys: Vec::new(),
        }
    }

    fn step_filter() -> TransformStep {
        TransformStep {
            kind: "filter".into(),
            column: "keep".into(),
            op: "eq".into(),
            value: "yes".into(),
            columns: Vec::new(),
        }
    }

    #[test]
    fn incremental_run_processes_only_new_rows() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        let mut rows = Vec::new();
        for i in 0..100 {
            rows.push(HashMap::from([
                ("id".into(), i.to_string()),
                ("keep".into(), "yes".into()),
            ]));
        }
        db.append_rows("in", &rows).unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let first = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        assert_eq!(first.rows_in, 100);
        assert!(!first.quarantined);
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "new".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let second = db.run_governed_transform("ops", "t1", true, 30).unwrap();
        assert_eq!(second.rows_in, 1);
        assert_eq!(second.lineage_parent, first.run_id);
        let listed = db.list_governed_transform_runs("ops", 10).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].run_id, second.run_id);
        assert_ne!(second.output_digest, first.output_digest);
        let live = db.query_rows("out", &Default::default()).unwrap();
        assert_eq!(live.len(), 101);
        assert_eq!(second.output_digest, rows_digest(&live));
        let after_first = db
            .list_dataset_row_records_after("in", first.last_input_row_id)
            .unwrap();
        assert_eq!(after_first.len(), 1);
    }

    #[test]
    fn dataset_rollback_invalidates_incremental_checkpoints() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let first = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        assert_eq!(first.rows_in, 1);
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "2".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let second = db.run_governed_transform("ops", "t1", true, 30).unwrap();
        assert_eq!(second.rows_in, 1);
        assert_eq!(db.query_rows("out", &Default::default()).unwrap().len(), 2);
        let first_version = db.list_dataset_versions("in").unwrap()[0].clone();
        db.rollback_dataset(&crate::sekai::dataset_version::DatasetRollback {
            dataset_id: "in".into(),
            restore_from_version_id: first_version.version_id,
            reason: "restore v1".into(),
            actor: "tester".into(),
            tenant: String::new(),
        })
        .unwrap();
        let checkpoints: i64 = db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM sekai_governed_transform_checkpoint
                 WHERE namespace = 'ops' AND transform_id = 't1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(checkpoints, 0);
        let freshness: String = db
            .conn()
            .query_row(
                "SELECT freshness FROM sekai_transform_output_state
                 WHERE namespace = 'ops' AND dataset_id = 'out'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(freshness, TRANSFORM_OUTPUT_STALE);
        let rebuilt = db.run_governed_transform("ops", "t1", true, 40).unwrap();
        assert!(!rebuilt.incremental);
        assert_eq!(rebuilt.rows_in, 1);
        let live = db.query_rows("out", &Default::default()).unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].get("id").map(String::as_str), Some("1"));
    }

    #[test]
    fn quality_failure_quarantines_and_keeps_previous_output() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![TransformStep {
                kind: "project".into(),
                column: String::new(),
                op: String::new(),
                value: String::new(),
                columns: vec!["id".into(), "keep".into()],
            }],
            quality_rule: "required:keep".into(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        db.run_governed_transform("ops", "t1", false, 20).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "2".into()),
                ("keep".into(), String::new()),
            ])],
        )
        .unwrap();
        let failed = db.run_governed_transform("ops", "t1", true, 30).unwrap();
        assert!(failed.quarantined);
        assert!(failed.quality_rule.contains("required:keep"));
        assert_eq!(db.query_rows("out", &Default::default()).unwrap().len(), 1);
    }

    #[test]
    fn quality_failure_keeps_input_partition_receipts() {
        let db = db();
        db.create_dataset(&partitioned_dataset("in")).unwrap();
        db.create_dataset(&partitioned_dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), String::new()),
                ("region".into(), "east".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![TransformStep {
                kind: "project".into(),
                column: String::new(),
                op: String::new(),
                value: String::new(),
                columns: vec!["id".into(), "keep".into(), "region".into()],
            }],
            quality_rule: "required:keep".into(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let failed = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        assert!(failed.quarantined);
        assert_eq!(failed.input_partitions.len(), 1);
        assert_eq!(failed.input_partitions[0].partition_key, "east");
        assert_eq!(failed.input_partitions[0].rows, 1);
        assert!(
            db.query_rows("out", &Default::default())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn five_transform_pipeline_is_incremental() {
        let db = db();
        for i in 0..6 {
            db.create_dataset(&dataset(&format!("d{i}"))).unwrap();
        }
        db.append_rows(
            "d0",
            &(0..200)
                .map(|i| {
                    HashMap::from([("id".into(), i.to_string()), ("keep".into(), "yes".into())])
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
        for i in 0..5 {
            let transform = GovernedTransform {
                contract_version: CONTRACT_VERSION.into(),
                namespace: "ops".into(),
                transform_id: format!("t{i}"),
                input_dataset_id: format!("d{i}"),
                output_dataset_id: format!("d{}", i + 1),
                steps: vec![step_filter()],
                quality_rule: String::new(),
                definition_digest: String::new(),
                analytical: None,
                isolated_process: None,
                schedule: None,
                trigger: None,
            }
            .prepare()
            .unwrap();
            db.put_governed_transform(&transform, 10).unwrap();
            db.run_governed_transform("ops", &format!("t{i}"), false, 20)
                .unwrap();
        }
        db.append_rows(
            "d0",
            &(200..202)
                .map(|i| {
                    HashMap::from([("id".into(), i.to_string()), ("keep".into(), "yes".into())])
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let t0 = db.run_governed_transform("ops", "t0", true, 30).unwrap();
        assert_eq!(t0.rows_in, 2);
        for i in 1..5 {
            db.run_governed_transform("ops", &format!("t{i}"), true, 30)
                .unwrap();
        }
        assert_eq!(db.query_rows("d5", &Default::default()).unwrap().len(), 202);
    }

    #[test]
    fn missing_output_dataset_fails_closed() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "missing".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let error = db
            .run_governed_transform("ops", "t1", false, 20)
            .unwrap_err();
        assert_eq!(error, "dataset not found");
        assert!(
            db.list_governed_transform_runs("ops", 10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn missing_input_dataset_fails_closed() {
        let db = db();
        db.create_dataset(&dataset("out")).unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "missing".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let error = db
            .run_governed_transform("ops", "t1", false, 20)
            .unwrap_err();
        assert_eq!(error, "dataset not found");
        assert!(
            db.list_governed_transform_runs("ops", 10)
                .unwrap()
                .is_empty()
        );
        assert!(
            db.query_rows("out", &Default::default())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn replaced_definition_rebuilds_instead_of_incremental() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.create_dataset(&dataset("out2")).unwrap();
        db.append_rows(
            "in",
            &[
                HashMap::from([("id".into(), "1".into()), ("keep".into(), "yes".into())]),
                HashMap::from([("id".into(), "2".into()), ("keep".into(), "yes".into())]),
            ],
        )
        .unwrap();
        let first = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&first, 10).unwrap();
        let run = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        assert_eq!(run.rows_in, 2);
        // An in-process run finishes when it commits, with measured compute.
        let (finished_at_ms, compute_ms) = db.transform_run_finish(&run.run_id).unwrap().unwrap();
        assert!(compute_ms.unwrap() >= 0);
        assert!(finished_at_ms > 0);
        let replaced = GovernedTransform {
            output_dataset_id: "out2".into(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
            ..first
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&replaced, 30).unwrap();
        let rebuilt = db.run_governed_transform("ops", "t1", true, 40).unwrap();
        assert!(!rebuilt.incremental);
        assert_eq!(rebuilt.rows_in, 2);
        assert_eq!(rebuilt.lineage_parent, run.run_id);
        assert_eq!(db.query_rows("out2", &Default::default()).unwrap().len(), 2);
    }

    #[test]
    fn old_format_checkpoint_digest_forces_full_rebuild() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let first = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        assert!(!first.incremental);
        db.conn()
            .execute(
                "UPDATE sekai_governed_transform_checkpoint
                 SET live_output_digest = ?1
                 WHERE namespace = 'ops' AND transform_id = 't1'",
                params![format!("sha256:{}", "ab".repeat(32))],
            )
            .unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "2".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let rebuilt = db.run_governed_transform("ops", "t1", true, 30).unwrap();
        assert!(!rebuilt.incremental);
        assert_eq!(rebuilt.rows_in, 2);
        let live = db.query_rows("out", &Default::default()).unwrap();
        assert_eq!(live.len(), 2);
        assert_eq!(rebuilt.output_digest, rows_digest(&live));
        assert!(
            rebuilt
                .output_digest
                .starts_with(crate::sekai::governed_transform::OUTPUT_DIGEST_PREFIX)
        );
    }

    #[test]
    fn quarantined_replacement_receipt_uses_the_current_output() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.create_dataset(&dataset("out2")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let first = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&first, 10).unwrap();
        let run = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        let replaced = GovernedTransform {
            output_dataset_id: "out2".into(),
            quality_rule: "min_rows:1".into(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
            steps: vec![TransformStep {
                kind: "filter".into(),
                column: "keep".into(),
                op: "eq".into(),
                value: "no".into(),
                columns: Vec::new(),
            }],
            ..first
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&replaced, 30).unwrap();
        let failed = db.run_governed_transform("ops", "t1", true, 40).unwrap();
        assert!(failed.quarantined);
        assert_eq!(failed.lineage_parent, run.run_id);
        assert_eq!(failed.output_digest, rows_digest(&[]));
        assert_ne!(failed.output_digest, run.output_digest);
        assert_eq!(db.query_rows("out", &Default::default()).unwrap().len(), 1);
        assert!(
            db.query_rows("out2", &Default::default())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn full_run_append_failure_keeps_previous_output() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let first = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        db.conn()
            .execute_batch(
                "CREATE TRIGGER fail_out_append BEFORE INSERT ON sekai_dataset_rows
                 WHEN NEW.dataset_id = 'out'
                 BEGIN
                   SELECT RAISE(ABORT, 'injected append failure');
                 END;",
            )
            .unwrap();
        let error = db
            .run_governed_transform("ops", "t1", false, 30)
            .unwrap_err();
        assert!(error.contains("injected append failure"), "{error}");
        let live = db.query_rows("out", &Default::default()).unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0]["id"], "1");
        let listed = db.list_governed_transform_runs("ops", 10).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].run_id, first.run_id);
        assert_eq!(listed[0].output_digest, rows_digest(&live));
    }

    fn persistent_transform_db() -> (tempfile::TempDir, SekaiDb, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transform.db");
        let path = path.to_str().unwrap().to_string();
        let db = SekaiDb::new(&path).unwrap();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[
                HashMap::from([("id".into(), "1".into()), ("keep".into(), "yes".into())]),
                HashMap::from([("id".into(), "2".into()), ("keep".into(), "yes".into())]),
            ],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        (dir, db, path)
    }

    #[test]
    fn concurrent_incremental_runs_do_not_duplicate_output() {
        let (_dir, db, path) = persistent_transform_db();
        db.run_governed_transform("ops", "t1", false, 20).unwrap();
        db.append_rows(
            "in",
            &[
                HashMap::from([("id".into(), "3".into()), ("keep".into(), "yes".into())]),
                HashMap::from([("id".into(), "4".into()), ("keep".into(), "yes".into())]),
            ],
        )
        .unwrap();
        drop(db);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let joins: Vec<_> = (0..2)
            .map(|_| {
                let barrier = barrier.clone();
                let path = path.clone();
                std::thread::spawn(move || {
                    let db = SekaiDb::new(&path).unwrap();
                    barrier.wait();
                    db.run_governed_transform("ops", "t1", true, 30)
                })
            })
            .collect();
        for join in joins {
            join.join().unwrap().unwrap();
        }
        let db = SekaiDb::new(&path).unwrap();
        let live = db.query_rows("out", &Default::default()).unwrap();
        let mut ids: Vec<_> = live.iter().map(|row| row["id"].clone()).collect();
        ids.sort();
        assert_eq!(ids, ["1", "2", "3", "4"]);
        let latest = db.list_governed_transform_runs("ops", 1).unwrap();
        assert_eq!(latest[0].output_digest, rows_digest(&live));
    }

    #[test]
    fn concurrent_full_runs_do_not_duplicate_output() {
        let (_dir, db, path) = persistent_transform_db();
        db.run_governed_transform("ops", "t1", false, 20).unwrap();
        drop(db);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let joins: Vec<_> = (0..2)
            .map(|_| {
                let barrier = barrier.clone();
                let path = path.clone();
                std::thread::spawn(move || {
                    let db = SekaiDb::new(&path).unwrap();
                    barrier.wait();
                    db.run_governed_transform("ops", "t1", false, 30)
                })
            })
            .collect();
        for join in joins {
            join.join().unwrap().unwrap();
        }
        let db = SekaiDb::new(&path).unwrap();
        let live = db.query_rows("out", &Default::default()).unwrap();
        let mut ids: Vec<_> = live.iter().map(|row| row["id"].clone()).collect();
        ids.sort();
        assert_eq!(ids, ["1", "2"]);
        let latest = db.list_governed_transform_runs("ops", 1).unwrap();
        assert_eq!(latest[0].output_digest, rows_digest(&live));
    }

    fn object(id: &str, marking: Option<&str>) -> crate::domain::Object {
        let mut properties = HashMap::new();
        if let Some(marking) = marking {
            properties.insert(OBJECT_CLASSIFICATION_PROPERTY.into(), marking.into());
        }
        crate::domain::Object {
            id: id.into(),
            kind: "artifact".into(),
            name: id.into(),
            namespace: "ops".into(),
            external_id: format!("artifact:{id}"),
            properties,
            created: 1,
            updated: 1,
        }
    }

    #[test]
    fn transform_unions_input_markings_onto_output_and_receipt() {
        let db = db();
        let mut input = dataset("in");
        input.object_id = "in-obj".into();
        let mut output = dataset("out");
        output.object_id = "out-obj".into();
        db.create_object(&object("in-obj", Some("internal")))
            .unwrap();
        db.create_object(&object("out-obj", None)).unwrap();
        db.create_dataset(&input).unwrap();
        db.create_dataset(&output).unwrap();
        db.append_rows(
            "in",
            &[
                HashMap::from([
                    ("id".into(), "1".into()),
                    ("keep".into(), "yes".into()),
                    (OBJECT_CLASSIFICATION_PROPERTY.into(), "internal".into()),
                ]),
                HashMap::from([
                    ("id".into(), "2".into()),
                    ("keep".into(), "yes".into()),
                    (OBJECT_CLASSIFICATION_PROPERTY.into(), "confidential".into()),
                ]),
            ],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let run = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        assert!(run.markings_in.contains("internal"));
        assert!(run.markings_in.contains("confidential"));
        assert_eq!(run.markings_out, "confidential");
        let stored = db.get_governed_transform_run(&run.run_id).unwrap().unwrap();
        assert_eq!(stored.markings_out, "confidential");
        let output_object = db.get_object("out-obj").unwrap().unwrap();
        assert_eq!(
            output_object.properties.get(OBJECT_CLASSIFICATION_PROPERTY),
            Some(&"confidential".to_string())
        );
        // The stamp is a change row attributed to the run (#1690).
        let stamp = db
            .list_object_changes("out-obj", 100, 0)
            .unwrap()
            .into_iter()
            .find(|change| change.field == format!("properties.{OBJECT_CLASSIFICATION_PROPERTY}"))
            .expect("marking stamp change row");
        assert_eq!(stamp.new_value, "confidential");
        assert_eq!(stamp.writer_kind, crate::sekai::audit::WRITER_TRANSFORM_RUN);
        assert_eq!(
            stamp.writer_ref,
            format!("{}@{}", run.run_id, run.last_input_row_id)
        );
        assert_eq!(stamp.receipt_id, run.run_id);
    }

    #[test]
    fn full_rebuild_folds_live_output_marking() {
        let db = db();
        let mut input = dataset("in");
        input.object_id = "in-obj".into();
        let mut output = dataset("out");
        output.object_id = "out-obj".into();
        db.create_object(&object("in-obj", Some("public"))).unwrap();
        db.create_object(&object("out-obj", Some("confidential")))
            .unwrap();
        db.create_dataset(&input).unwrap();
        db.create_dataset(&output).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
                (OBJECT_CLASSIFICATION_PROPERTY.into(), "public".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let run = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        assert_eq!(run.markings_in, "public");
        assert_eq!(run.markings_out, "confidential");
        let output_object = db.get_object("out-obj").unwrap().unwrap();
        assert_eq!(
            output_object.properties.get(OBJECT_CLASSIFICATION_PROPERTY),
            Some(&"confidential".to_string())
        );
    }

    #[test]
    fn marked_run_without_output_object_fails_closed_without_writing() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
                (OBJECT_CLASSIFICATION_PROPERTY.into(), "confidential".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let error = db
            .run_governed_transform("ops", "t1", false, 20)
            .unwrap_err();
        assert!(error.contains("output markings unresolvable"), "{error}");
        assert!(
            db.query_rows("out", &Default::default())
                .unwrap()
                .is_empty()
        );
        assert!(
            db.list_governed_transform_runs("ops", 10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn unknown_input_marking_fails_closed_without_writing_output() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
                (OBJECT_CLASSIFICATION_PROPERTY.into(), "secret-sauce".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let error = db
            .run_governed_transform("ops", "t1", false, 20)
            .unwrap_err();
        assert!(error.contains("unknown classification marking"), "{error}");
        assert!(
            db.query_rows("out", &Default::default())
                .unwrap()
                .is_empty()
        );
        assert!(
            db.list_governed_transform_runs("ops", 10)
                .unwrap()
                .is_empty()
        );
    }

    fn analytical_filter() -> GovernedTransform {
        GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: Some(AnalyticalSpec::default()),
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap()
    }

    #[test]
    fn incremental_run_processes_only_new_rows_on_analytical_profile() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        let mut rows = Vec::new();
        for i in 0..100 {
            rows.push(HashMap::from([
                ("id".into(), i.to_string()),
                ("keep".into(), "yes".into()),
            ]));
        }
        db.append_rows("in", &rows).unwrap();
        db.put_governed_transform(&analytical_filter(), 10).unwrap();
        let first = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        assert_eq!(first.rows_in, 100);
        assert!(!first.quarantined);
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "new".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let second = db.run_governed_transform("ops", "t1", true, 30).unwrap();
        assert_eq!(second.rows_in, 1);
        assert_eq!(second.lineage_parent, first.run_id);
        let live = db.query_rows("out", &Default::default()).unwrap();
        assert_eq!(live.len(), 101);
        assert_eq!(second.output_digest, rows_digest(&live));
    }

    #[test]
    fn quality_failure_quarantines_and_keeps_previous_output_on_analytical_profile() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![TransformStep {
                kind: "project".into(),
                column: String::new(),
                op: String::new(),
                value: String::new(),
                columns: vec!["id".into(), "keep".into()],
            }],
            quality_rule: "required:keep".into(),
            definition_digest: String::new(),
            analytical: Some(AnalyticalSpec::default()),
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        db.run_governed_transform("ops", "t1", false, 20).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "2".into()),
                ("keep".into(), String::new()),
            ])],
        )
        .unwrap();
        let failed = db.run_governed_transform("ops", "t1", true, 30).unwrap();
        assert!(failed.quarantined);
        assert!(failed.quality_rule.contains("required:keep"));
        assert_eq!(db.query_rows("out", &Default::default()).unwrap().len(), 1);
    }

    #[test]
    fn five_transform_pipeline_is_incremental_on_analytical_profile() {
        let db = db();
        for i in 0..6 {
            db.create_dataset(&dataset(&format!("d{i}"))).unwrap();
        }
        db.append_rows(
            "d0",
            &(0..200)
                .map(|i| {
                    HashMap::from([("id".into(), i.to_string()), ("keep".into(), "yes".into())])
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
        for i in 0..5 {
            let transform = GovernedTransform {
                contract_version: CONTRACT_VERSION.into(),
                namespace: "ops".into(),
                transform_id: format!("t{i}"),
                input_dataset_id: format!("d{i}"),
                output_dataset_id: format!("d{}", i + 1),
                steps: vec![step_filter()],
                quality_rule: String::new(),
                definition_digest: String::new(),
                analytical: Some(AnalyticalSpec::default()),
                isolated_process: None,
                schedule: None,
                trigger: None,
            }
            .prepare()
            .unwrap();
            db.put_governed_transform(&transform, 10).unwrap();
            db.run_governed_transform("ops", &format!("t{i}"), false, 20)
                .unwrap();
        }
        db.append_rows(
            "d0",
            &(200..202)
                .map(|i| {
                    HashMap::from([("id".into(), i.to_string()), ("keep".into(), "yes".into())])
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let t0 = db.run_governed_transform("ops", "t0", true, 30).unwrap();
        assert_eq!(t0.rows_in, 2);
        for i in 1..5 {
            db.run_governed_transform("ops", &format!("t{i}"), true, 30)
                .unwrap();
        }
        assert_eq!(db.query_rows("d5", &Default::default()).unwrap().len(), 202);
    }

    #[test]
    fn analytical_join_aggregate_writes_receipt() {
        let db = db();
        let customers = Dataset {
            id: "customers".into(),
            name: "customers".into(),
            columns: vec![
                ColumnDef {
                    name: "id".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
                ColumnDef {
                    name: "region".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
            ],
            object_id: String::new(),
            created: 1,
            partition_keys: Vec::new(),
        };
        let orders = Dataset {
            id: "orders".into(),
            name: "orders".into(),
            columns: vec![
                ColumnDef {
                    name: "id".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
                ColumnDef {
                    name: "customer_id".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
                ColumnDef {
                    name: "amount".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
            ],
            object_id: String::new(),
            created: 1,
            partition_keys: Vec::new(),
        };
        db.create_dataset(&customers).unwrap();
        db.create_dataset(&orders).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "customers",
            &[
                HashMap::from([("id".into(), "c1".into()), ("region".into(), "east".into())]),
                HashMap::from([("id".into(), "c2".into()), ("region".into(), "west".into())]),
            ],
        )
        .unwrap();
        db.append_rows(
            "orders",
            &[
                HashMap::from([
                    ("id".into(), "o1".into()),
                    ("customer_id".into(), "c1".into()),
                    ("amount".into(), "10".into()),
                ]),
                HashMap::from([
                    ("id".into(), "o2".into()),
                    ("customer_id".into(), "c1".into()),
                    ("amount".into(), "5".into()),
                ]),
            ],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "join1".into(),
            input_dataset_id: "customers".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: Some(AnalyticalSpec {
                inputs: vec![
                    TransformInput {
                        alias: "customers".into(),
                        dataset_id: "customers".into(),
                        ..Default::default()
                    },
                    TransformInput {
                        alias: "orders".into(),
                        dataset_id: "orders".into(),
                        ..Default::default()
                    },
                ],
                sql: "SELECT c.region AS region, COUNT(*) AS orders, SUM(o.amount) AS total FROM orders o JOIN customers c ON o.customer_id = c.id GROUP BY c.region".into(),
                memory_limit_bytes: 0,
                time_limit_ms: 0,
            }),
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let run = db
            .run_governed_transform("ops", "join1", false, 20)
            .unwrap();
        assert!(!run.quarantined);
        assert_eq!(run.rows_out, 1);
        assert!(run.definition_digest.starts_with("sha256:"));
        assert!(!run.input_digest.is_empty());
        let live = db.query_rows("out", &Default::default()).unwrap();
        assert_eq!(live[0].get("region").map(String::as_str), Some("east"));
        assert_eq!(live[0].get("orders").map(String::as_str), Some("2"));
    }

    #[test]
    fn analytical_join_records_each_input_partition() {
        let db = db();
        let customers = Dataset {
            id: "customers".into(),
            name: "customers".into(),
            columns: vec![
                ColumnDef {
                    name: "id".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
                ColumnDef {
                    name: "region".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
            ],
            object_id: String::new(),
            created: 1,
            partition_keys: vec!["region".into()],
        };
        let orders = Dataset {
            id: "orders".into(),
            name: "orders".into(),
            columns: vec![
                ColumnDef {
                    name: "id".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
                ColumnDef {
                    name: "customer_id".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
                ColumnDef {
                    name: "amount".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
            ],
            object_id: String::new(),
            created: 1,
            partition_keys: vec!["customer_id".into()],
        };
        db.create_dataset(&customers).unwrap();
        db.create_dataset(&orders).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "customers",
            &[
                HashMap::from([("id".into(), "c1".into()), ("region".into(), "east".into())]),
                HashMap::from([("id".into(), "c2".into()), ("region".into(), "west".into())]),
            ],
        )
        .unwrap();
        db.append_rows(
            "orders",
            &[HashMap::from([
                ("id".into(), "o1".into()),
                ("customer_id".into(), "c1".into()),
                ("amount".into(), "10".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "join1".into(),
            input_dataset_id: "customers".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: Some(AnalyticalSpec {
                inputs: vec![
                    TransformInput {
                        alias: "customers".into(),
                        dataset_id: "customers".into(),
                        ..Default::default()
                    },
                    TransformInput {
                        alias: "orders".into(),
                        dataset_id: "orders".into(),
                        ..Default::default()
                    },
                ],
                sql: "SELECT c.region AS region, COUNT(*) AS orders FROM orders o JOIN customers c ON o.customer_id = c.id GROUP BY c.region".into(),
                memory_limit_bytes: 0,
                time_limit_ms: 0,
            }),
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let run = db
            .run_governed_transform("ops", "join1", false, 20)
            .unwrap();
        let keys: Vec<_> = run
            .input_partitions
            .iter()
            .map(|partition| partition.partition_key.as_str())
            .collect();
        assert!(keys.contains(&"east"));
        assert!(keys.contains(&"west"));
        assert!(keys.contains(&"c1"));
        assert!(!run.output_digest.starts_with(PARTITIONED_DIGEST_PREFIX));
    }

    #[test]
    fn over_budget_analytical_query_keeps_previous_output() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&analytical_filter(), 10).unwrap();
        db.run_governed_transform("ops", "t1", false, 20).unwrap();
        let hog = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: Some(AnalyticalSpec {
                inputs: vec![TransformInput {
                    alias: "input".into(),
                    dataset_id: "in".into(),
                    ..Default::default()
                }],
                sql: "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t) SELECT n FROM t"
                    .into(),
                memory_limit_bytes: 0,
                time_limit_ms: 1,
            }),
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&hog, 40).unwrap();
        let failed = db.run_governed_transform("ops", "t1", false, 50).unwrap();
        assert!(failed.quarantined);
        assert_eq!(
            failed.quality_rule,
            crate::sekai::transform_engine::BUDGET_TIME
        );
        assert_eq!(db.query_rows("out", &Default::default()).unwrap().len(), 1);
    }

    #[test]
    fn over_budget_input_load_keeps_previous_output() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&analytical_filter(), 10).unwrap();
        db.run_governed_transform("ops", "t1", false, 20).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "2".into()),
                ("keep".into(), "x".repeat(400)),
            ])],
        )
        .unwrap();
        let hog = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: Some(AnalyticalSpec {
                inputs: vec![TransformInput {
                    alias: "input".into(),
                    dataset_id: "in".into(),
                    ..Default::default()
                }],
                sql: "SELECT * FROM input".into(),
                memory_limit_bytes: 80,
                time_limit_ms: 5_000,
            }),
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&hog, 40).unwrap();
        let failed = db.run_governed_transform("ops", "t1", false, 50).unwrap();
        assert!(failed.quarantined);
        assert_eq!(
            failed.quality_rule,
            crate::sekai::transform_engine::BUDGET_MEMORY
        );
        assert_eq!(db.query_rows("out", &Default::default()).unwrap().len(), 1);
    }

    #[test]
    fn over_budget_legacy_input_is_not_snapshotted() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[
                HashMap::from([("id".into(), "1".into()), ("keep".into(), "yes".into())]),
                HashMap::from([("id".into(), "2".into()), ("keep".into(), "x".repeat(400))]),
            ],
        )
        .unwrap();
        {
            let conn = db.conn();
            conn.execute(
                "DELETE FROM sekai_dataset_row_spans WHERE dataset_id = 'in'",
                [],
            )
            .unwrap();
            conn.execute(
                "DELETE FROM sekai_dataset_versions WHERE dataset_id = 'in'",
                [],
            )
            .unwrap();
        }
        let hog = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: Some(AnalyticalSpec {
                inputs: vec![TransformInput {
                    alias: "input".into(),
                    dataset_id: "in".into(),
                    ..Default::default()
                }],
                sql: "SELECT * FROM input".into(),
                memory_limit_bytes: 80,
                time_limit_ms: 5_000,
            }),
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&hog, 40).unwrap();
        let failed = db.run_governed_transform("ops", "t1", false, 50).unwrap();
        assert!(failed.quarantined);
        assert_eq!(
            failed.input_versions.get("in").map(String::as_str),
            Some(crate::sekai::governed_transform::INPUT_UNVERSIONED)
        );
        assert!(db.list_dataset_versions("in").unwrap().is_empty());
    }

    #[test]
    fn incremental_legacy_input_reloads_fully_and_snapshots() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[
                HashMap::from([("id".into(), "1".into()), ("keep".into(), "yes".into())]),
                HashMap::from([("id".into(), "2".into()), ("keep".into(), "yes".into())]),
            ],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let first = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        assert_eq!(first.rows_in, 2);
        {
            let conn = db.conn();
            conn.execute(
                "DELETE FROM sekai_dataset_row_spans WHERE dataset_id = 'in'",
                [],
            )
            .unwrap();
            conn.execute(
                "DELETE FROM sekai_dataset_versions WHERE dataset_id = 'in'",
                [],
            )
            .unwrap();
        }
        let second = db.run_governed_transform("ops", "t1", true, 30).unwrap();
        assert!(!second.quarantined);
        assert_eq!(second.rows_in, 2);
        assert_ne!(
            second.input_versions.get("in").map(String::as_str),
            Some(crate::sekai::governed_transform::INPUT_UNVERSIONED)
        );
        assert_eq!(db.list_dataset_versions("in").unwrap().len(), 1);
    }

    #[test]
    fn incremental_analytical_join_rebuilds_from_all_rows() {
        let db = db();
        let customers = Dataset {
            id: "customers".into(),
            name: "customers".into(),
            columns: vec![
                ColumnDef {
                    name: "id".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
                ColumnDef {
                    name: "region".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
            ],
            object_id: String::new(),
            created: 1,
            partition_keys: Vec::new(),
        };
        let orders = Dataset {
            id: "orders".into(),
            name: "orders".into(),
            columns: vec![
                ColumnDef {
                    name: "id".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
                ColumnDef {
                    name: "customer_id".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
                ColumnDef {
                    name: "amount".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
            ],
            object_id: String::new(),
            created: 1,
            partition_keys: Vec::new(),
        };
        db.create_dataset(&customers).unwrap();
        db.create_dataset(&orders).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "customers",
            &[
                HashMap::from([("id".into(), "c1".into()), ("region".into(), "east".into())]),
                HashMap::from([("id".into(), "c2".into()), ("region".into(), "west".into())]),
            ],
        )
        .unwrap();
        db.append_rows(
            "orders",
            &[HashMap::from([
                ("id".into(), "o1".into()),
                ("customer_id".into(), "c1".into()),
                ("amount".into(), "10".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "join1".into(),
            input_dataset_id: "customers".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: Some(AnalyticalSpec {
                inputs: vec![
                    TransformInput {
                        alias: "customers".into(),
                        dataset_id: "customers".into(),
                        ..Default::default()
                    },
                    TransformInput {
                        alias: "orders".into(),
                        dataset_id: "orders".into(),
                        ..Default::default()
                    },
                ],
                sql: "SELECT c.region AS region, COUNT(*) AS orders FROM orders o JOIN customers c ON o.customer_id = c.id GROUP BY c.region".into(),
                memory_limit_bytes: 0,
                time_limit_ms: 0,
            }),
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        db.run_governed_transform("ops", "join1", false, 20)
            .unwrap();
        db.append_rows(
            "orders",
            &[HashMap::from([
                ("id".into(), "o2".into()),
                ("customer_id".into(), "c2".into()),
                ("amount".into(), "4".into()),
            ])],
        )
        .unwrap();
        let second = db.run_governed_transform("ops", "join1", true, 30).unwrap();
        assert!(!second.incremental);
        assert_eq!(second.rows_out, 2);
        let live = db.query_rows("out", &Default::default()).unwrap();
        assert_eq!(live.len(), 2);
    }

    #[test]
    fn analytical_join_unions_secondary_input_object_marking() {
        let db = db();
        let mut customers = Dataset {
            id: "customers".into(),
            name: "customers".into(),
            columns: vec![ColumnDef {
                name: "id".into(),
                col_type: "string".into(),
                classification: "public".into(),
            }],
            object_id: "cust-obj".into(),
            created: 1,
            partition_keys: Vec::new(),
        };
        customers.columns.push(ColumnDef {
            name: "region".into(),
            col_type: "string".into(),
            classification: "public".into(),
        });
        let orders = Dataset {
            id: "orders".into(),
            name: "orders".into(),
            columns: vec![
                ColumnDef {
                    name: "id".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
                ColumnDef {
                    name: "customer_id".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
            ],
            object_id: "ord-obj".into(),
            created: 1,
            partition_keys: Vec::new(),
        };
        let mut output = dataset("out");
        output.object_id = "out-obj".into();
        db.create_object(&object("cust-obj", Some("public")))
            .unwrap();
        db.create_object(&object("ord-obj", Some("confidential")))
            .unwrap();
        db.create_object(&object("out-obj", None)).unwrap();
        db.create_dataset(&customers).unwrap();
        db.create_dataset(&orders).unwrap();
        db.create_dataset(&output).unwrap();
        db.append_rows(
            "customers",
            &[HashMap::from([
                ("id".into(), "c1".into()),
                ("region".into(), "east".into()),
            ])],
        )
        .unwrap();
        db.append_rows(
            "orders",
            &[HashMap::from([
                ("id".into(), "o1".into()),
                ("customer_id".into(), "c1".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "join1".into(),
            input_dataset_id: "customers".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: Some(AnalyticalSpec {
                inputs: vec![
                    TransformInput {
                        alias: "customers".into(),
                        dataset_id: "customers".into(),
                        ..Default::default()
                    },
                    TransformInput {
                        alias: "orders".into(),
                        dataset_id: "orders".into(),
                        ..Default::default()
                    },
                ],
                sql: "SELECT c.region AS region, COUNT(*) AS orders FROM orders o JOIN customers c ON o.customer_id = c.id GROUP BY c.region".into(),
                memory_limit_bytes: 0,
                time_limit_ms: 0,
            }),
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let run = db
            .run_governed_transform("ops", "join1", false, 20)
            .unwrap();
        assert!(run.markings_in.contains("confidential"));
        assert_eq!(run.markings_out, "confidential");
    }

    fn isolated_transform() -> GovernedTransform {
        GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "iso1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: Some(IsolatedProcessSpec {
                llm_step: None,
                engine: "python".into(),
                runtime_image: "runner:1".into(),
                inputs: Vec::new(),
                requires: Default::default(),
                code: String::new(),
                model_inputs: Default::default(),
                model_outputs: Default::default(),
            }),
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap()
    }

    #[test]
    fn isolated_process_run_claims_reads_and_commits_write_back() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        let admitted = db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        assert_eq!(admitted.profile, ISOLATED_CLASS);
        assert_eq!(admitted.dispatch_status, TRANSFORM_WORK_PENDING);
        // Not finished until written back (#1651).
        assert_eq!(db.transform_run_finish(&admitted.run_id).unwrap(), None);
        assert!(
            db.query_rows("out", &Default::default())
                .unwrap()
                .is_empty()
        );
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        assert_eq!(work.run_id, admitted.run_id);
        assert_eq!(work.status, TRANSFORM_WORK_CLAIMED);
        let fence = WriteTransformRunCommand {
            run_id: work.run_id.clone(),
            runtime_id: work.claim_owner.clone(),
            claim_generation: work.claim_generation,
            fencing_token: work.fencing_token.clone(),
            ..WriteTransformRunCommand::default()
        };
        let inputs = db
            .read_transform_run_input(&fence, "", "", 0, 100, 40)
            .unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].values.get("id").map(String::as_str), Some("1"));
        let output = vec![HashMap::from([
            ("id".into(), "1".into()),
            ("keep".into(), "yes".into()),
            ("derived".into(), "ok".into()),
        ])];
        let committed = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work.run_id.clone(),
                    runtime_id: work.claim_owner.clone(),
                    claim_generation: work.claim_generation,
                    fencing_token: work.fencing_token.clone(),
                    rows: output.clone(),
                    output_digest: rows_digest(&output),
                    quarantined: false,
                    quality_rule: String::new(),
                    ..WriteTransformRunCommand::default()
                },
                50,
            )
            .unwrap();
        assert_eq!(committed.dispatch_status, TRANSFORM_WORK_COMPLETED);
        assert_eq!(committed.rows_out, 1);
        // Written back at 50 after the claim at 30: 20 ms of compute.
        assert_eq!(
            db.transform_run_finish(&committed.run_id).unwrap(),
            Some((50, Some(20)))
        );
        let live = db.query_rows("out", &Default::default()).unwrap();
        assert_eq!(live, output);
        assert_eq!(committed.output_digest, rows_digest(&live));
    }

    #[test]
    fn isolated_process_write_back_folds_live_output_marking() {
        let db = db();
        let mut input = dataset("in");
        input.object_id = "in-obj".into();
        let mut output = dataset("out");
        output.object_id = "out-obj".into();
        db.create_object(&object("in-obj", None)).unwrap();
        db.create_object(&object("out-obj", None)).unwrap();
        db.create_dataset(&input).unwrap();
        db.create_dataset(&output).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        let admitted = db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        assert!(admitted.markings_out.is_empty());
        let mut live_object = db.get_object("out-obj").unwrap().unwrap();
        live_object
            .properties
            .insert(OBJECT_CLASSIFICATION_PROPERTY.into(), "confidential".into());
        db.update_object(&live_object).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let output_rows = vec![HashMap::from([
            ("id".into(), "1".into()),
            ("keep".into(), "yes".into()),
        ])];
        let committed = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work.run_id,
                    runtime_id: work.claim_owner,
                    claim_generation: work.claim_generation,
                    fencing_token: work.fencing_token,
                    rows: output_rows.clone(),
                    output_digest: rows_digest(&output_rows),
                    quarantined: false,
                    quality_rule: String::new(),
                    ..WriteTransformRunCommand::default()
                },
                50,
            )
            .unwrap();
        assert_eq!(committed.markings_out, "confidential");
        let stamped = db.get_object("out-obj").unwrap().unwrap();
        assert_eq!(
            stamped.properties.get(OBJECT_CLASSIFICATION_PROPERTY),
            Some(&"confidential".to_string())
        );
    }

    #[test]
    fn isolated_process_quarantined_write_back_folds_live_output_marking() {
        let db = db();
        let mut input = dataset("in");
        input.object_id = "in-obj".into();
        let mut output = dataset("out");
        output.object_id = "out-obj".into();
        db.create_object(&object("in-obj", None)).unwrap();
        db.create_object(&object("out-obj", None)).unwrap();
        db.create_dataset(&input).unwrap();
        db.create_dataset(&output).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let mut live_object = db.get_object("out-obj").unwrap().unwrap();
        live_object
            .properties
            .insert(OBJECT_CLASSIFICATION_PROPERTY.into(), "confidential".into());
        db.update_object(&live_object).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let committed = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work.run_id,
                    runtime_id: work.claim_owner,
                    claim_generation: work.claim_generation,
                    fencing_token: work.fencing_token,
                    rows: vec![HashMap::from([("id".into(), "1".into())])],
                    output_digest: "ignored".into(),
                    quarantined: true,
                    quality_rule: "worker-failed".into(),
                    ..WriteTransformRunCommand::default()
                },
                50,
            )
            .unwrap();
        assert!(committed.quarantined);
        assert_eq!(committed.markings_out, "confidential");
        assert!(
            db.query_rows("out", &Default::default())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn isolated_process_second_write_back_records_lineage() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        let first = db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work_a, _) = db
            .claim_transform_work("ops", "runner-a", &first.run_id, 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let first_rows = vec![HashMap::from([
            ("id".into(), "1".into()),
            ("keep".into(), "yes".into()),
        ])];
        db.write_transform_run(
            WriteTransformRunCommand {
                run_id: work_a.run_id,
                runtime_id: work_a.claim_owner,
                claim_generation: work_a.claim_generation,
                fencing_token: work_a.fencing_token,
                rows: first_rows.clone(),
                output_digest: rows_digest(&first_rows),
                quarantined: false,
                quality_rule: String::new(),
                ..WriteTransformRunCommand::default()
            },
            40,
        )
        .unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "2".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let second = db.run_governed_transform("ops", "iso1", false, 50).unwrap();
        let (work_b, _) = db
            .claim_transform_work("ops", "runner-b", &second.run_id, 60_000, 60)
            .unwrap()
            .expect("claimable work");
        let second_rows = vec![HashMap::from([
            ("id".into(), "2".into()),
            ("keep".into(), "yes".into()),
        ])];
        let committed = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work_b.run_id,
                    runtime_id: work_b.claim_owner,
                    claim_generation: work_b.claim_generation,
                    fencing_token: work_b.fencing_token,
                    rows: second_rows.clone(),
                    output_digest: rows_digest(&second_rows),
                    quarantined: false,
                    quality_rule: String::new(),
                    ..WriteTransformRunCommand::default()
                },
                70,
            )
            .unwrap();
        assert_eq!(committed.lineage_parent, first.run_id);
        assert_eq!(
            db.query_rows("out", &Default::default()).unwrap(),
            second_rows
        );
    }

    #[test]
    fn isolated_process_older_admission_cannot_replace_newer_output() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        let first = db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "2".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let second = db.run_governed_transform("ops", "iso1", false, 30).unwrap();
        let (work_a, _) = db
            .claim_transform_work("ops", "runner-a", &first.run_id, 60_000, 40)
            .unwrap()
            .expect("older claim");
        let (work_b, _) = db
            .claim_transform_work("ops", "runner-b", &second.run_id, 60_000, 41)
            .unwrap()
            .expect("newer claim");
        let newer_rows = vec![HashMap::from([
            ("id".into(), "2".into()),
            ("keep".into(), "yes".into()),
        ])];
        db.write_transform_run(
            WriteTransformRunCommand {
                run_id: work_b.run_id,
                runtime_id: work_b.claim_owner,
                claim_generation: work_b.claim_generation,
                fencing_token: work_b.fencing_token,
                rows: newer_rows.clone(),
                output_digest: rows_digest(&newer_rows),
                quarantined: false,
                quality_rule: String::new(),
                ..WriteTransformRunCommand::default()
            },
            50,
        )
        .unwrap();
        let older_rows = vec![HashMap::from([
            ("id".into(), "1".into()),
            ("keep".into(), "yes".into()),
        ])];
        let error = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work_a.run_id,
                    runtime_id: work_a.claim_owner,
                    claim_generation: work_a.claim_generation,
                    fencing_token: work_a.fencing_token,
                    rows: older_rows.clone(),
                    output_digest: rows_digest(&older_rows),
                    quarantined: false,
                    quality_rule: String::new(),
                    ..WriteTransformRunCommand::default()
                },
                60,
            )
            .unwrap_err();
        assert_eq!(error, STALE_TRANSFORM_ADMISSION);
        assert_eq!(
            db.query_rows("out", &Default::default()).unwrap(),
            newer_rows
        );
    }

    #[test]
    fn isolated_process_stale_fence_write_back_commits_nothing() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        let admitted = db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let output = vec![HashMap::from([("id".into(), "x".into())])];
        let error = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work.run_id,
                    runtime_id: work.claim_owner,
                    claim_generation: work.claim_generation,
                    fencing_token: "not-the-token".into(),
                    rows: output,
                    output_digest: "ignored".into(),
                    quarantined: false,
                    quality_rule: String::new(),
                    ..WriteTransformRunCommand::default()
                },
                40,
            )
            .unwrap_err();
        assert_eq!(error, STALE_TRANSFORM_CLAIM);
        assert!(
            db.query_rows("out", &Default::default())
                .unwrap()
                .is_empty()
        );
        let stored = db
            .get_governed_transform_run(&admitted.run_id)
            .unwrap()
            .unwrap();
        assert_eq!(stored.dispatch_status, TRANSFORM_WORK_CLAIMED);
        assert!(stored.output_digest.is_empty());
    }

    #[test]
    fn isolated_process_completed_write_retry_requires_completing_fence() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let output = vec![HashMap::from([("id".into(), "1".into())])];
        let command = WriteTransformRunCommand {
            run_id: work.run_id.clone(),
            runtime_id: work.claim_owner.clone(),
            claim_generation: work.claim_generation,
            fencing_token: work.fencing_token.clone(),
            rows: output.clone(),
            output_digest: rows_digest(&output),
            quarantined: false,
            quality_rule: String::new(),
            ..WriteTransformRunCommand::default()
        };
        db.write_transform_run(command.clone(), 40).unwrap();
        let retried = db
            .write_transform_run(command.clone(), work.claim_expires_at_ms + 1)
            .unwrap();
        assert_eq!(retried.dispatch_status, TRANSFORM_WORK_COMPLETED);
        assert_eq!(retried.output_digest, rows_digest(&output));
        for stale in [
            WriteTransformRunCommand {
                fencing_token: String::new(),
                ..command.clone()
            },
            WriteTransformRunCommand {
                fencing_token: "not-the-token".into(),
                ..command.clone()
            },
            WriteTransformRunCommand {
                runtime_id: "runner-b".into(),
                ..command.clone()
            },
            WriteTransformRunCommand {
                claim_generation: work.claim_generation.saturating_sub(1),
                ..command
            },
        ] {
            assert_eq!(
                db.write_transform_run(stale, work.claim_expires_at_ms + 1)
                    .unwrap_err(),
                STALE_TRANSFORM_CLAIM
            );
        }
        assert_eq!(db.query_rows("out", &Default::default()).unwrap(), output);
    }

    #[test]
    fn bind_transform_work_tenant_requires_current_fence() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (first, _) = db
            .claim_transform_work("ops", "runner-a", "", 5, 30)
            .unwrap()
            .expect("first claim");
        let (second, _) = db
            .claim_transform_work("ops", "runner-b", "", 5, first.claim_expires_at_ms + 1)
            .unwrap()
            .expect("expired lease returns to queue");
        assert!(
            db.bind_transform_work_tenant(
                &first.run_id,
                "tenant-a",
                first.claim_generation,
                &first.fencing_token,
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(
            db.bind_transform_work_tenant(
                &second.run_id,
                "tenant-b",
                second.claim_generation,
                &second.fencing_token,
            )
            .unwrap()
            .as_deref(),
            Some("tenant-b")
        );
        assert_eq!(
            db.transform_work_tenant(&second.run_id).unwrap().as_deref(),
            Some("tenant-b")
        );
    }

    #[test]
    fn isolated_process_stale_claim_cannot_retry_after_newer_complete() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (first, _) = db
            .claim_transform_work("ops", "runner-a", "", 5, 30)
            .unwrap()
            .expect("first claim");
        let (second, _) = db
            .claim_transform_work("ops", "runner-b", "", 5, first.claim_expires_at_ms + 1)
            .unwrap()
            .expect("expired lease returns to queue");
        let newer = vec![HashMap::from([("id".into(), "2".into())])];
        db.write_transform_run(
            WriteTransformRunCommand {
                run_id: second.run_id.clone(),
                runtime_id: second.claim_owner.clone(),
                claim_generation: second.claim_generation,
                fencing_token: second.fencing_token.clone(),
                rows: newer.clone(),
                output_digest: rows_digest(&newer),
                quarantined: false,
                quality_rule: String::new(),
                ..WriteTransformRunCommand::default()
            },
            first.claim_expires_at_ms + 2,
        )
        .unwrap();
        let older = vec![HashMap::from([("id".into(), "1".into())])];
        let error = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: first.run_id,
                    runtime_id: first.claim_owner,
                    claim_generation: first.claim_generation,
                    fencing_token: first.fencing_token,
                    rows: older,
                    output_digest: "ignored".into(),
                    quarantined: false,
                    quality_rule: String::new(),
                    ..WriteTransformRunCommand::default()
                },
                first.claim_expires_at_ms + 3,
            )
            .unwrap_err();
        assert_eq!(error, STALE_TRANSFORM_CLAIM);
        assert_eq!(db.query_rows("out", &Default::default()).unwrap(), newer);
    }

    #[test]
    fn isolated_process_digest_mismatch_commits_nothing() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let error = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work.run_id,
                    runtime_id: work.claim_owner,
                    claim_generation: work.claim_generation,
                    fencing_token: work.fencing_token,
                    rows: vec![HashMap::from([("id".into(), "1".into())])],
                    output_digest: "sha256-sum-v1:deadbeef".into(),
                    quarantined: false,
                    quality_rule: String::new(),
                    ..WriteTransformRunCommand::default()
                },
                40,
            )
            .unwrap_err();
        assert_eq!(error, TRANSFORM_DIGEST_MISMATCH);
        assert!(
            db.query_rows("out", &Default::default())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn isolated_process_expired_lease_returns_to_the_queue() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (first, _) = db
            .claim_transform_work("ops", "runner-a", "", 5, 30)
            .unwrap()
            .expect("first claim");
        let (second, _) = db
            .claim_transform_work("ops", "runner-b", "", 5, first.claim_expires_at_ms + 1)
            .unwrap()
            .expect("expired lease returns to queue");
        assert_eq!(second.claim_owner, "runner-b");
        assert_eq!(second.claim_generation, first.claim_generation + 1);
        assert_eq!(second.lease_expiries, 1);
        assert_ne!(second.fencing_token, first.fencing_token);
    }

    #[test]
    fn isolated_process_refusal_is_fenced_terminal_and_never_offered_again() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        let admitted = db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (claimed, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claim");
        let refusal = crate::enterprise::IsolatedProcessRefusal {
            code: "quota_exceeded".into(),
            details: [
                ("unit".into(), "seconds".into()),
                ("limit".into(), "60".into()),
            ]
            .into(),
        };
        // A claimant on an older generation cannot refuse.
        assert_eq!(
            db.refuse_transform_claim(
                &claimed.run_id,
                &claimed.claim_owner,
                claimed.claim_generation - 1,
                &claimed.fencing_token,
                &refusal,
                31,
            )
            .unwrap_err(),
            STALE_TRANSFORM_CLAIM
        );
        db.refuse_transform_claim(
            &claimed.run_id,
            &claimed.claim_owner,
            claimed.claim_generation,
            &claimed.fencing_token,
            &refusal,
            32,
        )
        .unwrap();
        let stored = db
            .get_governed_transform_run(&admitted.run_id)
            .unwrap()
            .unwrap();
        assert_eq!(stored.dispatch_status, TRANSFORM_RUN_REFUSED);
        // Refused at 32: finished, with no compute (#1651).
        assert_eq!(
            db.transform_run_finish(&admitted.run_id).unwrap(),
            Some((32, None))
        );
        assert_eq!(
            db.transform_run_refusal(&admitted.run_id).unwrap(),
            Some(refusal)
        );
        // The old claim cannot release the run back to the queue, and it is
        // never offered again, even once its lease would have expired.
        assert_eq!(
            db.release_transform_claim(
                &claimed.run_id,
                &claimed.claim_owner,
                claimed.claim_generation,
                &claimed.fencing_token,
                33,
                false,
            )
            .unwrap_err(),
            STALE_TRANSFORM_CLAIM
        );
        assert!(
            db.claim_transform_work("ops", "runner-b", "", 60_000, 120_000)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn isolated_process_release_returns_expired_own_claim_to_the_queue() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (first, _) = db
            .claim_transform_work("ops", "runner-a", "", 5, 30)
            .unwrap()
            .expect("first claim");
        db.release_transform_claim(
            &first.run_id,
            &first.claim_owner,
            first.claim_generation,
            &first.fencing_token,
            first.claim_expires_at_ms + 1,
            false,
        )
        .unwrap();
        let (second, _) = db
            .claim_transform_work("ops", "runner-b", "", 5, first.claim_expires_at_ms + 1)
            .unwrap()
            .expect("quota rollback leaves work claimable");
        assert_eq!(second.claim_owner, "runner-b");
        assert_eq!(second.lease_expiries, 0);
        assert_eq!(second.claim_generation, 1);
    }

    #[test]
    fn a_held_claim_queues_in_its_scope_and_stays_claimable() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        let admitted = db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (claimed, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claim");
        // Only the current claim can hold the run.
        assert_eq!(
            db.hold_transform_claim(
                &claimed.run_id,
                &claimed.claim_owner,
                claimed.claim_generation - 1,
                &claimed.fencing_token,
                "tenant:tenant-a",
                false,
            )
            .unwrap_err(),
            STALE_TRANSFORM_CLAIM
        );
        db.hold_transform_claim(
            &claimed.run_id,
            &claimed.claim_owner,
            claimed.claim_generation,
            &claimed.fencing_token,
            "tenant:tenant-a",
            false,
        )
        .unwrap();
        let stored = db
            .get_governed_transform_run(&admitted.run_id)
            .unwrap()
            .unwrap();
        assert_eq!(stored.dispatch_status, TRANSFORM_WORK_PENDING);
        assert_eq!(
            db.transform_queue_position(&admitted.run_id).unwrap(),
            Some(1)
        );
        assert_eq!(
            db.transform_queue_ahead("tenant:tenant-a", i64::MAX, "")
                .unwrap(),
            1
        );
        assert_eq!(
            db.transform_queue_ahead("tenant:tenant-b", i64::MAX, "")
                .unwrap(),
            0
        );
        // A held run is offered again; once claimed it leaves the queue.
        let (again, _) = db
            .claim_transform_work("ops", "runner-b", "", 60_000, 40)
            .unwrap()
            .expect("held work stays claimable");
        assert_eq!(again.run_id, admitted.run_id);
        assert_eq!(db.transform_queue_position(&admitted.run_id).unwrap(), None);
    }

    #[test]
    fn a_work_table_without_a_queue_scope_gains_it() {
        let directory = tempfile::TempDir::new().unwrap();
        let path = directory.path().join("before-queue-scope.sqlite");
        let db = SekaiDb::new(path.to_str().unwrap()).unwrap();
        db.conn()
            .execute_batch(
                "DROP INDEX idx_sekai_transform_work_queue;
                 ALTER TABLE sekai_transform_work DROP COLUMN queue_scope;",
            )
            .unwrap();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        let admitted = db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        drop(db);

        let db = SekaiDb::new(path.to_str().unwrap()).unwrap();
        let (claimed, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("older pending work stays claimable");
        assert_eq!(claimed.run_id, admitted.run_id);
        db.hold_transform_claim(
            &claimed.run_id,
            &claimed.claim_owner,
            claimed.claim_generation,
            &claimed.fencing_token,
            "tenant:tenant-a",
            false,
        )
        .unwrap();
        assert_eq!(
            db.transform_queue_position(&admitted.run_id).unwrap(),
            Some(1)
        );
    }

    #[test]
    fn put_without_tenant_keeps_the_quota_owner() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        let transform = isolated_transform();
        db.put_governed_transform_owned(&transform, 10, "tenant-a")
            .unwrap();
        db.put_governed_transform(&transform, 20).unwrap();
        assert_eq!(
            db.transform_quota_owner("ops", "iso1").unwrap().as_deref(),
            Some("tenant-a")
        );
        db.put_governed_transform_owned(&transform, 30, "tenant-b")
            .unwrap();
        assert_eq!(
            db.transform_quota_owner("ops", "iso1").unwrap().as_deref(),
            Some("tenant-b")
        );
    }

    /// A hold of `tenant-a` with no recorded scope and nothing to refund.
    fn hold(reserved_concurrency: bool, claim_generation: i64) -> TransformQuotaHold {
        TransformQuotaHold {
            tenant_id: "tenant-a".into(),
            quota_scope: String::new(),
            reserved_concurrency,
            claim_generation,
            refund_request: false,
            refund_tokens: 0,
            reserved_compute_seconds: 0,
        }
    }

    #[test]
    fn put_quota_hold_restores_after_isolated_write() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        assert!(
            db.put_transform_quota_hold(
                &work.run_id,
                "tenant-a",
                "",
                true,
                0,
                work.claim_generation,
                &work.fencing_token,
            )
            .unwrap()
        );
        let output = vec![HashMap::from([("id".into(), "1".into())])];
        db.write_transform_run(
            WriteTransformRunCommand {
                run_id: work.run_id.clone(),
                runtime_id: work.claim_owner.clone(),
                claim_generation: work.claim_generation,
                fencing_token: work.fencing_token.clone(),
                rows: output.clone(),
                output_digest: rows_digest(&output),
                quarantined: false,
                quality_rule: String::new(),
                ..WriteTransformRunCommand::default()
            },
            40,
        )
        .unwrap();
        assert!(
            db.take_transform_quota_hold(&work.run_id, Some(work.claim_generation), false)
                .unwrap()
                .is_some()
        );
        assert!(
            !db.put_transform_quota_hold(
                &work.run_id,
                "tenant-a",
                "",
                true,
                0,
                work.claim_generation,
                &work.fencing_token,
            )
            .unwrap()
        );
        assert!(
            db.restore_transform_quota_hold(
                &work.run_id,
                "tenant-a",
                "",
                true,
                0,
                work.claim_generation
            )
            .unwrap()
        );
        assert_eq!(
            db.take_transform_quota_hold(&work.run_id, Some(work.claim_generation), false)
                .unwrap(),
            Some(hold(true, work.claim_generation))
        );
    }

    #[test]
    fn restore_quota_hold_after_isolated_cancel() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        assert!(
            db.put_transform_quota_hold(
                &work.run_id,
                "tenant-a",
                "",
                true,
                0,
                work.claim_generation,
                &work.fencing_token,
            )
            .unwrap()
        );
        db.cancel_governed_transform_run(&work.run_id, 40).unwrap();
        assert!(
            db.take_transform_quota_hold(&work.run_id, None, false)
                .unwrap()
                .is_some()
        );
        assert!(
            !db.put_transform_quota_hold(
                &work.run_id,
                "tenant-a",
                "",
                true,
                0,
                work.claim_generation,
                &work.fencing_token,
            )
            .unwrap()
        );
        assert!(
            db.restore_transform_quota_hold(
                &work.run_id,
                "tenant-a",
                "",
                true,
                0,
                work.claim_generation
            )
            .unwrap()
        );
        assert_eq!(
            db.list_retryable_quota_holds().unwrap(),
            vec![(
                work.run_id.clone(),
                "tenant-a".into(),
                true,
                work.claim_generation
            )]
        );
        assert_eq!(
            db.take_transform_quota_hold(&work.run_id, None, false)
                .unwrap(),
            Some(hold(true, work.claim_generation))
        );
    }

    #[test]
    fn restore_quota_hold_without_work_is_retryable_in_process() {
        let db = db();
        assert!(
            db.restore_transform_quota_hold("run-in-process", "tenant-a", "", true, 0, 0)
                .unwrap()
        );
        assert_eq!(
            db.list_retryable_quota_holds().unwrap(),
            vec![("run-in-process".into(), "tenant-a".into(), true, 0)]
        );
        assert_eq!(
            db.take_transform_quota_hold("run-in-process", Some(0), false)
                .unwrap(),
            Some(hold(true, 0))
        );
        assert!(db.list_retryable_quota_holds().unwrap().is_empty());
    }

    #[test]
    fn restore_older_hold_keeps_the_current_claim_hold() {
        let db = db();
        assert!(
            db.restore_transform_quota_hold("run-overlap", "tenant-a", "", true, 0, 1)
                .unwrap()
        );
        assert!(
            db.restore_transform_quota_hold("run-overlap", "tenant-a", "", true, 0, 2)
                .unwrap()
        );
        assert_eq!(
            db.take_transform_quota_hold("run-overlap", Some(1), false)
                .unwrap(),
            Some(hold(true, 1))
        );
        assert_eq!(
            db.take_transform_quota_hold("run-overlap", Some(2), false)
                .unwrap(),
            Some(hold(true, 2))
        );
    }

    #[test]
    fn retryable_quota_holds_exclude_the_current_claim() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (first, _) = db
            .claim_transform_work("ops", "runner-a", "", 5, 30)
            .unwrap()
            .expect("first claim");
        assert_eq!(first.claim_generation, 1);
        assert!(
            db.put_transform_quota_hold(
                &first.run_id,
                "tenant-a",
                "",
                true,
                0,
                first.claim_generation,
                &first.fencing_token,
            )
            .unwrap()
        );
        let (second, _) = db
            .claim_transform_work("ops", "runner-b", "", 5, first.claim_expires_at_ms + 1)
            .unwrap()
            .expect("reclaim after lease expiry");
        assert_eq!(second.claim_generation, 2);
        assert_eq!(
            db.peek_transform_quota_hold(&second.run_id, 2).unwrap(),
            Some(hold(false, 2))
        );
        assert!(
            db.put_transform_quota_hold(
                &second.run_id,
                "tenant-a",
                "",
                true,
                0,
                second.claim_generation,
                &second.fencing_token,
            )
            .unwrap()
        );
        assert!(
            db.restore_transform_quota_hold(&second.run_id, "tenant-a", "", true, 0, 1)
                .unwrap()
        );
        assert_eq!(
            db.list_retryable_quota_holds().unwrap(),
            vec![(second.run_id.clone(), "tenant-a".into(), true, 1)]
        );
        assert_eq!(
            db.take_retryable_quota_hold(&second.run_id, 1).unwrap(),
            Some(hold(true, 1))
        );
        assert!(
            db.take_retryable_quota_hold(&second.run_id, 2)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            db.take_transform_quota_hold(&second.run_id, Some(2), false)
                .unwrap(),
            Some(hold(true, 2))
        );
    }

    #[test]
    fn reclaim_quota_hold_deletes_one_older_generation() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (first, _) = db
            .claim_transform_work("ops", "runner-a", "", 5, 30)
            .unwrap()
            .expect("first claim");
        let (second, _) = db
            .claim_transform_work("ops", "runner-b", "", 5, first.claim_expires_at_ms + 1)
            .unwrap()
            .expect("reclaim after lease expiry");
        assert_eq!(second.claim_generation, 2);
        assert!(
            db.restore_transform_quota_hold(&second.run_id, "tenant-a", "", true, 0, 0)
                .unwrap()
        );
        assert!(
            db.restore_transform_quota_hold(&second.run_id, "tenant-a", "", true, 0, 1)
                .unwrap()
        );
        assert_eq!(
            db.reclaim_transform_quota_hold(
                &second.run_id,
                second.claim_generation,
                &second.fencing_token,
            )
            .unwrap(),
            Some(hold(true, 0))
        );
        assert_eq!(
            db.list_retryable_quota_holds().unwrap(),
            vec![(second.run_id.clone(), "tenant-a".into(), true, 1)]
        );
        assert_eq!(
            db.take_transform_quota_hold(&second.run_id, Some(2), false)
                .unwrap(),
            Some(hold(false, 2))
        );
    }

    #[test]
    fn claim_keeps_request_admission_after_retryable_older_hold_release() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (first, _) = db
            .claim_transform_work("ops", "runner-a", "", 5, 30)
            .unwrap()
            .expect("first claim");
        assert!(
            db.put_transform_quota_hold(
                &first.run_id,
                "tenant-a",
                "",
                true,
                0,
                first.claim_generation,
                &first.fencing_token,
            )
            .unwrap()
        );
        let (second, _) = db
            .claim_transform_work("ops", "runner-b", "", 5, first.claim_expires_at_ms + 1)
            .unwrap()
            .expect("reclaim after lease expiry");
        assert_eq!(second.claim_generation, 2);
        assert_eq!(
            db.peek_transform_quota_hold(&second.run_id, 2).unwrap(),
            Some(hold(false, 2))
        );
        assert_eq!(
            db.take_retryable_quota_hold(&second.run_id, 1).unwrap(),
            Some(hold(true, 1))
        );
        assert!(
            db.reclaim_transform_quota_hold(
                &second.run_id,
                second.claim_generation,
                &second.fencing_token,
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(
            db.peek_transform_quota_hold(&second.run_id, 2).unwrap(),
            Some(hold(false, 2))
        );
    }

    #[test]
    fn a_reclaim_carries_the_hold_scope_to_the_next_claim() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows("in", &[HashMap::from([("id".into(), "1".into())])])
            .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (first, _) = db
            .claim_transform_work("ops", "runner-a", "", 5, 30)
            .unwrap()
            .expect("first claim");
        let scope = "tenant:tenant-a/namespace:ops";
        assert!(
            db.put_transform_quota_hold(
                &first.run_id,
                "tenant-a",
                scope,
                true,
                0,
                first.claim_generation,
                &first.fencing_token,
            )
            .unwrap()
        );
        let (second, _) = db
            .claim_transform_work("ops", "runner-b", "", 5, first.claim_expires_at_ms + 1)
            .unwrap()
            .expect("reclaim after lease expiry");
        let carried = db
            .peek_transform_quota_hold(&second.run_id, second.claim_generation)
            .unwrap()
            .expect("the request admission is carried");
        assert_eq!(carried.quota_scope, scope);
        let reclaimed = db
            .reclaim_transform_quota_hold(
                &second.run_id,
                second.claim_generation,
                &second.fencing_token,
            )
            .unwrap()
            .expect("the older hold");
        assert_eq!(reclaimed.quota_scope, scope);
        assert!(reclaimed.reserved_concurrency);
    }

    #[test]
    fn a_hold_table_without_a_scope_gains_it_and_reads_older_holds_as_unscoped() {
        let directory = tempfile::TempDir::new().unwrap();
        let path = directory.path().join("before-quota-scope.sqlite");
        let db = SekaiDb::new(path.to_str().unwrap()).unwrap();
        db.conn()
            .execute_batch(
                "ALTER TABLE sekai_transform_quota_hold DROP COLUMN quota_scope;
                 INSERT INTO sekai_transform_quota_hold
                    (run_id, tenant_id, reserved_concurrency, claim_generation, refund_request)
                 VALUES ('held-before', 'tenant-a', 0, 0, 1);",
            )
            .unwrap();
        drop(db);

        let db = SekaiDb::new(path.to_str().unwrap()).unwrap();
        let older = db
            .take_transform_quota_hold("held-before", Some(0), false)
            .unwrap()
            .expect("the older hold survives the upgrade");
        assert_eq!(older.quota_scope, "");
        assert!(older.refund_request);
    }

    #[test]
    fn a_hold_table_without_compute_seconds_gains_it_and_reads_older_holds_as_none() {
        let directory = tempfile::TempDir::new().unwrap();
        let path = directory.path().join("before-compute-seconds.sqlite");
        let db = SekaiDb::new(path.to_str().unwrap()).unwrap();
        db.conn()
            .execute_batch(
                "ALTER TABLE sekai_transform_quota_hold DROP COLUMN reserved_compute_seconds;
                 INSERT INTO sekai_transform_quota_hold
                    (run_id, tenant_id, reserved_concurrency, claim_generation, quota_scope)
                 VALUES ('held-before', 'tenant-a', 1, 1, '');",
            )
            .unwrap();
        drop(db);

        let db = SekaiDb::new(path.to_str().unwrap()).unwrap();
        let older = db
            .take_transform_quota_hold("held-before", Some(1), false)
            .unwrap()
            .expect("the older hold survives the upgrade");
        assert_eq!(older.reserved_compute_seconds, 0);
        assert!(older.reserved_concurrency);
        assert!(
            db.restore_transform_quota_hold("held-after", "tenant-a", "", false, 30, 1)
                .unwrap()
        );
        assert_eq!(
            db.take_transform_quota_hold("held-after", Some(1), false)
                .unwrap()
                .map(|hold| hold.reserved_compute_seconds),
            Some(30)
        );
    }

    #[test]
    fn owned_in_process_schedule_stays_due_until_committed_outside_tick() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let mut transform = projection("t-owned", "in", "out");
        transform.schedule = Some(TransformSchedule { every_ms: 1_000 });
        transform.definition_digest.clear();
        let transform = transform.prepare().unwrap();
        db.put_governed_transform_owned(&transform, 10, "tenant-a")
            .unwrap();
        assert!(db.tick_governed_transforms(1_500).unwrap().is_empty());
        let due = db.list_due_owned_in_process_transforms(1_500).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].tenant_id, "tenant-a");
        assert_eq!(due[0].transform_id, "t-owned");
        let run = db
            .commit_due_owned_in_process_transform("ops", "t-owned", 1_500, "tenant-a")
            .unwrap();
        assert!(run.is_some());
        assert!(
            db.list_due_owned_in_process_transforms(1_500)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn concurrent_first_registrations_record_one_replacement() {
        // The immediate write transaction is taken before the previous set is read.
        let db = std::sync::Arc::new(db());
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let workers: Vec<_> = ["gpu", "cpu"]
            .into_iter()
            .map(|value| {
                let (db, barrier) = (db.clone(), barrier.clone());
                std::thread::spawn(move || {
                    let labels = BTreeMap::from([("accelerator".to_string(), value.to_string())]);
                    barrier.wait();
                    db.register_transform_runtime("ops", "racer", &labels, "local", 10)
                        .unwrap();
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        let decisions = db
            .list_decisions(&crate::sekai::audit::DecisionFilter {
                target_id: Some("transform_runtime:ops:racer".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        let registered: Vec<_> = decisions
            .iter()
            .filter(|decision| decision.outcome == "registered")
            .collect();
        let replaced: Vec<_> = decisions
            .iter()
            .filter(|decision| decision.outcome == "replaced")
            .collect();
        assert_eq!((registered.len(), replaced.len()), (1, 1));
        assert_eq!(
            replaced[0].evidence["previous_labels_digest"],
            registered[0].evidence["labels_digest"]
        );
    }

    #[test]
    fn transform_pool_depths_move_per_pool_and_drain_on_claim() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        let labels = |key: &str, value: &str| BTreeMap::from([(key.into(), value.into())]);
        let run = |id: &str, requires: BTreeMap<String, String>, now_ms: i64| {
            let mut transform = isolated_transform();
            transform.transform_id = id.into();
            transform.isolated_process.as_mut().unwrap().requires = requires;
            transform.definition_digest.clear();
            db.put_governed_transform(&transform.prepare().unwrap(), now_ms)
                .unwrap();
            db.run_governed_transform("ops", id, false, now_ms).unwrap();
        };
        let (gpu, arm) = (labels("accelerator", "gpu"), labels("arch", "arm"));
        db.register_transform_runtime("ops", "g", &gpu, "local", 1)
            .unwrap();
        // Labels registered in another namespace serve no run here.
        db.register_transform_runtime("elsewhere", "z", &labels("zone", "z1"), "local", 1)
            .unwrap();
        run("gpu1", gpu.clone(), 20);
        run("arm1", arm.clone(), 30);
        run("zone1", labels("zone", "z1"), 35);
        let depth = |now_ms| {
            db.transform_pool_depths(now_ms)
                .unwrap()
                .into_iter()
                .map(|depth| {
                    (
                        depth.pool,
                        (
                            depth.queued,
                            depth.claimable,
                            depth.oldest_claimable_created_at_ms,
                        ),
                    )
                })
                .collect::<BTreeMap<_, _>>()
        };
        let (gpu_pool, arm_pool, zone_pool) = (
            transform_pool(&gpu),
            transform_pool(&arm),
            transform_pool(&labels("zone", "z1")),
        );
        // Until a runtime registers labels that meet a pool, its runs are
        // queued but not claimable.
        let before = depth(50);
        assert_eq!(before[DEFAULT_TRANSFORM_POOL], (0, 0, None));
        assert_eq!(before[&gpu_pool], (1, 1, Some(20)));
        assert_eq!(before[&arm_pool], (1, 0, None));
        assert_eq!(before[&zone_pool], (1, 0, None));
        db.register_transform_runtime("ops", "a", &arm, "local", 40)
            .unwrap();
        run("gpu2", gpu.clone(), 45);
        let queued = depth(50);
        assert_eq!(queued[&gpu_pool], (2, 2, Some(20)));
        assert_eq!(queued[&arm_pool], (1, 1, Some(30)));

        // Claiming lowers only the claimed pool; draining it clears its age.
        db.claim_transform_work("ops", "g", "", 1_000, 60)
            .unwrap()
            .unwrap();
        let claimed = depth(60);
        assert_eq!(claimed[&gpu_pool], (1, 1, Some(45)));
        assert_eq!(claimed[&arm_pool], (1, 1, Some(30)));
        db.claim_transform_work("ops", "g", "", 1_000, 60)
            .unwrap()
            .unwrap();
        // A drained pool with a registered runtime stays, at 0.
        let drained = depth(60);
        assert_eq!(drained[&gpu_pool], (0, 0, None));
        assert_eq!(drained[&arm_pool], (1, 1, Some(30)));
        assert_eq!(drained[&zone_pool], (1, 0, None));
        // A lapsed lease puts the run back in its pool.
        assert_eq!(depth(5_000)[&gpu_pool], (2, 2, Some(20)));
    }

    #[test]
    fn transform_pool_depths_drop_runs_their_next_lapse_fails() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let default_pool = |now_ms| {
            let depth = db
                .transform_pool_depths(now_ms)
                .unwrap()
                .into_iter()
                .find(|depth| depth.pool == DEFAULT_TRANSFORM_POOL)
                .unwrap();
            (depth.queued, depth.claimable)
        };
        // The claim counts each lapse before reclaiming, so a run one expiry
        // short of the limit is no longer waiting; two short still is.
        let mut now_ms = 30;
        for expiries in 0..MAX_TRANSFORM_LEASE_EXPIRIES {
            db.claim_transform_work("ops", "r", "", 1_000, now_ms)
                .unwrap()
                .unwrap();
            now_ms += 2_000;
            let waiting = expiries + 1 < MAX_TRANSFORM_LEASE_EXPIRIES;
            let expected = if waiting { (1, 1) } else { (0, 0) };
            assert_eq!(default_pool(now_ms), expected, "after {expiries} expiries");
            if !waiting {
                break;
            }
        }
        // The run the gauges dropped is the one the next claim fails.
        assert!(
            db.claim_transform_work("ops", "r", "", 1_000, now_ms)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn transform_work_gauges_carry_no_namespace_and_reset_on_drain() {
        let db = std::sync::Arc::new(db());
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        let tenant_labels = BTreeMap::from([("team".to_string(), "acme-payroll".to_string())]);
        let mut transform = isolated_transform();
        transform.isolated_process.as_mut().unwrap().requires = tenant_labels.clone();
        transform.definition_digest.clear();
        db.put_governed_transform(&transform.prepare().unwrap(), 10)
            .unwrap();
        db.run_governed_transform_owned("ops", "iso1", false, 20, "tenant-a", "")
            .unwrap();
        db.register_transform_runtime("ops", "r", &tenant_labels, "local", 20)
            .unwrap();
        let runtime = crate::db::runtime_db::RuntimeDb::Sqlite(db.clone());
        // A second plane on the same store, with its own refresh history.
        let other_plane = crate::db::runtime_db::RuntimeDb::Sqlite(db.clone());
        let pool = transform_pool(&tenant_labels);
        let render = |plane: &crate::db::runtime_db::RuntimeDb, now_ms| {
            crate::sekai::governed_transform::transform_work_depth_metrics(plane, now_ms).unwrap()
        };
        let series = |rendered: &str, metric: &str| {
            let prefix = format!(r#"{metric}{{profile="isolated_process",pool="{pool}"}} "#);
            let line = rendered
                .lines()
                .find(|line| line.starts_with(&prefix))
                .unwrap_or_else(|| panic!("{prefix} missing from {rendered}"));
            for leak in ["ops", "tenant-a", "acme-payroll", "team", "namespace"] {
                assert!(!line.contains(leak), "{leak} leaked into {line}");
            }
            line[prefix.len()..].parse::<f64>().unwrap()
        };

        let queued = render(&runtime, 2_020);
        assert_eq!(series(&queued, "sekai_transform_work_queued"), 1.0);
        assert_eq!(series(&queued, "sekai_transform_work_claimable"), 1.0);
        assert_eq!(
            series(&queued, "sekai_transform_work_oldest_claimable_age_seconds"),
            2.0
        );

        db.claim_transform_work("ops", "r", "", 1_000, 2_100)
            .unwrap()
            .unwrap();
        // Drained, the registered pool stays visible at 0, and both planes
        // render the same text whatever each rendered before.
        let drained = render(&runtime, 2_100);
        assert_eq!(drained, render(&other_plane, 2_100));
        assert_eq!(series(&drained, "sekai_transform_work_queued"), 0.0);
        assert_eq!(series(&drained, "sekai_transform_work_claimable"), 0.0);
        assert_eq!(
            series(
                &drained,
                "sekai_transform_work_oldest_claimable_age_seconds"
            ),
            0.0
        );
    }

    #[test]
    fn placement_requires_matching_runtime_labels_at_claim() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows("in", &[HashMap::from([("id".into(), "1".into())])])
            .unwrap();
        let mut transform = isolated_transform();
        transform.isolated_process.as_mut().unwrap().requires =
            BTreeMap::from([("accelerator".into(), "gpu".into())]);
        transform.definition_digest.clear();
        let transform = transform.prepare().unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let run_id = db
            .run_governed_transform("ops", "iso1", false, 20)
            .unwrap()
            .run_id;
        let gpu = BTreeMap::from([("accelerator".to_string(), "gpu".to_string())]);
        db.register_transform_runtime("ops", "cpu", &BTreeMap::new(), "local", 30)
            .unwrap();
        db.register_transform_runtime("ops", "gpu", &gpu, "local", 30)
            .unwrap();

        // Unregistered and unlabeled runtimes neither see nor claim the run.
        for runtime_id in ["cpu", "unregistered"] {
            assert!(
                db.list_claimable_transform_work("ops", runtime_id, 40, 10)
                    .unwrap()
                    .is_empty()
            );
            assert!(
                db.claim_transform_work("ops", runtime_id, &run_id, 1_000, 40)
                    .unwrap()
                    .is_none()
            );
        }
        let listed = db
            .list_claimable_transform_work("ops", "gpu", 40, 10)
            .unwrap();
        assert_eq!(listed[0].run_id, run_id);
        let (claimed, _) = db
            .claim_transform_work("ops", "gpu", "", 1_000, 40)
            .unwrap()
            .unwrap();
        assert_eq!(claimed.claim_generation, 1);

        // After the lease lapses, a runtime that may not claim the run leaves
        // its lease-expiry count alone; a relabelled one claims it next.
        assert!(
            db.claim_transform_work("ops", "cpu", "", 1_000, 5_000)
                .unwrap()
                .is_none()
        );
        db.register_transform_runtime("ops", "cpu", &gpu, "local", 5_000)
            .unwrap();
        let (reclaimed, _) = db
            .claim_transform_work("ops", "cpu", "", 1_000, 5_000)
            .unwrap()
            .unwrap();
        assert_eq!(
            (reclaimed.claim_generation, reclaimed.lease_expiries),
            (2, 1)
        );

        // Each registration is one ledger record; the relabel names the set it replaced.
        let decisions = db
            .list_decisions(&crate::sekai::audit::DecisionFilter {
                action: Some(crate::sekai::governed_transform::TRANSFORM_RUNTIME_REGISTERED.into()),
                target_id: Some("transform_runtime:ops:cpu".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        let mut decisions: Vec<_> = decisions
            .iter()
            .map(|decision| (decision.timestamp, decision))
            .collect();
        decisions.sort_by_key(|(timestamp, _)| *timestamp);
        let [(_, first), (_, replaced)] = decisions.as_slice() else {
            panic!("two registrations recorded, got {}", decisions.len());
        };
        assert_eq!(
            (first.actor.as_str(), first.outcome.as_str()),
            ("local", "registered")
        );
        assert_eq!(first.evidence["labels"], "{}");
        assert!(!first.evidence.contains_key("previous_labels_digest"));
        assert_eq!(replaced.outcome, "replaced");
        assert_eq!(replaced.evidence["labels"], r#"{"accelerator":"gpu"}"#);
        assert_eq!(
            replaced.evidence["labels_digest"],
            crate::sekai::governed_transform::placement_labels_digest(&gpu)
        );
        assert_eq!(
            replaced.evidence["previous_labels_digest"],
            first.evidence["labels_digest"]
        );
    }

    #[test]
    fn scheduled_isolated_tick_copies_put_owner_onto_work() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let mut transform = isolated_transform();
        transform.schedule = Some(TransformSchedule { every_ms: 1_000 });
        transform.definition_digest.clear();
        let transform = transform.prepare().unwrap();
        db.put_governed_transform_owned(&transform, 10, "tenant-a")
            .unwrap();
        let admitted = db.tick_governed_transforms(1_500).unwrap();
        assert_eq!(admitted.len(), 1);
        let claimable = db
            .list_claimable_transform_work("ops", "runner-a", 1_500, 10)
            .unwrap();
        assert_eq!(claimable.len(), 1);
        assert_eq!(claimable[0].transform_id, "iso1");
        assert_eq!(claimable[0].tenant_id, "tenant-a");
    }

    #[test]
    fn triggered_isolated_enqueue_copies_put_owner_onto_work() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("mid")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform_owned(&projection("t-up", "in", "mid"), 10, "tenant-a")
            .unwrap();
        let down = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t-iso-down".into(),
            input_dataset_id: "mid".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: Some(IsolatedProcessSpec {
                llm_step: None,
                engine: "python".into(),
                runtime_image: "runner:1".into(),
                inputs: Vec::new(),
                requires: Default::default(),
                code: String::new(),
                model_inputs: Default::default(),
                model_outputs: Default::default(),
            }),
            schedule: None,
            trigger: Some(TransformTrigger {
                on_input_commit: true,
                debounce_ms: 0,
            }),
        }
        .prepare()
        .unwrap();
        db.put_governed_transform_owned(&down, 11, "tenant-a")
            .unwrap();
        db.run_governed_transform_owned("ops", "t-up", false, 20, "tenant-a", "")
            .unwrap();
        let claimable = db
            .list_claimable_transform_work("ops", "runner-a", 30, 10)
            .unwrap();
        assert_eq!(claimable.len(), 1);
        assert_eq!(claimable[0].transform_id, "t-iso-down");
        assert_eq!(claimable[0].tenant_id, "tenant-a");
    }

    #[test]
    fn isolated_process_third_lease_expiry_fails_the_run() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        let admitted = db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let mut now_ms = 30;
        for attempt in 0..MAX_TRANSFORM_LEASE_EXPIRIES {
            let (work, _) = db
                .claim_transform_work("ops", &format!("runner-{attempt}"), "", 5, now_ms)
                .unwrap()
                .expect("claim before the expiry cap");
            now_ms = work.claim_expires_at_ms + 1;
        }
        assert!(
            db.claim_transform_work("ops", "runner-final", "", 5, now_ms)
                .unwrap()
                .is_none()
        );
        let stored = db
            .get_governed_transform_run(&admitted.run_id)
            .unwrap()
            .unwrap();
        assert_eq!(stored.dispatch_status, TRANSFORM_WORK_FAILED);
    }

    #[test]
    fn isolated_object_set_inputs_reach_only_labelled_runtimes() {
        use crate::sekai::governed_transform::{OBJECT_SET_INPUT_LABEL, TransformInput};
        use crate::sekai::object_set_input::PinnedObjectSet;
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows("in", &[HashMap::from([("id".into(), "1".into())])])
            .unwrap();
        let mut transform = isolated_transform();
        transform.isolated_process.as_mut().unwrap().inputs = vec![
            TransformInput {
                alias: "orders".into(),
                dataset_id: "in".into(),
                ..Default::default()
            },
            TransformInput {
                alias: "customers".into(),
                object_set: r#"{"namespace":"sales","kind":"Customer"}"#.into(),
                ..Default::default()
            },
        ];
        transform.definition_digest.clear();
        let transform = transform.prepare().unwrap();
        // The plane requires the label itself.
        assert_eq!(
            transform.isolated_process.as_ref().unwrap().requires[OBJECT_SET_INPUT_LABEL],
            "v1"
        );
        db.put_governed_transform(&transform, 10).unwrap();
        let customer = crate::domain::Object {
            id: "c1".into(),
            kind: "Customer".into(),
            name: "North".into(),
            namespace: "sales".into(),
            external_id: String::new(),
            properties: HashMap::from([("region".into(), "eu".into())]),
            created: 1,
            updated: 1,
        };
        let set = PinnedObjectSet::from_objects("customers", &[], &[customer], &HashMap::new());
        let run = db
            .run_governed_transform_with_object_sets(
                "ops",
                "iso1",
                std::slice::from_ref(&set),
                20,
                "",
                "",
            )
            .unwrap();
        assert_eq!(run.input_versions["object-set:customers"], set.digest());

        // A runtime without the label is not offered the work.
        db.register_transform_runtime("ops", "plain", &BTreeMap::new(), "local", 25)
            .unwrap();
        assert!(
            db.claim_transform_work("ops", "plain", "", 60_000, 30)
                .unwrap()
                .is_none()
        );
        let labels = BTreeMap::from([(OBJECT_SET_INPUT_LABEL.to_string(), "v1".to_string())]);
        db.register_transform_runtime("ops", "sets", &labels, "local", 25)
            .unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "sets", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let customers = db
            .read_transform_run_input(
                &WriteTransformRunCommand {
                    run_id: work.run_id,
                    runtime_id: work.claim_owner,
                    claim_generation: work.claim_generation,
                    fencing_token: work.fencing_token,
                    ..WriteTransformRunCommand::default()
                },
                "customers",
                "",
                0,
                100,
                40,
            )
            .unwrap();
        assert_eq!(customers.len(), 1);
        assert_eq!(customers[0].dataset_id, "object-set:customers");
        assert_eq!(customers[0].values, set.rows[0]);
    }

    #[test]
    fn isolated_process_reads_the_admitted_input_snapshot() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "2".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let inputs = db
            .read_transform_run_input(
                &WriteTransformRunCommand {
                    run_id: work.run_id,
                    runtime_id: work.claim_owner,
                    claim_generation: work.claim_generation,
                    fencing_token: work.fencing_token,
                    ..WriteTransformRunCommand::default()
                },
                "",
                "",
                0,
                100,
                40,
            )
            .unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].values.get("id").map(String::as_str), Some("1"));
    }

    #[test]
    fn isolated_process_write_back_enforces_the_jobspec_quality_rule() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "iso1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: "required:keep".into(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: Some(IsolatedProcessSpec {
                llm_step: None,
                engine: "python".into(),
                runtime_image: "runner:1".into(),
                inputs: Vec::new(),
                requires: Default::default(),
                code: String::new(),
                model_inputs: Default::default(),
                model_outputs: Default::default(),
            }),
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let admitted = db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let output = vec![HashMap::from([("id".into(), "1".into())])];
        let committed = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work.run_id,
                    runtime_id: work.claim_owner,
                    claim_generation: work.claim_generation,
                    fencing_token: work.fencing_token,
                    rows: output.clone(),
                    output_digest: rows_digest(&output),
                    quarantined: false,
                    quality_rule: String::new(),
                    ..WriteTransformRunCommand::default()
                },
                40,
            )
            .unwrap();
        assert!(committed.quarantined);
        assert!(committed.quality_rule.contains("required:keep"));
        assert!(
            db.query_rows("out", &Default::default())
                .unwrap()
                .is_empty()
        );
        let stored = db
            .get_governed_transform_run(&admitted.run_id)
            .unwrap()
            .unwrap();
        assert!(stored.quarantined);
        assert_eq!(stored.output_digest, rows_digest(&[]));
    }

    #[test]
    fn isolated_process_write_back_uses_the_admitted_jobspec() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.create_dataset(&dataset("other")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        let admitted = db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let mut updated = isolated_transform();
        updated.isolated_process.as_mut().unwrap().engine = "duckdb".into();
        updated.output_dataset_id = "other".into();
        updated.definition_digest.clear();
        let updated = updated.prepare().unwrap();
        db.put_governed_transform(&updated, 25).unwrap();
        let (work, transform) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("pinned admitted JobSpec");
        assert_eq!(work.run_id, admitted.run_id);
        assert_eq!(
            transform.isolated_process.as_ref().unwrap().engine,
            "python"
        );
        assert_eq!(transform.output_dataset_id, "out");
        let output = vec![HashMap::from([("id".into(), "1".into())])];
        db.write_transform_run(
            WriteTransformRunCommand {
                run_id: work.run_id,
                runtime_id: work.claim_owner,
                claim_generation: work.claim_generation,
                fencing_token: work.fencing_token,
                rows: output.clone(),
                output_digest: rows_digest(&output),
                quarantined: false,
                quality_rule: String::new(),
                ..WriteTransformRunCommand::default()
            },
            40,
        )
        .unwrap();
        assert_eq!(db.query_rows("out", &Default::default()).unwrap(), output);
        assert!(
            db.query_rows("other", &Default::default())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn isolated_process_claim_honors_a_requested_run_id() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        let first = db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let second = db.run_governed_transform("ops", "iso1", false, 21).unwrap();
        let (claimed, _) = db
            .claim_transform_work("ops", "runner-a", &second.run_id, 60_000, 30)
            .unwrap()
            .expect("targeted claim");
        assert_eq!(claimed.run_id, second.run_id);
        assert_ne!(claimed.run_id, first.run_id);
    }

    #[test]
    fn isolated_process_alias_pagination_does_not_skip_other_inputs() {
        let db = db();
        db.create_dataset(&dataset("left")).unwrap();
        db.create_dataset(&dataset("right")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "left",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.append_rows(
            "right",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "iso1".into(),
            input_dataset_id: "left".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: Some(IsolatedProcessSpec {
                llm_step: None,
                engine: "python".into(),
                runtime_image: "runner:1".into(),
                inputs: vec![
                    TransformInput {
                        alias: "left".into(),
                        dataset_id: "left".into(),
                        ..Default::default()
                    },
                    TransformInput {
                        alias: "right".into(),
                        dataset_id: "right".into(),
                        ..Default::default()
                    },
                ],
                requires: Default::default(),
                code: String::new(),
                model_inputs: Default::default(),
                model_outputs: Default::default(),
            }),
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let fence = WriteTransformRunCommand {
            run_id: work.run_id,
            runtime_id: work.claim_owner,
            claim_generation: work.claim_generation,
            fencing_token: work.fencing_token,
            ..WriteTransformRunCommand::default()
        };
        let left = db
            .read_transform_run_input(&fence, "left", "", 0, 100, 40)
            .unwrap();
        assert_eq!(left.len(), 1);
        let right = db
            .read_transform_run_input(&fence, "right", "", left[0].row_id, 100, 40)
            .unwrap();
        assert_eq!(right.len(), 1);
        assert_eq!(right[0].alias, "right");
    }

    #[test]
    fn isolated_process_empty_alias_paginates_across_inputs() {
        let db = db();
        db.create_dataset(&dataset("left")).unwrap();
        db.create_dataset(&dataset("right")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "left",
            &[
                HashMap::from([("id".into(), "1".into()), ("keep".into(), "yes".into())]),
                HashMap::from([("id".into(), "2".into()), ("keep".into(), "yes".into())]),
            ],
        )
        .unwrap();
        db.append_rows(
            "right",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "iso1".into(),
            input_dataset_id: "left".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: Some(IsolatedProcessSpec {
                llm_step: None,
                engine: "python".into(),
                runtime_image: "runner:1".into(),
                inputs: vec![
                    TransformInput {
                        alias: "left".into(),
                        dataset_id: "left".into(),
                        ..Default::default()
                    },
                    TransformInput {
                        alias: "right".into(),
                        dataset_id: "right".into(),
                        ..Default::default()
                    },
                ],
                requires: Default::default(),
                code: String::new(),
                model_inputs: Default::default(),
                model_outputs: Default::default(),
            }),
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let fence = WriteTransformRunCommand {
            run_id: work.run_id,
            runtime_id: work.claim_owner,
            claim_generation: work.claim_generation,
            fencing_token: work.fencing_token,
            ..WriteTransformRunCommand::default()
        };
        let mut seen = Vec::new();
        let mut after_alias = String::new();
        let mut after_row_id = 0;
        loop {
            let page = db
                .read_transform_run_input(&fence, "", &after_alias, after_row_id, 1, 40)
                .unwrap();
            if page.is_empty() {
                break;
            }
            after_alias = page[0].alias.clone();
            after_row_id = page[0].row_id;
            seen.push((page[0].alias.clone(), page[0].values.get("id").cloned()));
        }
        assert_eq!(
            seen,
            vec![
                ("left".into(), Some("1".into())),
                ("left".into(), Some("2".into())),
                ("right".into(), Some("1".into())),
            ]
        );
    }

    fn projection(id: &str, input: &str, output: &str) -> GovernedTransform {
        GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: id.into(),
            input_dataset_id: input.into(),
            output_dataset_id: output.into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap()
    }

    #[test]
    fn stored_runs_keep_their_object_sets_for_replay() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        let transform = GovernedTransform {
            steps: Vec::new(),
            analytical: Some(AnalyticalSpec {
                inputs: vec![
                    TransformInput {
                        alias: "orders".into(),
                        dataset_id: "in".into(),
                        ..Default::default()
                    },
                    TransformInput {
                        alias: "customers".into(),
                        object_set: r#"{"namespace":"sales","kind":"Customer"}"#.into(),
                        ..Default::default()
                    },
                ],
                sql: "SELECT * FROM orders".into(),
                ..Default::default()
            }),
            ..projection("t-pin", "in", "out")
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let customer = crate::domain::Object {
            id: "c1".into(),
            kind: "Customer".into(),
            name: "North".into(),
            namespace: "sales".into(),
            external_id: String::new(),
            properties: HashMap::from([("region".into(), "eu".into())]),
            created: 1,
            updated: 1,
        };
        let set = crate::sekai::object_set_input::PinnedObjectSet::from_objects(
            "customers",
            &["tier".into()],
            &[customer],
            &HashMap::new(),
        );
        // Run twice: the unchanged set is kept once, and a retry rewrites nothing.
        for now in [20, 30] {
            db.run_governed_transform_with_object_sets(
                "ops",
                "t-pin",
                std::slice::from_ref(&set),
                now,
                "",
                "",
            )
            .unwrap();
        }
        let digest = set.digest();
        assert_eq!(
            db.object_set_pin_at("ops", "t-pin", "customers", 25)
                .unwrap(),
            Some(digest.clone())
        );
        assert_eq!(
            db.object_set_pin_at("ops", "t-pin", "customers", 15)
                .unwrap(),
            None
        );
        let kept = db
            .load_object_set_pin(
                "ops",
                "customers",
                &digest,
                &mut crate::sekai::governed_transform::InputLoadBudget::for_preview(&transform),
            )
            .unwrap()
            .expect("the stored run kept its set");
        assert_eq!(kept, set);
        // A budget smaller than the pin stops loading it.
        let mut tight = transform.clone();
        tight.analytical.as_mut().unwrap().memory_limit_bytes = 1;
        let mut tight = crate::sekai::governed_transform::InputLoadBudget::for_preview(&tight);
        assert!(
            db.load_object_set_pin("ops", "customers", &digest, &mut tight)
                .is_err()
        );
        assert!(tight.exceeded.is_some());
        assert_eq!(
            db.load_object_set_pin(
                "ops",
                "customers",
                "sha256:none",
                &mut crate::sekai::governed_transform::InputLoadBudget::for_preview(&transform)
            )
            .unwrap(),
            None
        );
        // Rows that no longer hash to their digest are refused.
        db.conn()
            .execute(
                "UPDATE sekai_transform_object_set_pin_row SET values_json = '{}'",
                [],
            )
            .unwrap();
        let corrupt = db
            .load_object_set_pin(
                "ops",
                "customers",
                &digest,
                &mut crate::sekai::governed_transform::InputLoadBudget::for_preview(&transform),
            )
            .unwrap_err();
        assert!(
            corrupt.starts_with(crate::sekai::object_set_input::OBJECT_SET_PIN_CORRUPT),
            "{corrupt}"
        );
    }

    #[test]
    fn a_run_without_its_evaluated_object_sets_is_refused() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        let transform = GovernedTransform {
            steps: Vec::new(),
            analytical: Some(AnalyticalSpec {
                inputs: vec![
                    TransformInput {
                        alias: "orders".into(),
                        dataset_id: "in".into(),
                        ..Default::default()
                    },
                    TransformInput {
                        alias: "customers".into(),
                        object_set: r#"{"namespace":"sales","kind":"Customer"}"#.into(),
                        ..Default::default()
                    },
                ],
                sql: "SELECT * FROM orders".into(),
                ..Default::default()
            }),
            ..projection("t-os", "in", "out")
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        // An operator run from the store, or a branch run, cannot read the set.
        let refused = [
            db.run_governed_transform("ops", "t-os", false, 20)
                .map(|_| ())
                .unwrap_err(),
            db.run_governed_transform_on_branch("ops", "t-os", "b1", "local", "", 20)
                .map(|_| ())
                .unwrap_err(),
        ];
        for refused in refused {
            assert!(
                refused.starts_with(crate::sekai::object_set_input::OBJECT_SETS_UNEVALUATED),
                "{refused}"
            );
        }
    }

    #[test]
    fn put_refuses_a_dependency_cycle() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.put_governed_transform(&projection("a", "in", "out"), 10)
            .unwrap();
        let error = db
            .put_governed_transform(&projection("b", "out", "in"), 11)
            .unwrap_err();
        assert_eq!(error, TRANSFORM_DEPENDENCY_CYCLE);
    }

    #[test]
    fn schedule_admits_one_run_per_tick_across_restarts() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let mut transform = projection("t1", "in", "out");
        transform.schedule = Some(TransformSchedule { every_ms: 1_000 });
        transform.definition_digest.clear();
        let transform = transform.prepare().unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let first = db.tick_governed_transforms(1_500).unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].trigger_cause, TRANSFORM_TRIGGER_SCHEDULE);
        assert_eq!(first[0].trigger_ref, "1");
        assert_eq!(db.tick_governed_transforms(1_800).unwrap().len(), 0);
        let second = db.tick_governed_transforms(2_000).unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].trigger_ref, "2");
        assert_ne!(second[0].run_id, first[0].run_id);
    }

    /// #3092: a replica that dies inside the tick transaction admits
    /// nothing, and the next tick admits that bucket once.
    #[test]
    fn a_tick_that_dies_before_commit_leaves_its_bucket_to_the_next() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        let mut transform = projection("t1", "in", "out");
        transform.schedule = Some(TransformSchedule { every_ms: 1_000 });
        transform.definition_digest.clear();
        db.put_governed_transform(&transform.prepare().unwrap(), 10)
            .unwrap();
        {
            let mut conn = db.conn();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            assert_eq!(tick_governed_transforms_tx(&tx, 1_500).unwrap().len(), 1);
            // Dropped uncommitted, as a crash leaves it.
        }
        let survivor = db.tick_governed_transforms(1_600).unwrap();
        assert_eq!(survivor.len(), 1);
        assert_eq!(survivor[0].trigger_ref, "1");
        assert_eq!(db.list_governed_transform_runs("ops", 10).unwrap().len(), 1);
    }

    #[test]
    fn schedule_partitioned_run_records_partition_digest() {
        let db = db();
        db.create_dataset(&partitioned_dataset("in")).unwrap();
        db.create_dataset(&partitioned_dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
                ("region".into(), "east".into()),
            ])],
        )
        .unwrap();
        let mut transform = projection("t1", "in", "out");
        transform.steps = vec![TransformStep {
            kind: "project".into(),
            column: String::new(),
            op: String::new(),
            value: String::new(),
            columns: vec!["id".into(), "keep".into(), "region".into()],
        }];
        transform.schedule = Some(TransformSchedule { every_ms: 1_000 });
        transform.definition_digest.clear();
        let transform = transform.prepare().unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let first = db.tick_governed_transforms(1_500).unwrap();
        assert_eq!(first.len(), 1);
        assert!(
            first[0]
                .output_digest
                .starts_with(PARTITIONED_DIGEST_PREFIX)
        );
        assert_eq!(first[0].input_partitions.len(), 1);
        assert_eq!(first[0].input_partitions[0].partition_key, "east");
    }

    #[test]
    fn upstream_commit_triggers_downstream_once() {
        let db = db();
        for id in ["in", "mid", "out"] {
            db.create_dataset(&dataset(id)).unwrap();
        }
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&projection("up", "in", "mid"), 10)
            .unwrap();
        let mut down = projection("down", "mid", "out");
        down.trigger = Some(TransformTrigger {
            on_input_commit: true,
            debounce_ms: 0,
        });
        down.definition_digest.clear();
        let down = down.prepare().unwrap();
        db.put_governed_transform(&down, 11).unwrap();
        let up = db.run_governed_transform("ops", "up", false, 20).unwrap();
        assert_eq!(up.trigger_cause, TRANSFORM_TRIGGER_MANUAL);
        let runs = db.list_governed_transform_runs("ops", 10).unwrap();
        assert_eq!(runs.len(), 2);
        let down_run = runs.iter().find(|run| run.transform_id == "down").unwrap();
        assert_eq!(down_run.trigger_cause, TRANSFORM_TRIGGER_UPSTREAM);
        assert_eq!(down_run.trigger_ref, up.run_id);
        assert_eq!(db.tick_governed_transforms(30).unwrap().len(), 0);
        let state = db
            .get_transform_output_state("ops", "out")
            .unwrap()
            .unwrap();
        assert_eq!(state.freshness, TRANSFORM_OUTPUT_FRESH);
    }

    #[test]
    fn upstream_failure_blocks_downstream() {
        let db = db();
        for id in ["in", "mid", "out"] {
            db.create_dataset(&dataset(id)).unwrap();
        }
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), String::new()),
            ])],
        )
        .unwrap();
        let mut up = projection("up", "in", "mid");
        up.steps = vec![TransformStep {
            kind: "project".into(),
            column: String::new(),
            op: String::new(),
            value: String::new(),
            columns: vec!["id".into(), "keep".into()],
        }];
        up.quality_rule = "required:keep".into();
        up.definition_digest.clear();
        let up = up.prepare().unwrap();
        db.put_governed_transform(&up, 10).unwrap();
        let mut down = projection("down", "mid", "out");
        down.trigger = Some(TransformTrigger {
            on_input_commit: true,
            debounce_ms: 0,
        });
        down.definition_digest.clear();
        let down = down.prepare().unwrap();
        db.put_governed_transform(&down, 11).unwrap();
        let failed = db.run_governed_transform("ops", "up", false, 20).unwrap();
        assert!(failed.quarantined);
        assert!(
            db.list_governed_transform_runs("ops", 10)
                .unwrap()
                .iter()
                .all(|run| run.transform_id != "down")
        );
        let state = db
            .get_transform_output_state("ops", "out")
            .unwrap()
            .unwrap();
        assert_eq!(state.freshness, TRANSFORM_OUTPUT_BLOCKED);
        assert_eq!(state.blocked_run_id, failed.run_id);
    }

    #[test]
    fn source_batch_trigger_coalesces_under_debounce() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let mut transform = projection("t1", "in", "out");
        transform.trigger = Some(TransformTrigger {
            on_input_commit: true,
            debounce_ms: 1_000,
        });
        transform.definition_digest.clear();
        let transform = transform.prepare().unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        db.note_source_change(
            "ops",
            &["in".into()],
            TRANSFORM_TRIGGER_SOURCE_BATCH,
            "batch-a",
            20,
        )
        .unwrap();
        db.note_source_change(
            "ops",
            &["in".into()],
            TRANSFORM_TRIGGER_SOURCE_BATCH,
            "batch-b",
            30,
        )
        .unwrap();
        let stale = db
            .get_transform_output_state("ops", "out")
            .unwrap()
            .unwrap();
        assert_eq!(stale.freshness, TRANSFORM_OUTPUT_STALE);
        assert_eq!(db.tick_governed_transforms(500).unwrap().len(), 0);
        let runs = db.tick_governed_transforms(1_020).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].trigger_cause, TRANSFORM_TRIGGER_SOURCE_BATCH);
        assert_eq!(runs[0].trigger_ref, "batch-b");
        assert_eq!(db.tick_governed_transforms(2_000).unwrap().len(), 0);
    }

    #[test]
    fn cancel_skips_not_yet_started_downstream() {
        let db = db();
        for id in ["in", "mid", "out"] {
            db.create_dataset(&dataset(id)).unwrap();
        }
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        let mut down = projection("down", "out", "mid");
        down.input_dataset_id = "out".into();
        down.output_dataset_id = "mid".into();
        down.trigger = Some(TransformTrigger {
            on_input_commit: true,
            debounce_ms: 5_000,
        });
        down.definition_digest.clear();
        let down = down.prepare().unwrap();
        db.put_governed_transform(&down, 11).unwrap();
        let admitted = db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        db.note_source_change(
            "ops",
            &["out".into()],
            TRANSFORM_TRIGGER_UPSTREAM,
            &admitted.run_id,
            25,
        )
        .unwrap();
        db.cancel_governed_transform_run(&admitted.run_id, 30)
            .unwrap();
        let runs = db.list_governed_transform_runs("ops", 10).unwrap();
        assert!(
            runs.iter().any(|run| run.run_id == admitted.run_id
                && run.dispatch_status == TRANSFORM_WORK_CANCELLED)
        );
        let skipped = runs.iter().find(|run| run.transform_id == "down").unwrap();
        assert_eq!(skipped.trigger_cause, TRANSFORM_TRIGGER_CANCELLED);
        assert_eq!(skipped.trigger_ref, admitted.run_id);
        assert_eq!(db.tick_governed_transforms(10_000).unwrap().len(), 0);
    }

    #[test]
    fn per_tenant_concurrency_holds_the_second_isolated_admission() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.create_dataset(&dataset("out2")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        db.set_transform_namespace_concurrency("ops", 1).unwrap();
        let mut first = isolated_transform();
        first.schedule = Some(TransformSchedule { every_ms: 1_000 });
        first.definition_digest.clear();
        let first = first.prepare().unwrap();
        db.put_governed_transform(&first, 10).unwrap();
        let mut second = isolated_transform();
        second.transform_id = "iso2".into();
        second.output_dataset_id = "out2".into();
        second.schedule = Some(TransformSchedule { every_ms: 1_000 });
        second.definition_digest.clear();
        let second = second.prepare().unwrap();
        db.put_governed_transform(&second, 11).unwrap();
        let admitted = db.tick_governed_transforms(1_500).unwrap();
        assert_eq!(admitted.len(), 1);
        let leftover = db
            .list_claimable_transform_work("ops", "runner-a", 1_500, 10)
            .unwrap();
        assert_eq!(leftover.len(), 1);
    }

    #[test]
    fn due_schedule_and_trigger_admit_one_run() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let mut transform = projection("t1", "in", "out");
        transform.schedule = Some(TransformSchedule { every_ms: 1_000 });
        transform.trigger = Some(TransformTrigger {
            on_input_commit: true,
            debounce_ms: 2_000,
        });
        transform.definition_digest.clear();
        let transform = transform.prepare().unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        db.note_source_change(
            "ops",
            &["in".into()],
            TRANSFORM_TRIGGER_SOURCE_BATCH,
            "batch-a",
            20,
        )
        .unwrap();
        let runs = db.tick_governed_transforms(2_500).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(db.tick_governed_transforms(2_500).unwrap().len(), 0);
    }

    #[test]
    fn later_input_survives_isolated_write_back() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let mut transform = isolated_transform();
        transform.trigger = Some(TransformTrigger {
            on_input_commit: true,
            debounce_ms: 0,
        });
        transform.definition_digest.clear();
        let transform = transform.prepare().unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let admitted = db
            .note_source_change(
                "ops",
                &["in".into()],
                TRANSFORM_TRIGGER_SOURCE_BATCH,
                "batch-first",
                20,
            )
            .unwrap()
            .pop()
            .expect("triggered isolated admission");
        db.note_source_change(
            "ops",
            &["in".into()],
            TRANSFORM_TRIGGER_SOURCE_BATCH,
            "batch-later",
            30,
        )
        .unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 40)
            .unwrap()
            .expect("claimable work");
        let output = vec![HashMap::from([
            ("id".into(), "1".into()),
            ("keep".into(), "yes".into()),
        ])];
        db.write_transform_run(
            WriteTransformRunCommand {
                run_id: work.run_id,
                runtime_id: work.claim_owner,
                claim_generation: work.claim_generation,
                fencing_token: work.fencing_token,
                rows: output.clone(),
                output_digest: rows_digest(&output),
                quarantined: false,
                quality_rule: String::new(),
                ..WriteTransformRunCommand::default()
            },
            50,
        )
        .unwrap();
        let state = db
            .get_transform_output_state("ops", "out")
            .unwrap()
            .unwrap();
        assert_eq!(state.freshness, TRANSFORM_OUTPUT_STALE);
        assert_eq!(state.upstream_version, "batch-later");
        let retry = db.tick_governed_transforms(60).unwrap();
        assert_eq!(retry.len(), 1);
        assert_ne!(retry[0].run_id, admitted.run_id);
        assert_eq!(retry[0].trigger_cause, TRANSFORM_TRIGGER_SOURCE_BATCH);
        assert_eq!(retry[0].trigger_ref, "batch-later");
    }

    #[test]
    fn own_quality_failure_retries_on_source_batch() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), String::new()),
            ])],
        )
        .unwrap();
        let mut transform = projection("t1", "in", "out");
        transform.steps = vec![TransformStep {
            kind: "project".into(),
            column: String::new(),
            op: String::new(),
            value: String::new(),
            columns: vec!["id".into(), "keep".into()],
        }];
        transform.quality_rule = "required:keep".into();
        transform.trigger = Some(TransformTrigger {
            on_input_commit: true,
            debounce_ms: 0,
        });
        transform.definition_digest.clear();
        let transform = transform.prepare().unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let failed = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        assert!(failed.quarantined);
        assert_eq!(
            db.get_transform_output_state("ops", "out")
                .unwrap()
                .unwrap()
                .freshness,
            TRANSFORM_OUTPUT_BLOCKED
        );
        let retry = db
            .note_source_change(
                "ops",
                &["in".into()],
                TRANSFORM_TRIGGER_SOURCE_BATCH,
                "batch-fix",
                30,
            )
            .unwrap();
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].trigger_cause, TRANSFORM_TRIGGER_SOURCE_BATCH);
        assert_eq!(retry[0].trigger_ref, "batch-fix");
    }

    #[test]
    fn tick_skips_busy_isolated_and_admits_the_next() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.create_dataset(&dataset("out2")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let mut first = isolated_transform();
        first.schedule = Some(TransformSchedule { every_ms: 1_000 });
        first.definition_digest.clear();
        let first = first.prepare().unwrap();
        db.put_governed_transform(&first, 10).unwrap();
        let mut second = isolated_transform();
        second.transform_id = "iso2".into();
        second.output_dataset_id = "out2".into();
        second.schedule = Some(TransformSchedule { every_ms: 1_000 });
        second.definition_digest.clear();
        let second = second.prepare().unwrap();
        db.put_governed_transform(&second, 11).unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let admitted = db.tick_governed_transforms(1_500).unwrap();
        assert_eq!(admitted.len(), 1);
        assert_eq!(admitted[0].transform_id, "iso2");
        let claimable = db
            .list_claimable_transform_work("ops", "runner-a", 1_500, 10)
            .unwrap();
        assert_eq!(claimable.len(), 2);
    }

    fn partitioned_dataset(id: &str) -> Dataset {
        let mut dataset = dataset(id);
        dataset.columns.push(ColumnDef {
            name: "region".into(),
            col_type: "string".into(),
            classification: "public".into(),
        });
        dataset.partition_keys = vec!["region".into()];
        dataset
    }

    type DatasetRows = Vec<HashMap<String, String>>;

    fn east_west_rows() -> (DatasetRows, DatasetRows) {
        (
            vec![HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
                ("region".into(), "east".into()),
            ])],
            vec![HashMap::from([
                ("id".into(), "2".into()),
                ("keep".into(), "yes".into()),
                ("region".into(), "west".into()),
            ])],
        )
    }

    #[test]
    fn isolated_process_streamed_read_stays_inside_byte_bound() {
        let db = db();
        db.create_dataset(&partitioned_dataset("in")).unwrap();
        db.create_dataset(&partitioned_dataset("out")).unwrap();
        let mut rows = Vec::new();
        for i in 0..20 {
            rows.push(HashMap::from([
                ("id".into(), i.to_string()),
                ("keep".into(), "yes".into()),
                ("region".into(), if i < 10 { "east" } else { "west" }.into()),
            ]));
        }
        db.append_rows("in", &rows).unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let mut fence = WriteTransformRunCommand {
            run_id: work.run_id,
            runtime_id: work.claim_owner,
            claim_generation: work.claim_generation,
            fencing_token: work.fencing_token,
            max_bytes: 40,
            ..WriteTransformRunCommand::default()
        };
        let mut seen = Vec::new();
        let mut after_alias = String::new();
        let mut after_row_id = 0;
        loop {
            let page = db
                .read_transform_run_input(&fence, "", &after_alias, after_row_id, 100, 40)
                .unwrap();
            if page.is_empty() {
                break;
            }
            let page_bytes: u64 = page
                .iter()
                .map(crate::sekai::governed_transform::row_stream_bytes)
                .sum();
            assert!(
                page_bytes <= 40 || page.len() == 1,
                "page exceeded bound: {page_bytes}"
            );
            after_alias = page.last().unwrap().alias.clone();
            after_row_id = page.last().unwrap().row_id;
            fence.partition_key = None;
            seen.extend(page);
        }
        assert_eq!(seen.len(), 20);
    }

    #[test]
    fn isolated_process_streamed_read_selects_empty_partition_identity() {
        let db = db();
        db.create_dataset(&partitioned_dataset("in")).unwrap();
        db.create_dataset(&partitioned_dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[
                HashMap::from([
                    ("id".into(), "1".into()),
                    ("keep".into(), "yes".into()),
                    ("region".into(), "east".into()),
                ]),
                HashMap::from([("id".into(), "2".into()), ("keep".into(), "yes".into())]),
            ],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let fence = WriteTransformRunCommand {
            run_id: work.run_id,
            runtime_id: work.claim_owner,
            claim_generation: work.claim_generation,
            fencing_token: work.fencing_token,
            partition_key: Some(String::new()),
            ..WriteTransformRunCommand::default()
        };
        let page = db
            .read_transform_run_input(&fence, "", "", 0, 100, 40)
            .unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].partition_key, "");
        assert_eq!(page[0].values.get("id").map(String::as_str), Some("2"));
        let output = vec![HashMap::from([
            ("id".into(), "2".into()),
            ("keep".into(), "yes".into()),
            ("region".into(), "east".into()),
        ])];
        let committed = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: fence.run_id,
                    runtime_id: fence.runtime_id,
                    claim_generation: fence.claim_generation,
                    fencing_token: fence.fencing_token,
                    rows: output.clone(),
                    output_digest: crate::sekai::governed_transform::dataset_digest(
                        &["region".into()],
                        &output,
                    ),
                    ..WriteTransformRunCommand::default()
                },
                50,
            )
            .unwrap();
        assert!(
            committed
                .input_partitions
                .iter()
                .any(|partition| partition.partition_key.is_empty()),
            "empty partition identity must remain on the input receipt"
        );
    }

    #[test]
    fn isolated_process_partition_write_back_rewrites_one_partition() {
        let db = db();
        db.create_dataset(&partitioned_dataset("in")).unwrap();
        db.create_dataset(&partitioned_dataset("out")).unwrap();
        let (east, west) = east_west_rows();
        db.append_rows("in", &[east[0].clone(), west[0].clone()])
            .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let first_output = vec![east[0].clone(), west[0].clone()];
        let keys = vec!["region".into()];
        let first_envelope = crate::sekai::governed_transform::partitioned_dataset_digest(
            &crate::sekai::governed_transform::group_rows_by_partition(&keys, &first_output)
                .into_iter()
                .map(|(key, rows)| (key, crate::sekai::governed_transform::rows_digest(&rows)))
                .collect(),
        );
        let committed = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work.run_id.clone(),
                    runtime_id: work.claim_owner.clone(),
                    claim_generation: work.claim_generation,
                    fencing_token: work.fencing_token.clone(),
                    replaced_partitions: vec![
                        crate::sekai::governed_transform::TransformPartitionWrite {
                            partition_key: "east".into(),
                            rows: east.clone(),
                        },
                        crate::sekai::governed_transform::TransformPartitionWrite {
                            partition_key: "west".into(),
                            rows: west.clone(),
                        },
                    ],
                    output_digest: first_envelope,
                    ..WriteTransformRunCommand::default()
                },
                50,
            )
            .unwrap();
        assert_eq!(committed.output_partitions.len(), 2);
        let west_digest = committed
            .output_partitions
            .iter()
            .find(|partition| partition.partition_key == "west")
            .unwrap()
            .digest
            .clone();

        db.put_governed_transform(&isolated_transform(), 60)
            .unwrap();
        let admitted = db.run_governed_transform("ops", "iso1", false, 70).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", &admitted.run_id, 60_000, 80)
            .unwrap()
            .expect("claimable work");
        let mut new_east = east.clone();
        new_east[0].insert("keep".into(), "derived".into());
        let merged = vec![new_east[0].clone(), west[0].clone()];
        let envelope = crate::sekai::governed_transform::partitioned_dataset_digest(
            &crate::sekai::governed_transform::group_rows_by_partition(&keys, &merged)
                .into_iter()
                .map(|(key, rows)| (key, crate::sekai::governed_transform::rows_digest(&rows)))
                .collect(),
        );
        let second = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work.run_id,
                    runtime_id: work.claim_owner,
                    claim_generation: work.claim_generation,
                    fencing_token: work.fencing_token,
                    replaced_partitions: vec![
                        crate::sekai::governed_transform::TransformPartitionWrite {
                            partition_key: "east".into(),
                            rows: new_east,
                        },
                    ],
                    output_digest: envelope,
                    ..WriteTransformRunCommand::default()
                },
                90,
            )
            .unwrap();
        assert_eq!(second.output_partitions.len(), 1);
        assert_eq!(second.output_partitions[0].partition_key, "east");
        let live = db.query_rows("out", &Default::default()).unwrap();
        assert_eq!(live.len(), 2);
        let west_live = live
            .iter()
            .find(|row| row.get("region").map(String::as_str) == Some("west"))
            .unwrap();
        assert_eq!(west_live.get("id").map(String::as_str), Some("2"));
        assert_eq!(
            crate::sekai::governed_transform::rows_digest(std::slice::from_ref(west_live)),
            west_digest
        );
        let _ = merged;
    }

    #[test]
    fn isolated_process_failed_partition_write_keeps_previous_output() {
        let db = db();
        db.create_dataset(&partitioned_dataset("in")).unwrap();
        db.create_dataset(&partitioned_dataset("out")).unwrap();
        let (east, west) = east_west_rows();
        db.append_rows("in", &[east[0].clone(), west[0].clone()])
            .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let first_output = vec![east[0].clone(), west[0].clone()];
        let keys = vec!["region".into()];
        let first_envelope = crate::sekai::governed_transform::partitioned_dataset_digest(
            &crate::sekai::governed_transform::group_rows_by_partition(&keys, &first_output)
                .into_iter()
                .map(|(key, rows)| (key, crate::sekai::governed_transform::rows_digest(&rows)))
                .collect(),
        );
        db.write_transform_run(
            WriteTransformRunCommand {
                run_id: work.run_id,
                runtime_id: work.claim_owner,
                claim_generation: work.claim_generation,
                fencing_token: work.fencing_token,
                replaced_partitions: vec![
                    crate::sekai::governed_transform::TransformPartitionWrite {
                        partition_key: "east".into(),
                        rows: east.clone(),
                    },
                    crate::sekai::governed_transform::TransformPartitionWrite {
                        partition_key: "west".into(),
                        rows: west.clone(),
                    },
                ],
                output_digest: first_envelope,
                ..WriteTransformRunCommand::default()
            },
            50,
        )
        .unwrap();
        let before = db.query_rows("out", &Default::default()).unwrap();
        db.put_governed_transform(&isolated_transform(), 60)
            .unwrap();
        let admitted = db.run_governed_transform("ops", "iso1", false, 70).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", &admitted.run_id, 60_000, 80)
            .unwrap()
            .expect("claimable work");
        let error = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work.run_id,
                    runtime_id: work.claim_owner,
                    claim_generation: work.claim_generation,
                    fencing_token: work.fencing_token,
                    replaced_partitions: vec![
                        crate::sekai::governed_transform::TransformPartitionWrite {
                            partition_key: "east".into(),
                            rows: east,
                        },
                    ],
                    output_digest: "sha256-sum-v1:not-the-envelope".into(),
                    ..WriteTransformRunCommand::default()
                },
                90,
            )
            .unwrap_err();
        assert!(error.contains("digest"));
        assert_eq!(db.query_rows("out", &Default::default()).unwrap(), before);
    }

    #[test]
    fn isolated_process_quarantined_partition_write_skips_digest() {
        let db = db();
        db.create_dataset(&partitioned_dataset("in")).unwrap();
        db.create_dataset(&partitioned_dataset("out")).unwrap();
        let (east, west) = east_west_rows();
        db.append_rows("in", &[east[0].clone(), west[0].clone()])
            .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let first_output = vec![east[0].clone(), west[0].clone()];
        let keys = vec!["region".into()];
        let first_envelope = crate::sekai::governed_transform::partitioned_dataset_digest(
            &crate::sekai::governed_transform::group_rows_by_partition(&keys, &first_output)
                .into_iter()
                .map(|(key, rows)| (key, crate::sekai::governed_transform::rows_digest(&rows)))
                .collect(),
        );
        db.write_transform_run(
            WriteTransformRunCommand {
                run_id: work.run_id,
                runtime_id: work.claim_owner,
                claim_generation: work.claim_generation,
                fencing_token: work.fencing_token,
                replaced_partitions: vec![
                    crate::sekai::governed_transform::TransformPartitionWrite {
                        partition_key: "east".into(),
                        rows: east.clone(),
                    },
                    crate::sekai::governed_transform::TransformPartitionWrite {
                        partition_key: "west".into(),
                        rows: west.clone(),
                    },
                ],
                output_digest: first_envelope,
                ..WriteTransformRunCommand::default()
            },
            50,
        )
        .unwrap();
        let before = db.query_rows("out", &Default::default()).unwrap();
        db.put_governed_transform(&isolated_transform(), 60)
            .unwrap();
        let admitted = db.run_governed_transform("ops", "iso1", false, 70).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", &admitted.run_id, 60_000, 80)
            .unwrap()
            .expect("claimable work");
        let committed = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work.run_id,
                    runtime_id: work.claim_owner,
                    claim_generation: work.claim_generation,
                    fencing_token: work.fencing_token,
                    replaced_partitions: vec![
                        crate::sekai::governed_transform::TransformPartitionWrite {
                            partition_key: "east".into(),
                            rows: east,
                        },
                    ],
                    output_digest: "sha256-sum-v1:not-the-envelope".into(),
                    quarantined: true,
                    quality_rule: "worker failed".into(),
                    ..WriteTransformRunCommand::default()
                },
                90,
            )
            .unwrap();
        assert!(committed.quarantined);
        assert!(!committed.input_partitions.is_empty());
        assert_eq!(committed.quality_rule, "worker failed");
        assert_eq!(db.query_rows("out", &Default::default()).unwrap(), before);
    }

    #[test]
    fn isolated_process_write_back_keeps_receipts_for_shared_dataset_aliases() {
        let db = db();
        db.create_dataset(&partitioned_dataset("in")).unwrap();
        db.create_dataset(&partitioned_dataset("out")).unwrap();
        let (east, west) = east_west_rows();
        db.append_rows("in", &[east[0].clone(), west[0].clone()])
            .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "iso1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: Some(IsolatedProcessSpec {
                llm_step: None,
                engine: "python".into(),
                runtime_image: "runner:1".into(),
                inputs: vec![
                    TransformInput {
                        alias: "left".into(),
                        dataset_id: "in".into(),
                        ..Default::default()
                    },
                    TransformInput {
                        alias: "right".into(),
                        dataset_id: "in".into(),
                        ..Default::default()
                    },
                ],
                requires: Default::default(),
                code: String::new(),
                model_inputs: Default::default(),
                model_outputs: Default::default(),
            }),
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let output = vec![east[0].clone(), west[0].clone()];
        let committed = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work.run_id,
                    runtime_id: work.claim_owner,
                    claim_generation: work.claim_generation,
                    fencing_token: work.fencing_token,
                    rows: output.clone(),
                    output_digest: crate::sekai::governed_transform::dataset_digest(
                        &["region".into()],
                        &output,
                    ),
                    ..WriteTransformRunCommand::default()
                },
                40,
            )
            .unwrap();
        let easts = committed
            .input_partitions
            .iter()
            .filter(|partition| partition.partition_key == "east")
            .count();
        assert_eq!(easts, 2);
    }

    #[test]
    fn incremental_run_rewrites_only_changed_partition() {
        let db = db();
        db.create_dataset(&partitioned_dataset("in")).unwrap();
        db.create_dataset(&partitioned_dataset("out")).unwrap();
        let (east, west) = east_west_rows();
        db.append_rows("in", &[east[0].clone(), west[0].clone()])
            .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![step_filter()],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let first = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        assert!(first.output_digest.starts_with("sha256-partitions-v1:"));
        assert_eq!(first.output_partitions.len(), 2);
        let before = db.list_dataset_row_records_after("out", 0).unwrap();
        let west_ids: Vec<i64> = before
            .iter()
            .filter(|(_, row)| row.get("region").map(String::as_str) == Some("west"))
            .map(|(id, _)| *id)
            .collect();
        let east_ids: Vec<i64> = before
            .iter()
            .filter(|(_, row)| row.get("region").map(String::as_str) == Some("east"))
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(west_ids.len(), 1);
        assert_eq!(east_ids.len(), 1);
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "3".into()),
                ("keep".into(), "yes".into()),
                ("region".into(), "east".into()),
            ])],
        )
        .unwrap();
        let second = db.run_governed_transform("ops", "t1", true, 30).unwrap();
        assert_eq!(second.rows_in, 1);
        assert_eq!(second.output_partitions.len(), 1);
        assert_eq!(second.output_partitions[0].partition_key, "east");
        assert_ne!(second.output_digest, first.output_digest);
        let after = db.list_dataset_row_records_after("out", 0).unwrap();
        let west_after: Vec<i64> = after
            .iter()
            .filter(|(_, row)| row.get("region").map(String::as_str) == Some("west"))
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(west_after, west_ids);
        let east_after: Vec<i64> = after
            .iter()
            .filter(|(_, row)| row.get("region").map(String::as_str) == Some("east"))
            .map(|(id, _)| *id)
            .collect();
        assert!(east_after.starts_with(&east_ids));
        assert_eq!(after.len(), 3);
        let live: Vec<_> = after.into_iter().map(|(_, row)| row).collect();
        assert_eq!(
            second.output_digest,
            crate::sekai::governed_transform::dataset_digest(&["region".into()], &live)
        );
    }

    fn sensitive_partitioned_dataset(id: &str) -> Dataset {
        let mut dataset = partitioned_dataset(id);
        for column in &mut dataset.columns {
            if column.name == "region" {
                column.classification = "sensitive".into();
            }
        }
        dataset
    }

    #[test]
    fn redact_dataset_fields_rewrites_transform_partition_receipts() {
        let db = db();
        db.create_dataset(&sensitive_partitioned_dataset("in"))
            .unwrap();
        db.create_dataset(&sensitive_partitioned_dataset("out"))
            .unwrap();
        let (east, west) = east_west_rows();
        db.append_rows("in", &[east[0].clone(), west[0].clone()])
            .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![TransformStep {
                kind: "project".into(),
                column: String::new(),
                op: String::new(),
                value: String::new(),
                columns: vec!["id".into(), "keep".into(), "region".into()],
            }],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let run = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        assert!(
            run.input_partitions
                .iter()
                .any(|partition| partition.partition_key == "east")
        );
        db.redact_dataset_fields("in", "sensitive", &[]).unwrap();
        let after_input = db.get_governed_transform_run(&run.run_id).unwrap().unwrap();
        assert!(
            after_input
                .input_partitions
                .iter()
                .all(|partition| partition.partition_key == "[redacted]"
                    && partition.digest == "[redacted]")
        );
        assert!(
            after_input
                .output_partitions
                .iter()
                .any(|partition| partition.partition_key == "east")
        );
        db.redact_dataset_fields("out", "sensitive", &[]).unwrap();
        let after_output = db.get_governed_transform_run(&run.run_id).unwrap().unwrap();
        assert!(
            after_output
                .output_partitions
                .iter()
                .all(|partition| partition.partition_key == "[redacted]")
        );
    }

    #[test]
    fn redact_dataset_fields_rewrites_removed_partition_receipts() {
        let db = db();
        db.create_dataset(&sensitive_partitioned_dataset("in"))
            .unwrap();
        db.create_dataset(&sensitive_partitioned_dataset("out"))
            .unwrap();
        let (east, west) = east_west_rows();
        db.append_rows("in", &[east[0].clone(), west[0].clone()])
            .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![TransformStep {
                kind: "project".into(),
                column: String::new(),
                op: String::new(),
                value: String::new(),
                columns: vec!["id".into(), "keep".into(), "region".into()],
            }],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let first = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        assert!(
            first
                .output_partitions
                .iter()
                .any(|partition| partition.partition_key == "east")
        );
        let replace = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![TransformStep {
                kind: "filter".into(),
                column: "region".into(),
                op: "eq".into(),
                value: "west".into(),
                columns: Vec::new(),
            }],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&replace, 30).unwrap();
        let second = db.run_governed_transform("ops", "t1", false, 40).unwrap();
        assert!(
            second
                .output_partitions
                .iter()
                .all(|partition| partition.partition_key != "east")
        );
        db.redact_dataset_fields("out", "sensitive", &[]).unwrap();
        let stored = db
            .get_governed_transform_run(&first.run_id)
            .unwrap()
            .unwrap();
        assert!(
            stored
                .output_partitions
                .iter()
                .all(|partition| partition.partition_key == "[redacted]")
        );
    }

    #[test]
    fn redact_dataset_fields_rewrites_receipts_after_transform_rebind() {
        let db = db();
        db.create_dataset(&sensitive_partitioned_dataset("in"))
            .unwrap();
        db.create_dataset(&sensitive_partitioned_dataset("other"))
            .unwrap();
        db.create_dataset(&sensitive_partitioned_dataset("out"))
            .unwrap();
        let (east, _) = east_west_rows();
        db.append_rows("in", &[east[0].clone()]).unwrap();
        db.append_rows("other", &[east[0].clone()]).unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        let output = vec![east[0].clone()];
        let committed = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: work.run_id,
                    runtime_id: work.claim_owner,
                    claim_generation: work.claim_generation,
                    fencing_token: work.fencing_token,
                    rows: output.clone(),
                    output_digest: crate::sekai::governed_transform::dataset_digest(
                        &["region".into()],
                        &output,
                    ),
                    ..WriteTransformRunCommand::default()
                },
                40,
            )
            .unwrap();
        assert!(
            committed
                .input_partitions
                .iter()
                .any(|partition| partition.partition_key == "east")
        );
        let rebound = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "iso1".into(),
            input_dataset_id: "other".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: Some(IsolatedProcessSpec {
                llm_step: None,
                engine: "python".into(),
                runtime_image: "runner:1".into(),
                inputs: vec![TransformInput {
                    alias: "input".into(),
                    dataset_id: "other".into(),
                    ..Default::default()
                }],
                requires: Default::default(),
                code: String::new(),
                model_inputs: Default::default(),
                model_outputs: Default::default(),
            }),
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&rebound, 50).unwrap();
        db.redact_dataset_fields("in", "sensitive", &[]).unwrap();
        let stored = db
            .get_governed_transform_run(&committed.run_id)
            .unwrap()
            .unwrap();
        assert!(
            stored
                .input_partitions
                .iter()
                .all(|partition| partition.partition_key == "[redacted]")
        );
        assert!(
            stored
                .output_partitions
                .iter()
                .any(|partition| partition.partition_key == "east")
        );
    }

    #[test]
    fn redact_dataset_fields_rewrites_receipts_after_partition_keys_cleared() {
        let db = db();
        db.create_dataset(&sensitive_partitioned_dataset("in"))
            .unwrap();
        db.create_dataset(&sensitive_partitioned_dataset("out"))
            .unwrap();
        let (east, _) = east_west_rows();
        db.append_rows("in", &[east[0].clone()]).unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![TransformStep {
                kind: "project".into(),
                column: String::new(),
                op: String::new(),
                value: String::new(),
                columns: vec!["id".into(), "keep".into(), "region".into()],
            }],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let run = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        let mut dataset = db.get_dataset("in").unwrap().unwrap();
        dataset.partition_keys = Vec::new();
        db.update_dataset(&dataset).unwrap();
        db.redact_dataset_fields("in", "sensitive", &[]).unwrap();
        let stored = db.get_governed_transform_run(&run.run_id).unwrap().unwrap();
        assert!(
            stored
                .input_partitions
                .iter()
                .all(|partition| partition.partition_key == "[redacted]")
        );
    }

    #[test]
    fn redact_unrelated_field_keeps_partition_selectors() {
        let db = db();
        let mut input = partitioned_dataset("in");
        input.columns.push(ColumnDef {
            name: "secret".into(),
            col_type: "string".into(),
            classification: "sensitive".into(),
        });
        db.create_dataset(&input).unwrap();
        db.create_dataset(&partitioned_dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
                ("region".into(), "east".into()),
                ("secret".into(), "hidden".into()),
            ])],
        )
        .unwrap();
        db.put_governed_transform(&isolated_transform(), 10)
            .unwrap();
        db.run_governed_transform("ops", "iso1", false, 20).unwrap();
        let (work, _) = db
            .claim_transform_work("ops", "runner-a", "", 60_000, 30)
            .unwrap()
            .expect("claimable work");
        db.redact_dataset_fields("in", "sensitive", &[]).unwrap();
        let fence = WriteTransformRunCommand {
            run_id: work.run_id.clone(),
            runtime_id: work.claim_owner.clone(),
            claim_generation: work.claim_generation,
            fencing_token: work.fencing_token.clone(),
            partition_key: Some("east".into()),
            ..WriteTransformRunCommand::default()
        };
        let page = db
            .read_transform_run_input(&fence, "", "", 0, 100, 40)
            .unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].partition_key, "east");
        let stored = db
            .get_governed_transform_run(&work.run_id)
            .unwrap()
            .unwrap();
        assert!(
            stored
                .input_partitions
                .iter()
                .all(|partition| partition.partition_key == "[redacted]")
        );
    }

    #[test]
    fn redact_dataset_fields_rewrites_receipts_after_partition_keys_change() {
        let db = db();
        db.create_dataset(&sensitive_partitioned_dataset("in"))
            .unwrap();
        db.create_dataset(&sensitive_partitioned_dataset("out"))
            .unwrap();
        let (east, _) = east_west_rows();
        db.append_rows("in", &[east[0].clone()]).unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "t1".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: vec![TransformStep {
                kind: "project".into(),
                column: String::new(),
                op: String::new(),
                value: String::new(),
                columns: vec!["id".into(), "keep".into(), "region".into()],
            }],
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        db.put_governed_transform(&transform, 10).unwrap();
        let run = db.run_governed_transform("ops", "t1", false, 20).unwrap();
        let mut dataset = db.get_dataset("in").unwrap().unwrap();
        dataset.partition_keys = vec!["id".into()];
        db.update_dataset(&dataset).unwrap();
        db.redact_dataset_fields("in", "sensitive", &[]).unwrap();
        let stored = db.get_governed_transform_run(&run.run_id).unwrap().unwrap();
        assert!(
            stored
                .input_partitions
                .iter()
                .all(|partition| partition.partition_key == "[redacted]"
                    && partition.digest == "[redacted]")
        );
    }

    #[test]
    fn preview_analytical_returns_rows_without_committing() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[
                HashMap::from([("id".into(), "1".into()), ("keep".into(), "yes".into())]),
                HashMap::from([("id".into(), "2".into()), ("keep".into(), "no".into())]),
            ],
        )
        .unwrap();
        let transform = analytical_filter();
        let preview = db
            .preview_governed_transform(&transform, 256, 20, "", &HashMap::new(), &[])
            .unwrap();
        assert!(
            preview
                .preview_id
                .starts_with(crate::sekai::governed_transform::PREVIEW_ID_PREFIX)
        );
        assert_eq!(preview.rows.len(), 1);
        assert_eq!(preview.rows[0].get("id").map(String::as_str), Some("1"));
        assert_eq!(preview.inputs[0].rows_read, 2);
        assert!(
            db.query_rows("out", &Default::default())
                .unwrap()
                .is_empty()
        );
        assert!(
            db.list_governed_transform_runs("ops", 10)
                .unwrap()
                .is_empty()
        );
        assert!(
            db.get_governed_transform_run(&preview.preview_id)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn preview_over_budget_fails_without_committing() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[HashMap::from([
                ("id".into(), "1".into()),
                ("keep".into(), "yes".into()),
            ])],
        )
        .unwrap();
        let hog = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "preview-hog".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: Some(AnalyticalSpec {
                inputs: vec![TransformInput {
                    alias: "input".into(),
                    dataset_id: "in".into(),
                    ..Default::default()
                }],
                sql: "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t) SELECT n FROM t"
                    .into(),
                memory_limit_bytes: 0,
                time_limit_ms: 1,
            }),
            isolated_process: None,
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        let failed = db.preview_governed_transform(&hog, 256, 20, "", &HashMap::new(), &[]);
        assert_eq!(
            failed.unwrap_err(),
            crate::sekai::transform_engine::BUDGET_TIME
        );
        assert!(
            db.query_rows("out", &Default::default())
                .unwrap()
                .is_empty()
        );
        assert!(
            db.list_governed_transform_runs("ops", 10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn preview_row_cap_limits_sample() {
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &(0..10)
                .map(|i| {
                    HashMap::from([("id".into(), i.to_string()), ("keep".into(), "yes".into())])
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let preview = db
            .preview_governed_transform(&analytical_filter(), 3, 20, "", &HashMap::new(), &[])
            .unwrap();
        assert_eq!(preview.inputs[0].rows_read, 3);
        assert_eq!(preview.rows.len(), 3);
    }

    #[test]
    fn preview_isolated_claim_write_does_not_commit() {
        use crate::sekai::governed_transform::{
            IsolatedProcessSpec, WriteTransformRunCommand, rows_digest,
        };
        let db = db();
        db.create_dataset(&dataset("in")).unwrap();
        db.create_dataset(&dataset("out")).unwrap();
        db.append_rows(
            "in",
            &[
                HashMap::from([("id".into(), "1".into()), ("keep".into(), "yes".into())]),
                HashMap::from([("id".into(), "2".into()), ("keep".into(), "yes".into())]),
            ],
        )
        .unwrap();
        let transform = GovernedTransform {
            contract_version: CONTRACT_VERSION.into(),
            namespace: "ops".into(),
            transform_id: "iso-preview".into(),
            input_dataset_id: "in".into(),
            output_dataset_id: "out".into(),
            steps: Vec::new(),
            quality_rule: String::new(),
            definition_digest: String::new(),
            analytical: None,
            isolated_process: Some(IsolatedProcessSpec {
                llm_step: None,
                engine: "python".into(),
                runtime_image: "runner:1".into(),
                inputs: Vec::new(),
                requires: Default::default(),
                code: String::new(),
                model_inputs: Default::default(),
                model_outputs: Default::default(),
            }),
            schedule: None,
            trigger: None,
        }
        .prepare()
        .unwrap();
        let preview = db
            .preview_governed_transform(&transform, 1, 20, "", &HashMap::new(), &[])
            .unwrap();
        assert!(preview.rows.is_empty());
        let claimed = db
            .claim_transform_work("ops", "runner-a", &preview.preview_id, 60_000, 30)
            .unwrap()
            .unwrap();
        assert_eq!(claimed.0.run_id, preview.preview_id);
        let rows = db
            .read_transform_run_input(
                &WriteTransformRunCommand {
                    run_id: claimed.0.run_id.clone(),
                    runtime_id: claimed.0.claim_owner.clone(),
                    claim_generation: claimed.0.claim_generation,
                    fencing_token: claimed.0.fencing_token.clone(),
                    ..WriteTransformRunCommand::default()
                },
                "",
                "",
                0,
                100,
                30,
            )
            .unwrap();
        assert_eq!(rows.len(), 1);
        let output = vec![HashMap::from([
            ("id".into(), "1".into()),
            ("keep".into(), "yes".into()),
        ])];
        let written = db
            .write_transform_run(
                WriteTransformRunCommand {
                    run_id: claimed.0.run_id.clone(),
                    runtime_id: claimed.0.claim_owner.clone(),
                    claim_generation: claimed.0.claim_generation,
                    fencing_token: claimed.0.fencing_token.clone(),
                    rows: output.clone(),
                    output_digest: rows_digest(&output),
                    ..WriteTransformRunCommand::default()
                },
                40,
            )
            .unwrap();
        assert_eq!(written.dispatch_status, TRANSFORM_WORK_COMPLETED);
        assert!(
            db.query_rows("out", &Default::default())
                .unwrap()
                .is_empty()
        );
        assert!(
            db.list_governed_transform_runs("ops", 10)
                .unwrap()
                .is_empty()
        );
        assert!(
            db.get_governed_transform_run(&preview.preview_id)
                .unwrap()
                .is_none()
        );
        let stored = db
            .get_preview_governed_transform(&preview.preview_id)
            .unwrap()
            .expect("isolated preview write-back stores rows");
        assert_eq!(stored.rows, output);
        let stale = db.write_transform_run(
            WriteTransformRunCommand {
                run_id: claimed.0.run_id,
                runtime_id: "other".into(),
                claim_generation: claimed.0.claim_generation,
                fencing_token: "stale".into(),
                rows: output.clone(),
                output_digest: rows_digest(&output),
                ..WriteTransformRunCommand::default()
            },
            50,
        );
        assert_eq!(stale.unwrap_err(), STALE_TRANSFORM_CLAIM);
        assert!(
            db.query_rows("out", &Default::default())
                .unwrap()
                .is_empty()
        );
    }
}
