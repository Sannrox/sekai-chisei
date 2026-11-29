use postgres::{GenericClient, IsolationLevel, Row};

use crate::db::object_sync::{
    ApplyError, PreparedBatch, PreparedRecord, RECORD_VERSIONS_FROM, RecordVersionRange,
    SourceBatchMapper, StoredRecordVersion, committed_source_batch_result,
    committed_source_dataset_backfill, prepared_dataset_columns, prepared_dataset_rows,
    prepared_record_results, registered_descriptor_authorizes_batch,
    require_authorized_object_snapshot, source_batch_mapper, source_batch_trigger_ids,
    source_dataset_derive_kinds, source_dataset_land_kinds, unbound_type_revision,
    validate_binding,
};
use crate::db::postgres::PostgresDb;
use crate::db::postgres_audit::{insert_changes, lock_object_lifecycle};
use crate::db::postgres_source_registry::{RowLock, get_descriptor};
use crate::domain::Object;
use crate::sekai::audit::object_diff_changes;
use crate::sekai::object_lineage::ObjectLineage;
use crate::sekai::object_sync::{
    OperationOutcome, SourceBatch, SourceBatchResult, SourceBatchStatus, SourceBatchTransaction,
    SourceBinding, SourceCheckpoint, SourceDeliveryMode, SourceRecordResult, SourceSyncGeneration,
    SourceSyncGenerationStatus, SourceSyncState, SyncDecision, SyncedObject,
    is_schema_drift_denial, schema_quarantine_record_reason, source_batch_uses_delivery,
};

const SOURCE_LOCK_SEED: i64 = 665;
const IDEMPOTENCY_LOCK_SEED: i64 = 666;

#[derive(Debug)]
enum OpenDisposition {
    Open,
    Committed(Box<SourceBatchResult>),
}

#[derive(Debug)]
struct StoredBinding {
    binding: SourceBinding,
    updated_at_ms: i64,
}

#[derive(Debug)]
struct StoredBatch {
    transaction: SourceBatchTransaction,
    result_json: String,
}

#[derive(Debug)]
struct StoredIdentity {
    binding_id: String,
    type_digest: String,
    type_name: String,
    object_id: String,
    source_version: String,
    payload_digest: String,
    synced_object_json: String,
}

impl PostgresDb {
    pub fn apply_source_batch(
        &self,
        batch: &SourceBatch,
        authenticated_producer: &str,
        now_ms: i64,
    ) -> Result<SourceBatchResult, String> {
        self.apply_source_batch_with_policy_generation(
            batch,
            authenticated_producer,
            now_ms,
            None,
            None,
        )
    }

    pub fn apply_source_batch_with_policy_generation(
        &self,
        batch: &SourceBatch,
        authenticated_producer: &str,
        now_ms: i64,
        expected_policy_generation: Option<&str>,
        authorized_objects: Option<&[Object]>,
    ) -> Result<SourceBatchResult, String> {
        self.apply_source_batch_with_operation(
            batch,
            authenticated_producer,
            now_ms,
            expected_policy_generation,
            authorized_objects,
            None,
        )
    }

    /// As [`Self::apply_source_batch_with_policy_generation`], recording
    /// `operation_id` on the transaction this call opens (#3087). A replay
    /// keeps the identity of the call that opened the transaction.
    pub fn apply_source_batch_with_operation(
        &self,
        batch: &SourceBatch,
        authenticated_producer: &str,
        now_ms: i64,
        expected_policy_generation: Option<&str>,
        authorized_objects: Option<&[Object]>,
        operation_id: Option<&str>,
    ) -> Result<SourceBatchResult, String> {
        batch
            .validate_for_producer(authenticated_producer)
            .map_err(|error| error.to_string())?;
        if now_ms <= 0 {
            return Err("invalid_timestamp: now_ms must be positive".into());
        }
        let existing_row = {
            let mut connection = self.connection().map_err(|error| error.to_string())?;
            load_batch_by_key(
                &mut *connection,
                &batch.namespace,
                &batch.producer_identity,
                &batch.idempotency_key,
                false,
            )
            .map_err(|error| error.to_string())?
        };
        if let Some(stored) = existing_row.as_ref()
            && stored.transaction.batch_digest == batch.batch_digest
            && matches!(
                stored.transaction.status,
                SourceBatchStatus::Committed | SourceBatchStatus::Quarantined
            )
        {
            return parse_stored_result(stored).map_err(|error| error.to_string());
        }
        let matching_open = existing_row.as_ref().is_some_and(|stored| {
            stored.transaction.batch_digest == batch.batch_digest
                && stored.transaction.status == SourceBatchStatus::Open
        });
        // Durable batch_json stays the original wire form. OPEN replay retries
        // coerce against the current schema and falls back to that wire form so
        // crash recovery can finish; landed dataset cells stay the first
        // successful projection.
        let mut projected = batch.clone();
        if let Err(error) =
            crate::db::object_sync::coerce_source_batch_records(&mut projected, |kind| {
                self.get_object_type(kind)
            })
        {
            if matching_open {
                projected = batch.clone();
            } else {
                return Err(error);
            }
        }
        let mapper = source_batch_mapper(&projected, || {
            self.get_source_type_descriptor(&batch.namespace, &batch.type_digest)
        })
        .map_err(|error| error.to_string())?;
        let existing = existing_row.map(|stored| stored.transaction.status);
        let mut prepared = PreparedBatch::for_apply(&projected, &mapper, existing)
            .map_err(|error| error.to_string())?;
        prepared
            .retain_original_batch_json(batch)
            .map_err(|error| error.to_string())?;
        let (result, newly_committed) = match self
            .persist_source_batch_open(batch, &prepared, now_ms, operation_id)
            .map_err(|error| error.to_string())?
        {
            OpenDisposition::Committed(result) => (*result, false),
            OpenDisposition::Open => self
                .commit_source_batch(
                    batch,
                    &prepared,
                    authenticated_producer,
                    now_ms,
                    expected_policy_generation,
                    authorized_objects,
                )
                .map_err(|error| error.to_string())?,
        };
        if newly_committed && result.transaction.status == SourceBatchStatus::Committed {
            let ids = source_batch_trigger_ids(&result);
            // Best-effort: ingest must not fail closed on trigger bugs, and a
            // committed replay must not emit a second run.
            let _ = self.note_source_change(
                &batch.namespace,
                &ids,
                crate::sekai::governed_transform::TRANSFORM_TRIGGER_SOURCE_BATCH,
                &batch.batch_digest,
                now_ms,
            );
        }
        Ok(result)
    }

    fn persist_source_batch_open(
        &self,
        batch: &SourceBatch,
        prepared: &PreparedBatch,
        now_ms: i64,
        operation_id: Option<&str>,
    ) -> Result<OpenDisposition, ApplyError> {
        let mut connection = self.connection().map_err(ApplyError::storage)?;
        let mut transaction = connection.transaction()?;
        lock_batch_identities(&mut transaction, batch)?;

        if let Some(stored) = load_batch_by_key(
            &mut transaction,
            &batch.namespace,
            &batch.producer_identity,
            &batch.idempotency_key,
            true,
        )? {
            if stored.transaction.batch_digest != batch.batch_digest {
                return Err(ApplyError::denied(
                    "idempotency_conflict",
                    "idempotency key is already bound to different canonical batch input",
                ));
            }
            if stored.transaction.transaction_id != prepared.transaction_id
                || stored.transaction.binding_id != prepared.binding_id
            {
                return Err(ApplyError::denied(
                    "replay_identity_conflict",
                    "stored replay identity does not match the canonical batch identity",
                ));
            }
            return match stored.transaction.status {
                SourceBatchStatus::Committed | SourceBatchStatus::Quarantined => {
                    let result = parse_stored_result(&stored)?;
                    transaction.commit()?;
                    Ok(OpenDisposition::Committed(Box::new(result)))
                }
                SourceBatchStatus::Open => {
                    let binding = load_binding_by_id(&mut transaction, &prepared.binding_id, true)?
                        .ok_or_else(|| {
                            ApplyError::denied(
                                "orphaned_open_transaction",
                                "open transaction has no stable source binding",
                            )
                        })?;
                    validate_binding(&binding.binding, batch)?;
                    if !transaction_dataset_landed(&mut transaction, &prepared.transaction_id)?
                        && let Err(error) =
                            require_live_registered_descriptor(&mut transaction, batch)
                    {
                        abort_open_source_batch(&mut transaction, prepared, now_ms, &error)?;
                        transaction.commit()?;
                        return Err(error);
                    }
                    transaction.commit()?;
                    Ok(OpenDisposition::Open)
                }
                SourceBatchStatus::Aborted => Err(ApplyError::denied(
                    "batch_aborted",
                    "matching source batch was durably aborted and cannot become success",
                )),
            };
        }

        require_live_registered_descriptor(&mut transaction, batch)?;

        let binding = match load_binding_by_source(
            &mut transaction,
            &batch.namespace,
            &batch.source,
            &batch.source_instance,
            true,
        )? {
            Some(binding) => {
                validate_binding(&binding.binding, batch)?;
                binding
            }
            None => {
                let binding = SourceBinding {
                    binding_id: prepared.binding_id.clone(),
                    namespace: batch.namespace.clone(),
                    producer_identity: batch.producer_identity.clone(),
                    source: batch.source.clone(),
                    source_instance: batch.source_instance.clone(),
                    family: batch.family.clone(),
                    adapter_id: batch.adapter_id.clone(),
                    adapter_version: batch.adapter_version.clone(),
                    type_digest: batch.type_digest.clone(),
                    created_at_ms: now_ms,
                    active: true,
                };
                transaction.execute(
                    "INSERT INTO sekai_source_bindings (
                        binding_id, namespace, producer_identity, source, source_instance,
                        family, adapter_id, adapter_version, type_digest, created_at_ms,
                        active, updated_at_ms
                     ) VALUES (
                        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, TRUE, $10
                     )",
                    &[
                        &binding.binding_id,
                        &binding.namespace,
                        &binding.producer_identity,
                        &binding.source,
                        &binding.source_instance,
                        &binding.family,
                        &binding.adapter_id,
                        &binding.adapter_version,
                        &binding.type_digest,
                        &binding.created_at_ms,
                    ],
                )?;
                StoredBinding {
                    binding,
                    updated_at_ms: now_ms,
                }
            }
        };

        if !source_batch_uses_delivery(&batch.contract_version) {
            preflight_cursor_and_delivery(&mut transaction, &binding.binding, batch)?;
        }
        let open_exists: bool = transaction
            .query_one(
                "SELECT EXISTS(
                    SELECT 1 FROM sekai_source_batch_transactions
                    WHERE binding_id = $1 AND status = 'OPEN'
                 )",
                &[&prepared.binding_id],
            )?
            .get(0);
        if open_exists {
            return Err(ApplyError::denied(
                "open_transaction_conflict",
                "source binding already has a different open transaction",
            ));
        }

        transaction.execute(
            "INSERT INTO sekai_source_batch_transactions (
                transaction_id, binding_id, namespace, producer_identity, idempotency_key,
                batch_digest, batch_json, current_cursor, proposed_next_cursor, status,
                outcome, opened_at_ms, closed_at_ms, reason, result_json, contract_version,
                delivery_mode, sync_generation, feed_epoch, offset_start, offset_end,
                snapshot_complete, operation_id
             ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, 'OPEN',
                'unavailable', $10, NULL, 'awaiting atomic commit', '', $11,
                $12, $13, $14, $15, $16, $17, $18
             )",
            &[
                &prepared.transaction_id,
                &prepared.binding_id,
                &batch.namespace,
                &batch.producer_identity,
                &batch.idempotency_key,
                &batch.batch_digest,
                &prepared.batch_json,
                &batch.current_cursor,
                &batch.proposed_next_cursor,
                &now_ms,
                &batch.contract_version,
                &batch
                    .delivery
                    .as_ref()
                    .map(|delivery| delivery_mode_db(delivery.mode)),
                &batch
                    .delivery
                    .as_ref()
                    .map(|delivery| delivery.sync_generation as i64),
                &batch
                    .delivery
                    .as_ref()
                    .and_then(|delivery| delivery.source_feed_epoch.as_deref()),
                &batch
                    .delivery
                    .as_ref()
                    .and_then(|delivery| delivery.offset_start)
                    .map(|value| value as i64),
                &batch
                    .delivery
                    .as_ref()
                    .and_then(|delivery| delivery.offset_end)
                    .map(|value| value as i64),
                &batch
                    .delivery
                    .as_ref()
                    .map(|delivery| delivery.snapshot_complete),
                &operation_id.filter(|id| !id.is_empty()),
            ],
        )?;
        transaction.commit()?;
        Ok(OpenDisposition::Open)
    }

    fn commit_source_batch(
        &self,
        batch: &SourceBatch,
        prepared: &PreparedBatch,
        authenticated_producer: &str,
        now_ms: i64,
        expected_policy_generation: Option<&str>,
        authorized_objects: Option<&[Object]>,
    ) -> Result<(SourceBatchResult, bool), ApplyError> {
        let mut connection = self.connection().map_err(ApplyError::storage)?;
        let mut transaction = connection.transaction()?;
        lock_batch_identities(&mut transaction, batch)?;
        crate::db::postgres_audit::require_postgres_policy_generation(
            &mut transaction,
            &batch.namespace,
            expected_policy_generation,
        )
        .map_err(ApplyError::storage)?;
        let stored = load_batch_by_key(
            &mut transaction,
            &batch.namespace,
            &batch.producer_identity,
            &batch.idempotency_key,
            true,
        )?
        .ok_or_else(|| {
            ApplyError::denied(
                "missing_open_transaction",
                "source batch has no durable open transaction",
            )
        })?;
        if stored.transaction.batch_digest != batch.batch_digest {
            return Err(ApplyError::denied(
                "idempotency_conflict",
                "idempotency key is already bound to different canonical batch input",
            ));
        }
        match stored.transaction.status {
            SourceBatchStatus::Committed | SourceBatchStatus::Quarantined => {
                let result = parse_stored_result(&stored)?;
                transaction.commit()?;
                return Ok((result, false));
            }
            SourceBatchStatus::Aborted => {
                return Err(ApplyError::denied(
                    "batch_aborted",
                    "matching source batch was durably aborted and cannot become success",
                ));
            }
            SourceBatchStatus::Open => {}
        }

        let binding = load_binding_by_id(&mut transaction, &prepared.binding_id, true)?
            .ok_or_else(|| {
                ApplyError::denied(
                    "orphaned_open_transaction",
                    "open transaction has no stable source binding",
                )
            })?;
        let dataset_landed =
            transaction_dataset_landed(&mut transaction, &prepared.transaction_id)?;
        let operation_id = transaction_operation_id(&mut transaction, &prepared.transaction_id)?;
        if !dataset_landed {
            if let Err(error) = require_live_registered_descriptor(&mut transaction, batch) {
                abort_open_source_batch(&mut transaction, prepared, now_ms, &error)?;
                transaction.commit()?;
                return Err(error);
            }
            let preflight = validate_binding(&binding.binding, batch).and_then(|()| {
                preflight_commit_state(&mut transaction, &binding.binding, batch, &prepared.records)
            });
            if let Err(error) = preflight {
                if !error.is_denial() {
                    return Err(error);
                }
                if is_schema_drift_denial(error.code()) {
                    let result = persist_schema_quarantine(
                        &mut transaction,
                        &binding.binding,
                        batch,
                        prepared,
                        &stored,
                        now_ms,
                        &error,
                    )?;
                    transaction.commit()?;
                    return Ok((result, true));
                }
                if error.code() == Some("missing_range") {
                    mark_generation_recovery_required(
                        &mut transaction,
                        &prepared.binding_id,
                        batch,
                        now_ms,
                    )?;
                }
                abort_open_source_batch(&mut transaction, prepared, now_ms, &error)?;
                transaction.commit()?;
                return Err(error);
            }
            if let Some(authorized) = authorized_objects {
                for expected in authorized {
                    let current = load_object(&mut transaction, &expected.id, true)?;
                    require_authorized_object_snapshot(
                        current.as_ref(),
                        Some(std::slice::from_ref(expected)),
                        &expected.id,
                    )?;
                }
            }
            for prepared_record in &prepared.records {
                let before =
                    load_object(&mut transaction, &prepared_record.object.object_id, true)?;
                require_authorized_object_snapshot(
                    before.as_ref(),
                    authorized_objects,
                    &prepared_record.object.object_id,
                )?;
                transaction
                    .execute(
                        "DELETE FROM sekai_source_identities
                     WHERE namespace=$1 AND source_id=$2",
                        &[&batch.namespace, &prepared_record.source_id],
                    )
                    .map_err(ApplyError::storage)?;
                let mut object = Object {
                    id: prepared_record.object.object_id.clone(),
                    kind: prepared_record.object.type_name.clone(),
                    name: prepared_record.display_name.clone(),
                    namespace: batch.namespace.clone(),
                    external_id: prepared_record.source_id.clone(),
                    properties: crate::db::object_sync::clerk_properties_from_json(
                        &prepared_record.properties_json,
                    )?,
                    created: before
                        .as_ref()
                        .map(|object| object.created)
                        .unwrap_or(prepared_record.observed_at_ms.min(now_ms)),
                    updated: now_ms,
                };
                if let Some(existing) = &before
                    && let Some(policy) =
                        super::postgres_object_security::load_active_policy_postgres(
                            &mut transaction,
                            &object.namespace,
                            &object.kind,
                        )
                        .map_err(ApplyError::storage)?
                {
                    policy.preserve_unwritable_properties(existing, &mut object);
                }
                let properties_json = crate::domain::storage_properties_json(&object.properties)
                    .map_err(ApplyError::storage)?;
                transaction.execute(
                    "INSERT INTO sekai_objects
                    (id, kind, name, namespace, external_id, properties, created, updated)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT(id) DO UPDATE SET
                    kind = EXCLUDED.kind,
                    name = EXCLUDED.name,
                    namespace = EXCLUDED.namespace,
                    external_id = EXCLUDED.external_id,
                    properties = EXCLUDED.properties,
                    updated = EXCLUDED.updated",
                    &[
                        &object.id,
                        &object.kind,
                        &object.name,
                        &object.namespace,
                        &object.external_id,
                        &properties_json,
                        &object.created,
                        &object.updated,
                    ],
                )?;
                // Attributed to the committed source transaction (#1690)
                // and the operation that opened it (#3087).
                insert_changes(
                    &mut transaction,
                    &crate::sekai::audit::ChangeAttribution {
                        operation_id: operation_id.clone(),
                        ..crate::sekai::audit::ChangeAttribution::source(&prepared.transaction_id)
                    }
                    .stamp(object_diff_changes(
                        authenticated_producer,
                        before.as_ref(),
                        Some(&object),
                        now_ms,
                    )),
                )
                .map_err(ApplyError::storage)?;

                let reason = match prepared_record.decision {
                    SyncDecision::Upsert(_) => "upserted",
                    SyncDecision::Tombstone(_) => "tombstoned",
                    SyncDecision::Conflict { .. } | SyncDecision::Reject { .. } => {
                        return Err(ApplyError::storage(
                            "prepared sync decision changed after validation",
                        ));
                    }
                };
                let synced_object_json =
                    serde_json::to_string(&prepared_record.object).map_err(ApplyError::storage)?;
                let lineage_json =
                    serde_json::to_string(&prepared_record.lineage).map_err(ApplyError::storage)?;
                let decision_json = serde_json::to_string(&prepared_record.decision)
                    .map_err(ApplyError::storage)?;
                transaction.execute(
                    "INSERT INTO sekai_source_identities (
                    namespace, source_id, binding_id, type_digest, type_name, object_id,
                    source_version, payload_digest, tombstoned, synced_object_json,
                    lineage_json, last_transaction_id, updated_at_ms, object_key
                 ) VALUES (
                    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14
                 )
                 ON CONFLICT(namespace, source_id) DO UPDATE SET
                    object_key = EXCLUDED.object_key,
                    source_version = EXCLUDED.source_version,
                    payload_digest = EXCLUDED.payload_digest,
                    tombstoned = EXCLUDED.tombstoned,
                    synced_object_json = EXCLUDED.synced_object_json,
                    lineage_json = EXCLUDED.lineage_json,
                    last_transaction_id = EXCLUDED.last_transaction_id,
                    updated_at_ms = EXCLUDED.updated_at_ms",
                    &[
                        &batch.namespace,
                        &prepared_record.source_id,
                        &prepared.binding_id,
                        &batch.type_digest,
                        &prepared_record.object.type_name,
                        &prepared_record.object.object_id,
                        &prepared_record.object.source_version,
                        &prepared_record.object.payload_digest,
                        &prepared_record.object.tombstoned,
                        &synced_object_json,
                        &lineage_json,
                        &prepared.transaction_id,
                        &now_ms,
                        &prepared_record.object_key,
                    ],
                )?;
                transaction.execute(
                    "INSERT INTO sekai_source_record_results (
                    transaction_id, source_id, source_version, decision_json,
                    outcome, reason, lineage_json, source_sequence
                 ) VALUES ($1, $2, $3, $4, 'success', $5, $6, $7)",
                    &[
                        &prepared.transaction_id,
                        &prepared_record.source_id,
                        &prepared_record.object.source_version,
                        &decision_json,
                        &reason,
                        &lineage_json,
                        &prepared_record.source_sequence.map(|value| value as i64),
                    ],
                )?;
            }
            land_source_batch_dataset_rows_pg(&mut transaction, batch, prepared, now_ms)?;
        }
        let result = committed_source_batch_result(
            batch,
            prepared,
            stored.transaction.opened_at_ms,
            now_ms,
            prepared_record_results(prepared)?,
        );
        transaction.commit()?;
        drop(connection);
        let _derive = self
            .lock_source_index_derive(&batch.namespace, &batch.source, &batch.source_instance)
            .map_err(ApplyError::storage)?;
        let already_closed = {
            let mut connection = self.connection().map_err(ApplyError::storage)?;
            load_batch_by_key(
                &mut *connection,
                &batch.namespace,
                &batch.producer_identity,
                &batch.idempotency_key,
                false,
            )?
            .is_some_and(|stored| {
                matches!(
                    stored.transaction.status,
                    SourceBatchStatus::Committed | SourceBatchStatus::Quarantined
                )
            })
        };
        if !already_closed {
            self.derive_source_batch_index(batch, prepared, now_ms)?;
        }
        self.finalize_source_batch_commit(batch, prepared, now_ms, &result)
    }

    fn derive_source_batch_index(
        &self,
        batch: &SourceBatch,
        prepared: &PreparedBatch,
        now_ms: i64,
    ) -> Result<(), ApplyError> {
        use crate::db::source_batch_dataset;

        let dataset_ids = self
            .list_datasets()
            .map_err(ApplyError::storage)?
            .into_iter()
            .map(|dataset| dataset.id);
        for kind in
            source_dataset_derive_kinds(dataset_ids, &prepared.binding_id, &prepared.records)
        {
            let dataset_id = source_batch_dataset::binding_dataset_id(&prepared.binding_id, &kind);
            let columns = self
                .get_dataset(&dataset_id)
                .map_err(ApplyError::storage)?
                .map(|dataset| dataset.columns)
                .filter(|columns| !columns.is_empty())
                .unwrap_or(prepared_dataset_columns(&prepared.records, &kind)?);
            let mut wanted = source_batch_dataset::datasource(
                &batch.namespace,
                &kind,
                &batch.type_digest,
                &dataset_id,
                &columns,
            );
            let existing = self
                .get_object_type_datasource(&batch.namespace, &kind)
                .map_err(ApplyError::storage)?;
            let ours = existing
                .as_ref()
                .is_none_or(|previous| previous.dataset_id == dataset_id);
            let mut full_rebuild = existing.is_none();
            let register = match &existing {
                None => true,
                Some(previous) if previous.dataset_id == dataset_id => {
                    match source_batch_dataset::expand_identity_mapping(
                        &previous.property_mapping,
                        &wanted.property_mapping,
                    ) {
                        Some(merged) => {
                            wanted = previous.clone();
                            wanted.property_mapping = merged;
                            full_rebuild = true;
                            true
                        }
                        None => false,
                    }
                }
                Some(_) => false,
            };
            if register {
                self.register_object_type_datasource(&wanted, now_ms)
                    .map_err(ApplyError::storage)?;
            }
            if !ours {
                continue;
            }
            let report = self
                .apply_object_type_index(&batch.namespace, &kind, full_rebuild, now_ms)
                .map_err(ApplyError::storage)?;
            if report.quarantined {
                // Clerk objects already dual-wrote. Quarantine keeps the last
                // consistent index readable. COMMITTED so exact replay does not
                // re-append rows; ReindexObjectType recovers the mapping.
                continue;
            }
        }
        Ok(())
    }

    fn finalize_source_batch_commit(
        &self,
        batch: &SourceBatch,
        prepared: &PreparedBatch,
        now_ms: i64,
        result: &SourceBatchResult,
    ) -> Result<(SourceBatchResult, bool), ApplyError> {
        let mut connection = self.connection().map_err(ApplyError::storage)?;
        let mut transaction = connection.transaction()?;
        let stored = load_batch_by_key(
            &mut transaction,
            &batch.namespace,
            &batch.producer_identity,
            &batch.idempotency_key,
            true,
        )?;
        let stored = stored.ok_or_else(|| {
            ApplyError::denied(
                "missing_open_transaction",
                "source batch has no durable open transaction",
            )
        })?;
        match stored.transaction.status {
            SourceBatchStatus::Committed | SourceBatchStatus::Quarantined => {
                return Ok((parse_stored_result(&stored)?, false));
            }
            SourceBatchStatus::Aborted => {
                return Err(ApplyError::denied(
                    "batch_aborted",
                    "matching source batch was durably aborted and cannot become success",
                ));
            }
            SourceBatchStatus::Open => {}
        }
        let result_json = serde_json::to_string(result).map_err(ApplyError::storage)?;
        let updated = transaction.execute(
            "UPDATE sekai_source_batch_transactions
             SET status = 'COMMITTED', outcome = 'success', closed_at_ms = $1,
                 reason = 'committed', result_json = $2
             WHERE transaction_id = $3 AND status = 'OPEN'",
            &[&now_ms, &result_json, &prepared.transaction_id],
        )?;
        if updated != 1 {
            let stored = load_batch_by_key(
                &mut transaction,
                &batch.namespace,
                &batch.producer_identity,
                &batch.idempotency_key,
                true,
            )?
            .ok_or_else(|| {
                ApplyError::denied(
                    "missing_open_transaction",
                    "source batch has no durable open transaction",
                )
            })?;
            return match stored.transaction.status {
                SourceBatchStatus::Committed | SourceBatchStatus::Quarantined => {
                    Ok((parse_stored_result(&stored)?, false))
                }
                _ => Err(ApplyError::storage(
                    "open source batch changed during atomic commit",
                )),
            };
        }
        commit_generation_state(&mut transaction, &prepared.binding_id, batch, now_ms)?;
        transaction.execute(
            "INSERT INTO sekai_source_checkpoints (
                binding_id, namespace, cursor, committed_batch_digest, advanced_at_ms,
                contract_version, delivery_mode, sync_generation, feed_epoch,
                committed_offset
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT(binding_id) DO UPDATE SET
                namespace = EXCLUDED.namespace,
                cursor = EXCLUDED.cursor,
                committed_batch_digest = EXCLUDED.committed_batch_digest,
                advanced_at_ms = EXCLUDED.advanced_at_ms,
                contract_version = EXCLUDED.contract_version,
                delivery_mode = EXCLUDED.delivery_mode,
                sync_generation = EXCLUDED.sync_generation,
                feed_epoch = EXCLUDED.feed_epoch,
                committed_offset = EXCLUDED.committed_offset",
            &[
                &prepared.binding_id,
                &batch.namespace,
                &batch.proposed_next_cursor,
                &batch.batch_digest,
                &now_ms,
                &batch.contract_version,
                &batch
                    .delivery
                    .as_ref()
                    .map(|delivery| delivery_mode_db(delivery.mode)),
                &batch
                    .delivery
                    .as_ref()
                    .map(|delivery| delivery.sync_generation as i64),
                &batch
                    .delivery
                    .as_ref()
                    .and_then(|delivery| delivery.source_feed_epoch.as_deref()),
                &batch
                    .delivery
                    .as_ref()
                    .and_then(|delivery| match delivery.mode {
                        SourceDeliveryMode::Snapshot if !delivery.snapshot_complete => None,
                        SourceDeliveryMode::Snapshot | SourceDeliveryMode::ChangeFeed => {
                            delivery.offset_end.map(|value| value as i64)
                        }
                    }),
            ],
        )?;
        transaction.execute(
            "UPDATE sekai_source_bindings SET updated_at_ms = $1 WHERE binding_id = $2",
            &[&now_ms, &prepared.binding_id],
        )?;
        transaction.commit()?;
        Ok((result.clone(), true))
    }

    pub fn get_source_identity_lineage(
        &self,
        namespace: &str,
        source_id: &str,
    ) -> Result<Option<ObjectLineage>, String> {
        let mut connection = self
            .connection()
            .map_err(|_| "source identity lineage is unavailable".to_string())?;
        let lineage_json = connection
            .query_opt(
                "SELECT lineage_json FROM sekai_source_identities
                 WHERE namespace=$1 AND source_id=$2",
                &[&namespace, &source_id],
            )
            .map_err(|_| "source identity lineage is unavailable".to_string())?
            .map(|row| row.get::<_, String>(0));
        lineage_json
            .map(|lineage_json| {
                serde_json::from_str(&lineage_json)
                    .map_err(|_| "stored source identity lineage is invalid".to_string())
            })
            .transpose()
    }

    /// The source transaction that wrote `object_id`, with the object's
    /// record result in it (#1452).
    pub fn get_source_write_record(
        &self,
        transaction_id: &str,
        object_id: &str,
    ) -> Result<Option<crate::sekai::value_explanation::SourceWriteRecord>, String> {
        let row = self
            .connection()?
            .query_opt(
                "SELECT t.transaction_id, t.binding_id, t.namespace, t.producer_identity,
                        t.status, t.outcome, COALESCE(t.closed_at_ms, t.opened_at_ms),
                        COALESCE(r.source_id, ''), COALESCE(r.source_version, ''),
                        COALESCE(r.outcome, '')
                 FROM sekai_source_batch_transactions t
                 LEFT JOIN sekai_source_identities i ON i.object_id = $2
                 LEFT JOIN sekai_source_record_results r
                   ON r.transaction_id = t.transaction_id AND r.source_id = i.source_id
                 WHERE t.transaction_id = $1",
                &[&transaction_id, &object_id],
            )
            .map_err(|error| error.to_string())?;
        Ok(
            row.map(|row| crate::sekai::value_explanation::SourceWriteRecord {
                transaction_id: row.get(0),
                binding_id: row.get(1),
                namespace: row.get(2),
                producer_identity: row.get(3),
                status: row.get(4),
                outcome: row.get(5),
                closed_at_ms: row.get(6),
                source_id: row.get(7),
                source_version: row.get(8),
                record_outcome: row.get(9),
            }),
        )
    }

    /// As on SQLite.
    pub fn list_source_identities(
        &self,
        namespace: &str,
        limit: usize,
    ) -> Result<Vec<(String, String)>, String> {
        Ok(self
            .connection()?
            .query(
                "SELECT DISTINCT source_instance, type_digest FROM sekai_source_bindings
                 WHERE namespace = $1 ORDER BY source_instance, type_digest LIMIT $2",
                &[&namespace, &i64::try_from(limit).unwrap_or(i64::MAX)],
            )
            .map_err(|error| error.to_string())?
            .iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect())
    }

    /// As on SQLite. `object_key` is a "C" collation column; the source id
    /// is compared in "C" too, so ties order by bytes on every database.
    pub fn source_record_versions(
        &self,
        range: &RecordVersionRange<'_>,
    ) -> Result<Option<Vec<StoredRecordVersion>>, String> {
        let mut conn = self.connection()?;
        let binding: [&(dyn postgres::types::ToSql + Sync); 3] =
            [&range.namespace, &range.source, &range.source_instance];
        let unkeyed: bool = conn
            .query_one(
                &format!("SELECT EXISTS(SELECT 1 {RECORD_VERSIONS_FROM} AND object_key IS NULL)"),
                &binding,
            )
            .map_err(|error| error.to_string())?
            .get(0);
        if unkeyed {
            return Ok(None);
        }
        let limit = i64::try_from(range.limit).unwrap_or(i64::MAX);
        Ok(Some(
            conn.query(
                &format!(
                    "SELECT source_id, object_key, source_version {RECORD_VERSIONS_FROM}
                       AND (object_key > $4
                            OR (object_key = $4 AND source_id COLLATE \"C\" > $5))
                       AND ($6::TEXT IS NULL OR object_key <= $6)
                     ORDER BY object_key, source_id COLLATE \"C\" LIMIT $7"
                ),
                &[
                    &range.namespace,
                    &range.source,
                    &range.source_instance,
                    &range.after_object_key,
                    &range.after_source_id,
                    &range.through_object_key,
                    &limit,
                ],
            )
            .map_err(|error| error.to_string())?
            .iter()
            .map(|row| StoredRecordVersion {
                source_id: row.get(0),
                object_key: row.get(1),
                source_version: row.get(2),
            })
            .collect(),
        ))
    }

    /// The namespace of the source binding `binding_id`, if it exists.
    pub fn source_binding_namespace(&self, binding_id: &str) -> Result<Option<String>, String> {
        Ok(self
            .connection()?
            .query_opt(
                "SELECT namespace FROM sekai_source_bindings WHERE binding_id = $1",
                &[&binding_id],
            )
            .map_err(|error| error.to_string())?
            .map(|row| row.get(0)))
    }

    /// Operation identities recorded on `transaction_ids` in `namespace`
    /// (#3087). Transactions without one are absent from the map.
    pub fn source_batch_operation_ids(
        &self,
        namespace: &str,
        transaction_ids: &[&str],
    ) -> Result<std::collections::HashMap<String, String>, String> {
        let ids: Vec<String> = transaction_ids.iter().map(|id| (*id).to_string()).collect();
        Ok(self
            .connection()?
            .query(
                "SELECT transaction_id, operation_id FROM sekai_source_batch_transactions
                 WHERE namespace = $1 AND transaction_id = ANY($2) AND operation_id IS NOT NULL",
                &[&namespace, &ids],
            )
            .map_err(|error| error.to_string())?
            .iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect())
    }

    pub fn list_source_batch_transactions(
        &self,
        namespace: &str,
        source_instance: &str,
        type_digest: &str,
        before: Option<&crate::db::object_sync::BatchHistoryCursor>,
        limit: usize,
    ) -> Result<Option<crate::db::object_sync::SourceBatchHistory>, String> {
        let mut connection = self.connection()?;
        let Some(binding_id) = connection
            .query_opt(
                "SELECT binding_id FROM sekai_source_bindings
                 WHERE namespace = $1 AND source_instance = $2 AND type_digest = $3
                 ORDER BY binding_id LIMIT 1",
                &[&namespace, &source_instance, &type_digest],
            )
            .map_err(|error| error.to_string())?
            .map(|row| row.get::<_, String>(0))
        else {
            return Ok(None);
        };
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = match before {
            None => connection.query(
                &format!(
                    "{BATCH_SELECT}
                     WHERE binding_id = $1
                     ORDER BY opened_at_ms DESC, transaction_id DESC
                     LIMIT $2"
                ),
                &[&binding_id, &limit],
            ),
            Some(cursor) => connection.query(
                &format!(
                    "{BATCH_SELECT}
                     WHERE binding_id = $1
                       AND (opened_at_ms < $2
                            OR (opened_at_ms = $2 AND transaction_id < $3))
                     ORDER BY opened_at_ms DESC, transaction_id DESC
                     LIMIT $4"
                ),
                &[
                    &binding_id,
                    &cursor.opened_at_ms,
                    &cursor.transaction_id,
                    &limit,
                ],
            ),
        }
        .map_err(|error| error.to_string())?;
        let transactions = rows
            .into_iter()
            .map(|row| stored_batch_from_row(row).map(|stored| stored.transaction))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        Ok(Some(crate::db::object_sync::SourceBatchHistory {
            binding_id,
            transactions,
        }))
    }

    pub fn get_source_sync_state(
        &self,
        namespace: &str,
        source_instance: &str,
        type_digest: &str,
    ) -> Result<Option<SourceSyncState>, String> {
        let mut connection = self.connection()?;
        let mut transaction = connection
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .map_err(|error| error.to_string())?;
        let Some(binding) =
            load_binding_for_state(&mut transaction, namespace, source_instance, type_digest)
                .map_err(|error| error.to_string())?
        else {
            transaction.commit().map_err(|error| error.to_string())?;
            return Ok(None);
        };
        let checkpoint = load_checkpoint(&mut transaction, &binding.binding.binding_id)
            .map_err(|error| error.to_string())?;
        let open_transaction =
            load_latest_transaction(&mut transaction, &binding.binding.binding_id, "OPEN")
                .map_err(|error| error.to_string())?
                .map(|stored| stored.transaction);
        let last_stored = load_latest_closed_result(&mut transaction, &binding.binding.binding_id)
            .map_err(|error| error.to_string())?;
        let last_result = last_stored
            .as_ref()
            .map(parse_stored_result)
            .transpose()
            .map_err(|error| error.to_string())?;
        let current_generation =
            load_current_generation(&mut transaction, &binding.binding.binding_id)
                .map_err(|error| error.to_string())?;
        let latest_transaction =
            load_latest_transaction_any(&mut transaction, &binding.binding.binding_id)
                .map_err(|error| error.to_string())?
                .map(|stored| stored.transaction);
        let mut updated_at_ms = binding.updated_at_ms;
        if let Some(checkpoint) = &checkpoint {
            updated_at_ms = updated_at_ms.max(checkpoint.advanced_at_ms);
        }
        if let Some(transaction) = &open_transaction {
            updated_at_ms = updated_at_ms.max(transaction.opened_at_ms);
        }
        if let Some(stored) = &last_stored {
            updated_at_ms = updated_at_ms.max(
                stored
                    .transaction
                    .closed_at_ms
                    .unwrap_or(stored.transaction.opened_at_ms),
            );
        }
        if let Some(generation) = &current_generation {
            updated_at_ms = updated_at_ms.max(generation.updated_at_ms);
        }
        if let Some(transaction) = &latest_transaction {
            updated_at_ms =
                updated_at_ms.max(transaction.closed_at_ms.unwrap_or(transaction.opened_at_ms));
        }
        let state = SourceSyncState {
            binding: binding.binding,
            checkpoint,
            open_transaction,
            last_result,
            current_generation,
            latest_transaction,
            updated_at_ms,
        };
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(Some(state))
    }
}

fn lock_batch_identities(
    transaction: &mut postgres::Transaction<'_>,
    batch: &SourceBatch,
) -> Result<(), ApplyError> {
    let source_identity = format!(
        "{}\n{}\n{}",
        batch.namespace, batch.source, batch.source_instance
    );
    transaction.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, $2))",
        &[&source_identity, &SOURCE_LOCK_SEED],
    )?;
    let idempotency_identity = format!(
        "{}\n{}\n{}",
        batch.namespace, batch.producer_identity, batch.idempotency_key
    );
    transaction.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, $2))",
        &[&idempotency_identity, &IDEMPOTENCY_LOCK_SEED],
    )?;
    Ok(())
}

fn preflight_cursor_and_delivery(
    transaction: &mut postgres::Transaction<'_>,
    binding: &SourceBinding,
    batch: &SourceBatch,
) -> Result<(), ApplyError> {
    let checkpoint = load_checkpoint(transaction, &binding.binding_id)?;
    match checkpoint {
        Some(checkpoint) if checkpoint.cursor != batch.current_cursor => {
            return Err(ApplyError::denied(
                "stale_cursor",
                "current cursor does not match the plane-owned checkpoint",
            ));
        }
        None if !batch.current_cursor.is_empty() => {
            return Err(ApplyError::denied(
                "foreign_cursor",
                "current cursor is foreign to a binding without a checkpoint",
            ));
        }
        Some(_) | None => {}
    }
    preflight_delivery_state(transaction, binding, batch)
}

fn preflight_commit_state(
    transaction: &mut postgres::Transaction<'_>,
    binding: &SourceBinding,
    batch: &SourceBatch,
    records: &[PreparedRecord],
) -> Result<(), ApplyError> {
    preflight_cursor_and_delivery(transaction, binding, batch)?;
    if binding.type_digest != batch.type_digest {
        return Err(ApplyError::denied(
            "binding_type_conflict",
            "source binding cannot move across type revisions",
        ));
    }

    let mut object_ids = records
        .iter()
        .map(|record| record.object.object_id.as_str())
        .collect::<Vec<_>>();
    object_ids.sort_unstable();
    object_ids.dedup();
    for object_id in object_ids {
        lock_object_lifecycle(transaction, object_id).map_err(ApplyError::storage)?;
    }

    for record in records {
        let identity = load_identity(transaction, &batch.namespace, &record.source_id, true)?;
        let object = load_object(transaction, &record.object.object_id, true)?;
        match (&identity, &object) {
            (Some(identity), Some(object)) => {
                if identity.binding_id != binding.binding_id
                    || identity.type_digest != batch.type_digest
                    || identity.type_name != record.object.type_name
                    || identity.object_id != record.object.object_id
                    || object.namespace != batch.namespace
                    || object.external_id != record.source_id
                    || object.kind != record.object.type_name
                {
                    return Err(ApplyError::denied(
                        "type_identity_conflict",
                        "source identity conflicts with its bound type or graph object",
                    ));
                }
                if identity.source_version == record.object.source_version {
                    let stored: crate::sekai::object_sync::SyncedObject =
                        serde_json::from_str(&identity.synced_object_json)
                            .map_err(|error| ApplyError::storage(error.to_string()))?;
                    if identity.payload_digest != record.object.payload_digest
                        || object.name != record.display_name
                        || !crate::sekai::object_schema::property_maps_equivalent(
                            &stored.properties,
                            &record.object.properties,
                        )
                        || stored.tombstoned != record.object.tombstoned
                    {
                        return Err(ApplyError::denied(
                            "source_revision_conflict",
                            "immutable source version is bound to different payload content",
                        ));
                    }
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(ApplyError::denied(
                    "ambiguous_identity_state",
                    "source identity and graph object do not form a complete applied pair",
                ));
            }
            (None, None) => {}
        }
        let collision: bool = transaction
            .query_one(
                "SELECT EXISTS(
                    SELECT 1 FROM sekai_objects
                    WHERE namespace = $1 AND external_id = $2 AND id <> $3
                 )",
                &[
                    &batch.namespace,
                    &record.source_id,
                    &record.object.object_id,
                ],
            )?
            .get(0);
        if collision {
            return Err(ApplyError::denied(
                "source_identity_conflict",
                "source identity is already projected to a different graph object",
            ));
        }
    }
    Ok(())
}

fn preflight_delivery_state(
    transaction: &mut postgres::Transaction<'_>,
    binding: &SourceBinding,
    batch: &SourceBatch,
) -> Result<(), ApplyError> {
    let current = load_current_generation(transaction, &binding.binding_id)?;
    if !source_batch_uses_delivery(&batch.contract_version) {
        if current.is_some() {
            return Err(ApplyError::denied(
                "legacy_batch_after_v2",
                "legacy source batches cannot advance a generation-enabled binding",
            ));
        }
        return Ok(());
    }
    let delivery = batch.delivery.as_ref().ok_or_else(|| {
        ApplyError::denied(
            "missing_delivery_metadata",
            "ordered source batches require delivery metadata",
        )
    })?;
    match delivery.mode {
        SourceDeliveryMode::Snapshot => match current {
            None => {
                if delivery.sync_generation != 1 {
                    return Err(ApplyError::denied(
                        "generation_conflict",
                        "the first snapshot generation must be one",
                    ));
                }
            }
            Some(generation) => match generation.status {
                SourceSyncGenerationStatus::Snapshotting
                    if generation.sync_generation == delivery.sync_generation => {}
                SourceSyncGenerationStatus::RecoveryRequired
                    if generation
                        .sync_generation
                        .checked_add(1)
                        .is_some_and(|next| next == delivery.sync_generation) => {}
                SourceSyncGenerationStatus::Active => {
                    return Err(ApplyError::denied(
                        "phase_conflict",
                        "an active generation cannot be proactively reset",
                    ));
                }
                SourceSyncGenerationStatus::RecoveryRequired => {
                    return Err(ApplyError::denied(
                        "generation_conflict",
                        "recovery snapshot generation is not the required successor",
                    ));
                }
                SourceSyncGenerationStatus::Snapshotting
                | SourceSyncGenerationStatus::Superseded => {
                    return Err(ApplyError::denied(
                        "generation_conflict",
                        "snapshot generation does not match current state",
                    ));
                }
            },
        },
        SourceDeliveryMode::ChangeFeed => {
            let generation = current.ok_or_else(|| {
                ApplyError::denied(
                    "phase_conflict",
                    "a change feed cannot create a synchronization generation",
                )
            })?;
            if generation.status == SourceSyncGenerationStatus::RecoveryRequired {
                return Err(ApplyError::denied(
                    "recovery_required",
                    "the current generation requires a recovery snapshot",
                ));
            }
            if generation.status != SourceSyncGenerationStatus::Active {
                return Err(ApplyError::denied(
                    "phase_conflict",
                    "change feed requires an active synchronization generation",
                ));
            }
            if generation.sync_generation != delivery.sync_generation {
                return Err(ApplyError::denied(
                    "generation_conflict",
                    "change feed generation does not match current state",
                ));
            }
            if generation.source_feed_epoch != delivery.source_feed_epoch {
                return Err(ApplyError::denied(
                    "feed_epoch_conflict",
                    "change feed epoch does not match current state",
                ));
            }
            let committed_offset = generation.committed_offset.ok_or_else(|| {
                ApplyError::denied(
                    "phase_conflict",
                    "active generation has no committed handoff offset",
                )
            })?;
            let offset_start = delivery.offset_start.ok_or_else(|| {
                ApplyError::denied(
                    "missing_delivery_range",
                    "change feed requires a delivery range",
                )
            })?;
            if offset_start < committed_offset {
                return Err(ApplyError::denied(
                    "overlapping_range",
                    "change feed overlaps the committed delivery position",
                ));
            }
            if offset_start > committed_offset {
                return Err(ApplyError::denied(
                    "missing_range",
                    "change feed starts after the committed delivery position",
                ));
            }
        }
    }
    Ok(())
}

fn mark_generation_recovery_required(
    transaction: &mut postgres::Transaction<'_>,
    binding_id: &str,
    batch: &SourceBatch,
    now_ms: i64,
) -> Result<(), ApplyError> {
    let Some(delivery) = &batch.delivery else {
        return Ok(());
    };
    let generation = delivery.sync_generation as i64;
    let updated = transaction.execute(
        "UPDATE sekai_source_sync_generations
         SET status='RECOVERY_REQUIRED', reason='missing_range', updated_at_ms=$1
         WHERE binding_id=$2 AND sync_generation=$3 AND status='ACTIVE'",
        &[&now_ms, &binding_id, &generation],
    )?;
    if updated != 1 {
        return Err(ApplyError::storage(
            "missing-range recovery transition lost current generation",
        ));
    }
    Ok(())
}

fn commit_generation_state(
    transaction: &mut postgres::Transaction<'_>,
    binding_id: &str,
    batch: &SourceBatch,
    now_ms: i64,
) -> Result<(), ApplyError> {
    if !source_batch_uses_delivery(&batch.contract_version) {
        return Ok(());
    }
    let delivery = batch
        .delivery
        .as_ref()
        .ok_or_else(|| ApplyError::storage("validated ordered batch has no delivery metadata"))?;
    let generation = delivery.sync_generation as i64;
    match delivery.mode {
        SourceDeliveryMode::Snapshot => {
            transaction.execute(
                "UPDATE sekai_source_sync_generations
                 SET status='SUPERSEDED', reason='recovered_by_successor', updated_at_ms=$1
                 WHERE binding_id=$2 AND status='RECOVERY_REQUIRED'
                   AND sync_generation<>$3",
                &[&now_ms, &binding_id, &generation],
            )?;
            let (status, mode, epoch, committed_offset, reason) = if delivery.snapshot_complete {
                (
                    "ACTIVE",
                    "change_feed",
                    delivery.source_feed_epoch.as_deref(),
                    delivery.offset_end.map(|value| value as i64),
                    "snapshot_handoff_committed",
                )
            } else {
                (
                    "SNAPSHOTTING",
                    "snapshot",
                    None,
                    None,
                    "snapshot_in_progress",
                )
            };
            transaction.execute(
                "INSERT INTO sekai_source_sync_generations (
                    binding_id, sync_generation, status, delivery_mode, feed_epoch,
                    committed_offset, reason, created_at_ms, updated_at_ms
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
                 ON CONFLICT(binding_id, sync_generation) DO UPDATE SET
                    status=EXCLUDED.status,
                    delivery_mode=EXCLUDED.delivery_mode,
                    feed_epoch=EXCLUDED.feed_epoch,
                    committed_offset=EXCLUDED.committed_offset,
                    reason=EXCLUDED.reason,
                    updated_at_ms=EXCLUDED.updated_at_ms",
                &[
                    &binding_id,
                    &generation,
                    &status,
                    &mode,
                    &epoch,
                    &committed_offset,
                    &reason,
                    &now_ms,
                ],
            )?;
        }
        SourceDeliveryMode::ChangeFeed => {
            let committed_offset = delivery.offset_end.map(|value| value as i64);
            let updated = transaction.execute(
                "UPDATE sekai_source_sync_generations
                 SET delivery_mode='change_feed', committed_offset=$1,
                     reason='change_feed_committed', updated_at_ms=$2
                 WHERE binding_id=$3 AND sync_generation=$4 AND status='ACTIVE'",
                &[&committed_offset, &now_ms, &binding_id, &generation],
            )?;
            if updated != 1 {
                return Err(ApplyError::storage(
                    "active generation changed during atomic commit",
                ));
            }
        }
    }
    Ok(())
}

fn load_object(
    client: &mut impl GenericClient,
    object_id: &str,
    for_update: bool,
) -> Result<Option<Object>, ApplyError> {
    let suffix = if for_update { " FOR UPDATE" } else { "" };
    client
        .query_opt(
            &format!(
                "SELECT id, kind, name, namespace, external_id, properties, created, updated
                 FROM sekai_objects WHERE id = $1{suffix}"
            ),
            &[&object_id],
        )?
        .map(object_from_row)
        .transpose()
}

fn object_from_row(row: Row) -> Result<Object, ApplyError> {
    let properties_json: String = row.get(5);
    Ok(Object {
        id: row.get(0),
        kind: row.get(1),
        name: row.get(2),
        namespace: row.get(3),
        external_id: row.get(4),
        properties: serde_json::from_str(&properties_json).map_err(ApplyError::storage)?,
        created: row.get(6),
        updated: row.get(7),
    })
}

fn load_identity(
    client: &mut impl GenericClient,
    namespace: &str,
    source_id: &str,
    for_update: bool,
) -> Result<Option<StoredIdentity>, ApplyError> {
    let suffix = if for_update { " FOR UPDATE" } else { "" };
    Ok(client
        .query_opt(
            &format!(
                "SELECT binding_id, type_digest, type_name, object_id,
                        source_version, payload_digest, synced_object_json
                 FROM sekai_source_identities
                 WHERE namespace = $1 AND source_id = $2{suffix}"
            ),
            &[&namespace, &source_id],
        )?
        .map(|row| StoredIdentity {
            binding_id: row.get(0),
            type_digest: row.get(1),
            type_name: row.get(2),
            object_id: row.get(3),
            source_version: row.get(4),
            payload_digest: row.get(5),
            synced_object_json: row.get(6),
        }))
}

fn load_checkpoint(
    client: &mut impl GenericClient,
    binding_id: &str,
) -> Result<Option<SourceCheckpoint>, ApplyError> {
    client
        .query_opt(
            "SELECT binding_id, namespace, cursor, committed_batch_digest, advanced_at_ms,
                    contract_version, delivery_mode, sync_generation, feed_epoch,
                    committed_offset
             FROM sekai_source_checkpoints WHERE binding_id = $1",
            &[&binding_id],
        )?
        .map(|row| {
            Ok(SourceCheckpoint {
                binding_id: row.get(0),
                namespace: row.get(1),
                cursor: row.get(2),
                committed_batch_digest: row.get(3),
                advanced_at_ms: row.get(4),
                contract_version: row.get(5),
                delivery_mode: row
                    .get::<_, Option<String>>(6)
                    .as_deref()
                    .map(delivery_mode_from_db)
                    .transpose()?,
                sync_generation: optional_u64_from_i64(row.get(7))?,
                source_feed_epoch: row.get(8),
                committed_offset: optional_u64_from_i64(row.get(9))?,
            })
        })
        .transpose()
}

fn load_current_generation(
    client: &mut impl GenericClient,
    binding_id: &str,
) -> Result<Option<SourceSyncGeneration>, ApplyError> {
    client
        .query_opt(
            "SELECT binding_id, sync_generation, status, delivery_mode, feed_epoch,
                    committed_offset, reason, created_at_ms, updated_at_ms
             FROM sekai_source_sync_generations
             WHERE binding_id=$1
               AND status IN ('SNAPSHOTTING', 'ACTIVE', 'RECOVERY_REQUIRED')
             ORDER BY sync_generation DESC LIMIT 1",
            &[&binding_id],
        )?
        .map(|row| {
            Ok(SourceSyncGeneration {
                binding_id: row.get(0),
                sync_generation: u64_from_i64(row.get(1))?,
                status: generation_status_from_db(&row.get::<_, String>(2))?,
                delivery_mode: delivery_mode_from_db(&row.get::<_, String>(3))?,
                source_feed_epoch: row.get(4),
                committed_offset: optional_u64_from_i64(row.get(5))?,
                reason: row.get(6),
                created_at_ms: row.get(7),
                updated_at_ms: row.get(8),
            })
        })
        .transpose()
}

fn load_binding_by_source(
    client: &mut impl GenericClient,
    namespace: &str,
    source: &str,
    source_instance: &str,
    for_update: bool,
) -> Result<Option<StoredBinding>, ApplyError> {
    let suffix = if for_update { " FOR UPDATE" } else { "" };
    client
        .query_opt(
            &format!(
                "SELECT binding_id, namespace, producer_identity, source, source_instance,
                        family, adapter_id, adapter_version, type_digest, created_at_ms,
                        active, updated_at_ms
                 FROM sekai_source_bindings
                 WHERE namespace = $1 AND source = $2 AND source_instance = $3{suffix}"
            ),
            &[&namespace, &source, &source_instance],
        )?
        .map(stored_binding_from_row)
        .transpose()
}

fn load_binding_by_id(
    client: &mut impl GenericClient,
    binding_id: &str,
    for_update: bool,
) -> Result<Option<StoredBinding>, ApplyError> {
    let suffix = if for_update { " FOR UPDATE" } else { "" };
    client
        .query_opt(
            &format!(
                "SELECT binding_id, namespace, producer_identity, source, source_instance,
                        family, adapter_id, adapter_version, type_digest, created_at_ms,
                        active, updated_at_ms
                 FROM sekai_source_bindings WHERE binding_id = $1{suffix}"
            ),
            &[&binding_id],
        )?
        .map(stored_binding_from_row)
        .transpose()
}

/// The registered descriptor must still be live when a batch opens and when
/// it commits. The share lock holds off a concurrent retire until commit.
fn require_live_registered_descriptor(
    client: &mut impl GenericClient,
    batch: &SourceBatch,
) -> Result<(), ApplyError> {
    if batch.type_digest == crate::sekai::object_sync::GITHUB_OBJECT_SYNC_TYPE_DIGEST {
        return Ok(());
    }
    let stored = get_descriptor(client, &batch.namespace, &batch.type_digest, RowLock::Share)
        .map_err(ApplyError::storage)?;
    match stored {
        Some(stored) if registered_descriptor_authorizes_batch(&stored, batch) => Ok(()),
        _ => Err(unbound_type_revision()),
    }
}

fn land_source_batch_dataset_rows_pg(
    tx: &mut postgres::Transaction<'_>,
    batch: &SourceBatch,
    prepared: &PreparedBatch,
    now_ms: i64,
) -> Result<(), ApplyError> {
    use crate::db::postgres_dataset::{
        add_dataset_columns_tx, create_dataset_tx, land_source_rows_pg,
    };
    use crate::db::source_batch_dataset;
    use crate::sekai::dataset::Dataset;

    let mapper = source_batch_mapper(batch, || {
        get_descriptor(tx, &batch.namespace, &batch.type_digest, RowLock::None)
    })?;
    let historical_jsons = unlanded_committed_source_batch_jsons_pg(tx, &prepared.binding_id)?;
    let kinds = source_dataset_land_kinds(&mapper, &prepared.records, historical_jsons.clone())?;
    let mut row_from = 0i64;
    let mut row_to = 0i64;
    for kind in kinds {
        let dataset_id = source_batch_dataset::binding_dataset_id(&prepared.binding_id, &kind);
        let columns = prepared_dataset_columns(&prepared.records, &kind)?;
        let exists = tx
            .query_opt("SELECT 1 FROM sekai_datasets WHERE id=$1", &[&dataset_id])
            .map_err(ApplyError::storage)?
            .is_some();
        if !exists {
            create_dataset_tx(
                tx,
                &Dataset {
                    id: dataset_id.clone(),
                    name: source_batch_dataset::dataset_name(&batch.source_instance, &kind),
                    columns: columns.clone(),
                    object_id: String::new(),
                    created: now_ms,
                    partition_keys: Vec::new(),
                },
            )
            .map_err(ApplyError::storage)?;
        } else {
            add_dataset_columns_tx(tx, &dataset_id, &columns).map_err(ApplyError::storage)?;
        }
        backfill_source_dataset_from_committed_pg(
            tx,
            &mapper,
            &dataset_id,
            &kind,
            &historical_jsons,
        )?;
        let rows = prepared_dataset_rows(&prepared.records, &kind)?;
        if !rows.is_empty() {
            let (from, to) =
                land_source_rows_pg(tx, &dataset_id, &rows).map_err(ApplyError::storage)?;
            if row_from == 0 {
                row_from = from;
            }
            row_to = row_to.max(to);
        }
    }
    tx.execute(
        "UPDATE sekai_source_batch_transactions
         SET dataset_landed = TRUE
         WHERE binding_id = $1 AND status = 'COMMITTED' AND COALESCE(dataset_landed, FALSE) = FALSE",
        &[&prepared.binding_id],
    )?;
    tx.execute(
        "UPDATE sekai_source_batch_transactions
         SET dataset_landed = TRUE, dataset_row_from = $1, dataset_row_to = $2
         WHERE transaction_id = $3 AND status = 'OPEN'",
        &[&row_from, &row_to, &prepared.transaction_id],
    )?;
    Ok(())
}

/// The operation identity stored when the transaction opened; empty for a
/// transaction opened without one or before #3087.
fn transaction_operation_id(
    client: &mut impl GenericClient,
    transaction_id: &str,
) -> Result<String, ApplyError> {
    Ok(client
        .query_opt(
            "SELECT COALESCE(operation_id, '') FROM sekai_source_batch_transactions
             WHERE transaction_id = $1",
            &[&transaction_id],
        )
        .map_err(ApplyError::storage)?
        .map(|row| row.get::<_, String>(0))
        .unwrap_or_default())
}

fn transaction_dataset_landed(
    client: &mut impl GenericClient,
    transaction_id: &str,
) -> Result<bool, ApplyError> {
    Ok(client
        .query_opt(
            "SELECT COALESCE(dataset_landed, FALSE) FROM sekai_source_batch_transactions
             WHERE transaction_id = $1",
            &[&transaction_id],
        )
        .map_err(ApplyError::storage)?
        .map(|row| row.get::<_, bool>(0))
        .unwrap_or(false))
}

fn unlanded_committed_source_batch_jsons_pg(
    tx: &mut postgres::Transaction<'_>,
    binding_id: &str,
) -> Result<Vec<String>, ApplyError> {
    let rows = tx
        .query(
            "SELECT current_cursor, proposed_next_cursor, batch_json
             FROM sekai_source_batch_transactions
             WHERE binding_id=$1 AND status='COMMITTED' AND COALESCE(dataset_landed, FALSE) = FALSE
             ORDER BY COALESCE(closed_at_ms, opened_at_ms) ASC, transaction_id ASC",
            &[&binding_id],
        )
        .map_err(ApplyError::storage)?
        .into_iter()
        .map(|row| crate::db::object_sync::CommittedSourceBatchRow {
            current_cursor: row.get(0),
            proposed_next_cursor: row.get(1),
            batch_json: row.get(2),
        })
        .collect();
    Ok(crate::db::object_sync::order_committed_source_batch_jsons(
        rows,
    ))
}

fn backfill_source_dataset_from_committed_pg(
    tx: &mut postgres::Transaction<'_>,
    mapper: &SourceBatchMapper,
    dataset_id: &str,
    kind: &str,
    jsons: &[String],
) -> Result<(), ApplyError> {
    use crate::db::postgres_dataset::{add_dataset_columns_tx, land_source_rows_pg};

    let (columns, rows) = committed_source_dataset_backfill(mapper, jsons.iter().cloned(), kind)?;
    if !columns.is_empty() {
        add_dataset_columns_tx(tx, dataset_id, &columns).map_err(ApplyError::storage)?;
    }
    if !rows.is_empty() {
        land_source_rows_pg(tx, dataset_id, &rows).map_err(ApplyError::storage)?;
    }
    Ok(())
}

fn abort_open_source_batch(
    client: &mut impl GenericClient,
    prepared: &PreparedBatch,
    now_ms: i64,
    error: &ApplyError,
) -> Result<(), ApplyError> {
    let updated = client.execute(
        "UPDATE sekai_source_batch_transactions
         SET status = 'ABORTED', outcome = 'denial', closed_at_ms = $1, reason = $2
         WHERE transaction_id = $3 AND status = 'OPEN' AND COALESCE(dataset_landed, FALSE) = FALSE",
        &[&now_ms, &error.to_string(), &prepared.transaction_id],
    )?;
    if updated == 0 && transaction_dataset_landed(client, &prepared.transaction_id)? {
        return Err(ApplyError::denied(
            "dataset_landed",
            "replay the open batch to commit; abort is refused after dataset land",
        ));
    }
    client.execute(
        "UPDATE sekai_source_bindings SET updated_at_ms = $1 WHERE binding_id = $2",
        &[&now_ms, &prepared.binding_id],
    )?;
    Ok(())
}

fn load_binding_for_state(
    client: &mut impl GenericClient,
    namespace: &str,
    source_instance: &str,
    type_digest: &str,
) -> Result<Option<StoredBinding>, ApplyError> {
    client
        .query_opt(
            "SELECT binding_id, namespace, producer_identity, source, source_instance,
                    family, adapter_id, adapter_version, type_digest, created_at_ms,
                    active, updated_at_ms
             FROM sekai_source_bindings
             WHERE namespace = $1
               AND source_instance = $2 AND type_digest = $3
             ORDER BY binding_id LIMIT 1",
            &[&namespace, &source_instance, &type_digest],
        )?
        .map(stored_binding_from_row)
        .transpose()
}

fn stored_binding_from_row(row: Row) -> Result<StoredBinding, ApplyError> {
    Ok(StoredBinding {
        binding: SourceBinding {
            binding_id: row.get(0),
            namespace: row.get(1),
            producer_identity: row.get(2),
            source: row.get(3),
            source_instance: row.get(4),
            family: row.get(5),
            adapter_id: row.get(6),
            adapter_version: row.get(7),
            type_digest: row.get(8),
            created_at_ms: row.get(9),
            active: row.get(10),
        },
        updated_at_ms: row.get(11),
    })
}

const BATCH_SELECT: &str =
    "SELECT transaction_id, binding_id, namespace, producer_identity, idempotency_key,
            batch_digest, current_cursor, proposed_next_cursor, status, outcome,
            opened_at_ms, closed_at_ms, reason, result_json, contract_version,
            delivery_mode, sync_generation, feed_epoch, offset_start, offset_end,
            snapshot_complete
     FROM sekai_source_batch_transactions";

fn load_batch_by_key(
    client: &mut impl GenericClient,
    namespace: &str,
    producer_identity: &str,
    idempotency_key: &str,
    for_update: bool,
) -> Result<Option<StoredBatch>, ApplyError> {
    let suffix = if for_update { " FOR UPDATE" } else { "" };
    client
        .query_opt(
            &format!(
                "{BATCH_SELECT}
                 WHERE namespace = $1 AND producer_identity = $2 AND idempotency_key = $3{suffix}"
            ),
            &[&namespace, &producer_identity, &idempotency_key],
        )?
        .map(stored_batch_from_row)
        .transpose()
}

fn load_latest_transaction(
    client: &mut impl GenericClient,
    binding_id: &str,
    status: &str,
) -> Result<Option<StoredBatch>, ApplyError> {
    client
        .query_opt(
            &format!(
                "{BATCH_SELECT}
                 WHERE binding_id = $1 AND status = $2
                 ORDER BY COALESCE(closed_at_ms, opened_at_ms) DESC, transaction_id DESC
                 LIMIT 1"
            ),
            &[&binding_id, &status],
        )?
        .map(stored_batch_from_row)
        .transpose()
}

fn load_latest_transaction_any(
    client: &mut impl GenericClient,
    binding_id: &str,
) -> Result<Option<StoredBatch>, ApplyError> {
    client
        .query_opt(
            &format!(
                "{BATCH_SELECT}
                 WHERE binding_id = $1
                 ORDER BY COALESCE(closed_at_ms, opened_at_ms) DESC, transaction_id DESC
                 LIMIT 1"
            ),
            &[&binding_id],
        )?
        .map(stored_batch_from_row)
        .transpose()
}

fn stored_batch_from_row(row: Row) -> Result<StoredBatch, ApplyError> {
    let status: String = row.get(8);
    let status = match status.as_str() {
        "OPEN" => SourceBatchStatus::Open,
        "COMMITTED" => SourceBatchStatus::Committed,
        "ABORTED" => SourceBatchStatus::Aborted,
        "QUARANTINED" => SourceBatchStatus::Quarantined,
        _ => return Err(ApplyError::storage("invalid source batch status")),
    };
    let outcome: String = row.get(9);
    let outcome = match outcome.as_str() {
        "success" => OperationOutcome::Success,
        "denial" => OperationOutcome::Denial,
        "unavailable" => OperationOutcome::Unavailable,
        _ => return Err(ApplyError::storage("invalid source batch outcome")),
    };
    Ok(StoredBatch {
        transaction: SourceBatchTransaction {
            transaction_id: row.get(0),
            binding_id: row.get(1),
            namespace: row.get(2),
            producer_identity: row.get(3),
            idempotency_key: row.get(4),
            batch_digest: row.get(5),
            current_cursor: row.get(6),
            proposed_next_cursor: row.get(7),
            status,
            outcome,
            opened_at_ms: row.get(10),
            closed_at_ms: row.get(11),
            reason: row.get(12),
            contract_version: row.get(14),
            delivery_mode: row
                .get::<_, Option<String>>(15)
                .as_deref()
                .map(delivery_mode_from_db)
                .transpose()?,
            sync_generation: optional_u64_from_i64(row.get(16))?,
            source_feed_epoch: row.get(17),
            offset_start: optional_u64_from_i64(row.get(18))?,
            offset_end: optional_u64_from_i64(row.get(19))?,
            snapshot_complete: row.get(20),
        },
        result_json: row.get(13),
    })
}

fn delivery_mode_db(mode: SourceDeliveryMode) -> &'static str {
    match mode {
        SourceDeliveryMode::Snapshot => "snapshot",
        SourceDeliveryMode::ChangeFeed => "change_feed",
    }
}

fn delivery_mode_from_db(value: &str) -> Result<SourceDeliveryMode, ApplyError> {
    match value {
        "snapshot" => Ok(SourceDeliveryMode::Snapshot),
        "change_feed" => Ok(SourceDeliveryMode::ChangeFeed),
        _ => Err(ApplyError::storage("invalid source delivery mode")),
    }
}

fn generation_status_from_db(value: &str) -> Result<SourceSyncGenerationStatus, ApplyError> {
    match value {
        "SNAPSHOTTING" => Ok(SourceSyncGenerationStatus::Snapshotting),
        "ACTIVE" => Ok(SourceSyncGenerationStatus::Active),
        "RECOVERY_REQUIRED" => Ok(SourceSyncGenerationStatus::RecoveryRequired),
        "SUPERSEDED" => Ok(SourceSyncGenerationStatus::Superseded),
        _ => Err(ApplyError::storage("invalid source sync generation status")),
    }
}

fn u64_from_i64(value: i64) -> Result<u64, ApplyError> {
    u64::try_from(value).map_err(|_| ApplyError::storage("negative persisted delivery position"))
}

fn optional_u64_from_i64(value: Option<i64>) -> Result<Option<u64>, ApplyError> {
    value.map(u64_from_i64).transpose()
}

fn load_latest_closed_result(
    client: &mut impl GenericClient,
    binding_id: &str,
) -> Result<Option<StoredBatch>, ApplyError> {
    let committed = load_latest_transaction(client, binding_id, "COMMITTED")?;
    let quarantined = load_latest_transaction(client, binding_id, "QUARANTINED")?;
    Ok(match (committed, quarantined) {
        (None, None) => None,
        (Some(result), None) | (None, Some(result)) => Some(result),
        (Some(left), Some(right)) => {
            let left_closed = left
                .transaction
                .closed_at_ms
                .unwrap_or(left.transaction.opened_at_ms);
            let right_closed = right
                .transaction
                .closed_at_ms
                .unwrap_or(right.transaction.opened_at_ms);
            if (left_closed, left.transaction.transaction_id.as_str())
                >= (right_closed, right.transaction.transaction_id.as_str())
            {
                Some(left)
            } else {
                Some(right)
            }
        }
    })
}

fn persist_schema_quarantine(
    transaction: &mut postgres::Transaction<'_>,
    binding: &SourceBinding,
    batch: &SourceBatch,
    prepared: &PreparedBatch,
    stored: &StoredBatch,
    now_ms: i64,
    error: &ApplyError,
) -> Result<SourceBatchResult, ApplyError> {
    let batch_reason = error.to_string();
    let mut record_results = Vec::with_capacity(prepared.records.len());
    for prepared_record in &prepared.records {
        let identity = load_identity(
            transaction,
            &batch.namespace,
            &prepared_record.source_id,
            true,
        )?;
        let object = load_object(transaction, &prepared_record.object.object_id, true)?;
        let admitted = identity.as_ref().map(|identity| SyncedObject {
            object_id: identity.object_id.clone(),
            type_name: identity.type_name.clone(),
            source_id: prepared_record.source_id.clone(),
            source_version: identity.source_version.clone(),
            payload_digest: identity.payload_digest.clone(),
            properties: object
                .as_ref()
                .map(|object| {
                    object
                        .properties
                        .iter()
                        .filter(|(key, _)| {
                            !crate::db::object_sync::RESERVED_SYNC_PROPERTIES
                                .contains(&key.as_str())
                        })
                        .map(|(key, value)| {
                            (
                                key.clone(),
                                crate::sekai::object_schema::PropertyValue::String(value.clone()),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default(),
            tombstoned: false,
            type_digest: identity.type_digest.clone(),
        });
        let reason = schema_quarantine_record_reason(
            &binding.type_digest,
            &batch.type_digest,
            admitted.as_ref(),
            &prepared_record.object,
            &batch_reason,
        );
        let decision = SyncDecision::Reject {
            reason: reason.clone(),
        };
        let decision_json =
            serde_json::to_string(&decision).map_err(|err| ApplyError::storage(err.to_string()))?;
        let lineage_json = serde_json::to_string(&prepared_record.lineage)
            .map_err(|err| ApplyError::storage(err.to_string()))?;
        transaction.execute(
            "INSERT INTO sekai_source_record_results (
                transaction_id, source_id, source_version, decision_json,
                outcome, reason, lineage_json, source_sequence
             ) VALUES ($1, $2, $3, $4, 'denial', $5, $6, $7)",
            &[
                &prepared.transaction_id,
                &prepared_record.source_id,
                &prepared_record.object.source_version,
                &decision_json,
                &reason,
                &lineage_json,
                &prepared_record.source_sequence.map(|value| value as i64),
            ],
        )?;
        record_results.push(SourceRecordResult {
            transaction_id: prepared.transaction_id.clone(),
            source_id: prepared_record.source_id.clone(),
            source_version: prepared_record.object.source_version.clone(),
            decision,
            outcome: OperationOutcome::Denial,
            reason,
            source_sequence: prepared_record.source_sequence,
        });
    }
    let quarantined_transaction = SourceBatchTransaction {
        transaction_id: prepared.transaction_id.clone(),
        binding_id: prepared.binding_id.clone(),
        namespace: batch.namespace.clone(),
        producer_identity: batch.producer_identity.clone(),
        idempotency_key: batch.idempotency_key.clone(),
        batch_digest: batch.batch_digest.clone(),
        current_cursor: batch.current_cursor.clone(),
        proposed_next_cursor: batch.proposed_next_cursor.clone(),
        status: SourceBatchStatus::Quarantined,
        outcome: OperationOutcome::Denial,
        opened_at_ms: stored.transaction.opened_at_ms,
        closed_at_ms: Some(now_ms),
        reason: batch_reason.clone(),
        contract_version: batch.contract_version.clone(),
        delivery_mode: batch.delivery.as_ref().map(|delivery| delivery.mode),
        sync_generation: batch
            .delivery
            .as_ref()
            .map(|delivery| delivery.sync_generation),
        source_feed_epoch: batch
            .delivery
            .as_ref()
            .and_then(|delivery| delivery.source_feed_epoch.clone()),
        offset_start: batch
            .delivery
            .as_ref()
            .and_then(|delivery| delivery.offset_start),
        offset_end: batch
            .delivery
            .as_ref()
            .and_then(|delivery| delivery.offset_end),
        snapshot_complete: batch
            .delivery
            .as_ref()
            .map(|delivery| delivery.snapshot_complete),
    };
    let result = SourceBatchResult {
        transaction: quarantined_transaction,
        records: record_results,
        checkpoint_advanced: false,
    };
    let result_json =
        serde_json::to_string(&result).map_err(|err| ApplyError::storage(err.to_string()))?;
    let updated = transaction.execute(
        "UPDATE sekai_source_batch_transactions
         SET status = 'QUARANTINED', outcome = 'denial', closed_at_ms = $1,
             reason = $2, result_json = $3
         WHERE transaction_id = $4 AND status = 'OPEN'",
        &[
            &now_ms,
            &batch_reason,
            &result_json,
            &prepared.transaction_id,
        ],
    )?;
    if updated != 1 {
        return Err(ApplyError::storage(
            "open source batch changed during schema quarantine",
        ));
    }
    transaction.execute(
        "UPDATE sekai_source_bindings SET updated_at_ms = $1 WHERE binding_id = $2",
        &[&now_ms, &prepared.binding_id],
    )?;
    Ok(result)
}

fn parse_stored_result(stored: &StoredBatch) -> Result<SourceBatchResult, ApplyError> {
    if !matches!(
        stored.transaction.status,
        SourceBatchStatus::Committed | SourceBatchStatus::Quarantined
    ) || stored.result_json.is_empty()
    {
        return Err(ApplyError::storage(
            "closed source batch is missing its stored result",
        ));
    }
    serde_json::from_str(&stored.result_json).map_err(|error| {
        ApplyError::storage(format!("invalid stored source batch result: {error}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An open batch left by a dropped applier resumes once from its stored
    /// body, and a second open one aborts with a reason, on PostgreSQL.
    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL"]
    fn postgres_open_batches_resume_and_abort_from_their_stored_body() {
        use crate::db::object_sync::SourceBatchMapper;
        use crate::db::object_sync::tests::{PRODUCER, TYPE_DIGEST, batch};
        let url = std::env::var("SEKAI_TEST_POSTGRES_URL")
            .expect("SEKAI_TEST_POSTGRES_URL must point to an isolated PostgreSQL test database");
        let connect = || {
            let db = match std::env::var("SEKAI_TEST_POSTGRES_CA_CERT") {
                Ok(path) => {
                    PostgresDb::connect_with_ca_certificate(&url, 4, &std::fs::read(path).unwrap())
                }
                Err(_) => PostgresDb::connect(&url, 4),
            };
            crate::db::runtime_db::RuntimeDb::Postgres(std::sync::Arc::new(db.unwrap()))
        };
        // A namespace of its own, so concurrent or repeated runs never share
        // a binding.
        let namespace = format!("recover-{}", uuid::Uuid::new_v4().simple());
        let open = |key: &str, next: &str, current: &str, operation_id: Option<&str>| {
            let mut source = batch(current, next, key);
            source.namespace = namespace.clone();
            crate::db::object_sync::tests::redigest(&mut source);
            let crate::db::runtime_db::RuntimeDb::Postgres(db) = connect() else {
                unreachable!()
            };
            let prepared = PreparedBatch::new(&source, &SourceBatchMapper::Github).unwrap();
            db.persist_source_batch_open(&source, &prepared, 100, operation_id)
                .unwrap();
        };
        open("batch-1", "cursor:1", "", Some("op-crashed"));
        let db = connect();
        let instance = "acme/ops";
        let resumed = db
            .resume_open_source_batch(&namespace, instance, TYPE_DIGEST, PRODUCER, 200)
            .unwrap()
            .unwrap();
        assert_eq!(resumed.transaction.closed_at_ms, Some(200));
        // The resumed commit keeps the identity of the call that opened it.
        crate::db::object_sync::tests::assert_batch_operation(
            &db,
            &namespace,
            &resumed.transaction.transaction_id,
            "op-crashed",
        );
        assert!(
            db.resume_open_source_batch(&namespace, instance, TYPE_DIGEST, PRODUCER, 300)
                .unwrap()
                .is_none()
        );
        open("batch-2", "cursor:2", "cursor:1", None);
        assert!(
            db.abort_open_source_batch(&namespace, instance, TYPE_DIGEST, PRODUCER, "gone", 400)
                .unwrap()
        );
        let state = db
            .get_source_sync_state(&namespace, instance, TYPE_DIGEST)
            .unwrap()
            .unwrap();
        assert_eq!(state.checkpoint.unwrap().cursor, "cursor:1");
        assert!(state.open_transaction.is_none());
        // Health calls on a source-owned dataset authorize by this (#3568).
        assert_eq!(
            db.source_binding_namespace(&state.binding.binding_id)
                .unwrap(),
            Some(namespace)
        );
        assert_eq!(
            db.source_binding_namespace("source-binding-absent")
                .unwrap(),
            None
        );
    }

    #[test]
    fn lock_seeds_are_stable_and_distinct() {
        assert_eq!(SOURCE_LOCK_SEED, 665);
        assert_eq!(IDEMPOTENCY_LOCK_SEED, 666);
        assert_ne!(SOURCE_LOCK_SEED, IDEMPOTENCY_LOCK_SEED);
    }
}
