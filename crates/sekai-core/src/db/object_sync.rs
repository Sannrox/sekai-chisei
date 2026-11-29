//! Backend-neutral persistence for bounded source-batch object sync.

use std::collections::{BTreeMap, HashMap};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use crate::db::{postgres::PostgresDb, sekai::SekaiDb};
use crate::domain::Object;
use crate::sekai::audit::{insert_object_changes, object_diff_changes};
use crate::sekai::object_lineage::{ObjectLineage, bind_sync_lineage};
use crate::sekai::object_schema::{
    ObjectType, PropertyValue, coerce_properties, property_maps_equivalent,
};
use crate::sekai::object_sync::{
    GITHUB_OBJECT_SYNC_TYPE_DIGEST, OperationOutcome, SourceBatch, SourceBatchResult,
    SourceBatchStatus, SourceBatchTransaction, SourceBinding, SourceCheckpoint, SourceDeliveryMode,
    SourceRecordResult, SourceSyncGeneration, SourceSyncGenerationStatus, SourceSyncState,
    SyncDecision, SyncedObject, contains_secret_like_text, is_schema_drift_denial,
    schema_quarantine_record_reason, source_batch_uses_delivery, sync_github_record,
};
use crate::sekai::source_type_descriptor::{
    ProposedSourceTypeDescriptor, STATUS_LIVE, StoredSourceTypeDescriptor,
    project_registered_record,
};

#[cfg(test)]
thread_local! {
    static AFTER_SOURCE_BATCH_MAPPER: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static AFTER_SOURCE_BATCH_OPEN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static AFTER_SOURCE_BATCH_DATASET_LAND: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    static AFTER_SOURCE_BATCH_INDEX_DERIVE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

pub const POSTGRES_OBJECT_SYNC_SURFACE: &str = "sekai.object-sync";

pub fn source_batch_trigger_ids(result: &SourceBatchResult) -> Vec<String> {
    result
        .records
        .iter()
        .filter_map(|record| match &record.decision {
            SyncDecision::Upsert(object) | SyncDecision::Tombstone(object) => {
                Some(object.object_id.clone())
            }
            SyncDecision::Conflict { .. } | SyncDecision::Reject { .. } => None,
        })
        .collect()
}

#[cfg(test)]
const SOURCE_BINDINGS_TABLE: &str = "sekai_source_bindings";
#[cfg(test)]
const SOURCE_BATCHES_TABLE: &str = "sekai_source_batch_transactions";
#[cfg(test)]
const SOURCE_IDENTITIES_TABLE: &str = "sekai_source_identities";
#[cfg(test)]
const SOURCE_RESULTS_TABLE: &str = "sekai_source_record_results";
#[cfg(test)]
const SOURCE_CHECKPOINTS_TABLE: &str = "sekai_source_checkpoints";
#[cfg(test)]
const SOURCE_GENERATIONS_TABLE: &str = "sekai_source_sync_generations";

pub const RESERVED_SYNC_PROPERTIES: &[&str] = &[
    "sync_source",
    "sync_source_instance",
    "sync_source_id",
    "sync_source_version",
    "sync_payload_digest",
    "sync_type_digest",
    "sync_tombstoned",
];

pub trait ObjectSyncBackend: Send + Sync {
    fn apply_source_batch(
        &self,
        batch: &SourceBatch,
        authenticated_producer: &str,
        now_ms: i64,
    ) -> Result<SourceBatchResult, String>;

    /// Internal backend-neutral inspection of the lineage owned by one
    /// persisted source identity. This is not an authorization or RPC surface.
    #[doc(hidden)]
    fn get_source_identity_lineage(
        &self,
        namespace: &str,
        source_id: &str,
    ) -> Result<Option<ObjectLineage>, String> {
        let _ = (namespace, source_id);
        Err("source identity lineage is unavailable".into())
    }

    fn get_source_sync_state(
        &self,
        namespace: &str,
        source_instance: &str,
        type_digest: &str,
    ) -> Result<Option<SourceSyncState>, String>;

    /// One page of a binding's batch transactions, newest first by
    /// (`opened_at_ms`, `transaction_id`). `before` is the last row of the
    /// previous page, so batches applied between pages neither repeat nor
    /// shift a page. `None` when the binding does not exist.
    fn list_source_batch_transactions(
        &self,
        namespace: &str,
        source_instance: &str,
        type_digest: &str,
        before: Option<&BatchHistoryCursor>,
        limit: usize,
    ) -> Result<Option<SourceBatchHistory>, String>;
}

/// The keyset position after which a batch-history page resumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchHistoryCursor {
    pub opened_at_ms: i64,
    pub transaction_id: String,
}

/// One page of a binding's batch transactions, metadata only.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceBatchHistory {
    pub binding_id: String,
    pub transactions: Vec<SourceBatchTransaction>,
}

impl ObjectSyncBackend for SekaiDb {
    fn apply_source_batch(
        &self,
        batch: &SourceBatch,
        authenticated_producer: &str,
        now_ms: i64,
    ) -> Result<SourceBatchResult, String> {
        SekaiDb::apply_source_batch(self, batch, authenticated_producer, now_ms)
    }

    fn get_source_identity_lineage(
        &self,
        namespace: &str,
        source_id: &str,
    ) -> Result<Option<ObjectLineage>, String> {
        SekaiDb::get_source_identity_lineage(self, namespace, source_id)
    }

    fn get_source_sync_state(
        &self,
        namespace: &str,
        source_instance: &str,
        type_digest: &str,
    ) -> Result<Option<SourceSyncState>, String> {
        SekaiDb::get_source_sync_state(self, namespace, source_instance, type_digest)
    }

    fn list_source_batch_transactions(
        &self,
        namespace: &str,
        source_instance: &str,
        type_digest: &str,
        before: Option<&BatchHistoryCursor>,
        limit: usize,
    ) -> Result<Option<SourceBatchHistory>, String> {
        SekaiDb::list_source_batch_transactions(
            self,
            namespace,
            source_instance,
            type_digest,
            before,
            limit,
        )
    }
}

impl ObjectSyncBackend for PostgresDb {
    fn apply_source_batch(
        &self,
        batch: &SourceBatch,
        authenticated_producer: &str,
        now_ms: i64,
    ) -> Result<SourceBatchResult, String> {
        PostgresDb::apply_source_batch(self, batch, authenticated_producer, now_ms)
    }

    fn get_source_identity_lineage(
        &self,
        namespace: &str,
        source_id: &str,
    ) -> Result<Option<ObjectLineage>, String> {
        PostgresDb::get_source_identity_lineage(self, namespace, source_id)
    }

    fn get_source_sync_state(
        &self,
        namespace: &str,
        source_instance: &str,
        type_digest: &str,
    ) -> Result<Option<SourceSyncState>, String> {
        PostgresDb::get_source_sync_state(self, namespace, source_instance, type_digest)
    }

    fn list_source_batch_transactions(
        &self,
        namespace: &str,
        source_instance: &str,
        type_digest: &str,
        before: Option<&BatchHistoryCursor>,
        limit: usize,
    ) -> Result<Option<SourceBatchHistory>, String> {
        PostgresDb::list_source_batch_transactions(
            self,
            namespace,
            source_instance,
            type_digest,
            before,
            limit,
        )
    }
}

#[derive(Debug)]
pub enum ApplyError {
    Denied {
        code: &'static str,
        message: &'static str,
    },
    Storage(String),
}

impl ApplyError {
    pub fn denied(code: &'static str, message: &'static str) -> Self {
        Self::Denied { code, message }
    }

    pub fn is_denial(&self) -> bool {
        matches!(self, Self::Denied { .. })
    }

    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Denied { code, .. } => Some(code),
            Self::Storage(_) => None,
        }
    }

    pub fn storage(error: impl std::fmt::Display) -> Self {
        Self::Storage(error.to_string())
    }
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied { code, message } => write!(formatter, "{code}: {message}"),
            Self::Storage(message) => write!(formatter, "storage_error: {message}"),
        }
    }
}

impl std::error::Error for ApplyError {}

impl From<rusqlite::Error> for ApplyError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

impl From<postgres::Error> for ApplyError {
    fn from(error: postgres::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

#[derive(Debug)]
pub struct PreparedRecord {
    pub source_id: String,
    pub object: SyncedObject,
    pub decision: SyncDecision,
    pub lineage: ObjectLineage,
    pub display_name: String,
    pub observed_at_ms: i64,
    pub properties_json: String,
    pub source_sequence: Option<u64>,
    pub payload: Option<String>,
    pub object_key: Option<String>,
}

/// A key range of one Source's live identities (ADR 0167). Rows start after
/// `(after_object_key, after_source_id)`, or after every row of
/// `after_object_key` when `after_source_id` is `None`, and end at
/// `through_object_key` inclusive.
#[derive(Debug, Clone, Copy)]
pub struct RecordVersionRange<'a> {
    pub namespace: &'a str,
    pub source: &'a str,
    pub source_instance: &'a str,
    pub after_object_key: &'a str,
    pub after_source_id: Option<&'a str>,
    pub through_object_key: Option<&'a str>,
    pub limit: usize,
}

/// One live identity of a [`RecordVersionRange`], without its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRecordVersion {
    pub source_id: String,
    pub object_key: String,
    pub source_version: String,
}

/// The live identities of the binding of `(namespace, source,
/// source_instance)`, as `$1`..`$3`. SQLite numbers `$N` names in order of
/// first use, so both backends bind them positionally.
pub(crate) const RECORD_VERSIONS_FROM: &str = "FROM sekai_source_identities
     WHERE namespace = $1 AND NOT tombstoned AND binding_id = (
         SELECT binding_id FROM sekai_source_bindings
         WHERE namespace = $1 AND source = $2 AND source_instance = $3)";

#[derive(Debug)]
pub struct PreparedBatch {
    pub binding_id: String,
    pub transaction_id: String,
    pub batch_json: String,
    pub records: Vec<PreparedRecord>,
}

#[derive(Debug)]
pub enum SourceBatchMapper {
    Github,
    Registered(ProposedSourceTypeDescriptor),
}

impl SourceBatchMapper {
    fn project(
        &self,
        record: crate::sekai::object_sync::SourceRecord,
        type_digest: &str,
    ) -> SyncDecision {
        match self {
            Self::Github => sync_github_record(record, type_digest),
            Self::Registered(descriptor) => project_registered_record(descriptor, record)
                .unwrap_or_else(|reason| SyncDecision::Reject { reason }),
        }
    }
}

/// The projection for `batch`: the code-owned GitHub profile, or the
/// registered descriptor stored under its type digest. Both backends resolve
/// through here; liveness is rechecked inside the apply transaction.
pub fn source_batch_mapper(
    batch: &SourceBatch,
    lookup: impl FnOnce() -> Result<Option<StoredSourceTypeDescriptor>, String>,
) -> Result<SourceBatchMapper, ApplyError> {
    if batch.type_digest == GITHUB_OBJECT_SYNC_TYPE_DIGEST {
        return Ok(SourceBatchMapper::Github);
    }
    let stored = lookup()
        .map_err(ApplyError::Storage)?
        .filter(|stored| registered_descriptor_matches_batch(stored, batch))
        .ok_or_else(unbound_type_revision)?;
    Ok(SourceBatchMapper::Registered(
        ProposedSourceTypeDescriptor {
            contract_version: stored.contract_version,
            family: stored.family,
            source: stored.source,
            record_kind: stored.record_kind,
            schema_revision: stored.schema_revision,
            digest: stored.digest,
        },
    ))
}

pub(crate) fn clerk_properties_from_json(
    json: &str,
) -> Result<HashMap<String, String>, ApplyError> {
    let typed: BTreeMap<String, PropertyValue> =
        serde_json::from_str(json).map_err(|error| ApplyError::Storage(error.to_string()))?;
    Ok(typed
        .into_iter()
        .map(|(key, value)| (key, value.as_cell()))
        .collect())
}

pub(crate) fn coerce_source_batch_records(
    batch: &mut SourceBatch,
    mut lookup: impl FnMut(&str) -> Result<Option<ObjectType>, String>,
) -> Result<(), String> {
    let mut cache = HashMap::new();
    for record in &mut batch.records {
        if !cache.contains_key(&record.type_name) {
            let object_type = lookup(&record.type_name)?;
            cache.insert(record.type_name.clone(), object_type);
        }
        if let Some(object_type) = cache.get(&record.type_name).and_then(Option::as_ref) {
            record.properties =
                coerce_properties(object_type, std::mem::take(&mut record.properties))
                    .map_err(|error| format!("invalid_property_value: {error}"))?;
            if source_properties_have_invalid_key(&record.properties) {
                return Err(
                    "invalid_property_key: coerced record properties contain a non-normalized key"
                        .into(),
                );
            }
            if source_properties_have_secret_key(&record.properties) {
                return Err(
                    "secret_like_text: coerced record properties contain a credential-like key"
                        .into(),
                );
            }
        }
    }
    Ok(())
}

fn source_properties_have_invalid_key(properties: &BTreeMap<String, PropertyValue>) -> bool {
    properties
        .iter()
        .any(|(key, value)| property_entry_has_invalid_key(key, value))
}

fn property_entry_has_invalid_key(key: &str, value: &PropertyValue) -> bool {
    if !is_normalized_source_property_key(key) {
        return true;
    }
    match value {
        PropertyValue::Struct(fields) => fields
            .iter()
            .any(|(nested_key, nested)| property_entry_has_invalid_key(nested_key, nested)),
        _ => false,
    }
}

fn source_properties_have_secret_key(properties: &BTreeMap<String, PropertyValue>) -> bool {
    properties
        .iter()
        .any(|(key, value)| property_entry_has_secret_key(key, value))
}

fn property_entry_has_secret_key(key: &str, value: &PropertyValue) -> bool {
    if is_secret_property_key(key) {
        return true;
    }
    match value {
        PropertyValue::Struct(fields) => fields
            .iter()
            .any(|(nested_key, nested)| property_entry_has_secret_key(nested_key, nested)),
        PropertyValue::String(text) => contains_secret_like_text(text),
        other => contains_secret_like_text(&other.as_cell()),
    }
}

fn is_normalized_source_property_key(key: &str) -> bool {
    !key.is_empty()
        && key.trim() == key
        && key.chars().all(|character| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || matches!(character, '_' | '-' | '.')
        })
}

fn is_secret_property_key(key: &str) -> bool {
    let normalized = key.replace('-', "_").to_ascii_lowercase();
    normalized
        .split(['.', '_'])
        .any(|part| matches!(part, "secret" | "password" | "token" | "credential"))
        || normalized.contains("api_key")
        || normalized.contains("private_key")
        || normalized.contains("authorization")
}

impl PreparedBatch {
    pub fn new(batch: &SourceBatch, mapper: &SourceBatchMapper) -> Result<Self, ApplyError> {
        Self::prepare(batch, mapper, true)
    }

    /// Replay a committed batch for dataset backfill. `source_id`/`hidden`
    /// payload keys were admitted before land reserved them; skip that gate.
    pub fn from_committed(
        batch: &SourceBatch,
        mapper: &SourceBatchMapper,
    ) -> Result<Self, ApplyError> {
        Self::prepare(batch, mapper, false)
    }

    /// New admissions reject reserved dataset keys. Exact replay of a durable
    /// open, committed, or quarantined transaction may still prepare them.
    pub fn for_apply(
        batch: &SourceBatch,
        mapper: &SourceBatchMapper,
        existing: Option<SourceBatchStatus>,
    ) -> Result<Self, ApplyError> {
        match Self::new(batch, mapper) {
            Ok(prepared) => Ok(prepared),
            Err(error)
                if error.code() == Some("reserved_property")
                    && existing.is_some_and(|status| {
                        matches!(
                            status,
                            SourceBatchStatus::Open
                                | SourceBatchStatus::Committed
                                | SourceBatchStatus::Quarantined
                        )
                    }) =>
            {
                Self::from_committed(batch, mapper)
            }
            Err(error) => Err(error),
        }
    }

    fn prepare(
        batch: &SourceBatch,
        mapper: &SourceBatchMapper,
        reject_dataset_keys: bool,
    ) -> Result<Self, ApplyError> {
        let mut records = Vec::with_capacity(batch.records.len());
        for record in &batch.records {
            if record.properties.keys().any(|key| {
                RESERVED_SYNC_PROPERTIES.contains(&key.as_str())
                    || (reject_dataset_keys
                        && (key == crate::db::source_batch_dataset::KEY_COLUMN
                            || key == crate::db::source_batch_dataset::HIDDEN_COLUMN
                            || key == crate::db::source_batch_dataset::PAYLOAD_COLUMN))
            }) {
                return Err(ApplyError::denied(
                    "reserved_property",
                    "record properties contain a plane-owned object-sync metadata key",
                ));
            }
            let decision = mapper.project(record.clone(), &batch.type_digest);
            let object = match &decision {
                SyncDecision::Upsert(object) | SyncDecision::Tombstone(object) => object.clone(),
                SyncDecision::Conflict { .. } | SyncDecision::Reject { .. } => {
                    return Err(ApplyError::denied(
                        "invalid_record",
                        "record cannot be projected by the object-sync contract",
                    ));
                }
            };
            let lineage = bind_sync_lineage(
                &batch.type_digest,
                &object.source_id,
                &object.type_name,
                &object.object_id,
            )
            .map_err(ApplyError::Storage)?;
            let mut properties = record.properties.clone();
            properties.insert("sync_source".into(), record.source.clone().into());
            properties.insert(
                "sync_source_instance".into(),
                record.source_instance.clone().into(),
            );
            properties.insert("sync_source_id".into(), object.source_id.clone().into());
            properties.insert(
                "sync_source_version".into(),
                record.source_version.clone().into(),
            );
            properties.insert(
                "sync_payload_digest".into(),
                record.payload_digest.clone().into(),
            );
            properties.insert("sync_type_digest".into(), batch.type_digest.clone().into());
            properties.insert("sync_tombstoned".into(), record.deleted.to_string().into());
            let properties_json = serde_json::to_string(&properties)
                .map_err(|error| ApplyError::Storage(error.to_string()))?;
            records.push(PreparedRecord {
                source_id: object.source_id.clone(),
                object,
                decision,
                lineage,
                display_name: record.display_name.clone(),
                observed_at_ms: record.observed_at_ms,
                properties_json,
                source_sequence: record.source_sequence,
                payload: record.payload.clone(),
                object_key: record.object_key.clone(),
            });
        }

        Ok(Self {
            binding_id: stable_id(
                "source-binding",
                &[&batch.namespace, &batch.source, &batch.source_instance],
            ),
            transaction_id: stable_id(
                "source-batch",
                &[
                    &batch.namespace,
                    &batch.producer_identity,
                    &batch.idempotency_key,
                ],
            ),
            batch_json: serde_json::to_string(batch)
                .map_err(|error| ApplyError::Storage(error.to_string()))?,
            records,
        })
    }

    /// Durable recovery stores the original wire body. Coerced records are
    /// a projection and must not rewrite `batch_json` / `batch_digest`.
    pub fn retain_original_batch_json(&mut self, batch: &SourceBatch) -> Result<(), ApplyError> {
        self.batch_json =
            serde_json::to_string(batch).map_err(|error| ApplyError::Storage(error.to_string()))?;
        Ok(())
    }
}

#[derive(Debug)]
enum OpenDisposition {
    Open,
    Committed(Box<SourceBatchResult>),
}

#[derive(Debug)]
struct StoredBatch {
    transaction: SourceBatchTransaction,
    result_json: String,
}

#[derive(Debug)]
struct StoredBinding {
    binding: SourceBinding,
    updated_at_ms: i64,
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

const SOURCE_WRITE_RECORD_SQLITE: &str = "SELECT t.transaction_id, t.binding_id, t.namespace,
        t.producer_identity, t.status, t.outcome, COALESCE(t.closed_at_ms, t.opened_at_ms),
        COALESCE(r.source_id, ''), COALESCE(r.source_version, ''), COALESCE(r.outcome, '')
     FROM sekai_source_batch_transactions t
     LEFT JOIN sekai_source_identities i ON i.object_id = ?2
     LEFT JOIN sekai_source_record_results r
       ON r.transaction_id = t.transaction_id AND r.source_id = i.source_id
     WHERE t.transaction_id = ?1";

impl SekaiDb {
    pub fn migrate_object_sync(&self) -> Result<(), String> {
        self.conn()
            .execute_batch(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_sekai_objects_github_source_identity
                    ON sekai_objects(namespace, external_id)
                    WHERE external_id LIKE 'github:%';

                CREATE TABLE IF NOT EXISTS sekai_source_bindings (
                    binding_id TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    producer_identity TEXT NOT NULL,
                    source TEXT NOT NULL,
                    source_instance TEXT NOT NULL,
                    family TEXT NOT NULL,
                    adapter_id TEXT NOT NULL,
                    adapter_version TEXT NOT NULL,
                    type_digest TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    active INTEGER NOT NULL CHECK(active IN (0, 1)),
                    updated_at_ms INTEGER NOT NULL,
                    UNIQUE(namespace, source, source_instance)
                );
                CREATE INDEX IF NOT EXISTS idx_sekai_source_bindings_lookup
                    ON sekai_source_bindings(namespace, source_instance, type_digest);

                CREATE TABLE IF NOT EXISTS sekai_source_batch_transactions (
                    transaction_id TEXT PRIMARY KEY,
                    binding_id TEXT NOT NULL,
                    namespace TEXT NOT NULL,
                    producer_identity TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    batch_digest TEXT NOT NULL,
                    batch_json TEXT NOT NULL,
                    current_cursor TEXT NOT NULL,
                    proposed_next_cursor TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('OPEN', 'COMMITTED', 'ABORTED', 'QUARANTINED')),
                    outcome TEXT NOT NULL CHECK(outcome IN ('success', 'denial', 'unavailable')),
                    opened_at_ms INTEGER NOT NULL,
                    closed_at_ms INTEGER,
                    reason TEXT NOT NULL,
                    result_json TEXT NOT NULL DEFAULT '',
                    contract_version TEXT NOT NULL DEFAULT 'sekai.source-batch/v1',
                    delivery_mode TEXT,
                    sync_generation INTEGER,
                    feed_epoch TEXT,
                    offset_start INTEGER,
                    offset_end INTEGER,
                    snapshot_complete INTEGER,
                    dataset_landed INTEGER NOT NULL DEFAULT 0,
                    dataset_row_from INTEGER,
                    dataset_row_to INTEGER,
                    operation_id TEXT,
                    UNIQUE(namespace, producer_identity, idempotency_key),
                    FOREIGN KEY(binding_id) REFERENCES sekai_source_bindings(binding_id)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_sekai_source_batches_one_open
                    ON sekai_source_batch_transactions(binding_id) WHERE status='OPEN';
                CREATE INDEX IF NOT EXISTS idx_sekai_source_batches_history
                    ON sekai_source_batch_transactions(binding_id, opened_at_ms);

                CREATE TABLE IF NOT EXISTS sekai_source_identities (
                    namespace TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    binding_id TEXT NOT NULL,
                    type_digest TEXT NOT NULL,
                    type_name TEXT NOT NULL,
                    object_id TEXT NOT NULL,
                    source_version TEXT NOT NULL,
                    payload_digest TEXT NOT NULL,
                    tombstoned INTEGER NOT NULL CHECK(tombstoned IN (0, 1)),
                    synced_object_json TEXT NOT NULL,
                    lineage_json TEXT NOT NULL,
                    last_transaction_id TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    object_key TEXT,
                    PRIMARY KEY(namespace, source_id),
                    UNIQUE(object_id),
                    FOREIGN KEY(binding_id) REFERENCES sekai_source_bindings(binding_id)
                );
                CREATE TRIGGER IF NOT EXISTS trg_sekai_source_objects_no_generic_update
                BEFORE UPDATE ON sekai_objects
                WHEN EXISTS (
                    SELECT 1 FROM sekai_source_identities
                    WHERE sekai_source_identities.object_id = OLD.id
                )
                BEGIN
                    SELECT RAISE(ABORT, 'source-owned object is immutable outside source sync');
                END;
                CREATE TRIGGER IF NOT EXISTS trg_sekai_source_objects_no_generic_delete
                BEFORE DELETE ON sekai_objects
                WHEN EXISTS (
                    SELECT 1 FROM sekai_source_identities
                    WHERE sekai_source_identities.object_id = OLD.id
                )
                BEGIN
                    SELECT RAISE(ABORT, 'source-owned object is immutable outside source sync');
                END;

                CREATE TABLE IF NOT EXISTS sekai_source_record_results (
                    transaction_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    source_version TEXT NOT NULL,
                    decision_json TEXT NOT NULL,
                    outcome TEXT NOT NULL CHECK(outcome IN ('success', 'denial', 'unavailable')),
                    reason TEXT NOT NULL,
                    lineage_json TEXT NOT NULL,
                    source_sequence INTEGER,
                    PRIMARY KEY(transaction_id, source_id),
                    FOREIGN KEY(transaction_id)
                        REFERENCES sekai_source_batch_transactions(transaction_id)
                );

                CREATE TABLE IF NOT EXISTS sekai_source_checkpoints (
                    binding_id TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    cursor TEXT NOT NULL,
                    committed_batch_digest TEXT NOT NULL,
                    advanced_at_ms INTEGER NOT NULL,
                    contract_version TEXT NOT NULL DEFAULT 'sekai.source-batch/v1',
                    delivery_mode TEXT,
                    sync_generation INTEGER,
                    feed_epoch TEXT,
                    committed_offset INTEGER,
                    FOREIGN KEY(binding_id) REFERENCES sekai_source_bindings(binding_id)
                );
                CREATE INDEX IF NOT EXISTS idx_sekai_source_checkpoints_namespace
                    ON sekai_source_checkpoints(namespace);

                CREATE TABLE IF NOT EXISTS sekai_source_sync_generations (
                    binding_id TEXT NOT NULL,
                    sync_generation INTEGER NOT NULL CHECK(sync_generation > 0),
                    status TEXT NOT NULL CHECK(
                        status IN ('SNAPSHOTTING', 'ACTIVE', 'RECOVERY_REQUIRED', 'SUPERSEDED')
                    ),
                    delivery_mode TEXT NOT NULL CHECK(
                        delivery_mode IN ('snapshot', 'change_feed')
                    ),
                    feed_epoch TEXT,
                    committed_offset INTEGER,
                    reason TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    PRIMARY KEY(binding_id, sync_generation),
                    CHECK(committed_offset IS NULL OR committed_offset >= 0),
                    FOREIGN KEY(binding_id) REFERENCES sekai_source_bindings(binding_id)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_sekai_source_generations_one_current
                    ON sekai_source_sync_generations(binding_id)
                    WHERE status IN ('SNAPSHOTTING', 'ACTIVE', 'RECOVERY_REQUIRED');
                CREATE TABLE IF NOT EXISTS sekai_source_webhook_keys (
                    pin_id TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    source_instance TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    enabled INTEGER NOT NULL CHECK(enabled IN (0, 1)),
                    UNIQUE(namespace, source_instance, key_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_source_type_descriptors (
                    namespace TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    source TEXT NOT NULL,
                    record_kind TEXT NOT NULL,
                    schema_revision TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('live', 'retired')),
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, digest),
                    UNIQUE(namespace, source, record_kind, schema_revision)
                );
                CREATE TABLE IF NOT EXISTS sekai_open_table_sources (
                    source_id TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sekai_open_table_snapshots (
                    source_id TEXT PRIMARY KEY,
                    snapshot_digest TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    FOREIGN KEY(source_id) REFERENCES sekai_open_table_sources(source_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_event_stream_bindings (
                    stream_id TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sekai_event_stream_checkpoints (
                    stream_id TEXT PRIMARY KEY,
                    committed_offset INTEGER NOT NULL,
                    record_json TEXT NOT NULL,
                    FOREIGN KEY(stream_id) REFERENCES sekai_event_stream_bindings(stream_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_event_stream_admitted_events (
                    stream_id TEXT NOT NULL,
                    event_offset INTEGER NOT NULL,
                    generation INTEGER NOT NULL,
                    feed_epoch TEXT NOT NULL,
                    event_digest TEXT NOT NULL,
                    PRIMARY KEY(stream_id, event_offset),
                    FOREIGN KEY(stream_id) REFERENCES sekai_event_stream_bindings(stream_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_event_subscriptions (
                    namespace TEXT NOT NULL,
                    subscription_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, subscription_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_object_set_memberships (
                    namespace TEXT NOT NULL,
                    subscription_id TEXT NOT NULL,
                    epoch TEXT NOT NULL,
                    member_ids_json TEXT NOT NULL,
                    pending_ids_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, subscription_id)
                );
                DELETE FROM sekai_event_stream_checkpoints
                WHERE stream_id NOT IN (
                    SELECT DISTINCT stream_id FROM sekai_event_stream_admitted_events
                );
                CREATE TABLE IF NOT EXISTS sekai_governed_documents (
                    namespace TEXT NOT NULL,
                    document_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, document_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_governed_renditions (
                    namespace TEXT NOT NULL,
                    document_id TEXT NOT NULL,
                    rendition_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, document_id, rendition_id),
                    FOREIGN KEY(namespace, document_id)
                        REFERENCES sekai_governed_documents(namespace, document_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_governed_images (
                    namespace TEXT NOT NULL,
                    image_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, image_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_governed_image_renditions (
                    namespace TEXT NOT NULL,
                    image_id TEXT NOT NULL,
                    rendition_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, image_id, rendition_id),
                    FOREIGN KEY(namespace, image_id)
                        REFERENCES sekai_governed_images(namespace, image_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_governed_image_annotations (
                    namespace TEXT NOT NULL,
                    image_id TEXT NOT NULL,
                    annotation_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, image_id, annotation_id),
                    FOREIGN KEY(namespace, image_id)
                        REFERENCES sekai_governed_images(namespace, image_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_client_packages (
                    namespace TEXT NOT NULL,
                    package_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, package_id)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS sekai_client_packages_live_identity
                ON sekai_client_packages(
                    namespace,
                    json_extract(record_json, '$.language'),
                    json_extract(record_json, '$.package_name')
                )
                WHERE json_extract(record_json, '$.superseded_by') = '';
                CREATE TABLE IF NOT EXISTS sekai_namespace_package_installations (
                    namespace TEXT NOT NULL,
                    package_name TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, package_name)
                );
                CREATE TABLE IF NOT EXISTS sekai_capability_packages (
                    namespace TEXT NOT NULL,
                    certification_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, certification_id)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS sekai_capability_packages_live_identity
                ON sekai_capability_packages(
                    namespace,
                    json_extract(record_json, '$.package_id')
                )
                WHERE json_extract(record_json, '$.superseded_by') = ''
                  AND json_extract(record_json, '$.revocation') = '';
                CREATE TABLE IF NOT EXISTS sekai_package_feed_cursors (
                    namespace TEXT NOT NULL,
                    consumer TEXT NOT NULL,
                    next_seq INTEGER NOT NULL,
                    PRIMARY KEY(namespace, consumer)
                );
                CREATE TABLE IF NOT EXISTS sekai_federation_network_contracts (
                    namespace TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, contract_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_federation_network_exchanges (
                    namespace TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    exchange_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, contract_id, exchange_id),
                    FOREIGN KEY(namespace, contract_id)
                        REFERENCES sekai_federation_network_contracts(namespace, contract_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_workflow_action_bindings (
                    namespace TEXT NOT NULL,
                    binding_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, binding_id)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS sekai_workflow_action_bindings_identity
                ON sekai_workflow_action_bindings(
                    namespace,
                    json_extract(record_json, '$.profile_id'),
                    json_extract(record_json, '$.source_instance'),
                    json_extract(record_json, '$.step_id')
                );
                CREATE TABLE IF NOT EXISTS sekai_workflow_action_callbacks (
                    namespace TEXT NOT NULL,
                    binding_id TEXT NOT NULL,
                    cursor_value INTEGER NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, binding_id, cursor_value),
                    FOREIGN KEY(namespace, binding_id)
                        REFERENCES sekai_workflow_action_bindings(namespace, binding_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_workflow_action_commands (
                    namespace TEXT NOT NULL,
                    binding_id TEXT NOT NULL,
                    command TEXT NOT NULL,
                    expected_cursor INTEGER NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, binding_id, command, expected_cursor),
                    FOREIGN KEY(namespace, binding_id)
                        REFERENCES sekai_workflow_action_bindings(namespace, binding_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_connector_certifications (
                    namespace TEXT NOT NULL,
                    certification_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, certification_id)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS sekai_connector_certifications_live_identity
                ON sekai_connector_certifications(
                    namespace,
                    json_extract(record_json, '$.connector_id')
                )
                WHERE json_extract(record_json, '$.superseded_by') = ''
                  AND json_extract(record_json, '$.revocation') = '';
                CREATE TABLE IF NOT EXISTS sekai_warehouse_projections (
                    namespace TEXT NOT NULL,
                    projection_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, projection_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_warehouse_pages (
                    namespace TEXT NOT NULL,
                    projection_id TEXT NOT NULL,
                    page_digest TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, projection_id, page_digest),
                    FOREIGN KEY(namespace, projection_id)
                        REFERENCES sekai_warehouse_projections(namespace, projection_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_lakehouse_snapshots (
                    namespace TEXT NOT NULL,
                    snapshot_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, snapshot_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_model_platform_certifications (
                    namespace TEXT NOT NULL,
                    certification_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, certification_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_autonomous_envelopes (
                    namespace TEXT NOT NULL,
                    envelope_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, envelope_id)
                );
                CREATE TABLE IF NOT EXISTS sekai_agent_autonomy (
                    namespace TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    type_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY(namespace, principal, type_id)
                );",
            )
            .map_err(|error| error.to_string())?;
        for statement in [
            "ALTER TABLE sekai_source_batch_transactions ADD COLUMN contract_version TEXT NOT NULL DEFAULT 'sekai.source-batch/v1'",
            "ALTER TABLE sekai_source_batch_transactions ADD COLUMN delivery_mode TEXT",
            "ALTER TABLE sekai_source_batch_transactions ADD COLUMN sync_generation INTEGER",
            "ALTER TABLE sekai_source_batch_transactions ADD COLUMN feed_epoch TEXT",
            "ALTER TABLE sekai_source_batch_transactions ADD COLUMN offset_start INTEGER",
            "ALTER TABLE sekai_source_batch_transactions ADD COLUMN offset_end INTEGER",
            "ALTER TABLE sekai_source_batch_transactions ADD COLUMN snapshot_complete INTEGER",
            "ALTER TABLE sekai_source_record_results ADD COLUMN source_sequence INTEGER",
            "ALTER TABLE sekai_source_checkpoints ADD COLUMN contract_version TEXT NOT NULL DEFAULT 'sekai.source-batch/v1'",
            "ALTER TABLE sekai_source_checkpoints ADD COLUMN delivery_mode TEXT",
            "ALTER TABLE sekai_source_checkpoints ADD COLUMN sync_generation INTEGER",
            "ALTER TABLE sekai_source_checkpoints ADD COLUMN feed_epoch TEXT",
            "ALTER TABLE sekai_source_checkpoints ADD COLUMN committed_offset INTEGER",
            "ALTER TABLE sekai_source_batch_transactions ADD COLUMN dataset_landed INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE sekai_source_batch_transactions ADD COLUMN dataset_row_from INTEGER",
            "ALTER TABLE sekai_source_batch_transactions ADD COLUMN dataset_row_to INTEGER",
            // Operation identity of the call that opened the batch (#3087).
            "ALTER TABLE sekai_source_batch_transactions ADD COLUMN operation_id TEXT",
            // Key of the stored object a record came from (#3013).
            "ALTER TABLE sekai_source_identities ADD COLUMN object_key TEXT",
        ] {
            match self.conn().execute(statement, []) {
                Ok(_) => {}
                Err(rusqlite::Error::SqliteFailure(_, Some(message)))
                    if message.contains("duplicate column name") => {}
                Err(error) => return Err(error.to_string()),
            }
        }
        self.conn()
            .execute(
                "CREATE INDEX IF NOT EXISTS idx_sekai_source_batches_generation
                 ON sekai_source_batch_transactions(
                    binding_id, sync_generation, opened_at_ms
                 )",
                [],
            )
            .map_err(|error| error.to_string())?;
        // Byte order (BINARY) so a range read over keys matches the order
        // object storage lists them in (#3013).
        self.conn()
            .execute(
                "CREATE INDEX IF NOT EXISTS idx_sekai_source_identities_object_key
                 ON sekai_source_identities(namespace, binding_id, object_key COLLATE BINARY)",
                [],
            )
            .map_err(|error| error.to_string())?;
        rebuild_source_batch_status_constraint(&self.conn())?;
        Ok(())
    }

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
            let conn = self.conn();
            load_batch_by_key(
                &conn,
                &batch.namespace,
                &batch.producer_identity,
                &batch.idempotency_key,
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
            coerce_source_batch_records(&mut projected, |kind| self.get_object_type(kind))
        {
            if matching_open {
                projected = batch.clone();
            } else {
                return Err(error);
            }
        }
        let mapper = self
            .source_batch_mapper(&projected)
            .map_err(|error| error.to_string())?;
        #[cfg(test)]
        take_after_source_batch_mapper_hook();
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
            OpenDisposition::Open => {
                #[cfg(test)]
                take_after_source_batch_open_hook();
                self.commit_source_batch(
                    batch,
                    &prepared,
                    authenticated_producer,
                    now_ms,
                    expected_policy_generation,
                    authorized_objects,
                )
                .map_err(|error| error.to_string())?
            }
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

    fn source_batch_mapper(&self, batch: &SourceBatch) -> Result<SourceBatchMapper, ApplyError> {
        source_batch_mapper(batch, || {
            self.get_source_type_descriptor(&batch.namespace, &batch.type_digest)
        })
    }

    fn persist_source_batch_open(
        &self,
        batch: &SourceBatch,
        prepared: &PreparedBatch,
        now_ms: i64,
        operation_id: Option<&str>,
    ) -> Result<OpenDisposition, ApplyError> {
        let mut conn = self.conn();
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some(stored) = load_batch_by_key(
            &transaction,
            &batch.namespace,
            &batch.producer_identity,
            &batch.idempotency_key,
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
                    let binding = load_binding_by_id(&transaction, &prepared.binding_id)?
                        .ok_or_else(|| {
                            ApplyError::denied(
                                "orphaned_open_transaction",
                                "open transaction has no stable source binding",
                            )
                        })?;
                    validate_binding(&binding.binding, batch)?;
                    if !transaction_dataset_landed(&transaction, &prepared.transaction_id)?
                        && let Err(error) = require_live_registered_descriptor(&transaction, batch)
                    {
                        abort_open_source_batch(&transaction, prepared, now_ms, &error)?;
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

        require_live_registered_descriptor(&transaction, batch)?;

        let binding = match load_binding_by_source(
            &transaction,
            &batch.namespace,
            &batch.source,
            &batch.source_instance,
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
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?10)",
                    params![
                        binding.binding_id,
                        binding.namespace,
                        binding.producer_identity,
                        binding.source,
                        binding.source_instance,
                        binding.family,
                        binding.adapter_id,
                        binding.adapter_version,
                        binding.type_digest,
                        binding.created_at_ms,
                    ],
                )?;
                StoredBinding {
                    binding,
                    updated_at_ms: now_ms,
                }
            }
        };

        if !source_batch_uses_delivery(&batch.contract_version) {
            preflight_cursor_and_delivery(&transaction, &binding.binding, batch)?;
        }

        let open_exists: bool = transaction.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM sekai_source_batch_transactions
                WHERE binding_id=?1 AND status='OPEN'
             )",
            params![prepared.binding_id],
            |row| row.get(0),
        )?;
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
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'OPEN',
                       'unavailable', ?10, NULL, 'awaiting atomic commit', '', ?11,
                       ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                prepared.transaction_id,
                prepared.binding_id,
                batch.namespace,
                batch.producer_identity,
                batch.idempotency_key,
                batch.batch_digest,
                prepared.batch_json,
                batch.current_cursor,
                batch.proposed_next_cursor,
                now_ms,
                batch.contract_version,
                batch
                    .delivery
                    .as_ref()
                    .map(|delivery| delivery_mode_db(delivery.mode)),
                batch
                    .delivery
                    .as_ref()
                    .map(|delivery| delivery.sync_generation as i64),
                batch
                    .delivery
                    .as_ref()
                    .and_then(|delivery| delivery.source_feed_epoch.as_deref()),
                batch
                    .delivery
                    .as_ref()
                    .and_then(|delivery| delivery.offset_start)
                    .map(|value| value as i64),
                batch
                    .delivery
                    .as_ref()
                    .and_then(|delivery| delivery.offset_end)
                    .map(|value| value as i64),
                batch
                    .delivery
                    .as_ref()
                    .map(|delivery| delivery.snapshot_complete),
                operation_id.filter(|id| !id.is_empty()),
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
        let mut conn = self.conn();
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        crate::sekai::audit::require_sqlite_policy_generation(
            &transaction,
            &batch.namespace,
            expected_policy_generation,
        )
        .map_err(ApplyError::Storage)?;
        let stored = load_batch_by_key(
            &transaction,
            &batch.namespace,
            &batch.producer_identity,
            &batch.idempotency_key,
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

        let binding = load_binding_by_id(&transaction, &prepared.binding_id)?.ok_or_else(|| {
            ApplyError::denied(
                "orphaned_open_transaction",
                "open transaction has no stable source binding",
            )
        })?;
        let dataset_landed = transaction_dataset_landed(&transaction, &prepared.transaction_id)?;
        let operation_id = transaction_operation_id(&transaction, &prepared.transaction_id)?;
        if !dataset_landed {
            if let Err(error) = require_live_registered_descriptor(&transaction, batch) {
                abort_open_source_batch(&transaction, prepared, now_ms, &error)?;
                transaction.commit()?;
                return Err(error);
            }
            let preflight = validate_binding(&binding.binding, batch).and_then(|()| {
                preflight_commit_state(&transaction, &binding.binding, batch, &prepared.records)
            });
            if let Err(error) = preflight {
                if !error.is_denial() {
                    return Err(error);
                }
                if is_schema_drift_denial(error.code()) {
                    let result = persist_schema_quarantine(
                        &transaction,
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
                        &transaction,
                        &prepared.binding_id,
                        batch,
                        now_ms,
                    )?;
                }
                transaction.execute(
                    "UPDATE sekai_source_batch_transactions
                 SET status='ABORTED', outcome='denial', closed_at_ms=?1, reason=?2
                 WHERE transaction_id=?3 AND status='OPEN'",
                    params![now_ms, error.to_string(), prepared.transaction_id],
                )?;
                transaction.execute(
                    "UPDATE sekai_source_bindings SET updated_at_ms=?1 WHERE binding_id=?2",
                    params![now_ms, prepared.binding_id],
                )?;
                transaction.commit()?;
                return Err(error);
            }
            if let Some(authorized) = authorized_objects {
                for expected in authorized {
                    let current = load_object(&transaction, &expected.id)?;
                    require_authorized_object_snapshot(
                        current.as_ref(),
                        Some(std::slice::from_ref(expected)),
                        &expected.id,
                    )?;
                }
            }
            for prepared_record in &prepared.records {
                let before = load_object(&transaction, &prepared_record.object.object_id)?;
                require_authorized_object_snapshot(
                    before.as_ref(),
                    authorized_objects,
                    &prepared_record.object.object_id,
                )?;
                transaction.execute(
                    "DELETE FROM sekai_source_identities
                 WHERE namespace=?1 AND source_id=?2",
                    params![batch.namespace, prepared_record.source_id],
                )?;
                let mut object = Object {
                    id: prepared_record.object.object_id.clone(),
                    kind: prepared_record.object.type_name.clone(),
                    name: prepared_record.display_name.clone(),
                    namespace: batch.namespace.clone(),
                    external_id: prepared_record.source_id.clone(),
                    properties: clerk_properties_from_json(&prepared_record.properties_json)?,
                    created: before
                        .as_ref()
                        .map(|object| object.created)
                        .unwrap_or(prepared_record.observed_at_ms.min(now_ms)),
                    updated: now_ms,
                };
                if let Some(existing) = &before
                    && let Some(policy) = crate::db::object_security::load_active_policy_sqlite(
                        &transaction,
                        &object.namespace,
                        &object.kind,
                    )
                    .map_err(ApplyError::Storage)?
                {
                    policy.preserve_unwritable_properties(existing, &mut object);
                }
                let properties_json = crate::domain::storage_properties_json(&object.properties)
                    .map_err(ApplyError::Storage)?;
                transaction.execute(
                    "INSERT INTO sekai_objects
                    (id, kind, name, namespace, external_id, properties, created, updated)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(id) DO UPDATE SET
                    kind=excluded.kind,
                    name=excluded.name,
                    namespace=excluded.namespace,
                    external_id=excluded.external_id,
                    properties=excluded.properties,
                    updated=excluded.updated",
                    params![
                        object.id,
                        object.kind,
                        object.name,
                        object.namespace,
                        object.external_id,
                        properties_json,
                        object.created,
                        object.updated,
                    ],
                )?;
                // Attributed to the committed source transaction (#1690)
                // and the operation that opened it (#3087).
                let changes = crate::sekai::audit::ChangeAttribution {
                    operation_id: operation_id.clone(),
                    ..crate::sekai::audit::ChangeAttribution::source(&prepared.transaction_id)
                }
                .stamp(object_diff_changes(
                    authenticated_producer,
                    before.as_ref(),
                    Some(&object),
                    now_ms,
                ));
                insert_object_changes(&transaction, &changes).map_err(ApplyError::Storage)?;

                let reason = match prepared_record.decision {
                    SyncDecision::Upsert(_) => "upserted",
                    SyncDecision::Tombstone(_) => "tombstoned",
                    SyncDecision::Conflict { .. } | SyncDecision::Reject { .. } => {
                        return Err(ApplyError::Storage(
                            "prepared sync decision changed after validation".into(),
                        ));
                    }
                };
                let synced_object_json = serde_json::to_string(&prepared_record.object)
                    .map_err(|error| ApplyError::Storage(error.to_string()))?;
                let lineage_json = serde_json::to_string(&prepared_record.lineage)
                    .map_err(|error| ApplyError::Storage(error.to_string()))?;
                let decision_json = serde_json::to_string(&prepared_record.decision)
                    .map_err(|error| ApplyError::Storage(error.to_string()))?;
                transaction.execute(
                    "INSERT INTO sekai_source_identities (
                    namespace, source_id, binding_id, type_digest, type_name, object_id,
                    source_version, payload_digest, tombstoned, synced_object_json,
                    lineage_json, last_transaction_id, updated_at_ms, object_key
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                 ON CONFLICT(namespace, source_id) DO UPDATE SET
                    object_key=excluded.object_key,
                    source_version=excluded.source_version,
                    payload_digest=excluded.payload_digest,
                    tombstoned=excluded.tombstoned,
                    synced_object_json=excluded.synced_object_json,
                    lineage_json=excluded.lineage_json,
                    last_transaction_id=excluded.last_transaction_id,
                    updated_at_ms=excluded.updated_at_ms",
                    params![
                        batch.namespace,
                        prepared_record.source_id,
                        prepared.binding_id,
                        batch.type_digest,
                        prepared_record.object.type_name,
                        prepared_record.object.object_id,
                        prepared_record.object.source_version,
                        prepared_record.object.payload_digest,
                        prepared_record.object.tombstoned,
                        synced_object_json,
                        lineage_json,
                        prepared.transaction_id,
                        now_ms,
                        prepared_record.object_key,
                    ],
                )?;
                transaction.execute(
                    "INSERT INTO sekai_source_record_results (
                    transaction_id, source_id, source_version, decision_json,
                    outcome, reason, lineage_json, source_sequence
                 ) VALUES (?1, ?2, ?3, ?4, 'success', ?5, ?6, ?7)",
                    params![
                        prepared.transaction_id,
                        prepared_record.source_id,
                        prepared_record.object.source_version,
                        decision_json,
                        reason,
                        lineage_json,
                        prepared_record.source_sequence.map(|value| value as i64),
                    ],
                )?;
            }
            land_source_batch_dataset_rows(&transaction, batch, prepared, now_ms)?;
        }
        let record_results = prepared_record_results(prepared)?;
        let result = committed_source_batch_result(
            batch,
            prepared,
            stored.transaction.opened_at_ms,
            now_ms,
            record_results,
        );
        transaction.commit()?;
        drop(conn);
        #[cfg(test)]
        take_after_source_batch_dataset_land_hook();
        let _derive = self
            .lock_source_index_derive()
            .map_err(ApplyError::Storage)?;
        let already_closed = {
            let conn = self.conn();
            load_batch_by_key(
                &conn,
                &batch.namespace,
                &batch.producer_identity,
                &batch.idempotency_key,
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
            #[cfg(test)]
            take_after_source_batch_index_derive_hook();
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
            .map_err(ApplyError::Storage)?
            .into_iter()
            .map(|dataset| dataset.id);
        for kind in
            source_dataset_derive_kinds(dataset_ids, &prepared.binding_id, &prepared.records)
        {
            let dataset_id = source_batch_dataset::binding_dataset_id(&prepared.binding_id, &kind);
            let columns = self
                .get_dataset(&dataset_id)
                .map_err(ApplyError::Storage)?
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
                .map_err(ApplyError::Storage)?;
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
                    .map_err(ApplyError::Storage)?;
            }
            if !ours {
                continue;
            }
            let report = self
                .apply_object_type_index(&batch.namespace, &kind, full_rebuild, now_ms)
                .map_err(ApplyError::Storage)?;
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
        let mut conn = self.conn();
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = load_batch_by_key(
            &transaction,
            &batch.namespace,
            &batch.producer_identity,
            &batch.idempotency_key,
        )?
        .ok_or_else(|| {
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
        let result_json = serde_json::to_string(result)
            .map_err(|error| ApplyError::Storage(error.to_string()))?;
        let updated = transaction.execute(
            "UPDATE sekai_source_batch_transactions
             SET status='COMMITTED', outcome='success', closed_at_ms=?1,
                 reason='committed', result_json=?2
             WHERE transaction_id=?3 AND status='OPEN'",
            params![now_ms, result_json, prepared.transaction_id],
        )?;
        if updated != 1 {
            let stored = load_batch_by_key(
                &transaction,
                &batch.namespace,
                &batch.producer_identity,
                &batch.idempotency_key,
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
                _ => Err(ApplyError::Storage(
                    "open source batch changed during atomic commit".into(),
                )),
            };
        }
        commit_generation_state(&transaction, &prepared.binding_id, batch, now_ms)?;
        transaction.execute(
            "INSERT INTO sekai_source_checkpoints (
                binding_id, namespace, cursor, committed_batch_digest, advanced_at_ms,
                contract_version, delivery_mode, sync_generation, feed_epoch,
                committed_offset
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(binding_id) DO UPDATE SET
                namespace=excluded.namespace,
                cursor=excluded.cursor,
                committed_batch_digest=excluded.committed_batch_digest,
                advanced_at_ms=excluded.advanced_at_ms,
                contract_version=excluded.contract_version,
                delivery_mode=excluded.delivery_mode,
                sync_generation=excluded.sync_generation,
                feed_epoch=excluded.feed_epoch,
                committed_offset=excluded.committed_offset",
            params![
                prepared.binding_id,
                batch.namespace,
                batch.proposed_next_cursor,
                batch.batch_digest,
                now_ms,
                batch.contract_version,
                batch
                    .delivery
                    .as_ref()
                    .map(|delivery| delivery_mode_db(delivery.mode)),
                batch
                    .delivery
                    .as_ref()
                    .map(|delivery| delivery.sync_generation as i64),
                batch
                    .delivery
                    .as_ref()
                    .and_then(|delivery| delivery.source_feed_epoch.as_deref()),
                batch.delivery.as_ref().and_then(|delivery| {
                    match delivery.mode {
                        SourceDeliveryMode::Snapshot if !delivery.snapshot_complete => None,
                        SourceDeliveryMode::Snapshot | SourceDeliveryMode::ChangeFeed => {
                            delivery.offset_end.map(|value| value as i64)
                        }
                    }
                }),
            ],
        )?;
        transaction.execute(
            "UPDATE sekai_source_bindings SET updated_at_ms=?1 WHERE binding_id=?2",
            params![now_ms, prepared.binding_id],
        )?;
        transaction.commit()?;
        Ok((result.clone(), true))
    }

    pub fn get_source_identity_lineage(
        &self,
        namespace: &str,
        source_id: &str,
    ) -> Result<Option<ObjectLineage>, String> {
        let conn = self.conn();
        let lineage_json = conn
            .query_row(
                "SELECT lineage_json FROM sekai_source_identities
                 WHERE namespace=?1 AND source_id=?2",
                params![namespace, source_id],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|_| "source identity lineage is unavailable".to_string())?;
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
        self.conn()
            .query_row(
                SOURCE_WRITE_RECORD_SQLITE,
                params![transaction_id, object_id],
                |row| {
                    Ok(crate::sekai::value_explanation::SourceWriteRecord {
                        transaction_id: row.get(0)?,
                        binding_id: row.get(1)?,
                        namespace: row.get(2)?,
                        producer_identity: row.get(3)?,
                        status: row.get(4)?,
                        outcome: row.get(5)?,
                        closed_at_ms: row.get(6)?,
                        source_id: row.get(7)?,
                        source_version: row.get(8)?,
                        record_outcome: row.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(|error| error.to_string())
    }

    pub fn get_source_sync_state(
        &self,
        namespace: &str,
        source_instance: &str,
        type_digest: &str,
    ) -> Result<Option<SourceSyncState>, String> {
        let conn = self.conn();
        let Some(binding) = conn
            .query_row(
                "SELECT binding_id, namespace, producer_identity, source, source_instance,
                        family, adapter_id, adapter_version, type_digest, created_at_ms,
                        active, updated_at_ms
                 FROM sekai_source_bindings
                 WHERE namespace=?1
                   AND source_instance=?2 AND type_digest=?3
                 ORDER BY binding_id LIMIT 1",
                params![namespace, source_instance, type_digest],
                raw_binding_from_row,
            )
            .optional()
            .map_err(|error| error.to_string())?
            .map(stored_binding_from_raw)
            .transpose()
            .map_err(|error| error.to_string())?
        else {
            return Ok(None);
        };
        let checkpoint = load_checkpoint(&conn, &binding.binding.binding_id)
            .map_err(|error| error.to_string())?;
        let open_transaction = load_latest_transaction(&conn, &binding.binding.binding_id, "OPEN")
            .map_err(|error| error.to_string())?
            .map(|stored| stored.transaction);
        let last_stored = load_latest_closed_result(&conn, &binding.binding.binding_id)
            .map_err(|error| error.to_string())?;
        let last_result = last_stored
            .as_ref()
            .map(parse_stored_result)
            .transpose()
            .map_err(|error| error.to_string())?;
        let current_generation = load_current_generation(&conn, &binding.binding.binding_id)
            .map_err(|error| error.to_string())?;
        let latest_transaction = load_latest_transaction_any(&conn, &binding.binding.binding_id)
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
        Ok(Some(SourceSyncState {
            binding: binding.binding,
            checkpoint,
            open_transaction,
            last_result,
            current_generation,
            latest_transaction,
            updated_at_ms,
        }))
    }

    /// Up to `limit` source identities `(source_instance, type_digest)` bound
    /// in `namespace`, ordered, each once: the sources `get_source_sync_state`
    /// can read there.
    pub fn list_source_identities(
        &self,
        namespace: &str,
        limit: usize,
    ) -> Result<Vec<(String, String)>, String> {
        let conn = self.conn();
        let mut statement = conn
            .prepare(
                "SELECT DISTINCT source_instance, type_digest FROM sekai_source_bindings
                 WHERE namespace=?1 ORDER BY source_instance, type_digest LIMIT ?2",
            )
            .map_err(|error| error.to_string())?;
        statement
            .query_map(
                params![namespace, i64::try_from(limit).unwrap_or(i64::MAX)],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .and_then(Iterator::collect)
            .map_err(|error| error.to_string())
    }

    /// The live identities `range` selects, ordered by object key and then
    /// source id in byte order (ADR 0167). `None` when a live identity of
    /// the binding carries no object key: its place in the order is
    /// unknown, so no range is complete.
    pub fn source_record_versions(
        &self,
        range: &RecordVersionRange<'_>,
    ) -> Result<Option<Vec<StoredRecordVersion>>, String> {
        let conn = self.conn();
        let binding = params![range.namespace, range.source, range.source_instance];
        let unkeyed: bool = conn
            .query_row(
                &format!("SELECT EXISTS(SELECT 1 {RECORD_VERSIONS_FROM} AND object_key IS NULL)"),
                binding,
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;
        if unkeyed {
            return Ok(None);
        }
        let mut statement = conn
            .prepare(&format!(
                "SELECT source_id, object_key, source_version {RECORD_VERSIONS_FROM}
                   AND (object_key > $4 OR (object_key = $4 AND source_id > $5))
                   AND ($6 IS NULL OR object_key <= $6)
                 ORDER BY object_key, source_id LIMIT $7"
            ))
            .map_err(|error| error.to_string())?;
        statement
            .query_map(
                params![
                    range.namespace,
                    range.source,
                    range.source_instance,
                    range.after_object_key,
                    range.after_source_id,
                    range.through_object_key,
                    i64::try_from(range.limit).unwrap_or(i64::MAX),
                ],
                |row| {
                    Ok(StoredRecordVersion {
                        source_id: row.get(0)?,
                        object_key: row.get(1)?,
                        source_version: row.get(2)?,
                    })
                },
            )
            .and_then(Iterator::collect)
            .map(Some)
            .map_err(|error| error.to_string())
    }

    /// The namespace of the source binding `binding_id`, if it exists.
    pub fn source_binding_namespace(&self, binding_id: &str) -> Result<Option<String>, String> {
        self.conn()
            .query_row(
                "SELECT namespace FROM sekai_source_bindings WHERE binding_id=?1",
                params![binding_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())
    }

    /// Operation identities recorded on `transaction_ids` in `namespace`
    /// (#3087). Transactions without one are absent from the map.
    pub fn source_batch_operation_ids(
        &self,
        namespace: &str,
        transaction_ids: &[&str],
    ) -> Result<std::collections::HashMap<String, String>, String> {
        let conn = self.conn();
        let mut statement = conn
            .prepare(
                "SELECT operation_id FROM sekai_source_batch_transactions
                 WHERE namespace=?1 AND transaction_id=?2 AND operation_id IS NOT NULL",
            )
            .map_err(|error| error.to_string())?;
        let mut found = std::collections::HashMap::new();
        for transaction_id in transaction_ids {
            if let Some(operation_id) = statement
                .query_row(params![namespace, transaction_id], |row| {
                    row.get::<_, String>(0)
                })
                .optional()
                .map_err(|error| error.to_string())?
            {
                found.insert((*transaction_id).to_string(), operation_id);
            }
        }
        Ok(found)
    }

    pub fn list_source_batch_transactions(
        &self,
        namespace: &str,
        source_instance: &str,
        type_digest: &str,
        before: Option<&BatchHistoryCursor>,
        limit: usize,
    ) -> Result<Option<SourceBatchHistory>, String> {
        let conn = self.conn();
        let Some(binding_id) = conn
            .query_row(
                "SELECT binding_id FROM sekai_source_bindings
                 WHERE namespace=?1 AND source_instance=?2 AND type_digest=?3
                 ORDER BY binding_id LIMIT 1",
                params![namespace, source_instance, type_digest],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(|error| error.to_string())?
        else {
            return Ok(None);
        };
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = match before {
            None => {
                let sql = format!(
                    "{BATCH_SELECT} WHERE binding_id=?1
                     ORDER BY opened_at_ms DESC, transaction_id DESC LIMIT ?2"
                );
                let mut statement = conn.prepare(&sql).map_err(|error| error.to_string())?;
                statement
                    .query_map(params![binding_id, limit], raw_batch_from_row)
                    .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
            }
            Some(cursor) => {
                let sql = format!(
                    "{BATCH_SELECT} WHERE binding_id=?1
                       AND (opened_at_ms < ?2 OR (opened_at_ms = ?2 AND transaction_id < ?3))
                     ORDER BY opened_at_ms DESC, transaction_id DESC LIMIT ?4"
                );
                let mut statement = conn.prepare(&sql).map_err(|error| error.to_string())?;
                statement
                    .query_map(
                        params![
                            binding_id,
                            cursor.opened_at_ms,
                            cursor.transaction_id,
                            limit
                        ],
                        raw_batch_from_row,
                    )
                    .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
            }
        }
        .map_err(|error| error.to_string())?;
        let transactions = rows
            .into_iter()
            .map(|raw| stored_batch_from_raw(raw).map(|stored| stored.transaction))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        Ok(Some(SourceBatchHistory {
            binding_id,
            transactions,
        }))
    }
}

fn stable_id(prefix: &str, parts: &[&str]) -> String {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part.as_bytes());
        digest.update(b"\n");
    }
    format!("{prefix}-{:x}", digest.finalize())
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
        _ => Err(ApplyError::Storage("invalid source delivery mode".into())),
    }
}

fn generation_status_from_db(value: &str) -> Result<SourceSyncGenerationStatus, ApplyError> {
    match value {
        "SNAPSHOTTING" => Ok(SourceSyncGenerationStatus::Snapshotting),
        "ACTIVE" => Ok(SourceSyncGenerationStatus::Active),
        "RECOVERY_REQUIRED" => Ok(SourceSyncGenerationStatus::RecoveryRequired),
        "SUPERSEDED" => Ok(SourceSyncGenerationStatus::Superseded),
        _ => Err(ApplyError::Storage(
            "invalid source sync generation status".into(),
        )),
    }
}

fn u64_from_i64(value: i64) -> Result<u64, ApplyError> {
    u64::try_from(value)
        .map_err(|_| ApplyError::Storage("negative persisted delivery position".into()))
}

fn optional_u64_from_i64(value: Option<i64>) -> Result<Option<u64>, ApplyError> {
    value.map(u64_from_i64).transpose()
}

fn to_sqlite_conversion_error(error: ApplyError) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Integer, Box::new(error))
}

pub fn validate_binding(binding: &SourceBinding, batch: &SourceBatch) -> Result<(), ApplyError> {
    if !binding.active {
        return Err(ApplyError::denied(
            "inactive_binding",
            "source binding is inactive",
        ));
    }
    if binding.namespace != batch.namespace
        || binding.source != batch.source
        || binding.source_instance != batch.source_instance
    {
        return Err(ApplyError::denied(
            "binding_source_conflict",
            "source batch does not match the stable source binding",
        ));
    }
    if binding.producer_identity != batch.producer_identity {
        return Err(ApplyError::denied(
            "binding_producer_conflict",
            "source binding belongs to a different authenticated producer",
        ));
    }
    if binding.family != batch.family
        || binding.adapter_id != batch.adapter_id
        || binding.adapter_version != batch.adapter_version
    {
        return Err(ApplyError::denied(
            "binding_contract_conflict",
            "source binding contract differs from the submitted batch",
        ));
    }
    Ok(())
}

fn preflight_cursor_and_delivery(
    conn: &Connection,
    binding: &SourceBinding,
    batch: &SourceBatch,
) -> Result<(), ApplyError> {
    let checkpoint = load_checkpoint(conn, &binding.binding_id)?;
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
    preflight_delivery_state(conn, binding, batch)
}

fn preflight_commit_state(
    conn: &Connection,
    binding: &SourceBinding,
    batch: &SourceBatch,
    records: &[PreparedRecord],
) -> Result<(), ApplyError> {
    preflight_cursor_and_delivery(conn, binding, batch)?;
    if binding.type_digest != batch.type_digest {
        return Err(ApplyError::denied(
            "binding_type_conflict",
            "source binding cannot move across type revisions",
        ));
    }

    for record in records {
        let identity = load_identity(conn, &batch.namespace, &record.source_id)?;
        let object = load_object(conn, &record.object.object_id)?;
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
                            .map_err(|error| ApplyError::Storage(error.to_string()))?;
                    if identity.payload_digest != record.object.payload_digest
                        || object.name != record.display_name
                        || !property_maps_equivalent(&stored.properties, &record.object.properties)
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
        let collision: bool = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM sekai_objects
                WHERE namespace=?1 AND external_id=?2 AND id<>?3
             )",
            params![batch.namespace, record.source_id, record.object.object_id,],
            |row| row.get(0),
        )?;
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
    conn: &Connection,
    binding: &SourceBinding,
    batch: &SourceBatch,
) -> Result<(), ApplyError> {
    let current = load_current_generation(conn, &binding.binding_id)?;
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
    conn: &Connection,
    binding_id: &str,
    batch: &SourceBatch,
    now_ms: i64,
) -> Result<(), ApplyError> {
    let Some(delivery) = &batch.delivery else {
        return Ok(());
    };
    let updated = conn.execute(
        "UPDATE sekai_source_sync_generations
         SET status='RECOVERY_REQUIRED', reason='missing_range', updated_at_ms=?1
         WHERE binding_id=?2 AND sync_generation=?3 AND status='ACTIVE'",
        params![now_ms, binding_id, delivery.sync_generation as i64],
    )?;
    if updated != 1 {
        return Err(ApplyError::Storage(
            "missing-range recovery transition lost current generation".into(),
        ));
    }
    Ok(())
}

fn commit_generation_state(
    conn: &Connection,
    binding_id: &str,
    batch: &SourceBatch,
    now_ms: i64,
) -> Result<(), ApplyError> {
    if !source_batch_uses_delivery(&batch.contract_version) {
        return Ok(());
    }
    let delivery = batch.delivery.as_ref().ok_or_else(|| {
        ApplyError::Storage("validated ordered batch has no delivery metadata".into())
    })?;
    match delivery.mode {
        SourceDeliveryMode::Snapshot => {
            conn.execute(
                "UPDATE sekai_source_sync_generations
                 SET status='SUPERSEDED', reason='recovered_by_successor', updated_at_ms=?1
                 WHERE binding_id=?2 AND status='RECOVERY_REQUIRED'
                   AND sync_generation<>?3",
                params![now_ms, binding_id, delivery.sync_generation as i64],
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
            conn.execute(
                "INSERT INTO sekai_source_sync_generations (
                    binding_id, sync_generation, status, delivery_mode, feed_epoch,
                    committed_offset, reason, created_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
                 ON CONFLICT(binding_id, sync_generation) DO UPDATE SET
                    status=excluded.status,
                    delivery_mode=excluded.delivery_mode,
                    feed_epoch=excluded.feed_epoch,
                    committed_offset=excluded.committed_offset,
                    reason=excluded.reason,
                    updated_at_ms=excluded.updated_at_ms",
                params![
                    binding_id,
                    delivery.sync_generation as i64,
                    status,
                    mode,
                    epoch,
                    committed_offset,
                    reason,
                    now_ms,
                ],
            )?;
        }
        SourceDeliveryMode::ChangeFeed => {
            let updated = conn.execute(
                "UPDATE sekai_source_sync_generations
                 SET delivery_mode='change_feed', committed_offset=?1,
                     reason='change_feed_committed', updated_at_ms=?2
                 WHERE binding_id=?3 AND sync_generation=?4 AND status='ACTIVE'",
                params![
                    delivery.offset_end.map(|value| value as i64),
                    now_ms,
                    binding_id,
                    delivery.sync_generation as i64,
                ],
            )?;
            if updated != 1 {
                return Err(ApplyError::Storage(
                    "active generation changed during atomic commit".into(),
                ));
            }
        }
    }
    Ok(())
}

pub fn require_authorized_object_snapshot(
    before: Option<&Object>,
    authorized: Option<&[Object]>,
    object_id: &str,
) -> Result<(), ApplyError> {
    let Some(authorized) = authorized else {
        return Ok(());
    };
    let expected = authorized.iter().find(|object| object.id == object_id);
    match (before, expected) {
        (Some(current), Some(expected)) if current.persisted_state_matches(expected) => Ok(()),
        (None, None) => Ok(()),
        _ => Err(ApplyError::denied(
            "object_changed_since_authorization",
            crate::sekai::lease::OBJECT_CHANGED_SINCE_AUTHORIZATION,
        )),
    }
}

fn load_object(conn: &Connection, object_id: &str) -> Result<Option<Object>, ApplyError> {
    conn.query_row(
        "SELECT id, kind, name, namespace, external_id, properties, created, updated
         FROM sekai_objects WHERE id=?1",
        params![object_id],
        crate::db::sekai::row_to_object,
    )
    .optional()
    .map_err(ApplyError::from)
}

fn load_identity(
    conn: &Connection,
    namespace: &str,
    source_id: &str,
) -> Result<Option<StoredIdentity>, ApplyError> {
    conn.query_row(
        "SELECT binding_id, type_digest, type_name, object_id, source_version, payload_digest,
                synced_object_json
         FROM sekai_source_identities WHERE namespace=?1 AND source_id=?2",
        params![namespace, source_id],
        |row| {
            Ok(StoredIdentity {
                binding_id: row.get(0)?,
                type_digest: row.get(1)?,
                type_name: row.get(2)?,
                object_id: row.get(3)?,
                source_version: row.get(4)?,
                payload_digest: row.get(5)?,
                synced_object_json: row.get(6)?,
            })
        },
    )
    .optional()
    .map_err(ApplyError::from)
}

fn load_checkpoint(
    conn: &Connection,
    binding_id: &str,
) -> Result<Option<SourceCheckpoint>, ApplyError> {
    conn.query_row(
        "SELECT binding_id, namespace, cursor, committed_batch_digest, advanced_at_ms,
                contract_version, delivery_mode, sync_generation, feed_epoch, committed_offset
         FROM sekai_source_checkpoints WHERE binding_id=?1",
        params![binding_id],
        |row| {
            Ok(SourceCheckpoint {
                binding_id: row.get(0)?,
                namespace: row.get(1)?,
                cursor: row.get(2)?,
                committed_batch_digest: row.get(3)?,
                advanced_at_ms: row.get(4)?,
                contract_version: row.get(5)?,
                delivery_mode: row
                    .get::<_, Option<String>>(6)?
                    .map(|value| delivery_mode_from_db(&value))
                    .transpose()
                    .map_err(to_sqlite_conversion_error)?,
                sync_generation: optional_u64_from_i64(row.get(7)?)
                    .map_err(to_sqlite_conversion_error)?,
                source_feed_epoch: row.get(8)?,
                committed_offset: optional_u64_from_i64(row.get(9)?)
                    .map_err(to_sqlite_conversion_error)?,
            })
        },
    )
    .optional()
    .map_err(ApplyError::from)
}

fn load_current_generation(
    conn: &Connection,
    binding_id: &str,
) -> Result<Option<SourceSyncGeneration>, ApplyError> {
    conn.query_row(
        "SELECT binding_id, sync_generation, status, delivery_mode, feed_epoch,
                committed_offset, reason, created_at_ms, updated_at_ms
         FROM sekai_source_sync_generations
         WHERE binding_id=?1
           AND status IN ('SNAPSHOTTING', 'ACTIVE', 'RECOVERY_REQUIRED')
         ORDER BY sync_generation DESC LIMIT 1",
        params![binding_id],
        |row| {
            let generation = u64_from_i64(row.get(1)?).map_err(to_sqlite_conversion_error)?;
            let status = generation_status_from_db(&row.get::<_, String>(2)?)
                .map_err(to_sqlite_conversion_error)?;
            let delivery_mode = delivery_mode_from_db(&row.get::<_, String>(3)?)
                .map_err(to_sqlite_conversion_error)?;
            let committed_offset =
                optional_u64_from_i64(row.get(5)?).map_err(to_sqlite_conversion_error)?;
            Ok(SourceSyncGeneration {
                binding_id: row.get(0)?,
                sync_generation: generation,
                status,
                delivery_mode,
                source_feed_epoch: row.get(4)?,
                committed_offset,
                reason: row.get(6)?,
                created_at_ms: row.get(7)?,
                updated_at_ms: row.get(8)?,
            })
        },
    )
    .optional()
    .map_err(ApplyError::from)
}

type RawBinding = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    bool,
    i64,
);

fn raw_binding_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawBinding> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
    ))
}

fn stored_binding_from_raw(raw: RawBinding) -> Result<StoredBinding, ApplyError> {
    Ok(StoredBinding {
        binding: SourceBinding {
            binding_id: raw.0,
            namespace: raw.1,
            producer_identity: raw.2,
            source: raw.3,
            source_instance: raw.4,
            family: raw.5,
            adapter_id: raw.6,
            adapter_version: raw.7,
            type_digest: raw.8,
            created_at_ms: raw.9,
            active: raw.10,
        },
        updated_at_ms: raw.11,
    })
}

fn load_binding_by_source(
    conn: &Connection,
    namespace: &str,
    source: &str,
    source_instance: &str,
) -> Result<Option<StoredBinding>, ApplyError> {
    conn.query_row(
        "SELECT binding_id, namespace, producer_identity, source, source_instance,
                family, adapter_id, adapter_version, type_digest, created_at_ms,
                active, updated_at_ms
         FROM sekai_source_bindings
         WHERE namespace=?1 AND source=?2 AND source_instance=?3",
        params![namespace, source, source_instance],
        raw_binding_from_row,
    )
    .optional()?
    .map(stored_binding_from_raw)
    .transpose()
}

fn load_binding_by_id(
    conn: &Connection,
    binding_id: &str,
) -> Result<Option<StoredBinding>, ApplyError> {
    conn.query_row(
        "SELECT binding_id, namespace, producer_identity, source, source_instance,
                family, adapter_id, adapter_version, type_digest, created_at_ms,
                active, updated_at_ms
         FROM sekai_source_bindings WHERE binding_id=?1",
        params![binding_id],
        raw_binding_from_row,
    )
    .optional()?
    .map(stored_binding_from_raw)
    .transpose()
}

type RawBatch = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    Option<i64>,
    String,
    String,
    String,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<bool>,
);

fn raw_batch_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawBatch> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
        row.get(15)?,
        row.get(16)?,
        row.get(17)?,
        row.get(18)?,
        row.get(19)?,
        row.get(20)?,
    ))
}

fn stored_batch_from_raw(raw: RawBatch) -> Result<StoredBatch, ApplyError> {
    let status = match raw.8.as_str() {
        "OPEN" => SourceBatchStatus::Open,
        "COMMITTED" => SourceBatchStatus::Committed,
        "ABORTED" => SourceBatchStatus::Aborted,
        "QUARANTINED" => SourceBatchStatus::Quarantined,
        _ => return Err(ApplyError::Storage("invalid source batch status".into())),
    };
    let outcome = match raw.9.as_str() {
        "success" => OperationOutcome::Success,
        "denial" => OperationOutcome::Denial,
        "unavailable" => OperationOutcome::Unavailable,
        _ => return Err(ApplyError::Storage("invalid source batch outcome".into())),
    };
    Ok(StoredBatch {
        transaction: SourceBatchTransaction {
            transaction_id: raw.0,
            binding_id: raw.1,
            namespace: raw.2,
            producer_identity: raw.3,
            idempotency_key: raw.4,
            batch_digest: raw.5,
            current_cursor: raw.6,
            proposed_next_cursor: raw.7,
            status,
            outcome,
            opened_at_ms: raw.10,
            closed_at_ms: raw.11,
            reason: raw.12,
            contract_version: raw.14,
            delivery_mode: raw.15.as_deref().map(delivery_mode_from_db).transpose()?,
            sync_generation: optional_u64_from_i64(raw.16)?,
            source_feed_epoch: raw.17,
            offset_start: optional_u64_from_i64(raw.18)?,
            offset_end: optional_u64_from_i64(raw.19)?,
            snapshot_complete: raw.20,
        },
        result_json: raw.13,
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
    conn: &Connection,
    namespace: &str,
    producer_identity: &str,
    idempotency_key: &str,
) -> Result<Option<StoredBatch>, ApplyError> {
    let sql = format!(
        "{BATCH_SELECT} WHERE namespace=?1 AND producer_identity=?2 AND idempotency_key=?3"
    );
    conn.query_row(
        &sql,
        params![namespace, producer_identity, idempotency_key],
        raw_batch_from_row,
    )
    .optional()?
    .map(stored_batch_from_raw)
    .transpose()
}

fn load_latest_transaction(
    conn: &Connection,
    binding_id: &str,
    status: &str,
) -> Result<Option<StoredBatch>, ApplyError> {
    let sql = format!(
        "{BATCH_SELECT} WHERE binding_id=?1 AND status=?2
         ORDER BY COALESCE(closed_at_ms, opened_at_ms) DESC, transaction_id DESC LIMIT 1"
    );
    conn.query_row(&sql, params![binding_id, status], raw_batch_from_row)
        .optional()?
        .map(stored_batch_from_raw)
        .transpose()
}

fn load_latest_transaction_any(
    conn: &Connection,
    binding_id: &str,
) -> Result<Option<StoredBatch>, ApplyError> {
    let sql = format!(
        "{BATCH_SELECT} WHERE binding_id=?1
         ORDER BY COALESCE(closed_at_ms, opened_at_ms) DESC, transaction_id DESC LIMIT 1"
    );
    conn.query_row(&sql, params![binding_id], raw_batch_from_row)
        .optional()?
        .map(stored_batch_from_raw)
        .transpose()
}

fn rebuild_source_batch_status_constraint(conn: &Connection) -> Result<(), String> {
    let sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master
             WHERE type='table' AND name='sekai_source_batch_transactions'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| error.to_string())?;
    let Some(sql) = sql else {
        return Ok(());
    };
    if sql.contains("QUARANTINED") {
        return Ok(());
    }
    conn.execute_batch(
        "PRAGMA foreign_keys=OFF;
         CREATE TABLE sekai_source_batch_transactions_new (
            transaction_id TEXT PRIMARY KEY,
            binding_id TEXT NOT NULL,
            namespace TEXT NOT NULL,
            producer_identity TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            batch_digest TEXT NOT NULL,
            batch_json TEXT NOT NULL,
            current_cursor TEXT NOT NULL,
            proposed_next_cursor TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('OPEN', 'COMMITTED', 'ABORTED', 'QUARANTINED')),
            outcome TEXT NOT NULL CHECK(outcome IN ('success', 'denial', 'unavailable')),
            opened_at_ms INTEGER NOT NULL,
            closed_at_ms INTEGER,
            reason TEXT NOT NULL,
            result_json TEXT NOT NULL DEFAULT '',
            contract_version TEXT NOT NULL DEFAULT 'sekai.source-batch/v1',
            delivery_mode TEXT,
            sync_generation INTEGER,
            feed_epoch TEXT,
            offset_start INTEGER,
            offset_end INTEGER,
            snapshot_complete INTEGER,
            dataset_landed INTEGER NOT NULL DEFAULT 0,
            dataset_row_from INTEGER,
            dataset_row_to INTEGER,
            operation_id TEXT,
            UNIQUE(namespace, producer_identity, idempotency_key),
            FOREIGN KEY(binding_id) REFERENCES sekai_source_bindings(binding_id)
         );
         INSERT INTO sekai_source_batch_transactions_new
            SELECT * FROM sekai_source_batch_transactions;
         DROP TABLE sekai_source_batch_transactions;
         ALTER TABLE sekai_source_batch_transactions_new
            RENAME TO sekai_source_batch_transactions;
         CREATE UNIQUE INDEX IF NOT EXISTS idx_sekai_source_batches_one_open
            ON sekai_source_batch_transactions(binding_id) WHERE status='OPEN';
         CREATE INDEX IF NOT EXISTS idx_sekai_source_batches_history
            ON sekai_source_batch_transactions(binding_id, opened_at_ms);
         CREATE INDEX IF NOT EXISTS idx_sekai_source_batches_generation
            ON sekai_source_batch_transactions(
                binding_id, sync_generation, opened_at_ms
            );
         PRAGMA foreign_keys=ON;",
    )
    .map_err(|error| error.to_string())
}

fn load_latest_closed_result(
    conn: &Connection,
    binding_id: &str,
) -> Result<Option<StoredBatch>, ApplyError> {
    let committed = load_latest_transaction(conn, binding_id, "COMMITTED")?;
    let quarantined = load_latest_transaction(conn, binding_id, "QUARANTINED")?;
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
    transaction: &rusqlite::Transaction<'_>,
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
        let identity = load_identity(transaction, &batch.namespace, &prepared_record.source_id)?;
        let object = load_object(transaction, &prepared_record.object.object_id)?;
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
                        .filter(|(key, _)| !RESERVED_SYNC_PROPERTIES.contains(&key.as_str()))
                        .map(|(key, value)| (key.clone(), PropertyValue::String(value.clone())))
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
            serde_json::to_string(&decision).map_err(|err| ApplyError::Storage(err.to_string()))?;
        let lineage_json = serde_json::to_string(&prepared_record.lineage)
            .map_err(|err| ApplyError::Storage(err.to_string()))?;
        transaction.execute(
            "INSERT INTO sekai_source_record_results (
                transaction_id, source_id, source_version, decision_json,
                outcome, reason, lineage_json, source_sequence
             ) VALUES (?1, ?2, ?3, ?4, 'denial', ?5, ?6, ?7)",
            params![
                prepared.transaction_id,
                prepared_record.source_id,
                prepared_record.object.source_version,
                decision_json,
                reason,
                lineage_json,
                prepared_record.source_sequence.map(|value| value as i64),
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
        serde_json::to_string(&result).map_err(|err| ApplyError::Storage(err.to_string()))?;
    let updated = transaction.execute(
        "UPDATE sekai_source_batch_transactions
         SET status='QUARANTINED', outcome='denial', closed_at_ms=?1,
             reason=?2, result_json=?3
         WHERE transaction_id=?4 AND status='OPEN'",
        params![now_ms, batch_reason, result_json, prepared.transaction_id],
    )?;
    if updated != 1 {
        return Err(ApplyError::Storage(
            "open source batch changed during schema quarantine".into(),
        ));
    }
    transaction.execute(
        "UPDATE sekai_source_bindings SET updated_at_ms=?1 WHERE binding_id=?2",
        params![now_ms, prepared.binding_id],
    )?;
    Ok(result)
}

pub fn unbound_type_revision() -> ApplyError {
    ApplyError::denied(
        "unbound_type_revision",
        "type_digest is not bound to an admitted source type",
    )
}

fn registered_descriptor_matches_batch(
    stored: &StoredSourceTypeDescriptor,
    batch: &SourceBatch,
) -> bool {
    let expected_kind = batch
        .records
        .first()
        .map(|record| record.type_name.as_str())
        .unwrap_or_default();
    stored.source == batch.source
        && stored.digest == batch.type_digest
        && stored.family == batch.family
        && stored.record_kind == expected_kind
}

pub fn registered_descriptor_authorizes_batch(
    stored: &StoredSourceTypeDescriptor,
    batch: &SourceBatch,
) -> bool {
    stored.status == STATUS_LIVE && registered_descriptor_matches_batch(stored, batch)
}

fn require_live_registered_descriptor(
    transaction: &rusqlite::Transaction<'_>,
    batch: &SourceBatch,
) -> Result<(), ApplyError> {
    if batch.type_digest == GITHUB_OBJECT_SYNC_TYPE_DIGEST {
        return Ok(());
    }
    let json: Option<String> = transaction
        .query_row(
            "SELECT record_json FROM sekai_source_type_descriptors
             WHERE namespace = ?1 AND digest = ?2",
            params![batch.namespace, batch.type_digest],
            |row| row.get(0),
        )
        .optional()?;
    let Some(json) = json else {
        return Err(unbound_type_revision());
    };
    let stored: StoredSourceTypeDescriptor = serde_json::from_str(&json)
        .map_err(|error| ApplyError::storage(format!("decode source-type descriptor: {error}")))?;
    if !registered_descriptor_authorizes_batch(&stored, batch) {
        return Err(unbound_type_revision());
    }
    Ok(())
}

/// The operation identity stored when the transaction opened; empty for a
/// transaction opened without one or before #3087.
fn transaction_operation_id(
    transaction: &rusqlite::Transaction<'_>,
    transaction_id: &str,
) -> Result<String, ApplyError> {
    Ok(transaction
        .query_row(
            "SELECT COALESCE(operation_id, '') FROM sekai_source_batch_transactions
             WHERE transaction_id=?1",
            params![transaction_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .unwrap_or_default())
}

fn transaction_dataset_landed(
    transaction: &rusqlite::Transaction<'_>,
    transaction_id: &str,
) -> Result<bool, ApplyError> {
    Ok(transaction
        .query_row(
            "SELECT COALESCE(dataset_landed, 0) FROM sekai_source_batch_transactions
             WHERE transaction_id=?1",
            params![transaction_id],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0)
}

fn abort_open_source_batch(
    transaction: &rusqlite::Transaction<'_>,
    prepared: &PreparedBatch,
    now_ms: i64,
    error: &ApplyError,
) -> Result<(), ApplyError> {
    let updated = transaction.execute(
        "UPDATE sekai_source_batch_transactions
         SET status='ABORTED', outcome='denial', closed_at_ms=?1, reason=?2
         WHERE transaction_id=?3 AND status='OPEN' AND COALESCE(dataset_landed, 0)=0",
        params![now_ms, error.to_string(), prepared.transaction_id],
    )?;
    if updated == 0 && transaction_dataset_landed(transaction, &prepared.transaction_id)? {
        return Err(ApplyError::denied(
            "dataset_landed",
            "replay the open batch to commit; abort is refused after dataset land",
        ));
    }
    transaction.execute(
        "UPDATE sekai_source_bindings SET updated_at_ms=?1 WHERE binding_id=?2",
        params![now_ms, prepared.binding_id],
    )?;
    Ok(())
}

#[cfg(test)]
fn take_after_source_batch_mapper_hook() {
    if let Some(hook) = AFTER_SOURCE_BATCH_MAPPER.with(|cell| cell.borrow_mut().take()) {
        hook();
    }
}

#[cfg(test)]
fn take_after_source_batch_open_hook() {
    if let Some(hook) = AFTER_SOURCE_BATCH_OPEN.with(|cell| cell.borrow_mut().take()) {
        hook();
    }
}

#[cfg(test)]
fn take_after_source_batch_dataset_land_hook() {
    if let Some(hook) = AFTER_SOURCE_BATCH_DATASET_LAND.with(|cell| cell.borrow_mut().take()) {
        hook();
    }
}

#[cfg(test)]
fn take_after_source_batch_index_derive_hook() {
    if let Some(hook) = AFTER_SOURCE_BATCH_INDEX_DERIVE.with(|cell| cell.borrow_mut().take()) {
        hook();
    }
}

pub(crate) fn prepared_record_results(
    prepared: &PreparedBatch,
) -> Result<Vec<SourceRecordResult>, ApplyError> {
    prepared
        .records
        .iter()
        .map(|prepared_record| {
            let reason = match prepared_record.decision {
                SyncDecision::Upsert(_) => "upserted",
                SyncDecision::Tombstone(_) => "tombstoned",
                SyncDecision::Conflict { .. } | SyncDecision::Reject { .. } => {
                    return Err(ApplyError::Storage(
                        "prepared sync decision changed after validation".into(),
                    ));
                }
            };
            Ok(SourceRecordResult {
                transaction_id: prepared.transaction_id.clone(),
                source_id: prepared_record.source_id.clone(),
                source_version: prepared_record.object.source_version.clone(),
                decision: prepared_record.decision.clone(),
                outcome: OperationOutcome::Success,
                reason: reason.into(),
                source_sequence: prepared_record.source_sequence,
            })
        })
        .collect()
}

pub(crate) fn committed_source_batch_result(
    batch: &SourceBatch,
    prepared: &PreparedBatch,
    opened_at_ms: i64,
    now_ms: i64,
    records: Vec<SourceRecordResult>,
) -> SourceBatchResult {
    SourceBatchResult {
        transaction: SourceBatchTransaction {
            transaction_id: prepared.transaction_id.clone(),
            binding_id: prepared.binding_id.clone(),
            namespace: batch.namespace.clone(),
            producer_identity: batch.producer_identity.clone(),
            idempotency_key: batch.idempotency_key.clone(),
            batch_digest: batch.batch_digest.clone(),
            current_cursor: batch.current_cursor.clone(),
            proposed_next_cursor: batch.proposed_next_cursor.clone(),
            status: SourceBatchStatus::Committed,
            outcome: OperationOutcome::Success,
            opened_at_ms,
            closed_at_ms: Some(now_ms),
            reason: "committed".into(),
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
        },
        records,
        checkpoint_advanced: true,
    }
}

pub(crate) fn prepared_dataset_columns(
    records: &[PreparedRecord],
    kind: &str,
) -> Result<Vec<crate::sekai::dataset::ColumnDef>, ApplyError> {
    let mut keys = std::collections::BTreeSet::new();
    for record in records {
        if record.object.type_name != kind {
            continue;
        }
        let properties: BTreeMap<String, PropertyValue> =
            serde_json::from_str(&record.properties_json)
                .map_err(|error| ApplyError::Storage(error.to_string()))?;
        keys.extend(
            properties
                .into_keys()
                .filter(|key| !RESERVED_SYNC_PROPERTIES.contains(&key.as_str())),
        );
    }
    let retain_payload = records.iter().any(|record| {
        record.object.type_name == kind
            && record
                .payload
                .as_ref()
                .is_some_and(|value| !value.is_empty())
    });
    Ok(crate::db::source_batch_dataset::columns_for_record_keys(
        keys.iter().map(|key| key.as_str()),
        retain_payload,
    ))
}

pub(crate) fn prepared_dataset_rows(
    records: &[PreparedRecord],
    kind: &str,
) -> Result<Vec<std::collections::HashMap<String, String>>, ApplyError> {
    let mut rows = Vec::new();
    for record in records {
        if record.object.type_name != kind {
            continue;
        }
        let properties: BTreeMap<String, PropertyValue> =
            serde_json::from_str(&record.properties_json)
                .map_err(|error| ApplyError::Storage(error.to_string()))?;
        let payload = properties
            .into_iter()
            .filter(|(key, _)| !RESERVED_SYNC_PROPERTIES.contains(&key.as_str()))
            .collect();
        rows.push(crate::db::source_batch_dataset::row_for_record(
            &record.source_id,
            record.object.tombstoned,
            &payload,
            record.payload.as_deref(),
        ));
    }
    Ok(rows)
}

pub(crate) fn prepared_kinds(records: &[PreparedRecord]) -> Vec<String> {
    let mut kinds = std::collections::BTreeSet::new();
    for record in records {
        kinds.insert(record.object.type_name.clone());
    }
    kinds.into_iter().collect()
}

/// Kinds that must persist before historical COMMITTED batches can be marked
/// landed: the live batch plus every unlanded committed batch for the binding.
pub(crate) fn source_dataset_land_kinds(
    mapper: &SourceBatchMapper,
    current: &[PreparedRecord],
    historical_jsons: impl IntoIterator<Item = String>,
) -> Result<Vec<String>, ApplyError> {
    let mut kinds = std::collections::BTreeSet::new();
    kinds.extend(prepared_kinds(current));
    for json in historical_jsons {
        let stored_batch: SourceBatch =
            serde_json::from_str(&json).map_err(|error| ApplyError::Storage(error.to_string()))?;
        let prepared = PreparedBatch::from_committed(&stored_batch, mapper)?;
        kinds.extend(prepared_kinds(&prepared.records));
    }
    Ok(kinds.into_iter().collect())
}

pub(crate) fn source_dataset_derive_kinds(
    dataset_ids: impl IntoIterator<Item = String>,
    binding_id: &str,
    current: &[PreparedRecord],
) -> Vec<String> {
    let mut kinds = std::collections::BTreeSet::new();
    kinds.extend(prepared_kinds(current));
    for dataset_id in dataset_ids {
        if let Some(kind) =
            crate::db::source_batch_dataset::kind_from_binding_dataset_id(binding_id, &dataset_id)
        {
            kinds.insert(kind.to_string());
        }
    }
    kinds.into_iter().collect()
}

fn land_source_batch_dataset_rows(
    tx: &rusqlite::Transaction<'_>,
    batch: &SourceBatch,
    prepared: &PreparedBatch,
    now_ms: i64,
) -> Result<(), ApplyError> {
    use crate::db::source_batch_dataset;
    use crate::sekai::dataset::{
        Dataset, add_dataset_columns_tx, create_dataset_tx, land_source_rows_tx,
    };

    let mapper = source_batch_mapper(batch, || {
        let json: Option<String> = tx
            .query_row(
                "SELECT record_json FROM sekai_source_type_descriptors
                 WHERE namespace = ?1 AND digest = ?2",
                params![batch.namespace, batch.type_digest],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        json.map(|value| {
            serde_json::from_str(&value)
                .map_err(|error| format!("decode source-type descriptor: {error}"))
        })
        .transpose()
    })?;
    let historical_jsons = unlanded_committed_source_batch_jsons(tx, &prepared.binding_id)?;
    let kinds = source_dataset_land_kinds(&mapper, &prepared.records, historical_jsons.clone())?;
    let mut row_from = 0i64;
    let mut row_to = 0i64;
    for kind in kinds {
        let dataset_id = source_batch_dataset::binding_dataset_id(&prepared.binding_id, &kind);
        let columns = prepared_dataset_columns(&prepared.records, &kind)?;
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sekai_datasets WHERE id=?1)",
                params![dataset_id],
                |row| row.get(0),
            )
            .map_err(ApplyError::from)?;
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
            .map_err(ApplyError::Storage)?;
        } else {
            add_dataset_columns_tx(tx, &dataset_id, &columns).map_err(ApplyError::Storage)?;
        }
        backfill_source_dataset_from_committed(tx, &mapper, &dataset_id, &kind, &historical_jsons)?;
        let rows = prepared_dataset_rows(&prepared.records, &kind)?;
        if !rows.is_empty() {
            let (from, to) =
                land_source_rows_tx(tx, &dataset_id, &rows).map_err(ApplyError::Storage)?;
            if row_from == 0 {
                row_from = from;
            }
            row_to = row_to.max(to);
        }
    }
    tx.execute(
        "UPDATE sekai_source_batch_transactions
         SET dataset_landed=1
         WHERE binding_id=?1 AND status='COMMITTED' AND COALESCE(dataset_landed,0)=0",
        params![prepared.binding_id],
    )?;
    tx.execute(
        "UPDATE sekai_source_batch_transactions
         SET dataset_landed=1, dataset_row_from=?1, dataset_row_to=?2
         WHERE transaction_id=?3 AND status='OPEN'",
        params![row_from, row_to, prepared.transaction_id],
    )?;
    Ok(())
}

pub(crate) type SourceDatasetBackfill = (
    Vec<crate::sekai::dataset::ColumnDef>,
    Vec<std::collections::HashMap<String, String>>,
);

pub(crate) struct CommittedSourceBatchRow {
    pub current_cursor: String,
    pub proposed_next_cursor: String,
    pub batch_json: String,
}

/// Prefer the producer cursor chain. Fall back to the caller order when the
/// chain forks, cycles, or does not cover every committed batch.
pub(crate) fn order_committed_source_batch_jsons(
    batches: Vec<CommittedSourceBatchRow>,
) -> Vec<String> {
    let total = batches.len();
    if total <= 1 {
        return batches.into_iter().map(|batch| batch.batch_json).collect();
    }
    let proposed: std::collections::HashSet<&str> = batches
        .iter()
        .map(|batch| batch.proposed_next_cursor.as_str())
        .filter(|cursor| !cursor.is_empty())
        .collect();
    let starts: Vec<usize> = batches
        .iter()
        .enumerate()
        .filter(|(_, batch)| !proposed.contains(batch.current_cursor.as_str()))
        .map(|(index, _)| index)
        .collect();
    if starts.len() == 1 {
        let mut by_current = std::collections::HashMap::new();
        let unique = batches.iter().enumerate().all(|(index, batch)| {
            by_current
                .insert(batch.current_cursor.clone(), index)
                .is_none()
        });
        if unique {
            let mut ordered = Vec::with_capacity(total);
            let mut seen = std::collections::HashSet::new();
            let mut index = starts[0];
            loop {
                let batch = &batches[index];
                if !seen.insert(index) {
                    break;
                }
                ordered.push(batch.batch_json.clone());
                if batch.proposed_next_cursor.is_empty() {
                    break;
                }
                match by_current.get(&batch.proposed_next_cursor) {
                    Some(&next) => index = next,
                    None => break,
                }
            }
            if ordered.len() == total {
                return ordered;
            }
        }
    }
    batches.into_iter().map(|batch| batch.batch_json).collect()
}

pub(crate) fn committed_source_dataset_backfill(
    mapper: &SourceBatchMapper,
    jsons: impl IntoIterator<Item = String>,
    kind: &str,
) -> Result<SourceDatasetBackfill, ApplyError> {
    let mut keys = std::collections::BTreeSet::new();
    let mut rows = Vec::new();
    for json in jsons {
        let stored_batch: SourceBatch =
            serde_json::from_str(&json).map_err(|error| ApplyError::Storage(error.to_string()))?;
        let prepared = PreparedBatch::from_committed(&stored_batch, mapper)?;
        for column in prepared_dataset_columns(&prepared.records, kind)? {
            keys.insert(column.name);
        }
        rows.extend(prepared_dataset_rows(&prepared.records, kind)?);
    }
    Ok((
        crate::db::source_batch_dataset::columns_for_property_keys(
            keys.iter().map(|key| key.as_str()),
        ),
        rows,
    ))
}

fn unlanded_committed_source_batch_jsons(
    tx: &rusqlite::Transaction<'_>,
    binding_id: &str,
) -> Result<Vec<String>, ApplyError> {
    let mut stmt = tx
        .prepare(
            "SELECT current_cursor, proposed_next_cursor, batch_json
             FROM sekai_source_batch_transactions
             WHERE binding_id=?1 AND status='COMMITTED' AND COALESCE(dataset_landed,0)=0
             ORDER BY COALESCE(closed_at_ms, opened_at_ms) ASC, transaction_id ASC",
        )
        .map_err(ApplyError::from)?;
    let rows = stmt
        .query_map(params![binding_id], |row| {
            Ok(CommittedSourceBatchRow {
                current_cursor: row.get(0)?,
                proposed_next_cursor: row.get(1)?,
                batch_json: row.get(2)?,
            })
        })
        .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
        .map_err(ApplyError::from)?;
    Ok(order_committed_source_batch_jsons(rows))
}

fn backfill_source_dataset_from_committed(
    tx: &rusqlite::Transaction<'_>,
    mapper: &SourceBatchMapper,
    dataset_id: &str,
    kind: &str,
    jsons: &[String],
) -> Result<(), ApplyError> {
    use crate::sekai::dataset::{add_dataset_columns_tx, land_source_rows_tx};

    let (columns, rows) = committed_source_dataset_backfill(mapper, jsons.iter().cloned(), kind)?;
    if !columns.is_empty() {
        add_dataset_columns_tx(tx, dataset_id, &columns).map_err(ApplyError::Storage)?;
    }
    if !rows.is_empty() {
        land_source_rows_tx(tx, dataset_id, &rows).map_err(ApplyError::Storage)?;
    }
    Ok(())
}

fn parse_stored_result(stored: &StoredBatch) -> Result<SourceBatchResult, ApplyError> {
    if !matches!(
        stored.transaction.status,
        SourceBatchStatus::Committed | SourceBatchStatus::Quarantined
    ) || stored.result_json.is_empty()
    {
        return Err(ApplyError::Storage(
            "closed source batch is missing its stored result".into(),
        ));
    }
    serde_json::from_str(&stored.result_json).map_err(|error| {
        ApplyError::Storage(format!("invalid stored source batch result: {error}"))
    })
}

#[cfg(test)]
pub mod tests {
    use std::collections::{BTreeMap, HashMap};

    use rusqlite::Connection;
    use tempfile::TempDir;

    use super::*;
    use crate::db::runtime_db::RuntimeDb;
    use crate::sekai::object_schema::{
        ObjectType, PropertyDef, PropertyType, PropertyValue, default_property_classification,
    };
    use crate::sekai::object_sync::{
        ADAPTER_GITHUB_OBJECT_SYNC, ADAPTER_GITHUB_OBJECT_SYNC_VERSION, FAMILY_OBJECT_SYNC,
        GITHUB_OBJECT_SYNC_TYPE_DIGEST, MAX_SOURCE_PAYLOAD_BYTES, SOURCE_BATCH_V2_VERSION,
        SOURCE_BATCH_V3_VERSION, SOURCE_BATCH_VERSION, SOURCE_GITHUB, SourceBatchStatus,
        SourceDeliveryMode, SourceDeliveryWindow, SourceRecord, SourceSyncGenerationStatus,
        object_id_for, source_id,
    };

    pub const PRODUCER: &str = "connector/github-primary";
    pub const TYPE_DIGEST: &str = GITHUB_OBJECT_SYNC_TYPE_DIGEST;
    const OTHER_TYPE_DIGEST: &str =
        "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const PAYLOAD_DIGEST: &str =
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn sample_object(id: &str, name: &str) -> Object {
        Object {
            id: id.into(),
            kind: "Issue".into(),
            name: name.into(),
            namespace: "ops".into(),
            external_id: id.into(),
            properties: HashMap::from([("state".into(), "open".into())]),
            created: 1,
            updated: 1,
        }
    }

    #[test]
    fn authorized_sync_snapshot_rejects_stale_or_missing_current_rows() {
        let current = sample_object("issue-1", "Bounded sync");
        require_authorized_object_snapshot(
            Some(&current),
            Some(std::slice::from_ref(&current)),
            "issue-1",
        )
        .unwrap();
        let mut stale = current.clone();
        stale.name = "changed".into();
        assert!(
            require_authorized_object_snapshot(
                Some(&stale),
                Some(std::slice::from_ref(&current)),
                "issue-1"
            )
            .unwrap_err()
            .code()
                == Some("object_changed_since_authorization")
        );
        assert!(
            require_authorized_object_snapshot(Some(&current), Some(&[]), "issue-1")
                .unwrap_err()
                .code()
                == Some("object_changed_since_authorization")
        );
        require_authorized_object_snapshot(None, Some(&[]), "issue-1").unwrap();
        require_authorized_object_snapshot(Some(&current), None, "issue-1").unwrap();
    }

    fn record() -> SourceRecord {
        SourceRecord {
            source: SOURCE_GITHUB.into(),
            source_instance: "acme/ops".into(),
            external_id: "12".into(),
            source_version: "node-v1".into(),
            type_name: "Issue".into(),
            display_name: "Bounded sync".into(),
            payload_digest: PAYLOAD_DIGEST.into(),
            properties: BTreeMap::from([
                ("state".into(), "open".into()),
                ("title".into(), "Bounded sync".into()),
            ]),
            deleted: false,
            observed_at_ms: 10,
            source_sequence: None,
            payload: None,
            object_key: None,
        }
    }

    pub fn batch(current_cursor: &str, next_cursor: &str, key: &str) -> SourceBatch {
        let mut batch = SourceBatch {
            contract_version: SOURCE_BATCH_VERSION.into(),
            namespace: "acme".into(),
            producer_identity: PRODUCER.into(),
            source: SOURCE_GITHUB.into(),
            source_instance: "acme/ops".into(),
            family: FAMILY_OBJECT_SYNC.into(),
            adapter_id: ADAPTER_GITHUB_OBJECT_SYNC.into(),
            adapter_version: ADAPTER_GITHUB_OBJECT_SYNC_VERSION.into(),
            type_digest: TYPE_DIGEST.into(),
            current_cursor: current_cursor.into(),
            proposed_next_cursor: next_cursor.into(),
            idempotency_key: key.into(),
            batch_digest: String::new(),
            collected_at_ms: 20,
            records: vec![record()],
            delivery: None,
        };
        redigest(&mut batch);
        batch
    }

    pub fn redigest(batch: &mut SourceBatch) {
        batch.batch_digest = batch.canonical_digest().unwrap();
    }

    fn snapshot_batch(
        current_cursor: &str,
        next_cursor: &str,
        key: &str,
        generation: u64,
        complete: bool,
        handoff_offset: Option<u64>,
    ) -> SourceBatch {
        let mut batch = batch(current_cursor, next_cursor, key);
        batch.contract_version = SOURCE_BATCH_V2_VERSION.into();
        batch.delivery = Some(SourceDeliveryWindow {
            mode: SourceDeliveryMode::Snapshot,
            sync_generation: generation,
            source_feed_epoch: complete.then(|| "epoch-1".into()),
            offset_start: None,
            offset_end: handoff_offset,
            snapshot_complete: complete,
        });
        redigest(&mut batch);
        batch
    }

    fn change_batch(
        current_cursor: &str,
        next_cursor: &str,
        key: &str,
        generation: u64,
        offset_start: u64,
    ) -> SourceBatch {
        let mut batch = batch(current_cursor, next_cursor, key);
        batch.contract_version = SOURCE_BATCH_V2_VERSION.into();
        batch.records[0].source_sequence = Some(offset_start + 1);
        batch.delivery = Some(SourceDeliveryWindow {
            mode: SourceDeliveryMode::ChangeFeed,
            sync_generation: generation,
            source_feed_epoch: Some("epoch-1".into()),
            offset_start: Some(offset_start),
            offset_end: Some(offset_start + 1),
            snapshot_complete: false,
        });
        redigest(&mut batch);
        batch
    }

    fn db() -> SekaiDb {
        SekaiDb::new(":memory:").unwrap()
    }

    fn checkpoint(db: &SekaiDb) -> Option<String> {
        db.get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .and_then(|state| state.checkpoint.map(|checkpoint| checkpoint.cursor))
    }

    #[test]
    fn commits_batch_object_audit_identity_and_checkpoint() {
        let db = db();
        let batch = batch("", "cursor:1", "batch-1");
        let result = db.apply_source_batch(&batch, PRODUCER, 100).unwrap();

        assert_eq!(result.transaction.status, SourceBatchStatus::Committed);
        assert_eq!(result.transaction.outcome, OperationOutcome::Success);
        assert!(result.checkpoint_advanced);
        assert!(
            db.namespace_object_generation("acme").unwrap() > 0,
            "sync apply must advance the namespace object generation"
        );
        assert_eq!(result.records.len(), 1);
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:1"));

        let object_id = match &result.records[0].decision {
            SyncDecision::Upsert(object) => object.object_id.clone(),
            other => panic!("expected upsert, got {other:?}"),
        };
        let object = db.get_object(&object_id).unwrap().unwrap();
        assert_eq!(object.kind, "Issue");
        assert_eq!(object.name, "Bounded sync");
        assert_eq!(object.external_id, "github:acme/ops#12");
        assert_eq!(object.properties["sync_type_digest"], TYPE_DIGEST);
        assert_eq!(object.properties["sync_tombstoned"], "false");
        let changes = db.list_object_changes(&object_id, 100, 0).unwrap();
        assert!(!changes.is_empty());
        // Every row names the source transaction that wrote it (#1690).
        let transaction_id = &result.transaction.transaction_id;
        assert!(changes.iter().all(|change| {
            change.writer_kind == crate::sekai::audit::WRITER_SOURCE_TRANSACTION
                && &change.writer_ref == transaction_id
                && &change.receipt_id == transaction_id
        }));

        let identity_count: i64 = db
            .conn()
            .query_row("SELECT COUNT(*) FROM sekai_source_identities", [], |row| {
                row.get(0)
            })
            .unwrap();
        let result_count: i64 = db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM sekai_source_record_results",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!((identity_count, result_count), (1, 1));
    }

    #[test]
    fn exact_replay_returns_stored_result_without_new_changes() {
        let db = db();
        let batch = batch("", "cursor:1", "batch-1");
        let first = db.apply_source_batch(&batch, PRODUCER, 100).unwrap();
        let object_id = match &first.records[0].decision {
            SyncDecision::Upsert(object) => object.object_id.clone(),
            other => panic!("expected upsert, got {other:?}"),
        };
        let audit_count = db.list_object_changes(&object_id, 100, 0).unwrap().len();

        let mut replay = batch.clone();
        replay.collected_at_ms += 1_000;
        let second = db.apply_source_batch(&replay, PRODUCER, 200).unwrap();

        assert_eq!(second, first);
        assert_eq!(
            db.list_object_changes(&object_id, 100, 0).unwrap().len(),
            audit_count
        );
    }

    #[test]
    fn ordered_feed_gap_aborts_and_successor_snapshot_recovers() {
        let db = db();
        let snapshot = snapshot_batch("", "cursor:snapshot", "snapshot-1", 1, true, Some(40));
        let snapshot_result = db.apply_source_batch(&snapshot, PRODUCER, 100).unwrap();
        let active = db
            .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .unwrap();
        assert_eq!(
            active.current_generation.as_ref().unwrap().status,
            SourceSyncGenerationStatus::Active
        );
        assert_eq!(
            active.current_generation.as_ref().unwrap().committed_offset,
            Some(40)
        );

        let mut feed = change_batch("cursor:snapshot", "cursor:41", "feed-41", 1, 40);
        feed.records[0].source_version = "node-v2".into();
        redigest(&mut feed);
        db.apply_source_batch(&feed, PRODUCER, 200).unwrap();
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:41"));

        let overlap = change_batch("cursor:41", "cursor:overlap", "overlap", 1, 40);
        assert!(
            db.apply_source_batch(&overlap, PRODUCER, 300)
                .unwrap_err()
                .starts_with("overlapping_range:")
        );
        let after_overlap = db
            .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .unwrap();
        assert_eq!(
            after_overlap.latest_transaction.unwrap().status,
            SourceBatchStatus::Aborted
        );
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:41"));

        let missing = change_batch("cursor:41", "cursor:missing", "missing", 1, 50);
        assert!(
            db.apply_source_batch(&missing, PRODUCER, 400)
                .unwrap_err()
                .starts_with("missing_range:")
        );
        let recovery_required = db
            .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .unwrap();
        assert_eq!(
            recovery_required
                .current_generation
                .as_ref()
                .unwrap()
                .status,
            SourceSyncGenerationStatus::RecoveryRequired
        );
        assert_eq!(
            recovery_required
                .latest_transaction
                .as_ref()
                .unwrap()
                .status,
            SourceBatchStatus::Aborted
        );
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:41"));

        let mut recovery = snapshot_batch(
            "cursor:41",
            "cursor:recovered",
            "snapshot-2",
            2,
            true,
            Some(80),
        );
        recovery.records[0].source_version = "node-v3".into();
        redigest(&mut recovery);
        db.apply_source_batch(&recovery, PRODUCER, 500).unwrap();
        let recovered = db
            .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .unwrap();
        assert_eq!(
            recovered.current_generation.as_ref().unwrap().status,
            SourceSyncGenerationStatus::Active
        );
        assert_eq!(
            recovered
                .current_generation
                .as_ref()
                .unwrap()
                .sync_generation,
            2
        );
        let superseded: String = db
            .conn()
            .query_row(
                "SELECT status FROM sekai_source_sync_generations
                 WHERE binding_id=?1 AND sync_generation=1",
                params![recovered.binding.binding_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(superseded, "SUPERSEDED");

        let replay = db.apply_source_batch(&snapshot, PRODUCER, 600).unwrap();
        assert_eq!(replay, snapshot_result);
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:recovered"));
    }

    #[test]
    fn v2_open_resumes_after_restart_and_migration_is_idempotent() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("ordered-sync.sqlite");
        let snapshot = snapshot_batch("", "cursor:snapshot", "snapshot-1", 1, true, Some(40));
        {
            let db = SekaiDb::new(path.to_str().unwrap()).unwrap();
            let prepared = PreparedBatch::new(&snapshot, &SourceBatchMapper::Github).unwrap();
            assert!(matches!(
                db.persist_source_batch_open(&snapshot, &prepared, 100, None)
                    .unwrap(),
                OpenDisposition::Open
            ));
            db.migrate_object_sync().unwrap();
        }
        let reopened = SekaiDb::new(path.to_str().unwrap()).unwrap();
        let result = reopened
            .apply_source_batch(&snapshot, PRODUCER, 200)
            .unwrap();
        assert_eq!(result.transaction.opened_at_ms, 100);
        assert_eq!(
            reopened
                .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
                .unwrap()
                .unwrap()
                .current_generation
                .unwrap()
                .status,
            SourceSyncGenerationStatus::Active
        );
    }

    #[test]
    fn v1_checkpoint_can_seed_generation_one_but_cannot_advance_afterward() {
        let db = db();
        let legacy = batch("", "cursor:legacy", "legacy-1");
        let legacy_result = db.apply_source_batch(&legacy, PRODUCER, 100).unwrap();
        let mut snapshot = snapshot_batch(
            "cursor:legacy",
            "cursor:snapshot",
            "snapshot-1",
            1,
            true,
            Some(40),
        );
        snapshot.records[0].source_version = "node-v2".into();
        redigest(&mut snapshot);
        db.apply_source_batch(&snapshot, PRODUCER, 200).unwrap();

        let mut later_legacy = batch("cursor:snapshot", "cursor:legacy-2", "legacy-2");
        later_legacy.records[0].source_version = "node-v3".into();
        redigest(&mut later_legacy);
        assert!(
            db.apply_source_batch(&later_legacy, PRODUCER, 300)
                .unwrap_err()
                .starts_with("legacy_batch_after_v2:")
        );
        assert_eq!(
            db.apply_source_batch(&legacy, PRODUCER, 400).unwrap(),
            legacy_result
        );
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:snapshot"));
    }

    #[test]
    fn durable_open_batch_resumes_after_restart() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("sync.sqlite");
        let batch = batch("", "cursor:1", "batch-1");
        {
            let db = SekaiDb::new(path.to_str().unwrap()).unwrap();
            let prepared = PreparedBatch::new(&batch, &SourceBatchMapper::Github).unwrap();
            assert!(matches!(
                db.persist_source_batch_open(&batch, &prepared, 100, None)
                    .unwrap(),
                OpenDisposition::Open
            ));
            let state = db
                .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
                .unwrap()
                .unwrap();
            assert_eq!(
                state.open_transaction.unwrap().status,
                SourceBatchStatus::Open
            );
            assert!(state.checkpoint.is_none());
        }

        let reopened = SekaiDb::new(path.to_str().unwrap()).unwrap();
        let result = reopened.apply_source_batch(&batch, PRODUCER, 200).unwrap();
        assert_eq!(result.transaction.opened_at_ms, 100);
        assert_eq!(result.transaction.closed_at_ms, Some(200));
        assert_eq!(checkpoint(&reopened).as_deref(), Some("cursor:1"));
    }

    /// Persists `batch` as an open transaction in the store at `path` and
    /// drops the handle, as a crashed applier would.
    fn leave_open(path: &std::path::Path, batch: &SourceBatch) {
        leave_open_as(path, batch, None);
    }

    /// [`leave_open`], recording `operation_id` as the opening call's
    /// identity.
    fn leave_open_as(path: &std::path::Path, batch: &SourceBatch, operation_id: Option<&str>) {
        let db = SekaiDb::new(path.to_str().unwrap()).unwrap();
        let prepared = PreparedBatch::new(batch, &SourceBatchMapper::Github).unwrap();
        assert!(matches!(
            db.persist_source_batch_open(batch, &prepared, 100, operation_id)
                .unwrap(),
            OpenDisposition::Open
        ));
    }

    /// Asserts that batch `transaction_id` and every change to the objects in
    /// `namespace` carry `operation_id` (#3087).
    pub(crate) fn assert_batch_operation(
        db: &crate::db::runtime_db::RuntimeDb,
        namespace: &str,
        transaction_id: &str,
        operation_id: &str,
    ) {
        let ids = db
            .source_batch_operation_ids(namespace, &[transaction_id])
            .unwrap();
        assert_eq!(
            ids.get(transaction_id).map(String::as_str),
            Some(operation_id)
        );
        let objects = db
            .list_objects(&crate::domain::ListFilter {
                namespace: Some(namespace.into()),
                limit: 16,
                ..Default::default()
            })
            .unwrap();
        assert!(!objects.is_empty());
        for object in objects {
            let changes = db.list_object_changes(&object.id, 16, 0).unwrap();
            assert!(!changes.is_empty());
            assert!(
                changes
                    .iter()
                    .all(|change| change.operation_id == operation_id),
                "{changes:?}"
            );
        }
    }

    fn runtime(path: &std::path::Path) -> crate::db::runtime_db::RuntimeDb {
        crate::db::runtime_db::RuntimeDb::Sqlite(std::sync::Arc::new(
            SekaiDb::new(path.to_str().unwrap()).unwrap(),
        ))
    }

    #[test]
    fn a_fresh_handle_resumes_an_open_batch_from_its_stored_body() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("sync.sqlite");
        leave_open_as(&path, &batch("", "cursor:1", "batch-1"), Some("op-crashed"));
        // A replacement process without the batch resumes it, under the
        // identity of the call that opened it.
        let db = runtime(&path);
        let result = db
            .resume_open_source_batch("acme", "acme/ops", TYPE_DIGEST, PRODUCER, 200)
            .unwrap()
            .unwrap();
        assert_batch_operation(
            &db,
            "acme",
            &result.transaction.transaction_id,
            "op-crashed",
        );
        assert_eq!(result.transaction.opened_at_ms, 100);
        assert_eq!(result.transaction.closed_at_ms, Some(200));
        let state = db
            .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .unwrap();
        assert_eq!(state.checkpoint.unwrap().cursor, "cursor:1");
        // Nothing open any more: a no-op.
        assert!(
            db.resume_open_source_batch("acme", "acme/ops", TYPE_DIGEST, PRODUCER, 300)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn concurrent_resumes_commit_the_open_batch_once() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("sync.sqlite");
        leave_open(&path, &batch("", "cursor:1", "batch-1"));
        let resumes: Vec<_> = (0..2)
            .map(|n| {
                let path = path.clone();
                std::thread::spawn(move || {
                    runtime(&path).resume_open_source_batch(
                        "acme",
                        "acme/ops",
                        TYPE_DIGEST,
                        PRODUCER,
                        200 + n,
                    )
                })
            })
            .collect();
        for resume in resumes {
            // Each either commits it, replays the commit, or finds it closed.
            resume.join().unwrap().unwrap();
        }
        let db = SekaiDb::new(path.to_str().unwrap()).unwrap();
        let committed: i64 = db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM sekai_source_batch_transactions WHERE status = 'COMMITTED'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(committed, 1);
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:1"));
        let mut later = batch("cursor:1", "cursor:2", "batch-2");
        later.records[0].external_id = "13".into();
        later.records[0].source_version = "node-v2".into();
        later.records[0].display_name = "Later issue".into();
        later.records[0]
            .properties
            .insert("title".into(), "Later issue".into());
        redigest(&mut later);
        runtime(&path)
            .apply_source_batch(&later, PRODUCER, 400)
            .unwrap();
        let members = runtime(&path)
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert_eq!(members.len(), 2);
    }

    #[test]
    fn an_open_batch_aborts_once_with_a_reason_and_keeps_the_checkpoint() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("sync.sqlite");
        leave_open(&path, &batch("", "cursor:1", "batch-1"));
        let db = runtime(&path);
        assert!(
            db.abort_open_source_batch("acme", "acme/ops", TYPE_DIGEST, PRODUCER, " ", 200)
                .is_err()
        );
        assert_eq!(
            db.abort_open_source_batch("acme", "acme/ops", TYPE_DIGEST, "someone-else", "x", 200)
                .unwrap_err(),
            crate::db::source_batch_recovery::PRODUCER_MISMATCH
        );
        assert!(
            db.abort_open_source_batch(
                "acme",
                "acme/ops",
                TYPE_DIGEST,
                PRODUCER,
                "upstream deleted",
                200
            )
            .unwrap()
        );
        assert!(
            !db.abort_open_source_batch("acme", "acme/ops", TYPE_DIGEST, PRODUCER, "again", 300)
                .unwrap()
        );
        let state = db
            .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .unwrap();
        assert!(state.checkpoint.is_none());
        assert!(state.open_transaction.is_none());
        // The binding takes a fresh batch again.
        db.apply_source_batch(&batch("", "cursor:2", "batch-2"), PRODUCER, 400)
            .unwrap();
    }

    #[test]
    fn stale_cursor_and_idempotency_conflict_leave_checkpoint_unchanged() {
        let db = db();
        let first = batch("", "cursor:1", "batch-1");
        db.apply_source_batch(&first, PRODUCER, 100).unwrap();

        let stale = batch("cursor:foreign", "cursor:2", "batch-2");
        assert!(
            db.apply_source_batch(&stale, PRODUCER, 200)
                .unwrap_err()
                .starts_with("stale_cursor:")
        );
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:1"));

        let mut conflict = first;
        conflict.proposed_next_cursor = "cursor:other".into();
        redigest(&mut conflict);
        assert!(
            db.apply_source_batch(&conflict, PRODUCER, 300)
                .unwrap_err()
                .starts_with("idempotency_conflict:")
        );
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:1"));
    }

    #[test]
    fn mapper_fails_closed_for_an_unadmitted_registered_digest() {
        assert!(matches!(
            source_batch_mapper(&batch("", "cursor:1", "batch-1"), || unreachable!()),
            Ok(SourceBatchMapper::Github)
        ));
        let mut registered = batch("", "cursor:1", "batch-1");
        registered.source = "synthetic.pager".into();
        registered.adapter_id = crate::sekai::object_sync::ADAPTER_REGISTERED_OBJECT_SYNC.into();
        registered.adapter_version =
            crate::sekai::object_sync::ADAPTER_REGISTERED_OBJECT_SYNC_VERSION.into();
        registered.type_digest = OTHER_TYPE_DIGEST.into();
        registered.records[0].source = "synthetic.pager".into();
        registered.records[0].type_name = "Alert".into();
        redigest(&mut registered);
        assert_eq!(
            source_batch_mapper(&registered, || Ok(None))
                .unwrap_err()
                .code(),
            Some("unbound_type_revision")
        );
    }

    #[test]
    fn invalid_authority_contract_record_and_foreign_cursor_create_no_state() {
        let cases = [
            {
                let batch = batch("", "cursor:1", "batch-1");
                (batch, "connector/foreign", "producer_identity_mismatch:")
            },
            {
                let mut batch = batch("", "cursor:1", "batch-1");
                batch.contract_version = "sekai.source-batch/v4".into();
                (batch, PRODUCER, "unsupported_version:")
            },
            {
                let mut batch = batch("", "cursor:1", "batch-1");
                batch.records[0].type_name = "Discussion".into();
                redigest(&mut batch);
                (batch, PRODUCER, "unsupported_record_type:")
            },
            {
                let mut batch = batch("", "cursor:1", "batch-1");
                batch.type_digest = OTHER_TYPE_DIGEST.into();
                redigest(&mut batch);
                (batch, PRODUCER, "unbound_type_revision:")
            },
            {
                let batch = batch("cursor:foreign", "cursor:1", "batch-1");
                (batch, PRODUCER, "foreign_cursor:")
            },
        ];

        for (batch, authenticated_producer, expected_code) in cases {
            let db = db();
            assert!(
                db.apply_source_batch(&batch, authenticated_producer, 100)
                    .unwrap_err()
                    .starts_with(expected_code)
            );
            assert!(
                db.get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
                    .unwrap()
                    .is_none()
            );
            let objects: i64 = db
                .conn()
                .query_row("SELECT COUNT(*) FROM sekai_objects", [], |row| row.get(0))
                .unwrap();
            assert_eq!(objects, 0);
        }
    }

    #[test]
    fn type_identity_conflict_fails_before_mutation() {
        let db = db();
        let first = batch("", "cursor:1", "batch-1");
        let result = db.apply_source_batch(&first, PRODUCER, 100).unwrap();
        let object_id = match &result.records[0].decision {
            SyncDecision::Upsert(object) => object.object_id.clone(),
            other => panic!("expected upsert, got {other:?}"),
        };
        let before = db.get_object(&object_id).unwrap().unwrap();

        let mut conflicting = batch("cursor:1", "cursor:2", "batch-2");
        conflicting.records[0].type_name = "PullRequest".into();
        redigest(&mut conflicting);
        let quarantined = db.apply_source_batch(&conflicting, PRODUCER, 200).unwrap();
        assert_eq!(
            quarantined.transaction.status,
            SourceBatchStatus::Quarantined
        );
        assert!(!quarantined.checkpoint_advanced);
        assert!(
            quarantined.records[0]
                .reason
                .starts_with("type_identity_conflict:")
        );
        let replay = db.apply_source_batch(&conflicting, PRODUCER, 250).unwrap();
        assert_eq!(replay, quarantined);
        let after = db.get_object(&object_id).unwrap().unwrap();
        assert_eq!(after.kind, before.kind);
        assert_eq!(after.updated, before.updated);
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:1"));
        let state = db
            .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .unwrap();
        assert_eq!(state.last_result.as_ref(), Some(&quarantined));
    }

    #[test]
    fn immutable_source_revision_conflict_preserves_object_and_checkpoint() {
        let db = db();
        let first = batch("", "cursor:1", "batch-1");
        let result = db.apply_source_batch(&first, PRODUCER, 100).unwrap();
        let object_id = match &result.records[0].decision {
            SyncDecision::Upsert(object) => object.object_id.clone(),
            other => panic!("expected upsert, got {other:?}"),
        };
        let before = db.get_object(&object_id).unwrap().unwrap();

        let mut conflicting = batch("cursor:1", "cursor:2", "batch-2");
        conflicting.records[0].payload_digest =
            "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into();
        conflicting.records[0].display_name = "Conflicting payload".into();
        redigest(&mut conflicting);
        let quarantined = db.apply_source_batch(&conflicting, PRODUCER, 200).unwrap();
        assert_eq!(
            quarantined.transaction.status,
            SourceBatchStatus::Quarantined
        );
        assert!(!quarantined.checkpoint_advanced);
        assert!(
            quarantined.records[0]
                .reason
                .starts_with("source_revision_conflict:")
        );

        let after = db.get_object(&object_id).unwrap().unwrap();
        assert_eq!(after.name, before.name);
        assert_eq!(after.properties, before.properties);
        assert_eq!(after.updated, before.updated);
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:1"));

        let mut forged_digest = batch("cursor:1", "cursor:2", "batch-3");
        forged_digest.records[0].display_name = "Changed under the same digest".into();
        forged_digest.records[0]
            .properties
            .insert("state".into(), "closed".into());
        redigest(&mut forged_digest);
        let forged = db
            .apply_source_batch(&forged_digest, PRODUCER, 300)
            .unwrap();
        assert_eq!(forged.transaction.status, SourceBatchStatus::Quarantined);
        assert!(
            forged.records[0]
                .reason
                .starts_with("source_revision_conflict:")
        );
        let after_forged_digest = db.get_object(&object_id).unwrap().unwrap();
        assert_eq!(after_forged_digest.name, before.name);
        assert_eq!(after_forged_digest.properties, before.properties);
        assert_eq!(after_forged_digest.updated, before.updated);
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:1"));

        let mut properties_only = batch("cursor:1", "cursor:2", "batch-4");
        properties_only.records[0]
            .properties
            .insert("state".into(), "closed".into());
        redigest(&mut properties_only);
        let forged_properties = db
            .apply_source_batch(&properties_only, PRODUCER, 400)
            .unwrap();
        assert_eq!(
            forged_properties.transaction.status,
            SourceBatchStatus::Quarantined
        );
        assert!(
            forged_properties.records[0]
                .reason
                .starts_with("source_revision_conflict:")
        );
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:1"));

        let mut tombstone_only = batch("cursor:1", "cursor:2", "batch-5");
        tombstone_only.records[0].deleted = true;
        redigest(&mut tombstone_only);
        let forged_tombstone = db
            .apply_source_batch(&tombstone_only, PRODUCER, 500)
            .unwrap();
        assert_eq!(
            forged_tombstone.transaction.status,
            SourceBatchStatus::Quarantined
        );
        assert!(
            forged_tombstone.records[0]
                .reason
                .contains("source_revision_conflict:"),
            "{}",
            forged_tombstone.records[0].reason
        );
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:1"));
    }

    #[test]
    fn github_source_identity_is_unique_across_graph_objects() {
        let db = db();
        let first = batch("", "cursor:1", "batch-1");
        db.apply_source_batch(&first, PRODUCER, 100).unwrap();

        let collision = Object {
            id: "ordinary:collision".into(),
            kind: "Issue".into(),
            name: "Conflicting ordinary object".into(),
            namespace: "acme".into(),
            external_id: first.records[0].source_id(),
            properties: HashMap::new(),
            created: 200,
            updated: 200,
        };
        assert!(db.create_object(&collision).is_err());
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:1"));
    }

    #[test]
    fn generic_mutations_cannot_modify_source_owned_objects() {
        let db = db();
        let first = batch("", "cursor:1", "batch-1");
        let first_result = db.apply_source_batch(&first, PRODUCER, 100).unwrap();
        let object_id = match &first_result.records[0].decision {
            SyncDecision::Upsert(object) => object.object_id.clone(),
            other => panic!("expected upsert, got {other:?}"),
        };
        let mut generic_update = db.get_object(&object_id).unwrap().unwrap();
        generic_update.name = "Generic overwrite".into();
        generic_update.updated = 150;
        assert!(db.update_object(&generic_update).is_err());
        assert!(db.delete_object(&object_id).is_err());

        let mut refresh = batch("cursor:1", "cursor:2", "batch-2");
        refresh.records[0].source_version = "node-v2".into();
        refresh.records[0].display_name = "Source-owned refresh".into();
        refresh.records[0].payload_digest =
            "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into();
        redigest(&mut refresh);
        db.apply_source_batch(&refresh, PRODUCER, 200).unwrap();
        let refreshed = db.get_object(&object_id).unwrap().unwrap();
        assert_eq!(refreshed.name, "Source-owned refresh");
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:2"));
    }

    #[test]
    fn tombstone_updates_the_same_object_id() {
        let db = db();
        let first = batch("", "cursor:1", "batch-1");
        let first_result = db.apply_source_batch(&first, PRODUCER, 100).unwrap();
        let first_id = match &first_result.records[0].decision {
            SyncDecision::Upsert(object) => object.object_id.clone(),
            other => panic!("expected upsert, got {other:?}"),
        };

        let mut deleted = batch("cursor:1", "cursor:2", "batch-2");
        deleted.records[0].deleted = true;
        deleted.records[0].source_version = "node-v2".into();
        redigest(&mut deleted);
        let deleted_result = db.apply_source_batch(&deleted, PRODUCER, 200).unwrap();
        let tombstoned = match &deleted_result.records[0].decision {
            SyncDecision::Tombstone(object) => object,
            other => panic!("expected tombstone, got {other:?}"),
        };
        assert_eq!(tombstoned.object_id, first_id);
        assert!(db.get_object(&first_id).unwrap().unwrap().properties["sync_tombstoned"] == "true");
        assert_eq!(checkpoint(&db).as_deref(), Some("cursor:2"));
    }

    #[test]
    fn commit_precondition_failure_aborts_open_without_checkpoint() {
        let db = db();
        let batch = batch("", "cursor:1", "batch-1");
        let prepared = PreparedBatch::new(&batch, &SourceBatchMapper::Github).unwrap();
        db.persist_source_batch_open(&batch, &prepared, 100, None)
            .unwrap();
        db.conn()
            .execute(
                "INSERT INTO sekai_objects
                    (id, kind, name, namespace, external_id, properties, created, updated)
                 VALUES (?1, 'Issue', 'foreign', 'acme', ?2, '{}', 101, 101)",
                params![
                    prepared.records[0].object.object_id,
                    prepared.records[0].source_id
                ],
            )
            .unwrap();

        assert!(
            db.apply_source_batch(&batch, PRODUCER, 200)
                .unwrap_err()
                .starts_with("ambiguous_identity_state:")
        );
        assert!(checkpoint(&db).is_none());
        let status: String = db
            .conn()
            .query_row(
                "SELECT status FROM sekai_source_batch_transactions
                 WHERE transaction_id=?1",
                params![prepared.transaction_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(status, "ABORTED");
        assert!(
            db.apply_source_batch(&batch, PRODUCER, 300)
                .unwrap_err()
                .starts_with("batch_aborted:")
        );
    }

    #[test]
    fn source_state_retrieval_and_runtime_dispatch_are_backend_neutral() {
        let runtime = RuntimeDb::memory();
        let batch = batch("", "cursor:1", "batch-1");
        runtime.apply_source_batch(&batch, PRODUCER, 100).unwrap();
        let state = runtime
            .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .unwrap();
        assert_eq!(state.binding.producer_identity, PRODUCER);
        assert_eq!(state.checkpoint.unwrap().cursor, "cursor:1");
        assert!(state.open_transaction.is_none());
        assert_eq!(
            state.last_result.unwrap().transaction.status,
            SourceBatchStatus::Committed
        );
        assert!(
            runtime
                .get_source_sync_state("acme", "acme/ops", OTHER_TYPE_DIGEST)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn additive_migration_creates_tables_and_preserves_old_objects() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("upgrade.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE sekai_objects (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    name TEXT NOT NULL,
                    namespace TEXT NOT NULL DEFAULT '',
                    external_id TEXT NOT NULL DEFAULT '',
                    properties TEXT NOT NULL DEFAULT '{}',
                    created INTEGER NOT NULL,
                    updated INTEGER NOT NULL
                 );
                 INSERT INTO sekai_objects
                    (id, kind, name, namespace, external_id, properties, created, updated)
                 VALUES ('legacy-object', 'component', 'legacy', 'acme', 'legacy', '{}', 1, 1);",
            )
            .unwrap();
        drop(connection);

        let db = SekaiDb::new(path.to_str().unwrap()).unwrap();
        assert!(db.get_object("legacy-object").unwrap().is_some());
        for table in [
            SOURCE_BINDINGS_TABLE,
            SOURCE_BATCHES_TABLE,
            SOURCE_IDENTITIES_TABLE,
            SOURCE_RESULTS_TABLE,
            SOURCE_CHECKPOINTS_TABLE,
            SOURCE_GENERATIONS_TABLE,
        ] {
            let exists: bool = db
                .conn()
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1
                     )",
                    params![table],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(exists, "missing migration table {table}");
        }
        for (table, column) in [
            (SOURCE_BATCHES_TABLE, "sync_generation"),
            (SOURCE_BATCHES_TABLE, "offset_start"),
            (SOURCE_BATCHES_TABLE, "offset_end"),
            (SOURCE_RESULTS_TABLE, "source_sequence"),
            (SOURCE_CHECKPOINTS_TABLE, "sync_generation"),
            (SOURCE_CHECKPOINTS_TABLE, "committed_offset"),
        ] {
            let exists: bool = db
                .conn()
                .query_row(
                    "SELECT EXISTS(
                        SELECT 1 FROM pragma_table_info(?1) WHERE name=?2
                     )",
                    params![table, column],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(exists, "missing migration column {table}.{column}");
        }
    }

    #[test]
    fn upgrades_sqlite_status_check_to_allow_quarantine() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("legacy-status.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE sekai_objects (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    name TEXT NOT NULL,
                    namespace TEXT NOT NULL DEFAULT '',
                    external_id TEXT NOT NULL DEFAULT '',
                    properties TEXT NOT NULL DEFAULT '{}',
                    created INTEGER NOT NULL,
                    updated INTEGER NOT NULL
                 );
                 CREATE TABLE sekai_source_bindings (
                    binding_id TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    producer_identity TEXT NOT NULL,
                    source TEXT NOT NULL,
                    source_instance TEXT NOT NULL,
                    family TEXT NOT NULL,
                    adapter_id TEXT NOT NULL,
                    adapter_version TEXT NOT NULL,
                    type_digest TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    active INTEGER NOT NULL CHECK(active IN (0, 1)),
                    updated_at_ms INTEGER NOT NULL,
                    UNIQUE(namespace, source, source_instance)
                 );
                 CREATE TABLE sekai_source_batch_transactions (
                    transaction_id TEXT PRIMARY KEY,
                    binding_id TEXT NOT NULL,
                    namespace TEXT NOT NULL,
                    producer_identity TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    batch_digest TEXT NOT NULL,
                    batch_json TEXT NOT NULL,
                    current_cursor TEXT NOT NULL,
                    proposed_next_cursor TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('OPEN', 'COMMITTED', 'ABORTED')),
                    outcome TEXT NOT NULL CHECK(outcome IN ('success', 'denial', 'unavailable')),
                    opened_at_ms INTEGER NOT NULL,
                    closed_at_ms INTEGER,
                    reason TEXT NOT NULL,
                    result_json TEXT NOT NULL DEFAULT '',
                    UNIQUE(namespace, producer_identity, idempotency_key),
                    FOREIGN KEY(binding_id) REFERENCES sekai_source_bindings(binding_id)
                 );",
            )
            .unwrap();
        drop(connection);

        let db = SekaiDb::new(path.to_str().unwrap()).unwrap();
        let sql: String = db
            .conn()
            .query_row(
                "SELECT sql FROM sqlite_master
                 WHERE type='table' AND name='sekai_source_batch_transactions'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(sql.contains("QUARANTINED"), "{sql}");

        let first = batch("", "cursor:1", "batch-1");
        let first = db.apply_source_batch(&first, PRODUCER, 100).unwrap();
        let mut conflicting = batch("cursor:1", "cursor:2", "batch-2");
        conflicting.records[0].type_name = "PullRequest".into();
        redigest(&mut conflicting);
        let quarantined = db.apply_source_batch(&conflicting, PRODUCER, 200).unwrap();
        assert_eq!(
            quarantined.transaction.status,
            SourceBatchStatus::Quarantined
        );
        assert!(!quarantined.checkpoint_advanced);

        // The upgraded table records the operation identity (#3087); rows
        // from before it report none.
        let third = batch("cursor:1", "cursor:3", "batch-3");
        let recorded = db
            .apply_source_batch_with_operation(&third, PRODUCER, 300, None, None, Some("op-up"))
            .unwrap();
        let ids = db
            .source_batch_operation_ids(
                "acme",
                &[
                    first.transaction.transaction_id.as_str(),
                    recorded.transaction.transaction_id.as_str(),
                ],
            )
            .unwrap();
        assert_eq!(
            ids,
            HashMap::from([(recorded.transaction.transaction_id.clone(), "op-up".into())])
        );
    }

    fn pager_alert_record() -> SourceRecord {
        SourceRecord {
            source: "synthetic.pager".into(),
            source_instance: "ops-local".into(),
            external_id: "42".into(),
            source_version: "alert-v1".into(),
            type_name: "Alert".into(),
            display_name: "checkout latency".into(),
            payload_digest: PAYLOAD_DIGEST.into(),
            properties: BTreeMap::from([("title".into(), "checkout latency".into())]),
            deleted: false,
            observed_at_ms: 10,
            source_sequence: None,
            payload: None,
            object_key: None,
        }
    }

    fn pager_alert_batch(digest: &str, key: &str) -> crate::sekai::object_sync::SourceBatch {
        use crate::sekai::object_sync::{
            ADAPTER_REGISTERED_OBJECT_SYNC, ADAPTER_REGISTERED_OBJECT_SYNC_VERSION, SourceBatch,
        };
        let mut batch = SourceBatch {
            contract_version: SOURCE_BATCH_VERSION.into(),
            namespace: "ops".into(),
            producer_identity: "connector/pager".into(),
            source: "synthetic.pager".into(),
            source_instance: "ops-local".into(),
            family: FAMILY_OBJECT_SYNC.into(),
            adapter_id: ADAPTER_REGISTERED_OBJECT_SYNC.into(),
            adapter_version: ADAPTER_REGISTERED_OBJECT_SYNC_VERSION.into(),
            type_digest: digest.into(),
            current_cursor: String::new(),
            proposed_next_cursor: "cursor:1".into(),
            idempotency_key: key.into(),
            batch_digest: String::new(),
            collected_at_ms: 20,
            records: vec![pager_alert_record()],
            delivery: None,
        };
        batch.batch_digest = batch.canonical_digest().unwrap();
        batch
    }

    fn batch_status_for(db: &RuntimeDb, key: &str) -> Option<String> {
        let RuntimeDb::Sqlite(db) = db else {
            panic!("expected sqlite runtime");
        };
        db.conn()
            .query_row(
                "SELECT status FROM sekai_source_batch_transactions
                 WHERE idempotency_key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .unwrap()
    }

    #[test]
    fn retire_between_catalog_read_and_open_fails_closed_without_durable_open() {
        use crate::sekai::source_type_descriptor::{
            register_source_type_descriptor, retire_source_type_descriptor,
            synthetic_pager_alert_v1,
        };

        let db = RuntimeDb::memory();
        let pager = synthetic_pager_alert_v1();
        register_source_type_descriptor(&db, "local", "ops", &pager, 10).unwrap();
        let batch = pager_alert_batch(&pager.digest, "retire-before-open");
        AFTER_SOURCE_BATCH_MAPPER.with(|cell| {
            let db = db.clone();
            let digest = pager.digest.clone();
            *cell.borrow_mut() = Some(Box::new(move || {
                retire_source_type_descriptor(&db, "local", "ops", &digest, 20).unwrap();
            }));
        });

        let err = db
            .apply_source_batch(&batch, "connector/pager", 100)
            .unwrap_err();
        assert!(err.starts_with("unbound_type_revision:"), "{err}");
        assert!(
            db.get_source_sync_state("ops", "ops-local", &pager.digest)
                .unwrap()
                .is_none()
        );
        assert_eq!(batch_status_for(&db, "retire-before-open"), None);
    }

    #[test]
    fn retire_between_open_and_commit_aborts_without_checkpoint_advance() {
        use crate::sekai::source_type_descriptor::{
            register_source_type_descriptor, retire_source_type_descriptor,
            synthetic_pager_alert_v1,
        };

        let db = RuntimeDb::memory();
        let pager = synthetic_pager_alert_v1();
        register_source_type_descriptor(&db, "local", "ops", &pager, 10).unwrap();
        let batch = pager_alert_batch(&pager.digest, "retire-before-commit");
        AFTER_SOURCE_BATCH_OPEN.with(|cell| {
            let db = db.clone();
            let digest = pager.digest.clone();
            *cell.borrow_mut() = Some(Box::new(move || {
                retire_source_type_descriptor(&db, "local", "ops", &digest, 20).unwrap();
            }));
        });

        let err = db
            .apply_source_batch(&batch, "connector/pager", 100)
            .unwrap_err();
        assert!(err.starts_with("unbound_type_revision:"), "{err}");
        let state = db
            .get_source_sync_state("ops", "ops-local", &pager.digest)
            .unwrap()
            .expect("open creates a binding before the aborted commit");
        assert!(state.checkpoint.is_none());
        assert!(state.open_transaction.is_none());
        assert_eq!(
            batch_status_for(&db, "retire-before-commit").as_deref(),
            Some("ABORTED")
        );
    }

    #[test]
    fn committed_registered_replay_survives_later_retire() {
        use crate::sekai::source_type_descriptor::{
            register_source_type_descriptor, retire_source_type_descriptor,
            synthetic_pager_alert_v1,
        };

        let db = RuntimeDb::memory();
        let pager = synthetic_pager_alert_v1();
        register_source_type_descriptor(&db, "local", "ops", &pager, 10).unwrap();
        let batch = pager_alert_batch(&pager.digest, "replay-after-retire");
        let admitted = db
            .apply_source_batch(&batch, "connector/pager", 100)
            .unwrap();
        assert_eq!(admitted.transaction.status, SourceBatchStatus::Committed);
        retire_source_type_descriptor(&db, "local", "ops", &pager.digest, 20).unwrap();
        let replayed = db
            .apply_source_batch(&batch, "connector/pager", 300)
            .unwrap();
        assert_eq!(replayed.transaction.status, SourceBatchStatus::Committed);
        assert_eq!(
            replayed.transaction.transaction_id,
            admitted.transaction.transaction_id
        );
        assert_eq!(
            db.get_source_sync_state("ops", "ops-local", &pager.digest)
                .unwrap()
                .unwrap()
                .checkpoint
                .unwrap()
                .cursor,
            "cursor:1"
        );
    }

    fn issue_object_id() -> String {
        object_id_for(TYPE_DIGEST, &source_id(SOURCE_GITHUB, "acme/ops", "12"))
    }

    fn sqlite_dataset_row_count(db: &RuntimeDb, dataset_id: &str) -> i64 {
        let RuntimeDb::Sqlite(db) = db else {
            panic!("expected sqlite runtime");
        };
        db.conn()
            .query_row(
                "SELECT COUNT(*) FROM sekai_dataset_rows WHERE dataset_id=?1",
                params![dataset_id],
                |row| row.get(0),
            )
            .unwrap()
    }

    #[test]
    fn order_committed_source_batches_follows_cursor_chain() {
        let jsons = super::order_committed_source_batch_jsons(vec![
            super::CommittedSourceBatchRow {
                current_cursor: "c2".into(),
                proposed_next_cursor: "c3".into(),
                batch_json: "second".into(),
            },
            super::CommittedSourceBatchRow {
                current_cursor: String::new(),
                proposed_next_cursor: "c2".into(),
                batch_json: "first".into(),
            },
            super::CommittedSourceBatchRow {
                current_cursor: "c3".into(),
                proposed_next_cursor: String::new(),
                batch_json: "third".into(),
            },
        ]);
        assert_eq!(jsons, vec!["first", "second", "third"]);
    }

    #[test]
    fn source_dataset_land_kinds_unions_historical_kinds() {
        let current =
            PreparedBatch::new(&batch("", "cursor:1", "live"), &SourceBatchMapper::Github).unwrap();
        let mut historical = batch("", "cursor:h", "history");
        historical.records[0].type_name = "PullRequest".into();
        historical.records[0].external_id = "99".into();
        redigest(&mut historical);
        let kinds = super::source_dataset_land_kinds(
            &SourceBatchMapper::Github,
            &current.records,
            vec![serde_json::to_string(&historical).unwrap()],
        )
        .unwrap();
        assert_eq!(kinds, vec!["Issue".to_string(), "PullRequest".to_string()]);
    }

    #[test]
    fn from_committed_accepts_legacy_payload_source_id() {
        let mut historical = batch("", "cursor:h", "legacy-source-id");
        historical.records[0]
            .properties
            .insert("source_id".into(), "legacy".into());
        redigest(&mut historical);
        PreparedBatch::from_committed(&historical, &SourceBatchMapper::Github).unwrap();
        assert_eq!(
            PreparedBatch::new(&historical, &SourceBatchMapper::Github)
                .unwrap_err()
                .code(),
            Some("reserved_property")
        );
        assert_eq!(
            PreparedBatch::for_apply(&historical, &SourceBatchMapper::Github, None)
                .unwrap_err()
                .code(),
            Some("reserved_property")
        );
        PreparedBatch::for_apply(
            &historical,
            &SourceBatchMapper::Github,
            Some(SourceBatchStatus::Committed),
        )
        .unwrap();
        PreparedBatch::for_apply(
            &historical,
            &SourceBatchMapper::Github,
            Some(SourceBatchStatus::Open),
        )
        .unwrap();
        assert_eq!(
            PreparedBatch::for_apply(
                &historical,
                &SourceBatchMapper::Github,
                Some(SourceBatchStatus::Aborted),
            )
            .unwrap_err()
            .code(),
            Some("reserved_property")
        );
    }

    #[test]
    fn issue_only_land_backfills_unlanded_pull_request_history() {
        let db = RuntimeDb::memory();
        db.apply_source_batch(&batch("", "cursor:1", "issue-first"), PRODUCER, 100)
            .unwrap();
        let binding_id = db
            .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .unwrap()
            .binding
            .binding_id;
        let mut historical = batch("cursor:1", "cursor:2", "old-pr-history");
        historical.records[0].type_name = "PullRequest".into();
        historical.records[0].external_id = "99".into();
        historical.records[0].display_name = "Bounded pr".into();
        historical.records[0]
            .properties
            .insert("title".into(), "Bounded pr".into());
        redigest(&mut historical);
        {
            let RuntimeDb::Sqlite(sqlite) = &db else {
                panic!("expected sqlite runtime");
            };
            sqlite
                .conn()
                .execute(
                    "INSERT INTO sekai_source_batch_transactions (
                        transaction_id, binding_id, namespace, producer_identity, idempotency_key,
                        batch_digest, batch_json, current_cursor, proposed_next_cursor, status,
                        outcome, opened_at_ms, closed_at_ms, reason, result_json, contract_version,
                        dataset_landed
                     ) VALUES (?1, ?2, 'acme', ?3, 'old-pr-history', ?4, ?5, ?6, ?7,
                               'COMMITTED', 'success', 50, 50, '', '', ?8, 0)",
                    params![
                        "tx-old-pr-history",
                        binding_id,
                        PRODUCER,
                        historical.batch_digest,
                        serde_json::to_string(&historical).unwrap(),
                        historical.current_cursor,
                        historical.proposed_next_cursor,
                        historical.contract_version,
                    ],
                )
                .unwrap();
        }
        let mut next = batch("cursor:1", "cursor:2", "issue-next");
        next.records[0].external_id = "13".into();
        next.records[0].source_version = "node-v2".into();
        redigest(&mut next);
        db.apply_source_batch(&next, PRODUCER, 200).unwrap();
        let pr_dataset =
            crate::db::source_batch_dataset::binding_dataset_id(&binding_id, "PullRequest");
        assert_eq!(sqlite_dataset_row_count(&db, &pr_dataset), 1);
        assert!(
            db.get_object_type_datasource("acme", "PullRequest")
                .unwrap()
                .is_some()
        );
        let RuntimeDb::Sqlite(sqlite) = &db else {
            panic!("expected sqlite runtime");
        };
        let landed: i64 = sqlite
            .conn()
            .query_row(
                "SELECT dataset_landed FROM sekai_source_batch_transactions
                 WHERE transaction_id=?1",
                params!["tx-old-pr-history"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(landed, 1);
    }

    #[test]
    fn source_batch_lands_dataset_and_derives_index_members() {
        let db = RuntimeDb::memory();
        let admitted = db
            .apply_source_batch(&batch("", "cursor:1", "land-dataset"), PRODUCER, 100)
            .unwrap();
        assert_eq!(admitted.transaction.status, SourceBatchStatus::Committed);
        let state = db
            .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .unwrap();
        let dataset_id =
            crate::db::source_batch_dataset::binding_dataset_id(&state.binding.binding_id, "Issue");
        assert_eq!(sqlite_dataset_row_count(&db, &dataset_id), 1);
        let datasource = db
            .get_object_type_datasource("acme", "Issue")
            .unwrap()
            .expect("auto-registered datasource");
        assert_eq!(datasource.dataset_id, dataset_id);
        assert_eq!(datasource.key_column, "source_id");
        assert!(!datasource.property_mapping.contains_key("sync_source"));
        assert_eq!(
            datasource.property_mapping.get("title").map(String::as_str),
            Some("title")
        );
        let members = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].object_id, issue_object_id());
        assert_eq!(
            members[0]
                .properties
                .get("title")
                .and_then(crate::sekai::object_schema::PropertyValue::as_str),
            Some("Bounded sync")
        );
        let object = db.get_object(&issue_object_id()).unwrap().unwrap();
        assert_eq!(
            object.properties.get("title").map(String::as_str),
            Some("Bounded sync")
        );
    }

    #[test]
    fn rematerialize_skips_identity_of_another_kind() {
        let db = RuntimeDb::memory();
        db.apply_source_batch(&batch("", "cursor:1", "kind-fence"), PRODUCER, 100)
            .unwrap();
        let issue_id = issue_object_id();
        let before = db.get_object(&issue_id).unwrap().unwrap();
        let source_key = source_id(SOURCE_GITHUB, "acme/ops", "12");
        db.create_dataset(&crate::sekai::dataset::Dataset {
            id: "ds-customer-collision".into(),
            name: "customers".into(),
            columns: vec![
                crate::sekai::dataset::ColumnDef {
                    name: "source_id".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
                crate::sekai::dataset::ColumnDef {
                    name: "hidden".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
                crate::sekai::dataset::ColumnDef {
                    name: "region".into(),
                    col_type: "string".into(),
                    classification: "public".into(),
                },
            ],
            object_id: String::new(),
            created: 1,
            partition_keys: Vec::new(),
        })
        .unwrap();
        db.append_rows(
            "ds-customer-collision",
            &[HashMap::from([
                ("source_id".into(), source_key),
                ("hidden".into(), "0".into()),
                ("region".into(), "eu".into()),
            ])],
        )
        .unwrap();
        db.register_object_type_datasource(
            &crate::sekai::object_type_index::ObjectTypeDatasource {
                contract_version: crate::sekai::object_type_index::CONTRACT_VERSION.into(),
                namespace: "acme".into(),
                kind: "Customer".into(),
                definition_digest: TYPE_DIGEST.into(),
                dataset_id: "ds-customer-collision".into(),
                key_column: "source_id".into(),
                property_mapping: BTreeMap::from([("region".into(), "region".into())]),
                hidden_column: "hidden".into(),
                edits_only: false,
                conflict_rule: String::new(),
                source_timestamp_property: String::new(),
            }
            .prepare()
            .unwrap(),
            200,
        )
        .unwrap();
        db.apply_object_type_index("acme", "Customer", true, 300)
            .unwrap();
        let after = db.get_object(&issue_id).unwrap().unwrap();
        assert_eq!(after.properties, before.properties);
        let members = db
            .list_visible_index_members(
                "acme",
                "Customer",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert_eq!(members.len(), 1);
        assert_ne!(members[0].object_id, issue_id);
    }

    #[test]
    fn mapping_change_full_rebuild_updates_objects_without_source_reread() {
        let db = RuntimeDb::memory();
        db.apply_source_batch(&batch("", "cursor:1", "map-change"), PRODUCER, 100)
            .unwrap();
        let mut datasource = db
            .get_object_type_datasource("acme", "Issue")
            .unwrap()
            .expect("auto-registered datasource");
        datasource.property_mapping.remove("title");
        datasource
            .property_mapping
            .insert("headline".into(), "title".into());
        db.register_object_type_datasource(&datasource, 200)
            .unwrap();
        db.apply_object_type_index("acme", "Issue", true, 300)
            .unwrap();
        let members = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert_eq!(
            members[0]
                .properties
                .get("headline")
                .and_then(crate::sekai::object_schema::PropertyValue::as_str),
            Some("Bounded sync")
        );
        assert!(!members[0].properties.contains_key("title"));
        let object = db.get_object(&issue_object_id()).unwrap().unwrap();
        assert_eq!(
            object.properties.get("headline").map(String::as_str),
            Some("Bounded sync")
        );
        assert!(!object.properties.contains_key("title"));
        let changes = db.list_object_changes(&issue_object_id(), 100, 0).unwrap();
        assert!(changes.iter().any(|change| {
            change.field == "properties.headline" && change.new_value == "Bounded sync"
        }));
        let mut next = batch("cursor:1", "cursor:2", "map-follow");
        next.records[0].source_version = "node-v2".into();
        redigest(&mut next);
        db.apply_source_batch(&next, PRODUCER, 400).unwrap();
        let object = db.get_object(&issue_object_id()).unwrap().unwrap();
        assert_eq!(
            object.properties.get("headline").map(String::as_str),
            Some("Bounded sync")
        );
        assert!(!object.properties.contains_key("title"));
    }

    fn v3_snapshot_with_payload(key: &str, payload: &str, deleted: bool) -> SourceBatch {
        let mut batch = snapshot_batch("", "cursor:1", key, 1, true, Some(40));
        batch.contract_version = SOURCE_BATCH_V3_VERSION.into();
        batch.records[0].deleted = deleted;
        batch.records[0].payload = Some(payload.into());
        batch.records[0].payload_digest =
            format!("sha256:{:x}", Sha256::digest(payload.as_bytes()));
        redigest(&mut batch);
        batch
    }

    fn sqlite_dataset_row_maps(db: &RuntimeDb, dataset_id: &str) -> Vec<HashMap<String, String>> {
        let RuntimeDb::Sqlite(db) = db else {
            panic!("expected sqlite runtime");
        };
        let conn = db.conn();
        let mut stmt = conn
            .prepare("SELECT data FROM sekai_dataset_rows WHERE dataset_id=?1 ORDER BY id")
            .unwrap();
        stmt.query_map(params![dataset_id], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|data| serde_json::from_str(&data.unwrap()).unwrap())
            .collect()
    }

    #[test]
    fn mapping_adds_property_from_retained_payload_on_full_rebuild() {
        let payload = r#"{"state":"open","title":"Bounded sync","body":"from payload"}"#;
        let db = RuntimeDb::memory();
        db.apply_source_batch(
            &v3_snapshot_with_payload("payload-map", payload, false),
            PRODUCER,
            100,
        )
        .unwrap();
        let object = db.get_object(&issue_object_id()).unwrap().unwrap();
        assert!(!object.properties.contains_key("body"));
        let mut datasource = db
            .get_object_type_datasource("acme", "Issue")
            .unwrap()
            .expect("auto-registered datasource");
        datasource
            .property_mapping
            .insert("body".into(), "body".into());
        db.register_object_type_datasource(&datasource, 200)
            .unwrap();
        db.apply_object_type_index("acme", "Issue", true, 300)
            .unwrap();
        let members = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert_eq!(
            members[0]
                .properties
                .get("body")
                .and_then(crate::sekai::object_schema::PropertyValue::as_str),
            Some("from payload")
        );
        let object = db.get_object(&issue_object_id()).unwrap().unwrap();
        assert_eq!(
            object.properties.get("body").map(String::as_str),
            Some("from payload")
        );
    }

    #[test]
    fn oversize_payload_is_refused_without_truncation() {
        let payload = "x".repeat(MAX_SOURCE_PAYLOAD_BYTES + 1);
        let db = RuntimeDb::memory();
        let error = db
            .apply_source_batch(
                &v3_snapshot_with_payload("payload-oversize", &payload, false),
                PRODUCER,
                100,
            )
            .unwrap_err();
        assert!(error.starts_with("payload_bounds:"), "{error}");
        assert!(!error.contains("truncat"));
        assert!(
            db.get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn hidden_record_payload_is_not_readable_through_visible_calls() {
        let payload = r#"{"state":"open","title":"Bounded sync","extra":"hidden-payload-xyz"}"#;
        let db = RuntimeDb::memory();
        db.apply_source_batch(
            &v3_snapshot_with_payload("payload-hidden", payload, true),
            PRODUCER,
            100,
        )
        .unwrap();
        let members = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert!(members.is_empty());
        let object = db.get_object(&issue_object_id()).unwrap().unwrap();
        assert!(
            !object
                .properties
                .values()
                .any(|value| value.contains("hidden-payload-xyz"))
        );
        assert!(!object.properties.contains_key("source_payload"));
        assert!(!object.properties.contains_key("extra"));
        let mapping = db
            .get_object_type_datasource("acme", "Issue")
            .unwrap()
            .unwrap()
            .property_mapping;
        assert!(!mapping.contains_key("source_payload"));
    }

    #[test]
    fn deleting_the_landed_row_removes_the_payload() {
        let payload = r#"{"state":"open","title":"Bounded sync","body":"delete-me-payload"}"#;
        let db = RuntimeDb::memory();
        db.apply_source_batch(
            &v3_snapshot_with_payload("payload-delete", payload, false),
            PRODUCER,
            100,
        )
        .unwrap();
        let state = db
            .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .unwrap();
        let dataset_id =
            crate::db::source_batch_dataset::binding_dataset_id(&state.binding.binding_id, "Issue");
        let rows = sqlite_dataset_row_maps(&db, &dataset_id);
        assert!(rows.iter().any(
            |row| row.get(crate::db::source_batch_dataset::PAYLOAD_COLUMN)
                == Some(&payload.to_string())
        ));
        let RuntimeDb::Sqlite(sqlite) = &db else {
            panic!("expected sqlite runtime");
        };
        sqlite
            .conn()
            .execute(
                "DELETE FROM sekai_dataset_rows WHERE dataset_id=?1",
                params![dataset_id],
            )
            .unwrap();
        assert!(sqlite_dataset_row_maps(&db, &dataset_id).is_empty());
        let remaining: i64 = sqlite
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM sekai_dataset_rows WHERE data LIKE ?1",
                params!["%delete-me-payload%"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 0);
        let object = db.get_object(&issue_object_id()).unwrap().unwrap();
        assert!(
            !object
                .properties
                .values()
                .any(|value| value.contains("delete-me-payload"))
        );
    }

    fn source_record(
        db: &RuntimeDb,
    ) -> Option<crate::db::object_source_record::ObjectSourceRecord> {
        let object = db.get_object(&issue_object_id()).unwrap().unwrap();
        crate::db::object_source_record::object_source_record(
            db,
            &object.id,
            &object.namespace,
            &object.kind,
            &object.properties,
        )
        .unwrap()
    }

    #[test]
    fn source_record_returns_the_retained_payload_of_a_v3_record() {
        let payload = r#"{"state":"open","title":"Bounded sync","unmapped":"kept"}"#;
        let db = RuntimeDb::memory();
        db.apply_source_batch(
            &v3_snapshot_with_payload("record-v3", payload, false),
            PRODUCER,
            100,
        )
        .unwrap();
        let record = source_record(&db).expect("synced object has a source record");
        assert_eq!(record.source, SOURCE_GITHUB);
        assert_eq!(record.source_instance, "acme/ops");
        assert_eq!(record.source_id, source_id(SOURCE_GITHUB, "acme/ops", "12"));
        assert!(!record.source_version.is_empty());
        assert_eq!(
            record.payload_digest,
            format!("sha256:{:x}", Sha256::digest(payload.as_bytes()))
        );
        assert_eq!(record.payload.as_deref(), Some(payload));
        assert!(!record.hidden);
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for a TLS PostgreSQL server the test may create databases on"]
    fn postgres_source_record_returns_the_retained_payload_of_a_v3_record() {
        let payload = r#"{"state":"open","title":"Bounded sync","unmapped":"kept"}"#;
        let scratch = crate::db::postgres::ScratchDatabase::create();
        let db = RuntimeDb::Postgres(std::sync::Arc::new(scratch.connect()));
        db.apply_source_batch(
            &v3_snapshot_with_payload("record-v3-pg", payload, false),
            PRODUCER,
            100,
        )
        .unwrap();
        let record = source_record(&db).expect("synced object has a source record");
        assert_eq!(record.payload.as_deref(), Some(payload));
        assert!(!record.hidden);
    }

    /// A snapshot of three records whose object keys sort differently in
    /// byte order than in a locale collation, plus one record without a key.
    fn keyed_snapshot(key: &str) -> SourceBatch {
        let mut batch = snapshot_batch("", "cursor:1", key, 1, true, Some(40));
        let keyed = [
            ("12", Some("b/z.csv")),
            ("13", Some("B/a.csv")),
            ("14", Some("\u{e9}/a.csv")),
            ("15", None),
        ];
        batch.records = keyed
            .into_iter()
            .map(|(external_id, object_key)| SourceRecord {
                external_id: external_id.into(),
                object_key: object_key.map(Into::into),
                ..record()
            })
            .collect();
        redigest(&mut batch);
        batch
    }

    /// The stored object keys of `acme`, ordered by the column, and how many
    /// identities carry none.
    fn stored_object_keys(db: &RuntimeDb) -> (Vec<String>, i64) {
        const KEYS: &str = "SELECT object_key FROM sekai_source_identities
             WHERE namespace='acme' AND object_key IS NOT NULL ORDER BY object_key";
        const UNKEYED: &str = "SELECT COUNT(*) FROM sekai_source_identities
             WHERE namespace='acme' AND object_key IS NULL";
        match db {
            RuntimeDb::Sqlite(db) => {
                let conn = db.conn();
                let mut keys = conn.prepare(KEYS).unwrap();
                let keys = keys
                    .query_map([], |row| row.get(0))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                (keys, conn.query_row(UNKEYED, [], |row| row.get(0)).unwrap())
            }
            RuntimeDb::Postgres(db) => {
                let mut conn = db.connection().unwrap();
                let keys = conn
                    .query(KEYS, &[])
                    .unwrap()
                    .iter()
                    .map(|row| row.get(0))
                    .collect();
                (keys, conn.query_one(UNKEYED, &[]).unwrap().get(0))
            }
        }
    }

    /// Byte order puts uppercase before lowercase and the two-byte `é`
    /// last; a locale collation would not.
    fn assert_object_keys_stored_in_byte_order(db: &RuntimeDb) {
        db.apply_source_batch(&keyed_snapshot("keyed"), PRODUCER, 100)
            .unwrap();
        assert_eq!(
            stored_object_keys(db),
            (
                vec!["B/a.csv".into(), "b/z.csv".into(), "\u{e9}/a.csv".into()],
                1
            )
        );
    }

    #[test]
    fn object_keys_are_stored_beside_identities_in_byte_order() {
        assert_object_keys_stored_in_byte_order(&RuntimeDb::memory());
    }

    #[test]
    #[ignore = "requires SEKAI_TEST_POSTGRES_URL for a TLS PostgreSQL server the test may create databases on"]
    fn postgres_object_keys_are_stored_beside_identities_in_byte_order() {
        let scratch = crate::db::postgres::ScratchDatabase::create();
        let db = RuntimeDb::Postgres(std::sync::Arc::new(scratch.connect()));
        assert_object_keys_stored_in_byte_order(&db);
    }

    #[test]
    fn sqlite_store_without_object_keys_gains_the_column_and_index() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("before-object-key.sqlite");
        let db = SekaiDb::new(path.to_str().unwrap()).unwrap();
        db.apply_source_batch(&batch("", "cursor:1", "unkeyed"), PRODUCER, 100)
            .unwrap();
        // Return the table to the shape a store had before object keys.
        db.conn()
            .execute_batch(
                "DROP INDEX idx_sekai_source_identities_object_key;
                 ALTER TABLE sekai_source_identities DROP COLUMN object_key;",
            )
            .unwrap();
        drop(db);

        let db = RuntimeDb::Sqlite(std::sync::Arc::new(
            SekaiDb::new(path.to_str().unwrap()).unwrap(),
        ));
        assert_eq!(stored_object_keys(&db), (Vec::new(), 1));
        let RuntimeDb::Sqlite(sqlite) = &db else {
            unreachable!()
        };
        let index: String = sqlite
            .conn()
            .query_row(
                "SELECT sql FROM sqlite_master WHERE name='idx_sekai_source_identities_object_key'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(index.contains("object_key COLLATE BINARY"), "{index}");
    }

    #[test]
    fn source_record_without_a_retained_payload_says_so() {
        let db = RuntimeDb::memory();
        db.apply_source_batch(
            &snapshot_batch("", "cursor:1", "record-v2", 1, true, Some(40)),
            PRODUCER,
            100,
        )
        .unwrap();
        let record = source_record(&db).expect("v2 object still has a source record");
        assert_eq!(record.payload, None);
        assert!(!record.hidden);
    }

    #[test]
    fn source_record_of_a_tombstone_is_hidden() {
        let db = RuntimeDb::memory();
        db.apply_source_batch(
            &v3_snapshot_with_payload("record-gone", r#"{"title":"gone"}"#, true),
            PRODUCER,
            100,
        )
        .unwrap();
        assert!(source_record(&db).unwrap().hidden);
    }

    #[test]
    fn copied_sync_properties_do_not_reach_another_objects_record() {
        let db = RuntimeDb::memory();
        db.apply_source_batch(
            &v3_snapshot_with_payload("record-forged", r#"{"title":"secret"}"#, false),
            PRODUCER,
            100,
        )
        .unwrap();
        // Ordinary object writes may carry sync_* keys; only the id the
        // binding derives ties an object to its landed row.
        let synced = db.get_object(&issue_object_id()).unwrap().unwrap();
        let read = |object_id: &str, properties: &HashMap<String, String>| {
            crate::db::object_source_record::object_source_record(
                &db, object_id, "acme", "Issue", properties,
            )
            .unwrap()
        };
        assert_eq!(read("forged-copy", &synced.properties), None);
        let plain = HashMap::from([("title".to_string(), "plain".to_string())]);
        assert_eq!(read(&synced.id, &plain), None);
    }

    #[test]
    fn mapping_change_same_source_version_refresh_succeeds() {
        let db = RuntimeDb::memory();
        db.apply_source_batch(&batch("", "cursor:1", "map-same-ver"), PRODUCER, 100)
            .unwrap();
        let mut datasource = db
            .get_object_type_datasource("acme", "Issue")
            .unwrap()
            .expect("auto-registered datasource");
        datasource.property_mapping.remove("title");
        datasource
            .property_mapping
            .insert("headline".into(), "title".into());
        db.register_object_type_datasource(&datasource, 200)
            .unwrap();
        db.apply_object_type_index("acme", "Issue", true, 300)
            .unwrap();
        let refresh = batch("cursor:1", "cursor:2", "map-same-ver-refresh");
        let result = db.apply_source_batch(&refresh, PRODUCER, 400).unwrap();
        assert_eq!(result.transaction.status, SourceBatchStatus::Committed);
        let object = db.get_object(&issue_object_id()).unwrap().unwrap();
        assert_eq!(
            object.properties.get("headline").map(String::as_str),
            Some("Bounded sync")
        );
        assert!(!object.properties.contains_key("title"));
    }

    #[test]
    fn identity_mapping_unions_new_columns_across_batches() {
        let db = RuntimeDb::memory();
        db.apply_source_batch(&batch("", "cursor:1", "union-1"), PRODUCER, 100)
            .unwrap();
        let mut second = batch("cursor:1", "cursor:2", "union-2");
        second.records[0].external_id = "13".into();
        second.records[0].source_version = "node-v2".into();
        second.records[0].display_name = "Other".into();
        second.records[0].properties = BTreeMap::from([("body".into(), "details".into())]);
        redigest(&mut second);
        db.apply_source_batch(&second, PRODUCER, 200).unwrap();
        let mapping = db
            .get_object_type_datasource("acme", "Issue")
            .unwrap()
            .unwrap()
            .property_mapping;
        assert_eq!(mapping.get("title").map(String::as_str), Some("title"));
        assert_eq!(mapping.get("body").map(String::as_str), Some("body"));
    }

    #[test]
    fn identity_mapping_expansion_keeps_operator_conflict_rule() {
        let db = RuntimeDb::memory();
        db.apply_source_batch(&batch("", "cursor:1", "keep-rule-1"), PRODUCER, 100)
            .unwrap();
        let mut datasource = db
            .get_object_type_datasource("acme", "Issue")
            .unwrap()
            .unwrap();
        datasource.conflict_rule = "newest_wins".into();
        datasource.source_timestamp_property = "observed_at".into();
        db.register_object_type_datasource(&datasource, 150)
            .unwrap();
        let mut second = batch("cursor:1", "cursor:2", "keep-rule-2");
        second.records[0].external_id = "13".into();
        second.records[0].source_version = "node-v2".into();
        second.records[0].properties = BTreeMap::from([("body".into(), "details".into())]);
        redigest(&mut second);
        db.apply_source_batch(&second, PRODUCER, 200).unwrap();
        let stored = db
            .get_object_type_datasource("acme", "Issue")
            .unwrap()
            .unwrap();
        assert_eq!(stored.conflict_rule, "newest_wins");
        assert_eq!(stored.source_timestamp_property, "observed_at");
        assert_eq!(
            stored.property_mapping.get("body").map(String::as_str),
            Some("body")
        );
    }

    fn property_def(name: &str, prop_type: PropertyType) -> PropertyDef {
        PropertyDef {
            name: name.into(),
            prop_type,
            required: false,
            description: String::new(),
            enum_values: if name == "status" {
                vec!["open".into(), "closed".into()]
            } else {
                Vec::new()
            },
            link_kind: String::new(),
            compute_expr: String::new(),
            classification: default_property_classification(),
            struct_fields: if name == "meta" {
                vec![crate::sekai::object_schema::StructFieldDef {
                    name: "label".into(),
                    prop_type: PropertyType::String,
                    required: true,
                    description: String::new(),
                    enum_values: Vec::new(),
                }]
            } else {
                Vec::new()
            },
            series_dataset: String::new(),
        }
    }

    #[test]
    fn apply_source_batch_coerces_typed_properties_and_refuses_unfit() {
        let db = RuntimeDb::memory();
        db.upsert_object_type(&ObjectType {
            kind: "Issue".into(),
            description: String::new(),
            properties: vec![
                property_def("state", PropertyType::String),
                property_def("title", PropertyType::String),
                property_def("count", PropertyType::Int),
                property_def("ratio", PropertyType::Float),
                property_def("ok", PropertyType::Bool),
                property_def("status", PropertyType::Enum),
                property_def("when", PropertyType::Timestamp),
                property_def("assignee", PropertyType::Link),
                property_def("meta", PropertyType::Struct),
            ],
            is_builtin: false,
            implements: Vec::new(),
        })
        .unwrap();
        let mut first = batch("", "cursor:1", "typed-props");
        first.records[0]
            .properties
            .insert("count".into(), "12".into());
        first.records[0]
            .properties
            .insert("ratio".into(), "12".into());
        first.records[0]
            .properties
            .insert("ok".into(), "true".into());
        first.records[0]
            .properties
            .insert("status".into(), "open".into());
        first.records[0]
            .properties
            .insert("when".into(), "1970-01-01T00:00:00.100Z".into());
        first.records[0]
            .properties
            .insert("assignee".into(), "user:1".into());
        first.records[0].properties.insert(
            "meta".into(),
            PropertyValue::Struct(BTreeMap::from([("label".into(), "x".into())])),
        );
        redigest(&mut first);
        db.apply_source_batch(&first, PRODUCER, 100).unwrap();
        let members = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert_eq!(members.len(), 1);
        let properties = &members[0].properties;
        assert_eq!(properties.get("count"), Some(&PropertyValue::Int(12)));
        assert_eq!(properties.get("ratio"), Some(&PropertyValue::Float(12.0)));
        assert_eq!(properties.get("ok"), Some(&PropertyValue::Bool(true)));
        assert_eq!(
            properties.get("status"),
            Some(&PropertyValue::String("open".into()))
        );
        assert_eq!(properties.get("when"), Some(&PropertyValue::Int(100)));
        assert_eq!(
            properties.get("assignee"),
            Some(&PropertyValue::String("user:1".into()))
        );
        assert_eq!(
            properties.get("meta"),
            Some(&PropertyValue::Struct(BTreeMap::from([(
                "label".into(),
                PropertyValue::String("x".into())
            )])))
        );
        let RuntimeDb::Sqlite(store) = &db else {
            panic!("expected sqlite runtime");
        };
        let stored_json: String = store
            .conn()
            .query_row(
                "SELECT batch_json FROM sekai_source_batch_transactions
                 WHERE idempotency_key=?1",
                params!["typed-props"],
                |row| row.get(0),
            )
            .unwrap();
        let stored_batch: SourceBatch = serde_json::from_str(&stored_json).unwrap();
        assert_eq!(stored_batch.batch_digest, first.batch_digest);
        assert_eq!(
            stored_batch.records[0].properties.get("count"),
            Some(&PropertyValue::String("12".into()))
        );
        let filtered = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery {
                    filters: vec![crate::sekai::dataset::RowFilter {
                        column: "count".into(),
                        op: "gte".into(),
                        value: "10".into(),
                    }],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(filtered.len(), 1);
        let equal = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery {
                    filters: vec![crate::sekai::dataset::RowFilter {
                        column: "count".into(),
                        op: "eq".into(),
                        value: "12".into(),
                    }],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(equal.len(), 1);
        let integral_float = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery {
                    filters: vec![crate::sekai::dataset::RowFilter {
                        column: "ratio".into(),
                        op: "eq".into(),
                        value: "12".into(),
                    }],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(integral_float.len(), 1);
        let truthy = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery {
                    filters: vec![crate::sekai::dataset::RowFilter {
                        column: "ok".into(),
                        op: "eq".into(),
                        value: "true".into(),
                    }],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(truthy.len(), 1);
        let missed = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery {
                    filters: vec![crate::sekai::dataset::RowFilter {
                        column: "count".into(),
                        op: "gt".into(),
                        value: "12".into(),
                    }],
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(missed.is_empty());
        let mut bad = first.clone();
        bad.idempotency_key = "typed-bad".into();
        bad.records[0]
            .properties
            .insert("count".into(), "nope".into());
        redigest(&mut bad);
        let error = db.apply_source_batch(&bad, PRODUCER, 200).unwrap_err();
        assert!(error.contains("count"), "{error}");
        assert!(error.contains("invalid_property_value"), "{error}");
        let mut secret = first.clone();
        secret.idempotency_key = "typed-secret".into();
        secret.current_cursor = first.proposed_next_cursor.clone();
        secret.proposed_next_cursor = "cursor:secret".into();
        secret.records[0].properties.insert(
            "meta".into(),
            PropertyValue::String(r#"{"password":"ordinary-secret","label":"x"}"#.into()),
        );
        redigest(&mut secret);
        let error = db.apply_source_batch(&secret, PRODUCER, 210).unwrap_err();
        assert!(error.contains("secret_like_text"), "{error}");
        let mut escaped = first.clone();
        escaped.idempotency_key = "typed-secret-escape".into();
        escaped.current_cursor = first.proposed_next_cursor.clone();
        escaped.proposed_next_cursor = "cursor:secret-escape".into();
        escaped.records[0].properties.insert(
            "meta".into(),
            PropertyValue::String(r#"{"label":"\u0067hp_exampletokenvalue"}"#.into()),
        );
        redigest(&mut escaped);
        let escaped_error = db.apply_source_batch(&escaped, PRODUCER, 220).unwrap_err();
        assert!(
            escaped_error.contains("secret_like_text"),
            "{escaped_error}"
        );
        let mut mixed_key = first.clone();
        mixed_key.idempotency_key = "typed-secret-password-key".into();
        mixed_key.current_cursor = first.proposed_next_cursor.clone();
        mixed_key.proposed_next_cursor = "cursor:secret-password-key".into();
        mixed_key.records[0].properties.insert(
            "meta".into(),
            PropertyValue::String(r#"{"Password":"ordinary-secret","label":"x"}"#.into()),
        );
        redigest(&mut mixed_key);
        let mixed_error = db
            .apply_source_batch(&mixed_key, PRODUCER, 230)
            .unwrap_err();
        assert!(
            mixed_error.contains("invalid_property_key")
                || mixed_error.contains("secret_like_text"),
            "{mixed_error}"
        );
        db.put_object_type_index_edit(&crate::sekai::object_type_index::ObjectTypeIndexEdit {
            namespace: "acme".into(),
            kind: "Issue".into(),
            source_key: members[0].source_key.clone(),
            properties: BTreeMap::from([("count".into(), PropertyValue::String("nope".into()))]),
            hidden: false,
            action_id: "bad-edit".into(),
            edited_at_ms: 300,
            property_edited_at_ms: Default::default(),
        })
        .unwrap_err();
    }

    #[test]
    fn apply_source_batch_upgrades_string_identities_without_revision_conflict() {
        let db = RuntimeDb::memory();
        let mut first = batch("", "cursor:1", "typed-upgrade");
        first.records[0]
            .properties
            .insert("count".into(), "12".into());
        redigest(&mut first);
        db.apply_source_batch(&first, PRODUCER, 100).unwrap();
        db.upsert_object_type(&ObjectType {
            kind: "Issue".into(),
            description: String::new(),
            properties: vec![
                property_def("state", PropertyType::String),
                property_def("title", PropertyType::String),
                property_def("count", PropertyType::Int),
            ],
            is_builtin: false,
            implements: Vec::new(),
        })
        .unwrap();
        let mut second = first.clone();
        second.idempotency_key = "typed-upgrade-2".into();
        second.current_cursor = first.proposed_next_cursor.clone();
        second.proposed_next_cursor = "cursor:2".into();
        redigest(&mut second);
        db.apply_source_batch(&second, PRODUCER, 150).unwrap();
        let members = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert_eq!(
            members[0].properties.get("count"),
            Some(&PropertyValue::Int(12))
        );
    }

    #[test]
    fn exact_replay_returns_committed_result_after_schema_rejects_wire_form() {
        let db = RuntimeDb::memory();
        let mut first = batch("", "cursor:1", "typed-replay");
        first.records[0]
            .properties
            .insert("count".into(), "unknown".into());
        redigest(&mut first);
        let committed = db.apply_source_batch(&first, PRODUCER, 100).unwrap();
        db.upsert_object_type(&ObjectType {
            kind: "Issue".into(),
            description: String::new(),
            properties: vec![
                property_def("state", PropertyType::String),
                property_def("title", PropertyType::String),
                property_def("count", PropertyType::Int),
            ],
            is_builtin: false,
            implements: Vec::new(),
        })
        .unwrap();
        let replayed = db.apply_source_batch(&first, PRODUCER, 200).unwrap();
        assert_eq!(replayed, committed);
        let mut next = first.clone();
        next.idempotency_key = "typed-replay-2".into();
        next.current_cursor = first.proposed_next_cursor.clone();
        next.proposed_next_cursor = "cursor:2".into();
        redigest(&mut next);
        let error = db.apply_source_batch(&next, PRODUCER, 250).unwrap_err();
        assert!(error.contains("invalid_property_value"), "{error}");
        assert!(error.contains("count"), "{error}");
    }

    #[test]
    fn open_replay_finishes_after_schema_rejects_wire_form() {
        let db = RuntimeDb::memory();
        let mut first = batch("", "cursor:1", "typed-open-replay");
        first.records[0]
            .properties
            .insert("count".into(), "unknown".into());
        redigest(&mut first);
        AFTER_SOURCE_BATCH_DATASET_LAND.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(|| panic!("dataset land crash")));
        });
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            db.apply_source_batch(&first, PRODUCER, 100)
        }));
        assert!(panicked.is_err());
        assert_eq!(
            batch_status_for(&db, "typed-open-replay").as_deref(),
            Some("OPEN")
        );
        db.upsert_object_type(&ObjectType {
            kind: "Issue".into(),
            description: String::new(),
            properties: vec![
                property_def("state", PropertyType::String),
                property_def("title", PropertyType::String),
                property_def("count", PropertyType::Int),
            ],
            is_builtin: false,
            implements: Vec::new(),
        })
        .unwrap();
        let replayed = db.apply_source_batch(&first, PRODUCER, 200).unwrap();
        assert_eq!(replayed.transaction.status, SourceBatchStatus::Committed);
    }

    #[test]
    fn delete_index_tables_rebuild_restores_members() {
        let db = RuntimeDb::memory();
        db.apply_source_batch(&batch("", "cursor:1", "rebuild-index"), PRODUCER, 100)
            .unwrap();
        let before = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert_eq!(before.len(), 1);
        let RuntimeDb::Sqlite(store) = &db else {
            panic!("expected sqlite runtime");
        };
        store
            .conn()
            .execute_batch(
                "DELETE FROM sekai_object_type_index_member;
                 DELETE FROM sekai_object_type_index_join;
                 DELETE FROM sekai_object_type_index_status;
                 DELETE FROM sekai_object_type_index_join_status;",
            )
            .unwrap();
        assert!(
            db.list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default()
            )
            .unwrap()
            .is_empty()
        );
        db.apply_object_type_index("acme", "Issue", true, 200)
            .unwrap();
        let after = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert_eq!(after, before);
    }

    #[test]
    fn incremental_apply_restores_source_members_wiped_before_status() {
        let db = RuntimeDb::memory();
        db.apply_source_batch(&batch("", "cursor:1", "wipe-members"), PRODUCER, 100)
            .unwrap();
        let before = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert_eq!(before.len(), 1);
        let RuntimeDb::Sqlite(store) = &db else {
            panic!("expected sqlite runtime");
        };
        store
            .conn()
            .execute(
                "DELETE FROM sekai_object_type_index_member WHERE from_edit = 0",
                [],
            )
            .unwrap();
        assert!(
            db.list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default()
            )
            .unwrap()
            .is_empty()
        );
        db.apply_object_type_index("acme", "Issue", false, 200)
            .unwrap();
        let after = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert_eq!(after, before);
    }

    #[test]
    fn incremental_apply_restores_members_after_partial_rebuild_cursor_reset() {
        let db = RuntimeDb::memory();
        db.apply_source_batch(&batch("", "cursor:1", "partial-rebuild-1"), PRODUCER, 100)
            .unwrap();
        let mut later = batch("cursor:1", "cursor:2", "partial-rebuild-2");
        later.records[0].external_id = "13".into();
        later.records[0].source_version = "node-v2".into();
        later.records[0].display_name = "Later issue".into();
        later.records[0]
            .properties
            .insert("title".into(), "Later issue".into());
        redigest(&mut later);
        db.apply_source_batch(&later, PRODUCER, 200).unwrap();
        let before = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert_eq!(before.len(), 2);
        let RuntimeDb::Sqlite(store) = &db else {
            panic!("expected sqlite runtime");
        };
        store
            .conn()
            .execute(
                "DELETE FROM sekai_object_type_index_member
                 WHERE from_edit = 0 AND rowid = (
                    SELECT MIN(rowid) FROM sekai_object_type_index_member
                    WHERE from_edit = 0
                 )",
                [],
            )
            .unwrap();
        store
            .conn()
            .execute(
                "UPDATE sekai_object_type_index_status SET last_dataset_row_id = 0",
                [],
            )
            .unwrap();
        assert_eq!(
            db.list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default()
            )
            .unwrap()
            .len(),
            1
        );
        db.apply_object_type_index("acme", "Issue", false, 300)
            .unwrap();
        let after = db
            .list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default(),
            )
            .unwrap();
        assert_eq!(after.len(), 2);
    }

    #[test]
    fn crash_after_dataset_land_replay_converges_without_duplicate_rows() {
        let db = RuntimeDb::memory();
        let first = batch("", "cursor:1", "crash-land");
        AFTER_SOURCE_BATCH_DATASET_LAND.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(|| panic!("dataset land crash")));
        });
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            db.apply_source_batch(&first, PRODUCER, 100)
        }));
        assert!(panicked.is_err());
        assert_eq!(batch_status_for(&db, "crash-land").as_deref(), Some("OPEN"));
        let state = db
            .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .unwrap();
        let dataset_id =
            crate::db::source_batch_dataset::binding_dataset_id(&state.binding.binding_id, "Issue");
        assert_eq!(sqlite_dataset_row_count(&db, &dataset_id), 1);
        let replayed = db.apply_source_batch(&first, PRODUCER, 200).unwrap();
        assert_eq!(replayed.transaction.status, SourceBatchStatus::Committed);
        assert_eq!(sqlite_dataset_row_count(&db, &dataset_id), 1);
        assert_eq!(
            db.list_visible_index_members(
                "acme",
                "Issue",
                &crate::sekai::dataset::RowQuery::default()
            )
            .unwrap()
            .len(),
            1
        );
        assert!(db.get_object(&issue_object_id()).unwrap().is_some());
    }

    #[test]
    fn crash_after_index_derive_replay_ignores_rematerialized_properties() {
        let db = RuntimeDb::memory();
        let first = batch("", "cursor:1", "crash-derive");
        AFTER_SOURCE_BATCH_INDEX_DERIVE.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(|| panic!("index derive crash")));
        });
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            db.apply_source_batch(&first, PRODUCER, 100)
        }));
        assert!(panicked.is_err());
        let mut datasource = db
            .get_object_type_datasource("acme", "Issue")
            .unwrap()
            .expect("auto-registered datasource");
        datasource.property_mapping.remove("title");
        datasource
            .property_mapping
            .insert("headline".into(), "title".into());
        db.register_object_type_datasource(&datasource, 150)
            .unwrap();
        db.apply_object_type_index("acme", "Issue", true, 175)
            .unwrap();
        let replayed = db.apply_source_batch(&first, PRODUCER, 200).unwrap();
        assert_eq!(replayed.transaction.status, SourceBatchStatus::Committed);
        let object = db.get_object(&issue_object_id()).unwrap().unwrap();
        assert_eq!(
            object.properties.get("headline").map(String::as_str),
            Some("Bounded sync")
        );
    }

    #[test]
    fn prepared_batch_rejects_payload_source_id_and_hidden() {
        let mut source_id_batch = batch("", "cursor:1", "reserved-source-id");
        source_id_batch.records[0]
            .properties
            .insert("source_id".into(), "forged".into());
        redigest(&mut source_id_batch);
        assert_eq!(
            PreparedBatch::new(&source_id_batch, &SourceBatchMapper::Github)
                .unwrap_err()
                .code(),
            Some("reserved_property")
        );
        let mut hidden_batch = batch("", "cursor:1", "reserved-hidden");
        hidden_batch.records[0]
            .properties
            .insert("hidden".into(), "1".into());
        redigest(&mut hidden_batch);
        assert_eq!(
            PreparedBatch::new(&hidden_batch, &SourceBatchMapper::Github)
                .unwrap_err()
                .code(),
            Some("reserved_property")
        );
        let mut payload_batch = batch("", "cursor:1", "reserved-payload");
        payload_batch.records[0]
            .properties
            .insert("source_payload".into(), "forged".into());
        redigest(&mut payload_batch);
        assert_eq!(
            PreparedBatch::new(&payload_batch, &SourceBatchMapper::Github)
                .unwrap_err()
                .code(),
            Some("reserved_property")
        );
    }

    #[test]
    fn abort_refused_after_dataset_land() {
        let db = RuntimeDb::memory();
        let first = batch("", "cursor:1", "abort-landed");
        AFTER_SOURCE_BATCH_DATASET_LAND.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(|| panic!("dataset land crash")));
        });
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                db.apply_source_batch(&first, PRODUCER, 100)
            }))
            .is_err()
        );
        let err = db
            .abort_open_source_batch("acme", "acme/ops", TYPE_DIGEST, PRODUCER, "gone", 150)
            .unwrap_err();
        assert!(err.starts_with("dataset_landed:"), "{err}");
        assert_eq!(
            batch_status_for(&db, "abort-landed").as_deref(),
            Some("OPEN")
        );
        let replayed = db.apply_source_batch(&first, PRODUCER, 200).unwrap();
        assert_eq!(replayed.transaction.status, SourceBatchStatus::Committed);
    }

    #[test]
    fn backfill_unions_historical_columns_from_committed_batches() {
        let db = RuntimeDb::memory();
        db.apply_source_batch(&batch("", "cursor:1", "hist-1"), PRODUCER, 100)
            .unwrap();
        let state = db
            .get_source_sync_state("acme", "acme/ops", TYPE_DIGEST)
            .unwrap()
            .unwrap();
        let binding_id = &state.binding.binding_id;
        let dataset_id = crate::db::source_batch_dataset::binding_dataset_id(binding_id, "Issue");
        let RuntimeDb::Sqlite(store) = &db else {
            panic!("expected sqlite runtime");
        };
        store
            .conn()
            .execute_batch(&format!(
                "DELETE FROM sekai_dataset_rows WHERE dataset_id='{dataset_id}';
                 DELETE FROM sekai_datasets WHERE id='{dataset_id}';
                 DELETE FROM sekai_object_type_datasource
                  WHERE namespace='acme' AND kind='Issue';
                 UPDATE sekai_source_batch_transactions
                    SET dataset_landed=0
                  WHERE binding_id='{binding_id}';"
            ))
            .unwrap();
        let mut second = batch("cursor:1", "cursor:2", "hist-2");
        second.records[0].source_version = "node-v2".into();
        second.records[0].properties = BTreeMap::from([("body".into(), "details".into())]);
        redigest(&mut second);
        db.apply_source_batch(&second, PRODUCER, 200).unwrap();
        let dataset = db.get_dataset(&dataset_id).unwrap().unwrap();
        let names: Vec<&str> = dataset
            .columns
            .iter()
            .map(|column| column.name.as_str())
            .collect();
        assert!(names.contains(&"title"), "{names:?}");
        assert!(names.contains(&"body"), "{names:?}");
        let mapping = db
            .get_object_type_datasource("acme", "Issue")
            .unwrap()
            .unwrap()
            .property_mapping;
        assert_eq!(mapping.get("title").map(String::as_str), Some("title"));
        assert_eq!(mapping.get("body").map(String::as_str), Some("body"));
        // The second batch replaces the backfilled row of the same record;
        // the backfill's own version keeps it (ADR 0172).
        let versions = store.list_dataset_versions(&dataset_id).unwrap();
        let backfilled = &versions[versions.len() - 2];
        let (_, rows) = store
            .load_dataset_version(&dataset_id, &backfilled.version_id, 0)
            .unwrap();
        assert!(
            rows.iter().any(|row| row.contains_key("title")),
            "historical title rows backfilled"
        );
    }
}
