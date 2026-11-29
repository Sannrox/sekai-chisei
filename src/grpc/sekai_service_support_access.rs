use super::*;
use crate::ext::*;

pub(super) fn map_capability_error(error: capability::CatalogError) -> Status {
    match error {
        capability::CatalogError::UnsupportedContractVersion => {
            Status::failed_precondition("unsupported capability catalog contract version")
        }
        capability::CatalogError::CatalogVersionUnavailable => {
            Status::aborted("capability catalog version unavailable")
        }
        capability::CatalogError::InvalidPageToken => {
            Status::invalid_argument("invalid capability catalog page token")
        }
    }
}
pub(super) fn caller_principals(req: &Request<impl std::any::Any>) -> Vec<String> {
    if let Some(context) = req
        .extensions()
        .get::<crate::enterprise::AuthenticatedContext>()
    {
        return vec![context.principal.subject.clone()];
    }
    req.metadata()
        .get("x-principal")
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            let principals = v
                .split(',')
                .map(str::trim)
                .filter(|principal| !principal.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>();
            if principals.is_empty() {
                vec!["anonymous".to_string()]
            } else {
                principals
            }
        })
        .unwrap_or_else(|| vec!["anonymous".to_string()])
}
pub(super) fn require_authenticated(principals: &[String]) -> Result<(), Status> {
    if principals.is_empty() || principals.iter().all(|principal| principal == "anonymous") {
        return Err(Status::unauthenticated("principal required"));
    }
    Ok(())
}
pub(super) fn require_evidence_admin(
    security: &SecurityChecker,
    principals: &[String],
) -> Result<(), Status> {
    let refs = principals.iter().map(String::as_str).collect::<Vec<_>>();
    if principals
        .iter()
        .any(|principal| principal == "root" || principal == "local")
        || security.can_admin("evidence", &refs)
    {
        return Ok(());
    }
    Err(Status::permission_denied("evidence admin required"))
}
pub(super) fn can_operate_evidence_submission(
    security: &SecurityChecker,
    submission: &DomainEvidenceSubmissionRecord,
    principals: &[String],
) -> bool {
    principals
        .iter()
        .any(|principal| principal == &submission.producer_identity)
        || require_evidence_admin(security, principals).is_ok()
}
pub(super) fn parse_evidence_classification(
    value: &str,
) -> Result<evidence_domain::EvidenceClassification, Status> {
    match value.trim() {
        "public" => Ok(evidence_domain::EvidenceClassification::Public),
        "internal" => Ok(evidence_domain::EvidenceClassification::Internal),
        "confidential" => Ok(evidence_domain::EvidenceClassification::Confidential),
        "restricted" => Ok(evidence_domain::EvidenceClassification::Restricted),
        _ => Err(Status::invalid_argument("invalid evidence classification")),
    }
}
pub(super) fn parse_evidence_intent(
    value: &str,
) -> Result<evidence_domain::EvidenceIntent, Status> {
    match value.trim() {
        "upsert" => Ok(evidence_domain::EvidenceIntent::Upsert),
        "retract" => Ok(evidence_domain::EvidenceIntent::Retract),
        "mark_stale" => Ok(evidence_domain::EvidenceIntent::MarkStale),
        _ => Err(Status::invalid_argument("invalid evidence intent")),
    }
}
pub(super) fn parse_evidence_signal(
    value: &str,
) -> Result<evidence_domain::EvidenceSignal, Status> {
    match value.trim() {
        "acceptance" => Ok(evidence_domain::EvidenceSignal::Acceptance),
        "verification" => Ok(evidence_domain::EvidenceSignal::Verification),
        "delivery" => Ok(evidence_domain::EvidenceSignal::Delivery),
        "regression" => Ok(evidence_domain::EvidenceSignal::Regression),
        "resource_use" => Ok(evidence_domain::EvidenceSignal::ResourceUse),
        "operational_health" => Ok(evidence_domain::EvidenceSignal::OperationalHealth),
        "other" => Ok(evidence_domain::EvidenceSignal::Other),
        _ => Err(Status::invalid_argument("invalid evidence signal")),
    }
}
pub(super) fn parse_schema_compatibility(
    value: &str,
) -> Result<evidence_domain::SchemaCompatibility, Status> {
    match value.trim() {
        "exact" => Ok(evidence_domain::SchemaCompatibility::Exact),
        "backward_compatible" => Ok(evidence_domain::SchemaCompatibility::BackwardCompatible),
        _ => Err(Status::invalid_argument(
            "invalid evidence schema compatibility",
        )),
    }
}
pub(super) fn optional_nonempty(value: String) -> Option<String> {
    (!value.trim().is_empty()).then_some(value)
}
pub(super) fn from_proto_evidence_envelope(
    envelope: EvidenceEnvelope,
) -> Result<evidence_domain::EvidenceEnvelope, Status> {
    let confidence_bps = u16::try_from(envelope.confidence_bps)
        .map_err(|_| Status::invalid_argument("confidence_bps out of range"))?;
    let content = serde_json::from_slice(&envelope.content_json)
        .map_err(|_| Status::invalid_argument("content_json must contain valid JSON"))?;
    let causality = envelope
        .causality
        .map(|causality| evidence_domain::EvidenceCausality {
            operation_id: optional_nonempty(causality.operation_id),
            parent_operation_id: optional_nonempty(causality.parent_operation_id),
            attempt_id: optional_nonempty(causality.attempt_id),
            model_call_id: optional_nonempty(causality.model_call_id),
            subject_references: causality.subject_references,
            trace_context: causality.trace_context.into_iter().collect(),
        });
    Ok(evidence_domain::EvidenceEnvelope {
        contract_version: envelope.contract_version,
        source_type: envelope.source_type,
        source_instance: envelope.source_instance,
        source_record_id: envelope.source_record_id,
        source_version: envelope.source_version,
        source_sequence: envelope.source_sequence,
        target: evidence_domain::EvidenceTarget {
            namespace: envelope.namespace,
            object_external_id: envelope.target_external_id,
            object_kind: envelope.target_kind,
        },
        evidence_type: envelope.evidence_type,
        signal: parse_evidence_signal(&envelope.signal)?,
        schema_id: envelope.schema_id,
        schema_version: envelope.schema_version,
        schema_compatibility: parse_schema_compatibility(&envelope.schema_compatibility)?,
        observed_at_ms: envelope.observed_at_ms,
        collected_at_ms: envelope.collected_at_ms,
        expires_at_ms: envelope.expires_at_ms,
        content,
        relationships: envelope
            .relationships
            .into_iter()
            .map(|relationship| evidence_domain::EvidenceRelationship {
                relation: relationship.relation,
                target_source_type: relationship.target_source_type,
                target_source_instance: relationship.target_source_instance,
                target_source_record_id: relationship.target_source_record_id,
            })
            .collect(),
        producer_identity: envelope.producer_identity,
        confidence_bps,
        classification: parse_evidence_classification(&envelope.classification)?,
        provenance: envelope.provenance.into_iter().collect(),
        idempotency_key: envelope.idempotency_key,
        content_digest: envelope.content_digest,
        intent: parse_evidence_intent(&envelope.intent)?,
        causality,
    })
}
pub(super) fn to_proto_evidence_submission(
    submission: &DomainEvidenceSubmissionRecord,
) -> EvidenceSubmissionRecord {
    EvidenceSubmissionRecord {
        id: submission.id.clone(),
        producer_identity: submission.producer_identity.clone(),
        source_type: submission.source_type.clone(),
        source_instance: submission.source_instance.clone(),
        source_record_id: submission.source_record_id.clone(),
        source_version: submission.source_version.clone(),
        source_sequence: submission.source_sequence,
        namespace: submission.namespace.clone(),
        target_external_id: submission.target_external_id.clone(),
        target_kind: submission.target_kind.clone(),
        evidence_type: submission.evidence_type.clone(),
        schema_id: submission.schema_id.clone(),
        schema_version: submission.schema_version.clone(),
        content_digest: submission.content_digest.clone(),
        classification: submission.classification.as_str().into(),
        intent: match submission.intent {
            evidence_domain::EvidenceIntent::Upsert => "upsert",
            evidence_domain::EvidenceIntent::Retract => "retract",
            evidence_domain::EvidenceIntent::MarkStale => "mark_stale",
        }
        .into(),
        lifecycle_state: submission.lifecycle_state.as_str().into(),
        rejection_code: submission.rejection_code.clone().unwrap_or_default(),
        rejection_summary: submission.rejection_summary.clone().unwrap_or_default(),
        observed_at_ms: submission.observed_at_ms,
        collected_at_ms: submission.collected_at_ms,
        expires_at_ms: submission.expires_at_ms,
        received_at_ms: submission.received_at_ms,
        updated_at_ms: submission.updated_at_ms,
        descriptor: Some(to_proto_epistemic_descriptor(
            &submission.epistemic_descriptor(),
        )),
    }
}
pub(super) fn to_proto_epistemic_descriptor(
    descriptor: &DomainEpistemicDescriptor,
) -> EpistemicDescriptor {
    debug_assert!(descriptor.validate().is_ok());
    EpistemicDescriptor {
        contract_version: descriptor.contract_version.clone(),
        origin_class: descriptor.origin_class.as_str().into(),
        evidence_status: descriptor.evidence_status.as_str().into(),
        lifecycle_status: descriptor.lifecycle_status.as_str().into(),
        producer_confidence_bps: descriptor.producer_confidence_bps.map(u32::from),
        confidence_basis: descriptor.confidence_basis.clone().unwrap_or_default(),
        observed_at_ms: descriptor.observed_at_ms,
        derivation_ref: descriptor.derivation_ref.clone().unwrap_or_default(),
        source_refs: descriptor.source_refs.clone(),
        source_digests: descriptor.source_digests.clone(),
        source_row_count: descriptor.source_row_count,
        source_rows_truncated: descriptor.source_rows_truncated,
        supporting_evidence_count: descriptor.supporting_evidence_count,
        contradicting_evidence_count: descriptor.contradicting_evidence_count,
    }
}
pub(super) fn to_proto_evidence_submission_result(
    outcome: EvidenceAdmissionOutcome,
) -> EvidenceSubmissionResult {
    EvidenceSubmissionResult {
        submission: Some(to_proto_evidence_submission(&outcome.submission)),
        admitted: outcome.admitted,
        deduplicated: outcome.deduplicated,
        projected: outcome
            .projection
            .is_some_and(|projection| projection.projected),
    }
}
fn postgres_community_unavailable(error: &str) -> bool {
    error.contains("unavailable on the PostgreSQL community runtime")
}

pub(super) fn map_runtime_store_error(error: String) -> Status {
    if postgres_community_unavailable(&error) {
        Status::unavailable(error)
    } else {
        Status::internal(error)
    }
}

pub(super) fn map_evidence_admission_lifecycle_error(
    error: EvidenceAdmissionLifecycleError,
) -> Status {
    let inner = match &error {
        EvidenceAdmissionLifecycleError::Admission(error)
        | EvidenceAdmissionLifecycleError::Rejection(error)
        | EvidenceAdmissionLifecycleError::Projection(error)
        | EvidenceAdmissionLifecycleError::ExecutionRecording(error)
        | EvidenceAdmissionLifecycleError::ResultResolution(error) => error.as_str(),
    };
    if postgres_community_unavailable(inner) {
        return Status::unavailable(inner.to_string());
    }
    match error {
        EvidenceAdmissionLifecycleError::Admission(_) => {
            Status::internal("evidence admission failed")
        }
        EvidenceAdmissionLifecycleError::Rejection(_) => {
            Status::internal("evidence rejection failed")
        }
        EvidenceAdmissionLifecycleError::Projection(_) => {
            Status::internal("evidence projection failed")
        }
        EvidenceAdmissionLifecycleError::ExecutionRecording(error) => {
            Status::failed_precondition(error)
        }
        EvidenceAdmissionLifecycleError::ResultResolution(error) => Status::internal(error),
    }
}
pub(super) fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

pub(super) fn acting_tenant(tenant_context: Option<&RequestEnterpriseContext>) -> &str {
    tenant_context
        .and_then(|context| context.tenant.as_ref())
        .map_or("", |tenant| tenant.tenant_id.as_str())
}

pub(super) fn freeze_machine_credential(tenant_context: Option<&RequestEnterpriseContext>) -> bool {
    tenant_context.is_some_and(|context| {
        context.credential_kind == crate::enterprise::CredentialKind::Machine
            || crate::service_token::is_service_principal_context(context)
    })
}

pub(super) fn freeze_actor_is_agent(
    db: &RuntimeDb,
    principal: &str,
    tenant_context: Option<&RequestEnterpriseContext>,
) -> Result<bool, Status> {
    crate::sekai::write_freeze::actor_is_agent(
        db,
        principal,
        tenant_context.and_then(|context| context.act.as_deref()),
        freeze_machine_credential(tenant_context),
    )
    .map_err(Status::internal)
}
pub(super) fn check_read(
    security: &SecurityChecker,
    object_id: &str,
    principals: &[String],
) -> Result<(), Status> {
    let refs: Vec<&str> = principals.iter().map(|s| s.as_str()).collect();
    if !security.can_access(object_id, &refs) {
        return Err(Status::permission_denied("access denied"));
    }
    Ok(())
}
pub(super) fn check_object_acl_with_audit(
    db: &RuntimeDb,
    security: &SecurityChecker,
    object_id: &str,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation: crate::sekai::object_security::ObjectSecurityOperation,
) -> Result<(), Status> {
    check_object_acl_with_audit_in(
        db,
        security,
        ReadGrants::Stored,
        object_id,
        principals,
        tenant_context,
        operation,
    )
}

/// True when `operation` only reads, so ACL and team checks take the read role.
pub(super) fn operation_reads(
    operation: crate::sekai::object_security::ObjectSecurityOperation,
) -> bool {
    matches!(
        operation,
        crate::sekai::object_security::ObjectSecurityOperation::Read
            | crate::sekai::object_security::ObjectSecurityOperation::Traverse
            | crate::sekai::object_security::ObjectSecurityOperation::Query
            | crate::sekai::object_security::ObjectSecurityOperation::Export
    )
}

/// [`check_object_acl_with_audit`] over `grants`. Stored grants use the
/// service's grant cache; an overlay checks the object's grants with the
/// candidate changes applied, by the same rules.
pub(super) fn check_object_acl_with_audit_in(
    db: &RuntimeDb,
    security: &SecurityChecker,
    grants: ReadGrants<'_>,
    object_id: &str,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation: crate::sekai::object_security::ObjectSecurityOperation,
) -> Result<(), Status> {
    let read = operation_reads(operation);
    if let ReadGrants::Overlay(_) = grants {
        let overlaid = SecurityChecker::new();
        let object_grants = grants.on_object(db, object_id)?;
        // No ACL is world-readable except a scratch output, which fails closed.
        if object_grants.is_empty()
            && crate::sekai::adhoc_transform::is_scratch_object_id(object_id)
        {
            return Err(Status::permission_denied("access denied"));
        }
        overlaid.load(&object_grants);
        return if read {
            check_read(&overlaid, object_id, principals)
        } else {
            check_write(&overlaid, object_id, principals)
        };
    }
    // A scratch output is checked against its stored grants; only its id
    // shape costs a store read.
    let scratch = if crate::sekai::adhoc_transform::is_scratch_object_id(object_id) {
        db.get_object(object_id)
            .map_err(Status::internal)?
            .filter(|object| object.kind == crate::sekai::adhoc_transform::SCRATCH_OBJECT_KIND)
    } else {
        None
    };
    let result = match &scratch {
        Some(object) => check_object_acl(db, security, object, principals, !read),
        None if read => check_read(security, object_id, principals),
        None => check_write(security, object_id, principals),
    };
    if result.is_err() {
        record_delegated_policy_decision(
            db,
            &principal_policy_context_from(principals, tenant_context),
            object_id,
            operation,
            crate::sekai::policy_decision::PolicyOutcome::Deny,
        )?;
    }
    result
}

pub(super) fn resolve_principal_authority(
    db: &RuntimeDb,
    principals: &[String],
) -> Result<markings::PrincipalAuthority, Status> {
    resolve_principal_authority_in(db, ReadGrants::Stored, principals)
}

/// [`resolve_principal_authority`] with profile admin grants from `grants`.
pub(super) fn resolve_principal_authority_in(
    db: &RuntimeDb,
    grants: ReadGrants<'_>,
    principals: &[String],
) -> Result<markings::PrincipalAuthority, Status> {
    let primary = marking_subject(principals);
    let external_id = markings::principal_profile_external_id(primary);
    // Prefer an explicit kind-matched sealed profile over any colliding
    // external_id on ordinary objects (external IDs are indexed, not unique).
    let candidates = db
        .find_all_by_external_id(&external_id)
        .map_err(Status::internal)?;
    let mut profiles = Vec::new();
    for object in &candidates {
        if object.kind != markings::PRINCIPAL_PROFILE_KIND {
            continue;
        }
        if object
            .properties
            .get(markings::PRINCIPAL_PROFILE_SEALED_PROPERTY)
            .is_none_or(|value| value != "true")
        {
            continue;
        }
        if grants
            .on_object(db, &object.id)?
            .iter()
            .any(crate::sekai::security::grant_is_live_admin)
        {
            profiles.push(object);
        }
    }
    if profiles.len() > 1 {
        return Err(Status::failed_precondition(
            "multiple trusted principal profiles found; resolve duplicates before marking checks",
        ));
    }
    let from_profile =
        markings::principal_authority_from_profile(primary, profiles.first().copied())
            .map_err(Status::internal)?;
    if let Some(mut trusted) = markings::trusted_service_authority(primary) {
        trusted.declassify_markings = from_profile.declassify_markings;
        return Ok(trusted);
    }
    Ok(from_profile)
}
pub(super) fn load_classification_lattice(
    db: &RuntimeDb,
    namespace: &str,
) -> Result<Option<crate::sekai::classification_lattice::ClassificationLattice>, Status> {
    db.get_classification_lattice(namespace)
        .map_err(|_| Status::unavailable("classification lattice unavailable"))
}
pub(super) fn catalog_object_passes_marking(
    db: &RuntimeDb,
    object_id: &str,
    principals: &[String],
) -> Result<bool, Status> {
    if object_id.is_empty() {
        return Ok(true);
    }
    match db.get_object(object_id).map_err(Status::internal)? {
        Some(object) => object_passes_marking(db, &object, principals),
        None => Ok(true),
    }
}

pub(super) fn scoped_catalog_context(tenant_context: Option<&RequestEnterpriseContext>) -> bool {
    tenant_context.is_some_and(|context| context.tenant.is_some() || context.space.is_some())
}

pub(super) fn catalog_actor_subject(
    tenant_context: Option<&RequestEnterpriseContext>,
) -> Option<&String> {
    let context = tenant_context?;
    let actor = context.act.as_ref().filter(|actor| !actor.is_empty())?;
    (actor != &context.principal.subject).then_some(actor)
}

pub(super) fn catalog_subjects_pass_marking(
    db: &RuntimeDb,
    tenant_context: Option<&RequestEnterpriseContext>,
    object_id: &str,
    principals: &[String],
) -> bool {
    if !catalog_object_passes_marking(db, object_id, principals).unwrap_or(false) {
        return false;
    }
    match catalog_actor_subject(tenant_context) {
        Some(actor) => catalog_object_passes_marking(db, object_id, std::slice::from_ref(actor))
            .unwrap_or(false),
        None => true,
    }
}

pub(super) fn catalog_binding_discoverable(
    db: &RuntimeDb,
    security: &SecurityChecker,
    tenant_context: Option<&RequestEnterpriseContext>,
    object_id: &str,
    principals: &[String],
) -> bool {
    if object_id.is_empty() {
        return !scoped_catalog_context(tenant_context);
    }
    if !catalog_subjects_pass_marking(db, tenant_context, object_id, principals) {
        return false;
    }
    if !catalog_actor_passes_acl(security, tenant_context, object_id) {
        return false;
    }
    match db.get_object(object_id) {
        Ok(Some(object)) => {
            enforce_namespace_tenant_context_for(
                db,
                tenant_context,
                &object.namespace,
                crate::enterprise::NamespaceAction::Discover,
            )
            .is_ok()
                && catalog_object_policy_visible(db, &object, principals, tenant_context)
        }
        Ok(None) => !scoped_catalog_context(tenant_context),
        Err(_) => false,
    }
}

pub(super) fn catalog_actor_passes_acl(
    security: &SecurityChecker,
    tenant_context: Option<&RequestEnterpriseContext>,
    object_id: &str,
) -> bool {
    catalog_actor_subject(tenant_context)
        .is_none_or(|actor| check_read(security, object_id, std::slice::from_ref(actor)).is_ok())
}

/// Catalog listings hide a bound object when its object policy denies
/// visibility or cannot be evaluated.
pub(super) fn catalog_object_policy_visible(
    db: &RuntimeDb,
    object: &domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
) -> bool {
    match evaluate_active_object_policy(
        db,
        object,
        principals,
        tenant_context,
        crate::sekai::object_security::ObjectSecurityOperation::Read,
        None,
    ) {
        Ok(Some(false)) | Err(_) => false,
        Ok(_) => true,
    }
}

pub(super) fn object_passes_marking(
    db: &RuntimeDb,
    object: &domain::Object,
    principals: &[String],
) -> Result<bool, Status> {
    Ok(
        evaluate_object_marking(db, object, principals, "visibility")?.decision
            != markings::MarkingDecision::Deny,
    )
}

fn namespace_object(db: &RuntimeDb, namespace: &str) -> Result<Option<domain::Object>, Status> {
    db.find_by_external_id(&format!("namespace:{namespace}"))
        .map_err(Status::internal)
}

pub(super) fn deny_unmarked_for_namespace(db: &RuntimeDb, namespace: &str) -> Result<bool, Status> {
    Ok(markings::deny_unmarked_enabled(
        markings::env_deny_unmarked(),
        markings::namespace_deny_unmarked(namespace_object(db, namespace)?.as_ref()),
    ))
}

/// The one subject marking checks evaluate: the caller's first principal
/// (the authenticated subject, or the first `x-principal` entry on the
/// local path). Other listed principals never widen marking clearance,
/// trust or the explicit grant that admits an unmarked object.
pub(super) fn marking_subject(principals: &[String]) -> &str {
    principals.first().map(String::as_str).unwrap_or_default()
}

fn principal_has_explicit_object_grant(
    db: &RuntimeDb,
    grants: ReadGrants<'_>,
    object_id: &str,
    subject: &str,
) -> Result<bool, Status> {
    Ok(grants
        .on_object(db, object_id)?
        .iter()
        .any(|grant| grant.principal == subject))
}

fn evaluate_object_marking(
    db: &RuntimeDb,
    object: &domain::Object,
    principals: &[String],
    operation_id: &str,
) -> Result<markings::MarkingCheckResult, Status> {
    evaluate_object_marking_in(db, ReadGrants::Stored, object, principals, operation_id)
}

/// [`evaluate_object_marking`] with explicit and profile grants from `grants`.
pub(super) fn evaluate_object_marking_in(
    db: &RuntimeDb,
    grants: ReadGrants<'_>,
    object: &domain::Object,
    principals: &[String],
    operation_id: &str,
) -> Result<markings::MarkingCheckResult, Status> {
    if markings::object_marking_token(object).is_none() {
        let deny_unmarked = deny_unmarked_for_namespace(db, &object.namespace)?;
        let subject = marking_subject(principals);
        let trusted = markings::is_trusted_service_principal(subject);
        let explicit_grant = principal_has_explicit_object_grant(db, grants, &object.id, subject)?;
        let decision_id = format!(
            "marking:{operation_id}:{}",
            uuid::Uuid::new_v4().as_simple()
        );
        return Ok(markings::MarkingCheckResult {
            decision: markings::unmarked_access_decision(deny_unmarked, trusted, explicit_grant),
            decision_id,
            object_classification: None,
            principal_ceiling: None,
            detail: if deny_unmarked {
                "deny_unmarked hides unmarked objects without an explicit grant".into()
            } else {
                "object has no classification marking".into()
            },
        });
    }
    let lattice = load_classification_lattice(db, &object.namespace)?;
    let authority = resolve_principal_authority_in(db, grants, principals)?;
    Ok(
        crate::sekai::classification_lattice::evaluate_lattice_access(
            operation_id,
            markings::object_marking_token(object),
            &authority,
            lattice.as_ref(),
        ),
    )
}
pub(super) fn object_is_visible(
    db: &RuntimeDb,
    security: &SecurityChecker,
    object: &domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
) -> bool {
    object_is_visible_for(
        db,
        security,
        object,
        principals,
        tenant_context,
        crate::sekai::object_security::ObjectSecurityOperation::Read,
    )
}
pub(super) fn object_is_visible_for(
    db: &RuntimeDb,
    security: &SecurityChecker,
    object: &domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation: crate::sekai::object_security::ObjectSecurityOperation,
) -> bool {
    object_is_visible_for_purpose(
        db,
        security,
        object,
        principals,
        tenant_context,
        operation,
        None,
    )
}
/// [`object_is_visible_for`] with the request's purpose presented to the object
/// security policy, so purpose-bound objects stay visible to a valid presentation.
pub(super) fn object_is_visible_for_purpose(
    db: &RuntimeDb,
    security: &SecurityChecker,
    object: &domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation: crate::sekai::object_security::ObjectSecurityOperation,
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
) -> bool {
    !is_reserved_governance_kind(&object.kind)
        && check_team_namespace(db, principals, &object.namespace, false).is_ok()
        && enforce_collaboration_namespace(db, tenant_context, &object.namespace, false).is_ok()
        && collaboration_object_permitted(
            db,
            tenant_context,
            object,
            crate::enterprise::NamespaceAction::Read,
        )
        .unwrap_or(false)
        && check_object_acl(db, security, object, principals, false).is_ok()
        && object_passes_marking(db, object, principals).unwrap_or(false)
        && object_passes_security_policy(db, object, principals, tenant_context, operation, purpose)
            .unwrap_or(false)
}
pub(super) fn object_security_generation(
    db: &RuntimeDb,
    namespace: &str,
) -> Result<String, Status> {
    Ok(db
        .get_object_security_activation(namespace)
        .map_err(|_| Status::unavailable("object authorization unavailable"))?
        .map(|activation| activation.activation_id)
        .unwrap_or_else(|| "legacy".into()))
}
pub(super) fn evaluate_active_object_policy(
    db: &RuntimeDb,
    object: &domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation: crate::sekai::object_security::ObjectSecurityOperation,
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
) -> Result<Option<bool>, Status> {
    let decision =
        decide_object_access(db, object, principals, tenant_context, operation, purpose)?;
    Ok(match (decision.outcome, decision.denied_by) {
        (crate::sekai::policy_decision::PolicyOutcome::Allow, _) => Some(true),
        // Marking denials stay on the marking path so they remain
        // PermissionDenied rather than NotFound.
        (_, Some(crate::sekai::policy_decision::PolicyLayer::Marking))
            if tenant_context.is_none_or(|context| context.act.is_none()) =>
        {
            None
        }
        _ => Some(false),
    })
}
#[derive(Clone, Copy)]
pub(super) enum PolicyCache<'a> {
    Fetch,
    Resolved(Option<&'a crate::sekai::object_security::ObjectSecurityPolicy>),
}

pub(super) fn object_passes_security_policy(
    db: &RuntimeDb,
    object: &domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation: crate::sekai::object_security::ObjectSecurityOperation,
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
) -> Result<bool, Status> {
    object_passes_security_policy_cached(
        db,
        object,
        principals,
        tenant_context,
        operation,
        purpose,
        PolicyCache::Fetch,
    )
}

fn object_passes_security_policy_cached(
    db: &RuntimeDb,
    object: &domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation: crate::sekai::object_security::ObjectSecurityOperation,
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
    policy: PolicyCache<'_>,
) -> Result<bool, Status> {
    if is_reserved_governance_kind(&object.kind) {
        if let Some(actor) = tenant_context.and_then(|context| context.act.as_ref())
            && !object_passes_marking(db, object, std::slice::from_ref(actor))?
        {
            return Ok(false);
        }
        return object_passes_marking(db, object, principals);
    }
    Ok(decide_object_access_cached(
        db,
        object,
        principals,
        tenant_context,
        operation,
        purpose,
        policy,
    )?
    .outcome
        == crate::sekai::policy_decision::PolicyOutcome::Allow)
}

/// Visibility after [`dataset_binding_after_access`] already passed team and
/// ACL on this object. Skips those repeats; still applies tenant
/// collaboration, markings, and object security.
pub(super) fn dataset_object_visible_after_access(
    db: &RuntimeDb,
    object: &domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    policy: PolicyCache<'_>,
) -> bool {
    !is_reserved_governance_kind(&object.kind)
        && enforce_collaboration_namespace(db, tenant_context, &object.namespace, false).is_ok()
        && collaboration_object_permitted(
            db,
            tenant_context,
            object,
            crate::enterprise::NamespaceAction::Read,
        )
        .unwrap_or(false)
        && object_passes_marking(db, object, principals).unwrap_or(false)
        && object_passes_security_policy_cached(
            db,
            object,
            principals,
            tenant_context,
            crate::sekai::object_security::ObjectSecurityOperation::Read,
            None,
            policy,
        )
        .unwrap_or(false)
}
/// Refuse a write into `namespace` while a write freeze covers it, the acting
/// principal, its delegator, or the acting or owning tenant.
pub(super) fn refuse_frozen_object_write(
    db: &RuntimeDb,
    namespace: &str,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    action: crate::enterprise::NamespaceAction,
) -> Result<(), Status> {
    let principal = principals.first().map(String::as_str).unwrap_or_default();
    let act = tenant_context.and_then(|context| context.act.as_deref());
    let acting = crate::sekai::write_freeze::acting_or_registered_tenant(
        db,
        acting_tenant(tenant_context),
        principal,
    )
    .map_err(Status::internal)?;
    let owner = shared_space_resource_tenant(db, tenant_context, namespace, action);
    let agent = freeze_actor_is_agent(db, principal, tenant_context)?;
    let mut checks = crate::sekai::write_freeze::write_checks_for_actors(
        namespace,
        acting.as_ref(),
        principal,
        act,
        "",
        agent,
    );
    if let Some(owner) = owner.as_deref().filter(|owner| *owner != acting.as_ref()) {
        checks.extend(crate::sekai::write_freeze::write_checks_for_actors(
            namespace, owner, principal, act, "", agent,
        ));
    }
    crate::sekai::write_freeze::refuse_if_frozen_any(db, &checks)
        .map_err(crate::grpc::write_freeze_status)
}
pub(super) fn enforce_object_operation_access(
    db: &RuntimeDb,
    object: &domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation: crate::sekai::object_security::ObjectSecurityOperation,
    operation_id: &str,
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
) -> Result<markings::MarkingCheckResult, Status> {
    let action = if operation == crate::sekai::object_security::ObjectSecurityOperation::Read {
        crate::enterprise::NamespaceAction::Read
    } else {
        crate::enterprise::NamespaceAction::Write
    };
    if !collaboration_object_permitted(db, tenant_context, object, action)? {
        return Err(Status::permission_denied("access denied"));
    }
    if !matches!(
        operation,
        crate::sekai::object_security::ObjectSecurityOperation::Read
            | crate::sekai::object_security::ObjectSecurityOperation::Traverse
            | crate::sekai::object_security::ObjectSecurityOperation::Query
            | crate::sekai::object_security::ObjectSecurityOperation::Export
    ) {
        refuse_frozen_object_write(db, &object.namespace, principals, tenant_context, action)?;
    }
    let decision =
        decide_object_access(db, object, principals, tenant_context, operation, purpose)?;
    let record = crate::sekai::policy_decision::PolicyDecisionRecord {
        event_id: format!("{operation_id}:{}", uuid::Uuid::new_v4().as_simple()),
        decision: decision.clone(),
        created_at_ms: now_millis(),
    };
    let _ = db.record_policy_decision(&record);
    match (decision.outcome, decision.denied_by) {
        (crate::sekai::policy_decision::PolicyOutcome::Allow, _) => {
            enforce_object_marking_access(db, object, principals, operation_id)
        }
        (_, Some(crate::sekai::policy_decision::PolicyLayer::Marking))
            if tenant_context.is_none_or(|context| context.act.is_none()) =>
        {
            enforce_object_marking_access(db, object, principals, operation_id)
        }
        _ => Err(Status::permission_denied("access denied")),
    }
}

pub(super) fn decide_object_access(
    db: &RuntimeDb,
    object: &domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation: crate::sekai::object_security::ObjectSecurityOperation,
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
) -> Result<crate::sekai::policy_decision::PolicyDecision, Status> {
    decide_object_access_cached(
        db,
        object,
        principals,
        tenant_context,
        operation,
        purpose,
        PolicyCache::Fetch,
    )
}

fn decide_object_access_cached(
    db: &RuntimeDb,
    object: &domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation: crate::sekai::object_security::ObjectSecurityOperation,
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
    policy: PolicyCache<'_>,
) -> Result<crate::sekai::policy_decision::PolicyDecision, Status> {
    decide_object_access_in(
        db,
        ReadGrants::Stored,
        object,
        principals,
        tenant_context,
        operation,
        purpose,
        policy,
    )
    .map(|(decision, _)| decision)
}

/// The object policy decision with marking clearance and the delegate's
/// grants read from `grants`. Also returns the compiled access, which
/// projects visible properties; `None` when the active policy is refused.
#[allow(clippy::too_many_arguments)]
pub(super) fn decide_object_access_in(
    db: &RuntimeDb,
    grants: ReadGrants<'_>,
    object: &domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation: crate::sekai::object_security::ObjectSecurityOperation,
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
    policy: PolicyCache<'_>,
) -> Result<
    (
        crate::sekai::policy_decision::PolicyDecision,
        Option<crate::sekai::policy_decision::CompiledObjectAccess>,
    ),
    Status,
> {
    let fetched_policy;
    let policy = match policy {
        PolicyCache::Resolved(policy) => policy,
        PolicyCache::Fetch => {
            fetched_policy = match db.active_object_policy(&object.namespace, &object.kind) {
                Ok(policy) => policy,
                Err(error) if error.starts_with("object_security_denied") => {
                    let denied = crate::sekai::policy_decision::PolicyDecision {
                        contract_version: crate::sekai::policy_decision::POLICY_DECISION_CONTRACT
                            .into(),
                        namespace: object.namespace.clone(),
                        object_kind: object.kind.clone(),
                        object_id: object.id.clone(),
                        operation: operation.as_str().into(),
                        principal: principals.first().cloned().unwrap_or_default(),
                        principal_digest: String::new(),
                        activation_digest: String::new(),
                        policy_revision_digest: String::new(),
                        outcome: crate::sekai::policy_decision::PolicyOutcome::Deny,
                        denied_by: Some(crate::sekai::policy_decision::PolicyLayer::ObjectRow),
                    };
                    return Ok((denied, None));
                }
                Err(_) => return Err(Status::unavailable("object authorization unavailable")),
            };
            fetched_policy.as_ref()
        }
    };
    let lattice = load_classification_lattice(db, &object.namespace)?;
    let authority = resolve_principal_authority_in(db, grants, principals)?;
    let context = principal_policy_context_from(principals, tenant_context);
    let activation = db
        .get_object_security_activation(&object.namespace)
        .map_err(|_| Status::unavailable("object authorization unavailable"))?;
    let activation_digest = match activation.as_ref() {
        Some(activation) => {
            crate::sekai::object_security::object_security_activation_digest(activation)
                .unwrap_or_else(|_| "legacy".into())
        }
        None => "legacy".into(),
    };
    let purpose_authorization = match (
        policy.and_then(|policy| policy.required_purpose.as_deref()),
        purpose,
    ) {
        (Some(_), Some(presented))
            if !crate::sekai::markings::is_trusted_service_principal(&presented.actor)
                && !presented.purpose.is_empty() =>
        {
            db.find_purpose_authorization(
                &presented.actor,
                &presented.purpose,
                &object.namespace,
                &object.kind,
                &activation_digest,
                now_millis(),
            )
            .map_err(|error| {
                if error.contains("unavailable") {
                    Status::unavailable("purpose authorization unavailable")
                } else {
                    Status::internal(error)
                }
            })?
        }
        _ => None,
    };
    let compiled = crate::sekai::policy_decision::compile_object_access(
        crate::sekai::policy_decision::PolicyCompileRequest {
            namespace: &object.namespace,
            kind: &object.kind,
            operation,
            context: &context,
            authority: &authority,
            lattice: lattice.as_ref(),
            policy,
            activation_digest: &activation_digest,
            purpose,
            purpose_authorization: purpose_authorization.as_ref(),
            now_ms: now_millis(),
            namespace_granted: true,
        },
    )
    .map_err(Status::internal)?;
    let mut decision = compiled.decide(object);
    if decision.outcome == crate::sekai::policy_decision::PolicyOutcome::Allow
        && let Some(actor) = tenant_context.and_then(|context| context.act.as_ref())
    {
        let actor_principals = std::slice::from_ref(actor);
        let security = SecurityChecker::new();
        security.load(&grants.on_object(db, &object.id)?);
        let write = !operation_reads(operation);
        let acl_allowed = if write {
            check_write(&security, &object.id, actor_principals).is_ok()
        } else {
            check_read(&security, &object.id, actor_principals).is_ok()
        };
        if !acl_allowed
            || check_team_namespace_in(db, grants, actor_principals, &object.namespace, write)
                .is_err()
        {
            decision.outcome = crate::sekai::policy_decision::PolicyOutcome::Deny;
            decision.denied_by = Some(crate::sekai::policy_decision::PolicyLayer::NamespaceGrant);
        } else if evaluate_object_marking_in(db, grants, object, actor_principals, "visibility")?
            .decision
            == markings::MarkingDecision::Deny
        {
            decision.outcome = crate::sekai::policy_decision::PolicyOutcome::Deny;
            decision.denied_by = Some(crate::sekai::policy_decision::PolicyLayer::Marking);
        }
    }
    record_delegated_policy_decision(db, &context, &object.id, operation, decision.outcome)?;
    Ok((decision, Some(compiled)))
}
pub(super) fn record_delegated_policy_decision(
    db: &RuntimeDb,
    context: &crate::sekai::object_security::PrincipalPolicyContext,
    object_id: &str,
    operation: crate::sekai::object_security::ObjectSecurityOperation,
    outcome: crate::sekai::policy_decision::PolicyOutcome,
) -> Result<(), Status> {
    let Some(actor) = &context.delegated_subject else {
        return Ok(());
    };
    db.record_decision(&audit::Decision {
        id: format!("delegated-policy:{}", uuid::Uuid::new_v4().as_simple()),
        timestamp: now_millis(),
        actor: context.subjects.first().cloned().unwrap_or_default(),
        action: "policy.delegated".into(),
        reason: "delegated authority intersection".into(),
        target_id: object_id.into(),
        outcome: outcome.as_str().into(),
        evidence: HashMap::from([
            ("act".into(), actor.clone()),
            ("operation".into(), operation.as_str().into()),
            (
                "principal_digest".into(),
                context.digest().map_err(Status::internal)?,
            ),
        ]),
    })
    .map_err(Status::internal)
}

pub(super) fn ensure_policy_driving_update_allowed(
    db: &RuntimeDb,
    security: &SecurityChecker,
    before: &domain::Object,
    after: &domain::Object,
    principals: &[String],
) -> Result<(), Status> {
    let mut properties = std::collections::BTreeSet::<String>::new();
    let mut saw_active_policy = false;
    for (namespace, kind) in [
        (before.namespace.as_str(), before.kind.as_str()),
        (after.namespace.as_str(), after.kind.as_str()),
    ] {
        if let Some(policy) = db
            .active_object_policy(namespace, kind)
            .map_err(|_| Status::unavailable("object security policy unavailable"))?
        {
            saw_active_policy = true;
            properties.extend(policy.policy_driving_properties());
        }
    }
    if !saw_active_policy {
        return Ok(());
    }
    if before.kind != after.kind || before.namespace != after.namespace {
        return check_object_admin(db, security, before, principals);
    }
    let changes_policy_input = properties
        .iter()
        .any(|property| before.properties.get(property) != after.properties.get(property));
    if !changes_policy_input {
        return Ok(());
    }
    check_object_admin(db, security, before, principals)
}
pub(super) fn check_object_admin(
    db: &RuntimeDb,
    security: &SecurityChecker,
    object: &domain::Object,
    principals: &[String],
) -> Result<(), Status> {
    if principals
        .iter()
        .any(|principal| matches!(principal.as_str(), "root" | "local"))
    {
        return Ok(());
    }
    let refs = principals.iter().map(String::as_str).collect::<Vec<_>>();
    if security.can_admin(&object.id, &refs) {
        return Ok(());
    }
    let memberships = team_namespace_memberships(db, principals)?;
    if memberships
        .iter()
        .any(|(namespace, role)| namespace == &object.namespace && *role == security::Role::Admin)
    {
        return Ok(());
    }
    Err(Status::permission_denied("admin access denied"))
}
pub(super) fn map_direct_read_visibility_error(activated: bool, status: Status) -> Status {
    if activated && status.code() == tonic::Code::PermissionDenied {
        Status::not_found("not found")
    } else {
        status
    }
}
/// Hide existence-shaped visibility failures as NotFound. Preserve outage
/// codes so indexed evaluate and other skip-on-missing callers fail closed.
pub(super) fn hide_read_root_as_missing(status: Status) -> Status {
    match status.code() {
        tonic::Code::Unavailable | tonic::Code::Internal => status,
        _ => Status::not_found("not found"),
    }
}
/// Single-object read root: reserved kinds are observationally missing, tenant
/// mismatches are missing, ACL/team/marking denials stay fail-closed, and
/// authorization outages stay Unavailable/Internal. Graph and lineage
/// callers stay on ordinary namespace authorization so a shared-space
/// grant cannot admit link metadata.
pub(super) fn require_visible_read_root(
    db: &RuntimeDb,
    security: &SecurityChecker,
    object: domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation_id: &str,
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
) -> Result<(domain::Object, markings::MarkingCheckResult), Status> {
    enforce_namespace_tenant_context_for(
        db,
        tenant_context,
        &object.namespace,
        crate::enterprise::NamespaceAction::Read,
    )
    .map_err(hide_read_root_as_missing)?;
    require_visible_object_contents(
        db,
        security,
        object,
        principals,
        tenant_context,
        operation_id,
        purpose,
    )
}

/// Object get/find paths that also apply [`collaboration_object_permitted`].
pub(super) fn require_visible_collaboration_read_root(
    db: &RuntimeDb,
    security: &SecurityChecker,
    object: domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation_id: &str,
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
) -> Result<(domain::Object, markings::MarkingCheckResult), Status> {
    enforce_collaboration_namespace_for(
        db,
        tenant_context,
        &object.namespace,
        crate::enterprise::NamespaceAction::Read,
    )
    .map_err(hide_read_root_as_missing)?;
    require_visible_object_contents(
        db,
        security,
        object,
        principals,
        tenant_context,
        operation_id,
        purpose,
    )
}

pub(super) fn require_visible_object_contents(
    db: &RuntimeDb,
    security: &SecurityChecker,
    object: domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    operation_id: &str,
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
) -> Result<(domain::Object, markings::MarkingCheckResult), Status> {
    let request = ReadRequest {
        principals,
        tenant_context,
        operation: crate::sekai::object_security::ObjectSecurityOperation::Read,
        purpose,
        operation_id,
        policy: PolicyCache::Fetch,
    };
    match effective_object_read(db, security, ReadGrants::Stored, &object, &request)? {
        ReadDecision::Allowed { marking, .. } => Ok((object, marking)),
        ReadDecision::Denied { status, .. } => Err(status),
    }
}
pub(super) fn retain_reachable_visible_objects(
    start_id: &str,
    direction: domain::Direction,
    objects: &mut Vec<domain::Object>,
    links: &mut Vec<domain::Link>,
) {
    let mut visible = objects
        .iter()
        .map(|object| object.id.clone())
        .collect::<std::collections::HashSet<_>>();
    visible.insert(start_id.to_string());
    let mut adjacency = HashMap::<String, Vec<String>>::new();
    for link in links.iter() {
        if !visible.contains(&link.from_id) || !visible.contains(&link.to_id) {
            continue;
        }
        match direction {
            domain::Direction::Outgoing => adjacency
                .entry(link.from_id.clone())
                .or_default()
                .push(link.to_id.clone()),
            domain::Direction::Incoming => adjacency
                .entry(link.to_id.clone())
                .or_default()
                .push(link.from_id.clone()),
        }
    }
    let mut reachable = std::collections::HashSet::from([start_id.to_string()]);
    let mut stack = vec![start_id.to_string()];
    while let Some(id) = stack.pop() {
        let Some(next) = adjacency.get(&id) else {
            continue;
        };
        for neighbor in next {
            if reachable.insert(neighbor.clone()) {
                stack.push(neighbor.clone());
            }
        }
    }
    objects.retain(|object| reachable.contains(&object.id));
    let object_ids = objects
        .iter()
        .map(|object| object.id.as_str())
        .collect::<std::collections::HashSet<_>>();
    links.retain(|link| {
        object_ids.contains(link.from_id.as_str()) && object_ids.contains(link.to_id.as_str())
    });
}
/// Whether `principals` may read `object`, a row the store already returned
/// through ACL and row policy: marking, collaboration, object security and
/// purpose, exactly as listings apply them. `recorded_purposes` carries purpose
/// decisions already recorded in this read, so each kind is recorded once.
pub(super) fn object_passes_read_checks(
    db: &RuntimeDb,
    object: &domain::Object,
    principals: &[String],
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
    tenant_context: Option<&RequestEnterpriseContext>,
    recorded_purposes: &mut HashSet<(String, String)>,
) -> Result<bool, Status> {
    Ok(object_passes_marking(db, object, principals)?
        && collaboration_object_permitted(
            db,
            tenant_context,
            object,
            crate::enterprise::NamespaceAction::Read,
        )?
        && object_passes_security_policy(
            db,
            object,
            principals,
            tenant_context,
            crate::sekai::object_security::ObjectSecurityOperation::Read,
            purpose,
        )?
        && purpose_allows_kind(
            db,
            &object.namespace,
            &object.kind,
            purpose,
            recorded_purposes,
        )?)
}
/// Visits, in one scan and in filter order, every object of `filter` the
/// caller may read: ACL and row policy, marking, collaboration, object
/// security and purpose, exactly as reads apply them (ignores the filter's
/// offset and limit). Stops when `visit` returns false. Objects are raw:
/// callers project properties as reads do. `scanned` runs after every page
/// scanned, visible rows or not, and stops the scan by returning false.
#[allow(clippy::too_many_arguments)]
pub(super) fn for_each_visible_object(
    db: &RuntimeDb,
    filter: &domain::ListFilter,
    principals: &[String],
    policy_context: &crate::sekai::object_security::PrincipalPolicyContext,
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
    tenant_context: Option<&RequestEnterpriseContext>,
    visit: &mut dyn FnMut(domain::Object) -> Result<bool, Status>,
    scanned: &mut dyn FnMut() -> bool,
) -> Result<(), Status> {
    let principal_refs = principals.iter().map(String::as_str).collect::<Vec<_>>();
    let mut scan_offset = 0i32;
    let mut recorded_purposes = HashSet::new();
    loop {
        let mut scan_filter = filter.clone();
        scan_filter.offset = scan_offset;
        scan_filter.limit = domain::MAX_LIST_LIMIT;
        let (page, principal_total) = db
            .list_objects_with_total_for_policy_context(
                &scan_filter,
                &principal_refs,
                RESERVED_GOVERNANCE_KINDS,
                policy_context,
            )
            .map_err(Status::internal)?;
        if page.is_empty() {
            return Ok(());
        }
        let page_len = page.len() as i32;
        for object in page {
            if !object_passes_read_checks(
                db,
                &object,
                principals,
                purpose,
                tenant_context,
                &mut recorded_purposes,
            )? {
                continue;
            }
            if !visit(object)? {
                return Ok(());
            }
        }
        scan_offset = scan_offset.saturating_add(page_len);
        if scan_offset >= principal_total || !scanned() {
            return Ok(());
        }
    }
}

/// ACL-visible list with marking filter, exact marking-visible totals, and
/// offset/limit applied over the filtered set.
pub(super) fn list_objects_with_marking<F>(
    db: &RuntimeDb,
    filter: &domain::ListFilter,
    principals: &[String],
    policy_context: &crate::sekai::object_security::PrincipalPolicyContext,
    purpose: Option<&crate::sekai::purpose_authorization::PurposePresentation>,
    tenant_context: Option<&RequestEnterpriseContext>,
    resolve: F,
) -> Result<(Vec<domain::Object>, i32), Status>
where
    F: FnOnce(
        Vec<domain::Object>,
        &[String],
        Option<&RequestEnterpriseContext>,
    ) -> Result<Vec<domain::Object>, Status>,
{
    let requested_limit = if filter.limit <= 0 {
        domain::DEFAULT_LIST_LIMIT as usize
    } else {
        (filter.limit as usize).min(domain::MAX_LIST_LIMIT as usize)
    };
    let requested_offset = filter.offset.max(0) as usize;
    let mut visible_index = 0usize;
    let mut collected = Vec::new();
    for_each_visible_object(
        db,
        filter,
        principals,
        policy_context,
        purpose,
        tenant_context,
        &mut |object| {
            if visible_index >= requested_offset && collected.len() < requested_limit {
                collected.push(object);
            }
            visible_index = visible_index.saturating_add(1);
            Ok(true)
        },
        &mut || true,
    )?;
    let visible_total = i32::try_from(visible_index).unwrap_or(i32::MAX);
    let objects = resolve(collected, principals, tenant_context)?;
    Ok((objects, visible_total))
}
pub(super) fn validate_principal_profile_object(obj: &Object) -> Result<(), Status> {
    if obj.kind != markings::PRINCIPAL_PROFILE_KIND {
        return Ok(());
    }
    let expected = markings::principal_profile_external_id(&obj.name);
    if obj.external_id != expected {
        return Err(Status::invalid_argument(format!(
            "principal_profile external_id must be {expected}"
        )));
    }
    if obj
        .properties
        .contains_key(markings::PRINCIPAL_CLASSIFICATION_CEILING_PROPERTY)
        || obj
            .properties
            .contains_key(markings::PRINCIPAL_ALLOWED_PURPOSES_PROPERTY)
        || obj
            .properties
            .contains_key(markings::PRINCIPAL_DECLASSIFY_MARKINGS_PROPERTY)
    {
        let domain = from_proto_obj(obj);
        markings::principal_authority_from_profile(&obj.name, Some(&domain))
            .map_err(Status::invalid_argument)?;
    }
    Ok(())
}

pub(super) fn enforce_marking_declassify(
    db: &RuntimeDb,
    existing: Option<&domain::Object>,
    proposed: &domain::Object,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
) -> Result<(), Status> {
    let Some(existing) = existing else {
        return Ok(());
    };
    let lattice = load_classification_lattice(db, &existing.namespace)?;
    let from = markings::object_marking_token(existing);
    let to = markings::object_marking_token(proposed);
    let actor = catalog_actor_subject(tenant_context);
    enforce_subject_declassify(db, existing, from, to, principals, lattice.as_ref(), actor)?;
    if let Some(actor) = actor {
        enforce_subject_declassify(
            db,
            existing,
            from,
            to,
            std::slice::from_ref(actor),
            lattice.as_ref(),
            Some(actor),
        )?;
    }
    Ok(())
}

fn enforce_subject_declassify(
    db: &RuntimeDb,
    existing: &domain::Object,
    from: Option<&str>,
    to: Option<&str>,
    principals: &[String],
    lattice: Option<&crate::sekai::classification_lattice::ClassificationLattice>,
    act: Option<&String>,
) -> Result<(), Status> {
    let authority = resolve_principal_authority(db, principals)?;
    let result = crate::sekai::classification_lattice::evaluate_declassify_tokens(
        &format!("guarded_update_object:{}", existing.id),
        from,
        to,
        &authority,
        lattice,
    )
    .map_err(Status::invalid_argument)?;
    if result.decision == markings::MarkingDecision::NotApplicable {
        return Ok(());
    }
    let actor = principals.first().cloned().unwrap_or_default();
    let mut evidence = HashMap::new();
    if let Some(value) = &result.object_classification {
        evidence.insert("from_marking".into(), value.clone());
    }
    if let Some(value) = &result.principal_ceiling {
        evidence.insert("to_marking".into(), value.clone());
    }
    evidence.insert("detail".into(), result.detail.clone());
    if let Some(act) = act {
        evidence.insert("act".into(), act.clone());
    }
    let outcome = if result.decision == markings::MarkingDecision::Allow {
        "allowed"
    } else {
        "denied"
    };
    record_marking_or_purpose_decision(
        db,
        &actor,
        "declassify",
        &existing.id,
        &result.decision_id,
        outcome,
        evidence,
    )?;
    if result.decision == markings::MarkingDecision::Deny {
        return Err(Status::permission_denied("access denied"));
    }
    Ok(())
}
pub(super) fn enforce_object_marking_access(
    db: &RuntimeDb,
    object: &domain::Object,
    principals: &[String],
    operation_id: &str,
) -> Result<markings::MarkingCheckResult, Status> {
    let result = evaluate_object_marking(db, object, principals, operation_id)?;
    if result.decision == markings::MarkingDecision::Deny {
        // Generic denial — do not leak marking details to unauthorized callers.
        return Err(Status::permission_denied("access denied"));
    }
    Ok(result)
}
pub(super) fn record_marking_or_purpose_decision(
    db: &RuntimeDb,
    actor: &str,
    action: &str,
    target_id: &str,
    decision_id: &str,
    outcome: &str,
    evidence: HashMap<String, String>,
) -> Result<(), Status> {
    db.record_decision(&audit::Decision {
        id: decision_id.into(),
        timestamp: now_millis(),
        actor: actor.into(),
        action: action.into(),
        reason: "classification marking / purpose gate".into(),
        evidence,
        target_id: target_id.into(),
        outcome: outcome.into(),
    })
    .map_err(Status::internal)
}
pub(super) fn check_write(
    security: &SecurityChecker,
    object_id: &str,
    principals: &[String],
) -> Result<(), Status> {
    let refs: Vec<&str> = principals.iter().map(|s| s.as_str()).collect();
    if !security.can_write(object_id, &refs) {
        return Err(Status::permission_denied("write denied"));
    }
    Ok(())
}
pub(super) fn validate_object_kind_change_access(
    db: &RuntimeDb,
    security: &SecurityChecker,
    principals: &[String],
    existing: &domain::Object,
    updated: &domain::Object,
) -> Result<(), Status> {
    if existing.kind == updated.kind {
        return Ok(());
    }
    let ontology = db.load_ontology_registry().map_err(Status::internal)?;
    let mut linked = db
        .get_links(&updated.id, "", &domain::Direction::Outgoing)
        .map_err(Status::internal)?;
    linked.extend(
        db.get_links(&updated.id, "", &domain::Direction::Incoming)
            .map_err(Status::internal)?,
    );
    for link in linked {
        if ontology
            .constraints_for_mapped_relation(&link.relation)
            .is_empty()
        {
            continue;
        }
        for endpoint_id in [&link.from_id, &link.to_id] {
            if endpoint_id == &updated.id {
                continue;
            }
            let endpoint = db
                .get_object(endpoint_id)
                .map_err(Status::internal)?
                .ok_or(Status::failed_precondition("link endpoint unavailable"))?;
            check_team_namespace(db, principals, &endpoint.namespace, false)?;
            check_read(security, &endpoint.id, principals)?;
        }
        if ontology
            .constraints_for_mapped_relation(&link.relation)
            .into_iter()
            .any(|constraint| {
                let introduces_domain_violation = link.from_id == updated.id
                    && ontology.kind_satisfies_class(&existing.kind, &constraint.domain)
                    && !ontology.kind_satisfies_class(&updated.kind, &constraint.domain);
                let introduces_range_violation = link.to_id == updated.id
                    && ontology.kind_satisfies_class(&existing.kind, &constraint.range)
                    && !ontology.kind_satisfies_class(&updated.kind, &constraint.range);
                introduces_domain_violation || introduces_range_violation
            })
        {
            return Err(Status::failed_precondition(
                "link endpoints violate ontology constraint",
            ));
        }
    }
    Ok(())
}
pub(super) fn check_object_namespace_access(
    db: &RuntimeDb,
    principals: &[String],
    object_id: &str,
    write: bool,
) -> Result<(), Status> {
    let namespace = match db.get_object(object_id).map_err(Status::internal)? {
        Some(object) => Some(object.namespace),
        None => db
            .object_change_namespace(object_id)
            .map_err(Status::internal)?,
    };
    match namespace {
        Some(namespace) => check_team_namespace(db, principals, &namespace, write),
        None if is_managed_team_principal(db, principals)? => {
            Err(Status::permission_denied("namespace access denied"))
        }
        None => Ok(()),
    }
}
pub(super) fn team_namespace_memberships(
    db: &RuntimeDb,
    principals: &[String],
) -> Result<Vec<(String, security::Role)>, Status> {
    team_namespace_memberships_in(db, ReadGrants::Stored, principals)
}

/// [`team_namespace_memberships`] with namespace grants from `grants`.
pub(super) fn team_namespace_memberships_in(
    db: &RuntimeDb,
    grants: ReadGrants<'_>,
    principals: &[String],
) -> Result<Vec<(String, security::Role)>, Status> {
    if principals
        .iter()
        .any(|principal| matches!(principal.as_str(), "root" | "local"))
    {
        return Ok(Vec::new());
    }
    let mut memberships = Vec::new();
    for principal in principals {
        memberships.extend(grants.namespace_roles(db, principal)?);
    }
    Ok(memberships)
}
pub(super) fn is_managed_team_principal(
    db: &RuntimeDb,
    principals: &[String],
) -> Result<bool, Status> {
    if principals
        .iter()
        .any(|principal| matches!(principal.as_str(), "root" | "local"))
    {
        return Ok(false);
    }
    for principal in principals {
        if db.is_team_principal(principal).map_err(Status::internal)? {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(super) fn check_team_namespace(
    db: &RuntimeDb,
    principals: &[String],
    namespace: &str,
    write: bool,
) -> Result<(), Status> {
    check_team_namespace_in(db, ReadGrants::Stored, principals, namespace, write)
}

/// [`check_team_namespace`] with namespace memberships from `grants`.
pub(super) fn check_team_namespace_in(
    db: &RuntimeDb,
    grants: ReadGrants<'_>,
    principals: &[String],
    namespace: &str,
    write: bool,
) -> Result<(), Status> {
    if principals
        .iter()
        .any(|principal| matches!(principal.as_str(), "root" | "local"))
    {
        return Ok(());
    }
    let canonical = namespace.trim();
    if canonical.is_empty() || canonical != namespace {
        return if is_managed_team_principal(db, principals)? {
            Err(Status::permission_denied(
                "team principals require a canonical namespace",
            ))
        } else {
            Ok(())
        };
    }
    let boundary = db
        .find_namespace_boundary(canonical)
        .map_err(Status::internal)?;
    let team_managed_namespace = boundary.as_ref().is_some_and(|object| {
        object
            .properties
            .get("team_managed")
            .is_some_and(|value| value == "true")
    });
    if !team_managed_namespace && !is_managed_team_principal(db, principals)? {
        return Ok(());
    }
    let memberships = team_namespace_memberships_in(db, grants, principals)?;
    let authorized = memberships.iter().any(|(member_namespace, role)| {
        member_namespace == canonical
            && (!write || matches!(role, security::Role::Editor | security::Role::Admin))
    });
    if authorized {
        Ok(())
    } else {
        Err(Status::permission_denied("namespace access denied"))
    }
}
pub(super) fn check_dataset_access(
    db: &RuntimeDb,
    security: &SecurityChecker,
    principals: &[String],
    dataset: &dataset::Dataset,
    write: bool,
) -> Result<(), Status> {
    dataset_binding_after_access(db, security, principals, dataset, write).map(|_| ())
}

pub(super) const SOURCE_OWNED_DATASET_DENIED: &str =
    "source-owned datasets cannot be queried or mutated through dataset APIs";

/// Loads the dataset binding once and applies team/ACL. `None` is unbound.
pub(super) fn dataset_binding_after_access(
    db: &RuntimeDb,
    security: &SecurityChecker,
    principals: &[String],
    dataset: &dataset::Dataset,
    write: bool,
) -> Result<Option<domain::Object>, Status> {
    if crate::db::source_batch_dataset::is_source_owned_dataset_id(&dataset.id) {
        return Err(Status::permission_denied(SOURCE_OWNED_DATASET_DENIED));
    }
    if dataset.object_id.is_empty() {
        if is_managed_team_principal(db, principals)? {
            return Err(Status::permission_denied(
                "team principals cannot access unbound global datasets",
            ));
        }
        return Ok(None);
    }
    let object = match db
        .get_object(&dataset.object_id)
        .map_err(Status::internal)?
    {
        Some(object) => object,
        None => {
            return Err(Status::permission_denied(
                "dataset binding object is unavailable",
            ));
        }
    };
    check_team_namespace(db, principals, &object.namespace, write)?;
    check_object_acl(db, security, &object, principals, write)?;
    Ok(Some(object))
}

/// The object ACL check. A scratch output (ADR 0138) is checked against its
/// stored grants, not this plane's cache: another plane may have created it
/// after this cache loaded, and a missing ACL reads as open. It fails
/// closed when no grant is stored.
pub(super) fn check_object_acl(
    db: &RuntimeDb,
    security: &SecurityChecker,
    object: &domain::Object,
    principals: &[String],
    write: bool,
) -> Result<(), Status> {
    let stored;
    let security = if object.kind == crate::sekai::adhoc_transform::SCRATCH_OBJECT_KIND {
        let grants = db.list_grants(&object.id).map_err(Status::internal)?;
        if grants.is_empty() {
            return Err(Status::permission_denied("access denied"));
        }
        stored = SecurityChecker::new();
        stored.load(&grants);
        &stored
    } else {
        security
    };
    if write {
        check_write(security, &object.id, principals)
    } else {
        check_read(security, &object.id, principals)
    }
}
pub(super) fn check_schema_admin(
    security: &SecurityChecker,
    kind: &str,
    principals: &[String],
) -> Result<(), Status> {
    let refs: Vec<&str> = principals.iter().map(|s| s.as_str()).collect();
    if principals
        .iter()
        .any(|principal| principal == "root" || principal == "local")
        || security.can_admin("schema", &refs)
        || security.can_admin(&schema_object_id(kind), &refs)
    {
        return Ok(());
    }
    Err(Status::permission_denied("schema admin required"))
}
pub(super) fn check_action_admin(
    security: &SecurityChecker,
    name: &str,
    principals: &[String],
) -> Result<(), Status> {
    let refs: Vec<&str> = principals.iter().map(|s| s.as_str()).collect();
    if principals
        .iter()
        .any(|principal| principal == "root" || principal == "local")
        || security.can_admin("action", &refs)
        || security.can_admin(&action_object_id(name), &refs)
    {
        return Ok(());
    }
    Err(Status::permission_denied("action admin required"))
}
pub(super) fn principal_matches(owner_principal: &str, principals: &[String]) -> bool {
    !owner_principal.is_empty()
        && principals
            .iter()
            .any(|principal| principal == owner_principal)
}
pub(super) fn check_scope_read(
    scope: &coordination::ContentionScope,
    principals: &[String],
) -> Result<(), Status> {
    if principal_matches(&scope.owner_principal, principals) {
        Ok(())
    } else {
        Err(Status::permission_denied("scope access denied"))
    }
}
pub(super) fn check_scope_write(
    scope: &coordination::ContentionScope,
    principals: &[String],
) -> Result<(), Status> {
    check_scope_read(scope, principals)
}
pub(super) fn check_work_unit_read(
    db: &RuntimeDb,
    security: &SecurityChecker,
    work_unit: &coordination::WorkUnit,
    principals: &[String],
) -> Result<(), Status> {
    if !work_unit.target_object_id.is_empty() {
        check_object_namespace_access(db, principals, &work_unit.target_object_id, false)?;
        check_read(security, &work_unit.target_object_id, principals)
    } else if principal_matches(&work_unit.owner_principal, principals) {
        Ok(())
    } else {
        Err(Status::permission_denied("work unit access denied"))
    }
}
pub(super) fn check_work_unit_write(
    db: &RuntimeDb,
    security: &SecurityChecker,
    work_unit: &coordination::WorkUnit,
    principals: &[String],
) -> Result<(), Status> {
    if !work_unit.target_object_id.is_empty() {
        check_object_namespace_access(db, principals, &work_unit.target_object_id, true)?;
        check_write(security, &work_unit.target_object_id, principals)
    } else if principal_matches(&work_unit.owner_principal, principals) {
        Ok(())
    } else {
        Err(Status::permission_denied("work unit write denied"))
    }
}
