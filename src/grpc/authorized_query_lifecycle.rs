//! Authorized graph and object query behind one private interface.
//!
//! The gRPC adapter authenticates the caller and projects protobuf. This module
//! owns tenant, team-namespace, ACL, marking, reserved-kind, computed-property,
//! and restricted-property filtering for get, list, find, links, traverse, and
//! lineage reads.

use super::*;
use std::collections::{BTreeSet, HashSet};

impl SekaiServiceImpl {
    pub(super) async fn get_visible_object(
        &self,
        req: Request<GetObjectRequest>,
    ) -> Result<Response<GetObjectResponse>, Status> {
        let service = self.clone();
        self.spawn_db(move || service.get_visible_object_blocking(req))
            .await
    }

    pub(super) fn get_visible_object_blocking(
        &self,
        req: Request<GetObjectRequest>,
    ) -> Result<Response<GetObjectResponse>, Status> {
        let turn_namespace = self.authorize_turn_read(&req)?;
        let principals = caller_principals(&req);
        let policy_context = principal_policy_context(&req);
        let purpose = request_purpose_presentation(&req, &principals);
        let revision_pin = ontology_revision_pin(&req);
        let tenant_context = request_tenant_context(self.db.runtime(), &req)?;
        let id = req.into_inner().id;
        let obj = self
            .db
            .runtime()
            .get_object_with_policy_context(&id, &policy_context)
            .map_err(Status::internal)?;
        let Some(obj) = obj else {
            record_delegated_policy_decision(
                self.db.runtime(),
                &policy_context,
                &id,
                crate::sekai::object_security::ObjectSecurityOperation::Read,
                crate::sekai::policy_decision::PolicyOutcome::Deny,
            )?;
            return Err(Status::not_found("not found"));
        };
        // A turn reads only its own namespace; elsewhere is not there.
        if turn_namespace
            .as_deref()
            .is_some_and(|namespace| namespace != obj.namespace)
        {
            return Err(Status::not_found("not found"));
        }
        let namespace = obj.namespace.clone();
        let obj_kind = obj.kind.clone();
        require_purpose_for_kind(
            self.db.runtime(),
            &namespace,
            &obj.kind,
            purpose.as_ref(),
            &format!("get_object:{id}"),
        )?;
        let visibility = require_visible_collaboration_read_root(
            self.db.runtime(),
            &self.security,
            obj,
            &principals,
            tenant_context.as_ref(),
            &format!("get_object:{id}"),
            purpose.as_ref(),
        );
        let (obj, marking) = match visibility {
            Ok(visible) => visible,
            Err(status) if status.code() == tonic::Code::PermissionDenied => {
                // A site agent instance or hosted session object the caller
                // may not read is indistinguishable from a missing one,
                // activated policy or not (ADR 0136, #2132), and so is any
                // object an interactive turn's member may not read (ADR 0173).
                let activated = turn_namespace.is_some()
                    || crate::sekai::site_agent_memory::is_action_only_kind(&obj_kind)
                    || crate::sekai::hosted_session::is_action_only_kind(&obj_kind)
                    || self
                        .db
                        .runtime()
                        .get_object_security_activation(&namespace)
                        .map_err(Status::internal)?
                        .is_some();
                return Err(map_direct_read_visibility_error(activated, status));
            }
            Err(status) => return Err(status),
        };
        enforce_optional_ontology_revision_pin(
            self.db.runtime(),
            revision_pin.as_deref(),
            &namespace,
        )?;
        if marking.decision != markings::MarkingDecision::NotApplicable {
            let actor = principals.first().cloned().unwrap_or_default();
            let mut evidence = HashMap::new();
            if let Some(value) = &marking.object_classification {
                evidence.insert("object_classification".into(), value.clone());
            }
            if let Some(value) = &marking.principal_ceiling {
                evidence.insert("principal_ceiling".into(), value.clone());
            }
            evidence.insert("detail".into(), marking.detail.clone());
            record_marking_or_purpose_decision(
                self.db.runtime(),
                &actor,
                "marking.read",
                &obj.id,
                &marking.decision_id,
                "allowed",
                evidence,
            )?;
        }
        let obj = self.resolve_computed_for_response_with_policy(
            obj,
            &principals,
            Some(&policy_context),
            tenant_context.as_ref(),
            purpose.as_ref(),
        )?;
        // The revision digests this caller's view, so it reveals nothing the
        // view hides. ApplyGraphChanges accepts it as an expected revision.
        let mut object = to_proto_obj(&obj);
        object.revision = crate::sekai::action_describe_preview::object_revision(&obj);
        let withheld_properties =
            self.withheld_properties(&principals, tenant_context.as_ref(), kinds_of([&object]))?;
        Ok(Response::new(GetObjectResponse {
            object: Some(object),
            withheld_properties,
        }))
    }
    pub(super) async fn list_visible_objects(
        &self,
        req: Request<ListObjectsRequest>,
    ) -> Result<Response<ListObjectsResponse>, Status> {
        let service = self.clone();
        self.spawn_db(move || service.list_visible_objects_blocking(req))
            .await
    }

    fn list_visible_objects_blocking(
        &self,
        req: Request<ListObjectsRequest>,
    ) -> Result<Response<ListObjectsResponse>, Status> {
        if let Some(namespace) = self.authorize_turn_read(&req)? {
            let listed = req
                .get_ref()
                .filter
                .as_ref()
                .map(|filter| filter.namespace.as_str());
            if listed != Some(namespace.as_str()) {
                return Err(Status::permission_denied(
                    "runtime token lists only its turn's namespace",
                ));
            }
        }
        let principals = caller_principals(&req);
        let policy_context = principal_policy_context(&req);
        let purpose = request_purpose_presentation(&req, &principals);
        let revision_pin = ontology_revision_pin(&req);
        let tenant_context = request_tenant_context(self.db.runtime(), &req)?;
        let invoked_capability = req
            .metadata()
            .get("x-sekai-capability")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let requested_operation_id = req
            .metadata()
            .get("x-sekai-operation-id")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let catalog_version = req
            .metadata()
            .get("x-sekai-catalog-version")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let metadata_namespace = req
            .metadata()
            .get("x-sekai-namespace")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let inner = req.into_inner();
        let page_token = inner.page_token;
        let mut filter = parse_list_filter(inner.filter.unwrap_or_default())?;
        if revision_pin.is_some() {
            if let (Some(filter_namespace), Some(metadata_namespace)) =
                (filter.namespace.as_deref(), metadata_namespace.as_deref())
                && filter_namespace != metadata_namespace
            {
                return Err(Status::failed_precondition(
                    "ontology client revision pin is stale",
                ));
            }
            let list_namespace = filter
                .namespace
                .clone()
                .or(metadata_namespace)
                .unwrap_or_default();
            enforce_optional_ontology_revision_pin(
                self.db.runtime(),
                revision_pin.as_deref(),
                &list_namespace,
            )?;
        }
        if tenant_context.is_some() {
            let namespace = filter.namespace.as_deref().ok_or_else(|| {
                Status::permission_denied("tenant context requires an explicit namespace filter")
            })?;
            if let Err(status) = enforce_collaboration_namespace(
                self.db.runtime(),
                tenant_context.as_ref(),
                namespace,
                false,
            ) {
                if status.code() == tonic::Code::PermissionDenied
                    && tenant_context
                        .as_ref()
                        .is_some_and(|context| context.guest_home_tenant().is_some())
                {
                    return Ok(Response::new(ListObjectsResponse {
                        objects: Vec::new(),
                        total: 0,
                        next_page_token: String::new(),
                    }));
                }
                return Err(status);
            }
        }
        let operation_id = invoked_capability.as_ref().map(|_| {
            requested_operation_id
                .unwrap_or_else(|| format!("catalog-invocation-{}", Uuid::new_v4().simple()))
        });
        let mut receipt_guard = None;
        if let (Some(capability_name), Some(operation_id)) = (&invoked_capability, &operation_id) {
            let namespace = filter.namespace.as_deref().ok_or_else(|| {
                Status::invalid_argument("catalog invocation requires a namespace filter")
            })?;
            let kind = filter.kind.as_deref().ok_or_else(|| {
                Status::invalid_argument("catalog object query requires a kind filter")
            })?;
            let actor = principals.first().cloned().unwrap_or_default();
            receipt_guard = Some(CatalogInvocation::begin(
                self.db.runtime(),
                operation_id.clone(),
                namespace,
                actor,
                capability_name.clone(),
                catalog_version.clone(),
            )?);
            let expected = format!("sekai.objects.query.{kind}");
            if capability_name != &expected
                || !self
                    .discoverable_capabilities(namespace, &principals, tenant_context.as_ref())?
                    .iter()
                    .any(|entry| entry.name == *capability_name)
            {
                return Err(Status::failed_precondition("capability unavailable"));
            }
            if let Some(invocation) = receipt_guard.as_mut() {
                invocation.mark_policy_decided("allow");
            }
        }
        if is_managed_team_principal(self.db.runtime(), &principals)? {
            let namespace = filter.namespace.as_deref().ok_or_else(|| {
                Status::permission_denied("team principals must filter by namespace")
            })?;
            check_team_namespace(self.db.runtime(), &principals, namespace, false)?;
        }
        // Never expose internal governance objects through generic listing.
        if filter
            .kind
            .as_deref()
            .is_some_and(is_reserved_governance_kind)
        {
            return Ok(Response::new(ListObjectsResponse {
                objects: Vec::new(),
                total: 0,
                next_page_token: String::new(),
            }));
        }
        {
            let schema = self
                .schema_definitions
                .snapshot()
                .map_err(map_schema_definition_lifecycle_error)?;
            let mut queried_properties = filter
                .property_filters
                .iter()
                .map(|property_filter| property_filter.key.clone())
                .collect::<Vec<_>>();
            if let Some(order_property) = queried_order_property(&filter.order_by) {
                queried_properties.push(order_property);
            }
            self.ensure_property_query_allowed(
                &schema,
                &principals,
                tenant_context.as_ref(),
                filter.kind.as_deref().unwrap_or_default(),
                queried_properties.clone(),
            )?;
            ensure_property_grant_query_allowed(
                self.db.runtime(),
                filter.namespace.as_deref(),
                filter.kind.as_deref(),
                queried_properties,
            )?;
        }
        // Token binds principal policy context, activation, and query. ACL,
        // team, and marking changes are re-applied when the page is served.
        let principal_context_digest =
            crate::sekai::purpose_authorization::purpose_bound_context_digest(
                &policy_context
                    .digest()
                    .map_err(|_| Status::permission_denied("access denied"))?,
                purpose.as_ref().map(|presented| presented.purpose.as_str()),
            )
            .map_err(|_| Status::permission_denied("access denied"))?;
        let query_digest = crate::sekai::object_security::object_query_digest(&filter)
            .map_err(Status::invalid_argument)?;
        let cursor_namespace = filter.namespace.clone().unwrap_or_default();
        let policy_activation_digest = if cursor_namespace.is_empty() {
            "legacy".into()
        } else {
            match self
                .db
                .runtime()
                .get_object_security_activation(&cursor_namespace)
                .map_err(Status::internal)?
            {
                Some(activation) => {
                    crate::sekai::object_security::object_security_activation_digest(&activation)
                        .map_err(Status::internal)?
                }
                None => "legacy".into(),
            }
        };
        if !page_token.is_empty() {
            if cursor_namespace.is_empty() || filter.offset != 0 {
                return Err(Status::invalid_argument(
                    "page_token requires a namespace filter and zero offset",
                ));
            }
            let cursor = crate::sekai::object_security::ObjectQueryCursor::decode(
                &page_token,
                &self.object_query_cursor_key,
                now_millis(),
            )
            .map_err(Status::failed_precondition)?;
            if cursor.principal_context_digest != principal_context_digest
                || cursor.namespace != cursor_namespace
                || cursor.policy_activation_digest != policy_activation_digest
                || cursor.query_digest != query_digest
            {
                return Err(Status::failed_precondition(
                    "object query cursor authority or query has changed",
                ));
            }
            filter.offset = cursor.offset;
        }
        // The API now defaults paging at 100 rows when no limit is provided;
        // DB callers using list_objects(&filter) remain unchanged.
        let (objects, total) = list_objects_with_marking(
            self.db.runtime(),
            &filter,
            &principals,
            &policy_context,
            purpose.as_ref(),
            tenant_context.as_ref(),
            |objects, principals, tenant_context| {
                self.resolve_computed_for_responses_with_policy(
                    objects,
                    principals,
                    Some(&policy_context),
                    tenant_context,
                    purpose.as_ref(),
                )
            },
        )?;
        let returned = objects.len() as i32;
        let next_offset = filter.offset.saturating_add(returned);
        let next_page_token = if !cursor_namespace.is_empty() && next_offset < total && returned > 0
        {
            crate::sekai::object_security::ObjectQueryCursor::issue(
                next_offset,
                principal_context_digest,
                cursor_namespace,
                policy_activation_digest,
                query_digest,
                now_millis(),
            )
            .and_then(|cursor| cursor.encode(&self.object_query_cursor_key))
            .map_err(Status::internal)?
        } else {
            String::new()
        };
        let mut response = Response::new(ListObjectsResponse {
            objects: objects.iter().map(to_proto_obj).collect(),
            total,
            next_page_token,
        });
        if let (Some(_), Some(operation_id)) =
            (invoked_capability.as_deref(), operation_id.as_deref())
        {
            receipt_guard
                .as_mut()
                .ok_or_else(|| Status::internal("catalog invocation has no receipt"))?
                .finalize("allow", "succeeded")?;
            response.metadata_mut().insert(
                "x-sekai-operation-id",
                operation_id
                    .parse()
                    .map_err(|_| Status::internal("invalid operation id"))?,
            );
        }
        Ok(response)
    }
    pub(super) async fn find_visible_by_external_id(
        &self,
        req: Request<FindByExternalIdRequest>,
    ) -> Result<Response<GetObjectResponse>, Status> {
        let service = self.clone();
        self.spawn_db(move || service.find_visible_by_external_id_blocking(req))
            .await
    }

    fn find_visible_by_external_id_blocking(
        &self,
        req: Request<FindByExternalIdRequest>,
    ) -> Result<Response<GetObjectResponse>, Status> {
        let principals = caller_principals(&req);
        let policy_context = principal_policy_context(&req);
        let purpose = request_purpose_presentation(&req, &principals);
        let revision_pin = ontology_revision_pin(&req);
        let tenant_context = request_tenant_context(self.db.runtime(), &req)?;
        let external_id = req.into_inner().external_id;
        let candidates = self
            .db
            .runtime()
            .find_all_by_external_id_with_policy_context(&external_id, &policy_context)
            .map_err(Status::internal)?;
        let mut first_acl_denied = None;
        let mut recorded_purposes = HashSet::new();
        for candidate in candidates {
            if tenant_context.is_some()
                && !object_is_visible(
                    self.db.runtime(),
                    &self.security,
                    &candidate,
                    &principals,
                    tenant_context.as_ref(),
                )
            {
                continue;
            }
            let Some(obj) = self
                .db
                .runtime()
                .get_object_with_policy_context(&candidate.id, &policy_context)
                .map_err(Status::internal)?
            else {
                continue;
            };
            let namespace = obj.namespace.clone();
            if enforce_optional_ontology_revision_pin(
                self.db.runtime(),
                revision_pin.as_deref(),
                &namespace,
            )
            .is_err()
            {
                continue;
            }
            if !purpose_allows_kind(
                self.db.runtime(),
                &namespace,
                &obj.kind,
                purpose.as_ref(),
                &mut recorded_purposes,
            )? {
                continue;
            }
            let visibility = require_visible_collaboration_read_root(
                self.db.runtime(),
                &self.security,
                obj,
                &principals,
                tenant_context.as_ref(),
                &format!("find_by_external_id:{}", candidate.id),
                purpose.as_ref(),
            );
            let (obj, marking) = match visibility {
                Ok(visible) => visible,
                Err(status) if status.code() == tonic::Code::PermissionDenied => {
                    let activated = self
                        .db
                        .runtime()
                        .get_object_security_activation(&namespace)
                        .map_err(Status::internal)?
                        .is_some();
                    let mapped = map_direct_read_visibility_error(activated, status);
                    if mapped.code() == tonic::Code::NotFound {
                        continue;
                    }
                    first_acl_denied.get_or_insert(mapped);
                    continue;
                }
                Err(status) => return Err(status),
            };
            if marking.decision != markings::MarkingDecision::NotApplicable {
                let actor = principals.first().cloned().unwrap_or_default();
                let mut evidence = HashMap::new();
                if let Some(value) = &marking.object_classification {
                    evidence.insert("object_classification".into(), value.clone());
                }
                if let Some(value) = &marking.principal_ceiling {
                    evidence.insert("principal_ceiling".into(), value.clone());
                }
                evidence.insert("detail".into(), marking.detail.clone());
                record_marking_or_purpose_decision(
                    self.db.runtime(),
                    &actor,
                    "marking.read",
                    &obj.id,
                    &marking.decision_id,
                    "allowed",
                    evidence,
                )?;
            }
            let obj = self.resolve_computed_for_response_with_policy(
                obj,
                &principals,
                Some(&policy_context),
                tenant_context.as_ref(),
                purpose.as_ref(),
            )?;
            let object = to_proto_obj(&obj);
            let withheld_properties = self.withheld_properties(
                &principals,
                tenant_context.as_ref(),
                kinds_of([&object]),
            )?;
            return Ok(Response::new(GetObjectResponse {
                object: Some(object),
                withheld_properties,
            }));
        }
        if let Some(status) = first_acl_denied {
            return Err(status);
        }
        Err(Status::not_found("not found"))
    }
    pub(super) async fn find_visible_by_property(
        &self,
        req: Request<FindByPropertyRequest>,
    ) -> Result<Response<ListObjectsResponse>, Status> {
        let service = self.clone();
        self.spawn_db(move || service.find_visible_by_property_blocking(req))
            .await
    }

    fn find_visible_by_property_blocking(
        &self,
        req: Request<FindByPropertyRequest>,
    ) -> Result<Response<ListObjectsResponse>, Status> {
        let principals = caller_principals(&req);
        let policy_context = principal_policy_context(&req);
        let purpose = request_purpose_presentation(&req, &principals);
        let revision_pin = ontology_revision_pin(&req);
        let tenant_context = request_tenant_context(self.db.runtime(), &req)?;
        let r = req.into_inner();
        if is_reserved_governance_kind(&r.kind) {
            return Ok(Response::new(ListObjectsResponse {
                objects: Vec::new(),
                total: 0,
                next_page_token: String::new(),
            }));
        }
        {
            let schema = self
                .schema_definitions
                .snapshot()
                .map_err(map_schema_definition_lifecycle_error)?;
            self.ensure_property_query_allowed(
                &schema,
                &principals,
                tenant_context.as_ref(),
                &r.kind,
                [r.key.clone()],
            )?;
            ensure_property_grant_query_allowed(
                self.db.runtime(),
                None,
                Some(&r.kind),
                [r.key.clone()],
            )?;
        }
        let objs = self
            .db
            .runtime()
            .find_by_property_with_policy_context(&r.kind, &r.key, &r.value, &policy_context)
            .map_err(Status::internal)?;
        let refs: Vec<&str> = principals.iter().map(|s| s.as_str()).collect();
        let filtered = self.security.filter_objects(&objs, &refs);
        let mut recorded_purposes = HashSet::new();
        let mut visible = Vec::new();
        for object in filtered {
            if object_is_visible(
                self.db.runtime(),
                &self.security,
                object,
                &principals,
                tenant_context.as_ref(),
            ) && enforce_optional_ontology_revision_pin(
                self.db.runtime(),
                revision_pin.as_deref(),
                &object.namespace,
            )
            .is_ok()
                && purpose_allows_kind(
                    self.db.runtime(),
                    &object.namespace,
                    &object.kind,
                    purpose.as_ref(),
                    &mut recorded_purposes,
                )?
            {
                visible.push(object.clone());
            }
        }
        let filtered = self.resolve_computed_for_responses_with_policy(
            visible,
            &principals,
            Some(&policy_context),
            tenant_context.as_ref(),
            purpose.as_ref(),
        )?;
        Ok(Response::new(ListObjectsResponse {
            objects: filtered.iter().map(to_proto_obj).collect(),
            total: filtered.len() as i32,
            next_page_token: String::new(),
        }))
    }
    pub(super) async fn get_visible_links(
        &self,
        req: Request<GetLinksRequest>,
    ) -> Result<Response<GetLinksResponse>, Status> {
        let principals = caller_principals(&req);
        let policy_context = principal_policy_context(&req);
        let purpose = request_purpose_presentation(&req, &principals);
        let revision_pin = ontology_revision_pin(&req);
        let tenant_context = request_tenant_context(self.db.runtime(), &req)?;
        require_authenticated(&principals)?;
        let session_namespace = Self::mcp_session_namespace(&req);
        let r = req.into_inner();
        let root = self
            .db
            .runtime()
            .get_object_with_policy_context(&r.object_id, &policy_context)
            .map_err(Status::internal)?
            .ok_or(Status::not_found("not found"))?;
        if session_namespace
            .as_deref()
            .is_some_and(|namespace| namespace != root.namespace)
        {
            return Err(Status::not_found("not found"));
        }
        require_purpose_for_kind(
            self.db.runtime(),
            &root.namespace,
            &root.kind,
            purpose.as_ref(),
            &format!("get_links:{}", r.object_id),
        )?;
        let (root, _) = require_visible_read_root(
            self.db.runtime(),
            &self.security,
            root,
            &principals,
            tenant_context.as_ref(),
            &format!("get_links:{}", r.object_id),
            purpose.as_ref(),
        )?;
        enforce_optional_ontology_revision_pin(
            self.db.runtime(),
            revision_pin.as_deref(),
            &root.namespace,
        )?;
        let dir = if r.direction == "incoming" {
            domain::Direction::Incoming
        } else {
            domain::Direction::Outgoing
        };
        let links = self
            .db
            .runtime()
            .get_links_with_policy_context(&root.id, &r.relation, &dir, &policy_context)
            .map_err(Status::internal)?;
        let mut recorded_purposes = HashSet::new();
        let mut visible_links = Vec::new();
        for link in links {
            let mut keep = true;
            for object_id in [&link.from_id, &link.to_id] {
                let Some(object) = self.db.runtime().get_object(object_id).ok().flatten() else {
                    keep = false;
                    break;
                };
                if session_namespace
                    .as_deref()
                    .is_some_and(|namespace| namespace != object.namespace)
                {
                    keep = false;
                    break;
                }
                if !object_is_visible(
                    self.db.runtime(),
                    &self.security,
                    &object,
                    &principals,
                    tenant_context.as_ref(),
                ) || !purpose_allows_kind(
                    self.db.runtime(),
                    &object.namespace,
                    &object.kind,
                    purpose.as_ref(),
                    &mut recorded_purposes,
                )? {
                    keep = false;
                    break;
                }
            }
            if keep {
                visible_links.push(link);
            }
        }
        let links = visible_links;
        Ok(Response::new(GetLinksResponse {
            links: links.iter().map(to_proto_link).collect(),
        }))
    }
    pub(super) async fn get_visible_linked_objects(
        &self,
        req: Request<GetLinkedObjectsRequest>,
    ) -> Result<Response<GetLinkedObjectsResponse>, Status> {
        let principals = caller_principals(&req);
        let policy_context = principal_policy_context(&req);
        let purpose = request_purpose_presentation(&req, &principals);
        let revision_pin = ontology_revision_pin(&req);
        let tenant_context = request_tenant_context(self.db.runtime(), &req)?;
        let r = req.into_inner();
        let root = self
            .db
            .runtime()
            .get_object_with_policy_context(&r.object_id, &policy_context)
            .map_err(Status::internal)?
            .ok_or(Status::not_found("not found"))?;
        require_purpose_for_kind(
            self.db.runtime(),
            &root.namespace,
            &root.kind,
            purpose.as_ref(),
            &format!("get_linked_objects:{}", r.object_id),
        )?;
        let (root, _) = require_visible_read_root(
            self.db.runtime(),
            &self.security,
            root,
            &principals,
            tenant_context.as_ref(),
            &format!("get_linked_objects:{}", r.object_id),
            purpose.as_ref(),
        )?;
        enforce_optional_ontology_revision_pin(
            self.db.runtime(),
            revision_pin.as_deref(),
            &root.namespace,
        )?;
        let dir = if r.direction == "incoming" {
            domain::Direction::Incoming
        } else {
            domain::Direction::Outgoing
        };
        let objs = self
            .db
            .runtime()
            .get_linked_objects_with_policy_context(&root.id, &r.relation, &dir, &policy_context)
            .map_err(Status::internal)?;
        let mut recorded_purposes = HashSet::new();
        let mut visible_objs = Vec::new();
        for object in objs {
            if object_is_visible(
                self.db.runtime(),
                &self.security,
                &object,
                &principals,
                tenant_context.as_ref(),
            ) && purpose_allows_kind(
                self.db.runtime(),
                &object.namespace,
                &object.kind,
                purpose.as_ref(),
                &mut recorded_purposes,
            )? {
                visible_objs.push(object);
            }
        }
        let objs = visible_objs;
        let objs = self.resolve_computed_for_responses_with_policy(
            objs,
            &principals,
            Some(&policy_context),
            tenant_context.as_ref(),
            purpose.as_ref(),
        )?;
        Ok(Response::new(GetLinkedObjectsResponse {
            objects: objs.iter().map(to_proto_obj).collect(),
        }))
    }
    pub(super) async fn traverse_visible(
        &self,
        req: Request<TraverseRequest>,
    ) -> Result<Response<TraverseResponse>, Status> {
        let principals = caller_principals(&req);
        let policy_context = principal_policy_context(&req);
        let purpose = request_purpose_presentation(&req, &principals);
        let revision_pin = ontology_revision_pin(&req);
        let tenant_context = request_tenant_context(self.db.runtime(), &req)?;
        let q = req
            .into_inner()
            .query
            .ok_or(Status::invalid_argument("query required"))?;
        let mut gq = crate::sekai::query::GraphQuery {
            start_id: q.start_id,
            start_external_id: q.start_external_id,
            relations: q.relations,
            direction: if q.direction == "incoming" {
                domain::Direction::Incoming
            } else {
                domain::Direction::Outgoing
            },
            max_depth: q.max_depth,
            kind_filter: q.kind_filter,
            interface_filter: q.interface_filter,
            property_filter: q.property_filter,
        };
        let start = if !gq.start_id.is_empty() {
            self.db
                .runtime()
                .get_object_with_policy_context(&gq.start_id, &policy_context)
                .map_err(Status::internal)?
                .ok_or(Status::not_found("not found"))?
        } else if !gq.start_external_id.is_empty() {
            let external_id = gq.start_external_id.clone();
            self.db
                .runtime()
                .find_all_by_external_id_with_policy_context(&external_id, &policy_context)
                .map_err(Status::internal)?
                .into_iter()
                .find(|candidate| {
                    object_is_visible(
                        self.db.runtime(),
                        &self.security,
                        candidate,
                        &principals,
                        tenant_context.as_ref(),
                    )
                })
                .ok_or(Status::not_found("not found"))?
        } else {
            return Err(Status::invalid_argument(
                "start_id or start_external_id required",
            ));
        };
        let start_operation = format!("traverse:{}", start.id);
        require_purpose_for_kind(
            self.db.runtime(),
            &start.namespace,
            &start.kind,
            purpose.as_ref(),
            &start_operation,
        )?;
        let (start, _) = require_visible_read_root(
            self.db.runtime(),
            &self.security,
            start,
            &principals,
            tenant_context.as_ref(),
            &start_operation,
            purpose.as_ref(),
        )?;
        enforce_optional_ontology_revision_pin(
            self.db.runtime(),
            revision_pin.as_deref(),
            &start.namespace,
        )?;
        gq.start_id = start.id.clone();
        gq.start_external_id.clear();
        let schema = self
            .schema_definitions
            .snapshot()
            .map_err(map_schema_definition_lifecycle_error)?;
        let queried_properties = gq.property_filter.keys().cloned().collect::<Vec<_>>();
        if gq.kind_filter.is_empty() {
            self.ensure_property_query_allowed(
                &schema,
                &principals,
                tenant_context.as_ref(),
                &start.kind,
                queried_properties.clone(),
            )?;
            ensure_property_grant_query_allowed(
                self.db.runtime(),
                Some(&start.namespace),
                Some(&start.kind),
                queried_properties,
            )?;
        } else {
            for kind in &gq.kind_filter {
                self.ensure_property_query_allowed(
                    &schema,
                    &principals,
                    tenant_context.as_ref(),
                    kind,
                    queried_properties.clone(),
                )?;
                ensure_property_grant_query_allowed(
                    self.db.runtime(),
                    Some(&start.namespace),
                    Some(kind),
                    queried_properties.clone(),
                )?;
            }
        }
        let authority = resolve_principal_authority(self.db.runtime(), &principals)?;
        let start_lattice = self
            .db
            .runtime()
            .get_classification_lattice(&start.namespace)
            .map_err(|_| Status::unavailable("classification lattice unavailable"))?;
        let start_digest = start_lattice
            .as_ref()
            .map(crate::sekai::classification_lattice::ClassificationLattice::digest)
            .transpose()
            .map_err(Status::internal)?;
        let start_path = crate::sekai::classification_lattice::PathClassification {
            namespace: start.namespace.clone(),
            lattice_digest: start_digest,
            token: markings::object_marking_token(&start).map(str::to_string),
        };
        let accumulated = std::cell::RefCell::new(HashMap::from([(
            start.id.clone(),
            BTreeSet::from([start_path]),
        )]));
        let mut res = crate::sekai::query::traverse_with_policy_context(
            self.db.runtime(),
            &gq,
            Some(&schema),
            Some(&policy_context),
            Some(&|parent, object| {
                if !purpose_kind_permitted(
                    self.db.runtime(),
                    &object.namespace,
                    &object.kind,
                    purpose.as_ref(),
                )
                .map_err(|status| status.to_string())?
                {
                    return Ok(None);
                }
                if let Some(actor) = tenant_context
                    .as_ref()
                    .and_then(|context| context.act.as_ref())
                    && !object_passes_marking(
                        self.db.runtime(),
                        object,
                        std::slice::from_ref(actor),
                    )
                    .map_err(|status| status.to_string())?
                {
                    return Ok(None);
                }
                hop_marking_permitted(self.db.runtime(), &authority, &accumulated, parent, object)
            }),
        )
        .map_err(|error| {
            if error.contains("purpose authorization unavailable")
                || error.contains("object authorization unavailable")
            {
                Status::unavailable(error)
            } else {
                Status::internal(error)
            }
        })?;
        drop(schema);
        let mut recorded_purposes = HashSet::new();
        let mut visible_objects = Vec::new();
        for object in res.objects {
            if object_is_visible(
                self.db.runtime(),
                &self.security,
                &object,
                &principals,
                tenant_context.as_ref(),
            ) && purpose_allows_kind(
                self.db.runtime(),
                &object.namespace,
                &object.kind,
                purpose.as_ref(),
                &mut recorded_purposes,
            )? {
                visible_objects.push(object);
            }
        }
        res.objects = visible_objects;
        retain_reachable_visible_objects(&start.id, gq.direction, &mut res.objects, &mut res.links);
        res.objects = self.resolve_computed_for_responses_with_policy(
            res.objects,
            &principals,
            Some(&policy_context),
            tenant_context.as_ref(),
            purpose.as_ref(),
        )?;
        Ok(Response::new(TraverseResponse {
            result: Some(GraphResult {
                objects: res.objects.iter().map(to_proto_obj).collect(),
                links: res.links.iter().map(to_proto_link).collect(),
            }),
        }))
    }
    pub(super) async fn get_visible_lineage(
        &self,
        req: Request<GetLineageRequest>,
    ) -> Result<Response<GetLineageResponse>, Status> {
        let principals = caller_principals(&req);
        let policy_context = principal_policy_context(&req);
        let purpose = request_purpose_presentation(&req, &principals);
        let revision_pin = ontology_revision_pin(&req);
        let tenant_context = request_tenant_context(self.db.runtime(), &req)?;
        let session_namespace = Self::mcp_session_namespace(&req);
        let in_session = |object: &domain::Object| {
            session_namespace
                .as_deref()
                .is_none_or(|namespace| namespace == object.namespace)
        };
        let r = req.into_inner();
        let root = self
            .db
            .runtime()
            .get_object_with_policy_context(&r.object_id, &policy_context)
            .map_err(Status::internal)?
            .filter(in_session)
            .ok_or(Status::not_found("not found"))?;
        require_purpose_for_kind(
            self.db.runtime(),
            &root.namespace,
            &root.kind,
            purpose.as_ref(),
            &format!("get_lineage:{}", r.object_id),
        )?;
        let (root, _) = require_visible_read_root(
            self.db.runtime(),
            &self.security,
            root,
            &principals,
            tenant_context.as_ref(),
            &format!("get_lineage:{}", r.object_id),
            purpose.as_ref(),
        )?;
        enforce_optional_ontology_revision_pin(
            self.db.runtime(),
            revision_pin.as_deref(),
            &root.namespace,
        )?;
        // The visibility and purpose checks run inside the walk, so a node the
        // caller may not read never takes a slot of `max_nodes` and never leads
        // the walk further.
        let db = self.db.runtime();
        let mut recorded_purposes = HashSet::new();
        let res = crate::sekai::lineage::walk_lineage(
            root.clone(),
            usize::try_from(r.max_nodes).unwrap_or(0),
            |id, direction| {
                db.get_links_with_policy_context(id, "", direction, &policy_context)
                    .map_err(Status::internal)
            },
            |id| {
                db.get_object_with_policy_context(id, &policy_context)
                    .map_err(Status::internal)
            },
            |node, ephemeral| lineage_upstream(db, node, ephemeral),
            |object, ephemeral| {
                if !in_session(object) {
                    return Ok(false);
                }
                if ephemeral {
                    return Ok(ephemeral_lineage_node_visible(
                        db,
                        &self.security,
                        &principals,
                        tenant_context.as_ref(),
                        object,
                    ));
                }
                Ok(object_is_visible(
                    db,
                    &self.security,
                    object,
                    &principals,
                    tenant_context.as_ref(),
                ) && purpose_allows_kind(
                    db,
                    &object.namespace,
                    &object.kind,
                    purpose.as_ref(),
                    &mut recorded_purposes,
                )?)
            },
        )?;
        // Ephemeral nodes carry no properties, so only objects resolve
        // computed properties.
        let mut objects = self
            .resolve_computed_for_responses_with_policy(
                res.nodes
                    .iter()
                    .filter(|node| !node.ephemeral)
                    .map(|node| node.object.clone())
                    .collect(),
                &principals,
                Some(&policy_context),
                tenant_context.as_ref(),
                purpose.as_ref(),
            )?
            .into_iter();
        let nodes = res
            .nodes
            .iter()
            .map(|n| {
                // One resolved object per non-ephemeral node, in order.
                let resolved = (!n.ephemeral).then(|| objects.next()).flatten();
                LineageNode {
                    object: Some(to_proto_obj(resolved.as_ref().unwrap_or(&n.object))),
                    role: n.role.clone(),
                    ephemeral: n.ephemeral,
                }
            })
            .collect::<Vec<_>>();
        let edges = res
            .edges
            .iter()
            .map(|e| LineageEdge {
                from: e.from.clone(),
                to: e.to.clone(),
                relation: e.relation.clone(),
            })
            .collect();
        let withheld_properties = self.withheld_properties(
            &principals,
            tenant_context.as_ref(),
            kinds_of(nodes.iter().filter_map(|node| node.object.as_ref())),
        )?;
        Ok(Response::new(GetLineageResponse {
            result: Some(LineageResult {
                nodes,
                edges,
                truncated: res.truncated,
            }),
            withheld_properties,
        }))
    }
}

/// Kinds of the non-object nodes `GetLineage` returns.
const LINEAGE_DATASET: &str = "dataset";
const LINEAGE_SOURCE: &str = "source";
const LINEAGE_TRANSFORM: &str = "transform";
const LINEAGE_MODEL_VERSION: &str = "model_version";

/// A non-object lineage node: id, kind, namespace and `external_id` only.
/// `external_id` is the resource id; `id` is `<kind>:<namespace>/<resource>`,
/// the node's identity in the answer. When an object in the answer already
/// holds that id, the walk gives the ephemeral node the first free
/// `<id>#<n>` instead.
///
/// A dataset is a node per namespace it is reached from: its producers are
/// the transforms of that namespace, as in catalog lineage. A transform in
/// another namespace writing the same dataset is not walked.
fn ephemeral_lineage_node(resource_id: &str, kind: &str, namespace: &str) -> domain::Object {
    let id = format!("{kind}:{namespace}/{resource_id}");
    domain::Object {
        id,
        kind: kind.into(),
        name: String::new(),
        namespace: namespace.into(),
        external_id: resource_id.into(),
        properties: HashMap::new(),
        created: 0,
        updated: 0,
    }
}

/// The non-object nodes `node` came from: the dataset behind a
/// dataset-backed object type, the source binding that lands a source-owned
/// dataset, the transforms that write a dataset, every dataset input and
/// model version a transform reads, and the training datasets and training
/// transform of a model version.
fn lineage_upstream(
    db: &RuntimeDb,
    node: &domain::Object,
    ephemeral: bool,
) -> Result<Vec<domain::Object>, Status> {
    if !ephemeral {
        let datasource = db
            .get_object_type_datasource(&node.namespace, &node.kind)
            .map_err(Status::internal)?;
        return Ok(datasource
            .filter(|datasource| !datasource.edits_only)
            .map(|datasource| {
                ephemeral_lineage_node(&datasource.dataset_id, LINEAGE_DATASET, &node.namespace)
            })
            .into_iter()
            .collect());
    }
    let resource_id = node.external_id.as_str();
    match node.kind.as_str() {
        LINEAGE_DATASET => {
            let mut upstream = Vec::new();
            if let Some((binding_id, _kind)) = resource_id
                .strip_prefix(crate::db::source_batch_dataset::DATASET_ID_PREFIX)
                .and_then(|rest| rest.rsplit_once(':'))
            {
                upstream.push(ephemeral_lineage_node(
                    binding_id,
                    LINEAGE_SOURCE,
                    &node.namespace,
                ));
            }
            let transforms = db
                .list_governed_transforms(&node.namespace)
                .map_err(Status::internal)?;
            upstream.extend(
                transforms
                    .iter()
                    .filter(|transform| transform.output_dataset_id == resource_id)
                    .map(|transform| {
                        ephemeral_lineage_node(
                            &transform.transform_id,
                            LINEAGE_TRANSFORM,
                            &transform.namespace,
                        )
                    }),
            );
            Ok(upstream)
        }
        LINEAGE_TRANSFORM => Ok(db
            .get_governed_transform(&node.namespace, resource_id)
            .map_err(Status::internal)?
            .map(|transform| {
                let models = transform
                    .isolated_process
                    .iter()
                    .flat_map(|spec| spec.model_inputs.values())
                    .map(|version_id| {
                        ephemeral_lineage_node(
                            version_id,
                            LINEAGE_MODEL_VERSION,
                            &transform.namespace,
                        )
                    });
                transform
                    .input_bindings()
                    .into_iter()
                    .map(|(_alias, dataset_id)| {
                        ephemeral_lineage_node(&dataset_id, LINEAGE_DATASET, &transform.namespace)
                    })
                    .chain(models)
                    .collect()
            })
            .unwrap_or_default()),
        // A model version came from the dataset versions it was trained on,
        // and from the transform whose run trained it (#3021).
        LINEAGE_MODEL_VERSION => {
            let Some(version) = db
                .get_model_version(&node.namespace, resource_id)
                .map_err(Status::internal)?
            else {
                return Ok(Vec::new());
            };
            let trainer = db
                .get_governed_transform_run(&version.run_id)
                .map_err(Status::internal)?
                .filter(|run| run.namespace == version.namespace)
                .map(|run| {
                    ephemeral_lineage_node(&run.transform_id, LINEAGE_TRANSFORM, &version.namespace)
                });
            Ok(version
                .training_inputs
                .iter()
                .filter(|input| !crate::sekai::object_set_input::is_pin_key(&input.dataset_id))
                .map(|input| {
                    ephemeral_lineage_node(&input.dataset_id, LINEAGE_DATASET, &version.namespace)
                })
                .chain(trainer)
                .collect())
        }
        _ => Ok(Vec::new()),
    }
}

/// Whether the caller may see a non-object lineage node. A dataset needs the
/// dataset read and discovery checks `ListDatasets` applies; a source, a transform or a
/// source-owned dataset needs read access to its namespace, as
/// `ListGovernedTransforms` does; a model version also needs clearance for
/// its marking, as `GetModelVersion` does. A failed check hides the node.
fn ephemeral_lineage_node_visible(
    db: &RuntimeDb,
    security: &SecurityChecker,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    node: &domain::Object,
) -> bool {
    if enforce_namespace_tenant_context(db, tenant_context, &node.namespace, false).is_err() {
        return false;
    }
    // A source-owned dataset is closed to dataset APIs; it is as visible as
    // the namespace its source binding lands into.
    if node.kind == LINEAGE_DATASET
        && !crate::db::source_batch_dataset::is_source_owned_dataset_id(&node.external_id)
    {
        return matches!(
            db.get_dataset(&node.external_id),
            Ok(Some(dataset))
                if check_dataset_access(db, security, principals, &dataset, false).is_ok()
                    && catalog_binding_discoverable(
                        db,
                        security,
                        tenant_context,
                        &dataset.object_id,
                        principals,
                    )
        );
    }
    if check_team_namespace(db, principals, &node.namespace, false).is_err() {
        return false;
    }
    // A model version also needs clearance for its marking.
    if node.kind == LINEAGE_MODEL_VERSION {
        return matches!(
            db.get_model_version(&node.namespace, &node.external_id),
            Ok(Some(version))
                if super::model_version_rpc::version_visible(db, principals, &version)
                    .unwrap_or(false)
        );
    }
    true
}

fn hop_marking_permitted(
    db: &RuntimeDb,
    authority: &markings::PrincipalAuthority,
    accumulated: &std::cell::RefCell<
        HashMap<String, BTreeSet<crate::sekai::classification_lattice::PathClassification>>,
    >,
    parent: Option<&domain::Object>,
    object: &domain::Object,
) -> Result<Option<String>, String> {
    let paths = permitted_hop_paths(db, authority, &accumulated.borrow(), parent, object)?;
    let Some(paths) = paths else {
        return Ok(Some("trusted".into()));
    };
    let mut added_key = None;
    for path in paths {
        let key = path.visit_key();
        if accumulated
            .borrow_mut()
            .entry(object.id.clone())
            .or_default()
            .insert(path)
        {
            added_key = Some(key);
        }
    }
    Ok(added_key)
}

/// The marking-joined classifications under which `object` is readable when reached
/// from any recorded path of `parent`; empty when the caller is denied on every path.
/// `None` for a trusted service principal, whose hops are never marking-restricted.
pub(super) fn permitted_hop_paths(
    db: &RuntimeDb,
    authority: &markings::PrincipalAuthority,
    accumulated: &HashMap<
        String,
        BTreeSet<crate::sekai::classification_lattice::PathClassification>,
    >,
    parent: Option<&domain::Object>,
    object: &domain::Object,
) -> Result<Option<Vec<crate::sekai::classification_lattice::PathClassification>>, String> {
    if markings::is_trusted_service_principal(&authority.principal) {
        return Ok(None);
    }
    let lattice = db.get_classification_lattice(&object.namespace)?;
    let child_digest = lattice
        .as_ref()
        .map(crate::sekai::classification_lattice::ClassificationLattice::digest)
        .transpose()?;
    let parent_paths = parent
        .map(|parent| {
            accumulated.get(&parent.id).cloned().unwrap_or_else(|| {
                BTreeSet::from([crate::sekai::classification_lattice::PathClassification {
                    namespace: parent.namespace.clone(),
                    lattice_digest: None,
                    token: markings::object_marking_token(parent).map(str::to_string),
                }])
            })
        })
        .unwrap_or_default();
    let child_token = markings::object_marking_token(object).map(str::to_string);
    let mut permitted = Vec::new();
    for parent_path in parent_paths {
        if !crate::sekai::classification_lattice::path_marking_compatible(
            Some(&parent_path),
            &object.namespace,
            child_digest.as_deref(),
            child_token.as_deref(),
        ) {
            continue;
        }
        let inherit = parent_path.namespace == object.namespace;
        let joined = match crate::sekai::classification_lattice::join_marking_tokens(
            lattice.as_ref(),
            inherit.then_some(parent_path.token.as_deref()).flatten(),
            child_token.as_deref(),
        ) {
            Ok(Some(token)) => Some(token),
            Ok(None)
                if inherit
                    && parent_path.token.is_some()
                    && child_token.is_some()
                    && lattice.is_some() =>
            {
                continue;
            }
            Ok(None) => child_token.clone(),
            Err(_) if lattice.is_some() => continue,
            Err(error) => return Err(error),
        };
        let result = crate::sekai::classification_lattice::evaluate_lattice_access(
            "traverse-hop",
            joined.as_deref(),
            authority,
            lattice.as_ref(),
        );
        if result.decision == markings::MarkingDecision::Deny {
            continue;
        }
        let path = crate::sekai::classification_lattice::PathClassification {
            namespace: object.namespace.clone(),
            lattice_digest: child_digest.clone(),
            token: joined,
        };
        permitted.push(path);
    }
    Ok(Some(permitted))
}
