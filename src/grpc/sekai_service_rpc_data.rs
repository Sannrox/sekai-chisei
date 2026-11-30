use super::*;

pub(super) async fn create_function(
    service: &SekaiServiceImpl,
    req: Request<CreateFunctionRequest>,
) -> Result<Response<CreateFunctionResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    if is_managed_team_principal(service.db.runtime(), &principals)? {
        return Err(Status::permission_denied(
            "team principals cannot create global stored functions",
        ));
    }
    let function = req
        .into_inner()
        .function
        .ok_or(Status::invalid_argument("function required"))?;
    let parsed = from_proto_function(&function)?;
    service
        .db
        .runtime()
        .create_function(&parsed)
        .map_err(Status::invalid_argument)?;
    Ok(Response::new(CreateFunctionResponse {
        function: Some(to_proto_function(&parsed)),
    }))
}
pub(super) async fn list_functions(
    service: &SekaiServiceImpl,
    req: Request<ListFunctionsRequest>,
) -> Result<Response<ListFunctionsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    if is_managed_team_principal(service.db.runtime(), &principals)? {
        return Err(Status::permission_denied(
            "team principals cannot list global stored functions",
        ));
    }
    let functions = service
        .db
        .runtime()
        .list_functions()
        .map_err(Status::internal)?
        .iter()
        .map(to_proto_function)
        .collect();
    Ok(Response::new(ListFunctionsResponse { functions }))
}
/// Server-side ceilings on a caller's `InvokeFunction` budget. A `repeat`
/// step ticks once per step, so the step ceiling also bounds loops.
const MAX_FUNCTION_TIME_MS: u64 = 1_000;
const MAX_FUNCTION_OUTPUT_BYTES: usize = 4 * 1_048_576;
const MAX_FUNCTION_STEPS: u32 = 1_024;

/// The budget an invocation runs under: zero fields take the defaults, and
/// every field is clamped to the server ceiling.
fn function_budget(requested: Option<FunctionBudget>) -> crate::sekai::function::FunctionBudget {
    let defaults = crate::sekai::function::FunctionBudget::default();
    let Some(requested) = requested else {
        return defaults;
    };
    let or_default = |value: u64, default: u64| if value == 0 { default } else { value };
    crate::sekai::function::FunctionBudget {
        max_time_ms: or_default(requested.max_time_ms, defaults.max_time_ms)
            .min(MAX_FUNCTION_TIME_MS),
        max_output_bytes: usize::try_from(or_default(
            requested.max_output_bytes,
            defaults.max_output_bytes as u64,
        ))
        .unwrap_or(usize::MAX)
        .min(MAX_FUNCTION_OUTPUT_BYTES),
        max_steps: if requested.max_steps == 0 {
            defaults.max_steps
        } else {
            requested.max_steps
        }
        .min(MAX_FUNCTION_STEPS),
    }
}

/// Runs the invocation on the database worker pool: a function evaluates
/// store reads and steps synchronously, which must not hold an async worker.
pub(super) async fn invoke_function(
    service: &SekaiServiceImpl,
    req: Request<InvokeFunctionRequest>,
) -> Result<Response<InvokeFunctionResponse>, Status> {
    let owned = service.clone();
    service
        .spawn_db(move || invoke_function_blocking(&owned, req))
        .await
}

fn invoke_function_blocking(
    service: &SekaiServiceImpl,
    req: Request<InvokeFunctionRequest>,
) -> Result<Response<InvokeFunctionResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let input = req.into_inner();
    let function = service
        .db
        .runtime()
        .get_function(&input.name)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("not found"))?;
    crate::sekai::function::validate_function(&function).map_err(Status::invalid_argument)?;
    if crate::sekai::function::has_llm_step(&function)
        && !service
            .db
            .runtime()
            .function_gate_approved(&function)
            .map_err(Status::internal)?
    {
        return Err(Status::failed_precondition(
            crate::sekai::function::LLM_FUNCTION_REQUIRES_GATE,
        ));
    }
    let budget = function_budget(input.budget);
    let host = crate::sekai::function::FunctionHost {
        now_ms: if input.now_ms == 0 {
            now_millis()
        } else {
            input.now_ms
        },
        rng_seed: input.rng_seed,
    };
    let invocation = crate::sekai::function::invoke(
        service.db.runtime(),
        &function,
        &input.params,
        |object| {
            object_passes_security_policy(
                service.db.runtime(),
                object,
                &principals,
                tenant_context.as_ref(),
                crate::sekai::object_security::ObjectSecurityOperation::Read,
                None,
            )
            .map_err(|status| status.message().to_string())
        },
        host,
        budget,
    )
    .map_err(Status::internal)?;
    Ok(Response::new(InvokeFunctionResponse {
        aggregates: invocation.result.aggregates,
        structured_json: invocation
            .result
            .structured
            .as_ref()
            .map(|value| serde_json::to_string(value).unwrap_or_else(|_| "{}".into()))
            .unwrap_or_default(),
        receipt: Some(FunctionReceipt {
            function_name: invocation.receipt.function_name,
            function_digest: invocation.receipt.function_digest,
            now_ms: invocation.receipt.now_ms,
            rng_seed: invocation.receipt.rng_seed,
            elapsed_ms: invocation.receipt.elapsed_ms,
            steps: invocation.receipt.steps,
            budget_exceeded: invocation.receipt.budget_exceeded,
            output_digest: invocation.receipt.output_digest,
            prompt_digest: invocation.receipt.prompt_digest,
            model_route: invocation.receipt.model_route,
            input_digest: invocation.receipt.input_digest,
            schema_error: invocation.receipt.schema_error,
        }),
    }))
}
pub(super) async fn create_dataset(
    service: &SekaiServiceImpl,
    req: Request<CreateDatasetRequest>,
) -> Result<Response<CreateDatasetResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let dataset = req
        .into_inner()
        .dataset
        .ok_or(Status::invalid_argument("dataset required"))?;
    let parsed = from_proto_dataset(&dataset);
    if crate::sekai::object_set_input::is_pin_key(&parsed.id) {
        return Err(Status::invalid_argument(format!(
            "dataset ids may not start with {}",
            crate::sekai::object_set_input::PIN_PREFIX
        )));
    }
    authorize_dataset(service, &principals, tenant_context.as_ref(), &parsed, true)?;
    service
        .db
        .runtime()
        .create_dataset(&parsed)
        .map_err(Status::invalid_argument)?;
    Ok(Response::new(CreateDatasetResponse {
        dataset: Some(to_proto_dataset(&parsed)),
    }))
}
pub(super) async fn update_dataset(
    service: &SekaiServiceImpl,
    req: Request<UpdateDatasetRequest>,
) -> Result<Response<UpdateDatasetResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let dataset = req
        .into_inner()
        .dataset
        .ok_or(Status::invalid_argument("dataset required"))?;
    let parsed = from_proto_dataset(&dataset);
    let existing = service
        .db
        .runtime()
        .get_dataset(&parsed.id)
        .map_err(Status::internal)?
        .ok_or(Status::not_found("dataset not found"))?;
    authorize_dataset(
        service,
        &principals,
        tenant_context.as_ref(),
        &existing,
        true,
    )?;
    if existing.object_id.is_empty() {
        // Unbound system datasets are not ACL-bound. Allow reserved
        // control-plane admins (`root` / UDS transport `local`) and the
        // gateway service principal for `llm_calls` schema convergence.
        // UDS force-local identity must not block sekaictl gateway setup.
        // Tenant callers already fail `authorize_dataset` on an unbound
        // dataset; this exception is tenant-free only.
        let control_plane_admin = principals
            .iter()
            .any(|principal| matches!(principal.as_str(), "root" | "local"));
        let trusted_gateway = parsed.id == "llm_calls"
            && principals
                .iter()
                .any(|principal| service.gateway_schema_principals.contains(principal));
        if !control_plane_admin && !trusted_gateway {
            return Err(Status::permission_denied(
                "unbound dataset updates require control-plane administration or the gateway service principal",
            ));
        }
    }
    authorize_dataset(service, &principals, tenant_context.as_ref(), &parsed, true)?;
    service
        .db
        .runtime()
        .update_dataset(&parsed)
        .map_err(Status::internal)?;
    let updated = service
        .db
        .runtime()
        .get_dataset(&parsed.id)
        .map_err(Status::internal)?
        .ok_or(Status::not_found("dataset not found"))?;
    Ok(Response::new(UpdateDatasetResponse {
        dataset: Some(to_proto_dataset(&updated)),
    }))
}
/// Largest page the dataset list calls return; a `page_size` of 0 means this
/// (#2532).
const DATASET_PAGE_MAX: usize = 100;

fn dataset_page_size(page_size: i32) -> Result<usize, Status> {
    match usize::try_from(page_size) {
        Ok(0) => Ok(DATASET_PAGE_MAX),
        Ok(size) => Ok(size.min(DATASET_PAGE_MAX)),
        Err(_) => Err(Status::invalid_argument("page_size must not be negative")),
    }
}

/// One page of `items`, which must already be in ascending `key` order: the
/// items whose key is after `after`, at most `page_size` of them, and the key
/// of the last one returned when more follow.
fn keyed_page<T, K: Ord>(
    items: impl IntoIterator<Item = T>,
    page_size: usize,
    after: Option<&K>,
    key: impl Fn(&T) -> K,
) -> (Vec<T>, Option<K>) {
    let mut page = items
        .into_iter()
        .filter(|item| after.is_none_or(|after| key(item) > *after))
        .take(page_size + 1)
        .collect::<Vec<_>>();
    if page.len() <= page_size {
        return (page, None);
    }
    page.truncate(page_size);
    let next = page.last().map(&key);
    (page, next)
}

/// The resume position in a page token that holds one number: a sequence or
/// a position in an append-only or immutable list.
fn numeric_page_token<N: std::str::FromStr>(token: &str) -> Result<Option<N>, Status> {
    if token.is_empty() {
        return Ok(None);
    }
    token
        .parse()
        .map(Some)
        .map_err(|_| Status::invalid_argument("page_token is invalid"))
}

/// The items of an append-only or immutable list paired with their position,
/// so a page token can resume after a position.
fn positioned<T>(items: Vec<T>) -> impl Iterator<Item = (usize, T)> {
    items.into_iter().enumerate()
}

pub(super) async fn list_datasets(
    service: &SekaiServiceImpl,
    req: Request<ListDatasetsRequest>,
) -> Result<Response<ListDatasetsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let inner = req.get_ref();
    let page_size = dataset_page_size(inner.page_size)?;
    let after = (!inner.page_token.is_empty()).then(|| inner.page_token.clone());
    let mut datasets = service
        .db
        .runtime()
        .list_datasets()
        .map_err(Status::internal)?;
    // Sorted here, not by the store, so the order and the token comparison
    // agree on both backends.
    datasets.sort_by(|a, b| a.id.cmp(&b.id));
    // Access filtering runs before the page limit, so a hidden dataset never
    // takes a slot.
    let visible = datasets.into_iter().filter(|dataset| {
        // Scratch outputs of ad-hoc runs are not catalog entries.
        !crate::sekai::adhoc_transform::is_scratch_dataset(dataset)
            && check_dataset_access(
                service.db.runtime(),
                &service.security,
                &principals,
                dataset,
                false,
            )
            .is_ok()
            && catalog_binding_discoverable(
                service.db.runtime(),
                &service.security,
                tenant_context.as_ref(),
                &dataset.object_id,
                &principals,
            )
    });
    let (page, next) = keyed_page(visible, page_size, after.as_ref(), |dataset| {
        dataset.id.clone()
    });
    Ok(Response::new(ListDatasetsResponse {
        datasets: page.iter().map(to_proto_dataset).collect(),
        next_page_token: next.unwrap_or_default(),
    }))
}
pub(super) async fn append_rows(
    service: &SekaiServiceImpl,
    req: Request<AppendRowsRequest>,
) -> Result<Response<AppendRowsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let inner = req.into_inner();
    let dataset = service
        .db
        .runtime()
        .get_dataset(&inner.dataset_id)
        .map_err(Status::internal)?
        .ok_or(Status::not_found("dataset not found"))?;
    authorize_dataset(
        service,
        &principals,
        tenant_context.as_ref(),
        &dataset,
        true,
    )?;
    let rows: Vec<_> = inner.rows.into_iter().map(|r| r.values).collect();
    let count = service
        .db
        .runtime()
        .append_rows(&inner.dataset_id, &rows)
        .map_err(|error| {
            super::ontology_definition_lifecycle::persistence_status_or(
                error,
                Status::invalid_argument,
            )
        })?;
    Ok(Response::new(AppendRowsResponse { count }))
}
pub(super) async fn query_rows(
    service: &SekaiServiceImpl,
    req: Request<QueryRowsRequest>,
) -> Result<Response<QueryRowsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let inner = req.into_inner();
    let dataset = service
        .db
        .runtime()
        .get_dataset(&inner.dataset_id)
        .map_err(Status::internal)?
        .ok_or(Status::not_found("dataset not found"))?;
    let access = authorize_dataset_access(
        service,
        &principals,
        tenant_context.as_ref(),
        &dataset,
        false,
    )?;
    let query = inner.query.unwrap_or_default();
    let mut row_query = dataset::RowQuery {
        filters: from_proto_row_filters(&query.filters),
        columns: query.columns,
        limit: query.limit,
        offset: query.offset,
    };
    if let Some(readable) = readable_columns(service, &dataset, &access)? {
        restrict_row_query(&mut row_query, readable)?;
    }
    let rows = service
        .db
        .runtime()
        .query_rows(&inner.dataset_id, &row_query)
        .map_err(Status::internal)?;
    Ok(Response::new(QueryRowsResponse {
        rows: rows.into_iter().map(|values| Row { values }).collect(),
    }))
}

/// Binding and policy resolved while authorizing a dataset RPC.
struct DatasetAuthorization {
    binding: Option<domain::Object>,
    policy: Option<crate::sekai::object_security::ObjectSecurityPolicy>,
    policy_resolved: bool,
}

/// The access decision of the dataset RPCs admitted for tenant credentials
/// (`QueryRows`, versions, rollback, health, CreateDataset, AppendRows,
/// UpdateDataset, and the branch RPCs via [`branch_caller`]). Every caller
/// passes the principal checks of
/// [`check_dataset_access`]. A tenant caller must also hold Read, or Write
/// when `write`, on the namespace of the dataset's binding object, and see
/// that object; a dataset with no live binding object has no namespace and
/// is refused, as are guests, here as well as at the interceptor.
/// Tenant-free callers keep the principal checks.
pub(super) fn authorize_dataset(
    service: &SekaiServiceImpl,
    principals: &[String],
    tenant_context: Option<&crate::enterprise::AuthenticatedContext>,
    dataset: &dataset::Dataset,
    write: bool,
) -> Result<(), Status> {
    authorize_dataset_access(service, principals, tenant_context, dataset, write).map(|_| ())
}

/// Authorizes the four dataset health calls. A source-owned dataset follows
/// the namespace of the source binding that owns it, as source sync does
/// (#3568); every other dataset takes [`authorize_dataset`]. A caller refused
/// on a source-owned dataset gets the same denial as every other dataset API.
fn authorize_dataset_health(
    service: &SekaiServiceImpl,
    principals: &[String],
    tenant_context: Option<&crate::enterprise::AuthenticatedContext>,
    dataset: &dataset::Dataset,
    write: bool,
) -> Result<(), Status> {
    if !crate::db::source_batch_dataset::is_source_owned_dataset_id(&dataset.id) {
        return authorize_dataset(service, principals, tenant_context, dataset, write);
    }
    let denied = || Status::permission_denied(SOURCE_OWNED_DATASET_DENIED);
    let binding_id = crate::db::source_batch_dataset::binding_id_from_dataset_id(&dataset.id)
        .ok_or_else(denied)?;
    let namespace = service
        .db
        .runtime()
        .source_binding_namespace(binding_id)
        .map_err(|_| Status::internal("namespace authorization unavailable"))?
        .ok_or_else(denied)?;
    authorize_source_sync_namespace(service, principals, tenant_context, &namespace, write).map_err(
        |status| match status.code() {
            tonic::Code::Internal => status,
            _ => denied(),
        },
    )
}

fn authorize_dataset_access(
    service: &SekaiServiceImpl,
    principals: &[String],
    tenant_context: Option<&crate::enterprise::AuthenticatedContext>,
    dataset: &dataset::Dataset,
    write: bool,
) -> Result<DatasetAuthorization, Status> {
    let db = service.db.runtime();
    let binding = dataset_binding_after_access(db, &service.security, principals, dataset, write)?;
    // request_tenant_context refuses an enterprise caller without a tenant.
    let Some(context) = tenant_context.filter(|context| context.tenant.is_some()) else {
        return Ok(DatasetAuthorization {
            binding,
            policy: None,
            policy_resolved: false,
        });
    };
    if context.guest_home_tenant().is_some() {
        return Err(Status::permission_denied("enterprise authorization denied"));
    }
    let object = binding
        .as_ref()
        .ok_or_else(|| Status::permission_denied("dataset has no namespace binding"))?;
    enforce_namespace_tenant_context(db, Some(context), &object.namespace, write)?;
    let policy = match db.active_object_policy(&object.namespace, &object.kind) {
        Ok(policy) => policy,
        Err(_) => return Err(Status::permission_denied("access denied")),
    };
    if !dataset_object_visible_after_access(
        db,
        object,
        principals,
        Some(context),
        PolicyCache::Resolved(policy.as_ref()),
    ) {
        return Err(Status::permission_denied("access denied"));
    }
    Ok(DatasetAuthorization {
        binding,
        policy,
        policy_resolved: true,
    })
}

/// The columns any caller may read of a dataset's rows: `None` for all of
/// them, or those the binding object's policy grants when it enforces
/// property grants. No readable column is a refusal, since an empty
/// projection would read every column.
fn readable_columns(
    service: &SekaiServiceImpl,
    dataset: &dataset::Dataset,
    access: &DatasetAuthorization,
) -> Result<Option<Vec<String>>, Status> {
    match preview_column_allowlist_for(service, dataset, access)? {
        Some(readable) if readable.is_empty() => {
            Err(Status::permission_denied("column access denied"))
        }
        readable => Ok(readable),
    }
}

/// The access a dataset rollback proposal RPC (#3186) needs: `RollbackDataset`'s
/// write access and readable columns when `write`, else read access. Returns
/// the namespace of the dataset's binding object, if it has one.
pub(super) fn authorize_dataset_rollback(
    service: &SekaiServiceImpl,
    principals: &[String],
    tenant_context: Option<&crate::enterprise::AuthenticatedContext>,
    dataset: &dataset::Dataset,
    write: bool,
) -> Result<Option<String>, Status> {
    let access = authorize_dataset_access(service, principals, tenant_context, dataset, write)?;
    if write {
        readable_columns(service, dataset, &access)?;
    }
    Ok(access.binding.map(|binding| binding.namespace))
}

/// The access a namespace package (#3093) needs to carry a dataset's
/// definition: read access, with every column readable, since a package
/// carries the whole schema. Returns the namespace of its binding object.
pub(super) fn authorize_packaged_dataset(
    service: &SekaiServiceImpl,
    principals: &[String],
    tenant_context: Option<&crate::enterprise::AuthenticatedContext>,
    dataset: &dataset::Dataset,
) -> Result<Option<String>, Status> {
    let access = authorize_dataset_access(service, principals, tenant_context, dataset, false)?;
    if let Some(readable) = readable_columns(service, dataset, &access)?
        && dataset
            .columns
            .iter()
            .any(|column| !readable.contains(&column.name))
    {
        return Err(Status::permission_denied("column access denied"));
    }
    Ok(access.binding.map(|binding| binding.namespace))
}

/// The samples dataset of a series read (#3472, ADR 0171): it exists, the
/// caller has read access to it, and may read every sample column. Every
/// refusal, a missing dataset included, is the same `permission_denied`, so
/// a refused caller learns nothing about the dataset or its samples.
pub(super) fn authorize_series_dataset(
    service: &SekaiServiceImpl,
    principals: &[String],
    tenant_context: Option<&crate::enterprise::AuthenticatedContext>,
    dataset_id: &str,
) -> Result<dataset::Dataset, Status> {
    let denied = || Status::permission_denied("series dataset access denied");
    let uniform = |status: Status| match status.code() {
        tonic::Code::PermissionDenied | tonic::Code::NotFound => denied(),
        _ => status,
    };
    let dataset = service
        .db
        .runtime()
        .get_dataset(dataset_id)
        .map_err(Status::internal)?
        .ok_or_else(denied)?;
    let access = authorize_dataset_access(service, principals, tenant_context, &dataset, false)
        .map_err(uniform)?;
    if let Some(readable) = readable_columns(service, &dataset, &access).map_err(uniform)?
        && crate::sekai::series::SAMPLE_COLUMNS
            .iter()
            .any(|column| !readable.iter().any(|readable| readable == column))
    {
        return Err(denied());
    }
    Ok(dataset)
}

/// Drops the columns of snapshot rows outside `readable` (see [`readable_columns`]).
fn hold_rows_to(rows: &mut [HashMap<String, String>], readable: Option<&[String]>) {
    if let Some(readable) = readable {
        for row in rows {
            row.retain(|column, _| readable.contains(column));
        }
    }
}

/// Holds a row query to `readable` columns (never empty, see
/// [`readable_columns`]): projections and filters naming another column are
/// refused, and an unprojected query is projected to them.
fn restrict_row_query(query: &mut dataset::RowQuery, readable: Vec<String>) -> Result<(), Status> {
    let denied = query
        .columns
        .iter()
        .chain(query.filters.iter().map(|filter| &filter.column))
        .any(|column| !readable.contains(column));
    if denied {
        return Err(Status::permission_denied("column access denied"));
    }
    if query.columns.is_empty() {
        query.columns = readable;
    }
    Ok(())
}
pub(super) async fn list_dataset_versions(
    service: &SekaiServiceImpl,
    req: Request<ListDatasetVersionsRequest>,
) -> Result<Response<ListDatasetVersionsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let inner = req.into_inner();
    let dataset = service
        .db
        .runtime()
        .get_dataset(&inner.dataset_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("dataset not found"))?;
    authorize_dataset(
        service,
        &principals,
        tenant_context.as_ref(),
        &dataset,
        false,
    )?;
    let versions = service
        .db
        .runtime()
        .list_dataset_versions(&inner.dataset_id)
        .map_err(map_dataset_version_error)?;
    let page_size = dataset_page_size(inner.page_size)?;
    let after = numeric_page_token::<i64>(&inner.page_token)?;
    // The store returns versions in ascending `seq`.
    let (versions, next) = keyed_page(
        versions
            .into_iter()
            .filter(|version| inner.as_of_ms <= 0 || version.created_at_ms <= inner.as_of_ms),
        page_size,
        after.as_ref(),
        |version| version.seq,
    );
    let version_retention_count = service
        .db
        .runtime()
        .dataset_version_retention(&inner.dataset_id)
        .map_err(Status::internal)?;
    Ok(Response::new(ListDatasetVersionsResponse {
        versions: versions.iter().map(to_proto_dataset_version).collect(),
        version_retention_count,
        next_page_token: next.map(|seq| seq.to_string()).unwrap_or_default(),
    }))
}
pub(super) async fn get_dataset_version(
    service: &SekaiServiceImpl,
    req: Request<GetDatasetVersionRequest>,
) -> Result<Response<GetDatasetVersionResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let inner = req.into_inner();
    let dataset = service
        .db
        .runtime()
        .get_dataset(&inner.dataset_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("dataset not found"))?;
    let access = authorize_dataset_access(
        service,
        &principals,
        tenant_context.as_ref(),
        &dataset,
        false,
    )?;
    let readable = readable_columns(service, &dataset, &access)?;
    let page_size = dataset_page_size(inner.page_size)?;
    // The token pins the version the first page resolved, so a write between
    // pages cannot switch an empty `version_id` to a newer snapshot.
    let (version_id, after) = match version_row_page_token(&inner.page_token)? {
        Some((pinned, _)) if !inner.version_id.is_empty() && pinned != inner.version_id => {
            return Err(Status::invalid_argument("page_token is invalid"));
        }
        Some((pinned, row_id)) => (pinned, Some(row_id)),
        None => (inner.version_id.clone(), None),
    };
    let (version, mut page) = service
        .db
        .runtime()
        .load_dataset_version_page(
            &inner.dataset_id,
            &version_id,
            inner.as_of_ms,
            after,
            page_size,
        )
        .map_err(map_dataset_version_error)?;
    // The store reads one row past the page to tell whether more follow; the
    // token resumes after the stored row_id, which erasing another row of the
    // version does not shift.
    let next = (page.len() > page_size).then(|| {
        page.truncate(page_size);
        page.last()
            .map(|(row_id, _)| format!("{}\n{row_id}", version.version_id))
            .unwrap_or_default()
    });
    let mut rows = page.into_iter().map(|(_, row)| row).collect::<Vec<_>>();
    hold_rows_to(&mut rows, readable.as_deref());
    let version_retention_count = service
        .db
        .runtime()
        .dataset_version_retention(&inner.dataset_id)
        .map_err(Status::internal)?;
    Ok(Response::new(GetDatasetVersionResponse {
        version: Some(to_proto_dataset_version(&version)),
        rows: rows.into_iter().map(|values| Row { values }).collect(),
        version_retention_count,
        next_page_token: next.unwrap_or_default(),
    }))
}

/// The version and last `row_id` a GetDatasetVersion page token resumes from.
fn version_row_page_token(token: &str) -> Result<Option<(String, i64)>, Status> {
    if token.is_empty() {
        return Ok(None);
    }
    let invalid = || Status::invalid_argument("page_token is invalid");
    let (version_id, row_id) = token.rsplit_once('\n').ok_or_else(invalid)?;
    let row_id = row_id.parse().map_err(|_| invalid())?;
    Ok(Some((version_id.into(), row_id)))
}
pub(super) async fn rollback_dataset(
    service: &SekaiServiceImpl,
    req: Request<RollbackDatasetRequest>,
) -> Result<Response<RollbackDatasetResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let inner = req.into_inner();
    let dataset = service
        .db
        .runtime()
        .get_dataset(&inner.dataset_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("dataset not found"))?;
    let access = authorize_dataset_access(
        service,
        &principals,
        tenant_context.as_ref(),
        &dataset,
        true,
    )?;
    // Decided before the rollback writes, so a refusal changes nothing.
    readable_columns(service, &dataset, &access)?;
    let actor = principals
        .first()
        .cloned()
        .ok_or_else(|| Status::unauthenticated("principal required"))?;
    let context_tenant = tenant_context
        .as_ref()
        .and_then(|context| {
            context
                .tenant
                .as_ref()
                .map(|tenant| tenant.tenant_id.clone())
        })
        .unwrap_or_default();
    let tenant = if !inner.tenant.is_empty() {
        if !context_tenant.is_empty() && inner.tenant != context_tenant {
            return Err(Status::permission_denied(
                "rollback tenant does not match authenticated tenant",
            ));
        }
        inner.tenant
    } else {
        context_tenant
    };
    let version = service
        .db
        .runtime()
        .rollback_dataset(&crate::sekai::dataset_version::DatasetRollback {
            dataset_id: inner.dataset_id.clone(),
            restore_from_version_id: inner.restore_from_version_id,
            reason: inner.reason,
            actor,
            tenant,
        })
        .map_err(map_dataset_version_error)?;
    // The restored rows are read page by page through GetDatasetVersion
    // (#2532); `rows` stays empty.
    Ok(Response::new(RollbackDatasetResponse {
        version: Some(to_proto_dataset_version(&version)),
        ..Default::default()
    }))
}

pub(super) async fn put_dataset_health_check(
    service: &SekaiServiceImpl,
    req: Request<PutDatasetHealthCheckRequest>,
) -> Result<Response<PutDatasetHealthCheckResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let inner = req.into_inner();
    let check = inner
        .check
        .ok_or_else(|| Status::invalid_argument("check required"))?;
    let dataset = service
        .db
        .runtime()
        .get_dataset(&check.dataset_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("dataset not found"))?;
    authorize_dataset_health(
        service,
        &principals,
        tenant_context.as_ref(),
        &dataset,
        true,
    )?;
    let parsed = from_proto_health_check(&check);
    service
        .db
        .runtime()
        .put_dataset_health_check(&parsed)
        .map_err(Status::invalid_argument)?;
    let stored = service
        .db
        .runtime()
        .list_dataset_health_checks(&parsed.dataset_id)
        .map_err(Status::internal)?
        .into_iter()
        .find(|item| item.check_id == parsed.check_id)
        .unwrap_or(parsed);
    Ok(Response::new(PutDatasetHealthCheckResponse {
        check: Some(to_proto_health_check(&stored)),
    }))
}

pub(super) async fn list_dataset_health_checks(
    service: &SekaiServiceImpl,
    req: Request<ListDatasetHealthChecksRequest>,
) -> Result<Response<ListDatasetHealthChecksResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let inner = req.into_inner();
    let dataset = service
        .db
        .runtime()
        .get_dataset(&inner.dataset_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("dataset not found"))?;
    authorize_dataset_health(
        service,
        &principals,
        tenant_context.as_ref(),
        &dataset,
        false,
    )?;
    let page_size = dataset_page_size(inner.page_size)?;
    let after = (!inner.page_token.is_empty()).then(|| inner.page_token.clone());
    let mut checks = service
        .db
        .runtime()
        .list_dataset_health_checks(&inner.dataset_id)
        .map_err(Status::internal)?;
    // Sorted here, not by the store, so the order matches the token
    // comparison whatever the database collation.
    checks.sort_by(|a, b| a.check_id.cmp(&b.check_id));
    let (checks, next) = keyed_page(checks, page_size, after.as_ref(), |check| {
        check.check_id.clone()
    });
    Ok(Response::new(ListDatasetHealthChecksResponse {
        checks: checks.iter().map(to_proto_health_check).collect(),
        next_page_token: next.unwrap_or_default(),
    }))
}

pub(super) async fn list_dataset_health_results(
    service: &SekaiServiceImpl,
    req: Request<ListDatasetHealthResultsRequest>,
) -> Result<Response<ListDatasetHealthResultsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let inner = req.into_inner();
    let dataset = service
        .db
        .runtime()
        .get_dataset(&inner.dataset_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("dataset not found"))?;
    authorize_dataset_health(
        service,
        &principals,
        tenant_context.as_ref(),
        &dataset,
        false,
    )?;
    let page_size = dataset_page_size(inner.page_size)?;
    let after = health_result_page_token(&inner.page_token)?;
    let mut results = service
        .db
        .runtime()
        .list_dataset_health_results(&inner.dataset_id, &inner.version_id)
        .map_err(Status::internal)?;
    // (judged_at_ms, version_id, check_id) is unique per dataset. Sorted here
    // because the store orders by judged_at_ms and check_id only.
    results.sort_by_key(health_result_key);
    let (results, next) = keyed_page(results, page_size, after.as_ref(), health_result_key);
    let state = service
        .db
        .runtime()
        .dataset_health_state(&inner.dataset_id)
        .map_err(Status::internal)?;
    Ok(Response::new(ListDatasetHealthResultsResponse {
        results: results.iter().map(to_proto_health_result).collect(),
        last_healthy_version_id: state.last_healthy_version_id,
        quarantined: state.quarantined,
        next_page_token: next
            .map(|(judged_at_ms, version_id, check_id)| {
                format!("{judged_at_ms}\n{version_id}\n{check_id}")
            })
            .unwrap_or_default(),
    }))
}

fn health_result_key(
    result: &crate::sekai::dataset_health::DatasetHealthResult,
) -> (i64, String, String) {
    (
        result.judged_at_ms,
        result.version_id.clone(),
        result.check_id.clone(),
    )
}

fn health_result_page_token(token: &str) -> Result<Option<(i64, String, String)>, Status> {
    if token.is_empty() {
        return Ok(None);
    }
    let invalid = || Status::invalid_argument("page_token is invalid");
    let mut parts = token.splitn(3, '\n');
    let judged_at_ms = parts
        .next()
        .and_then(|part| part.parse().ok())
        .ok_or_else(invalid)?;
    let version_id = parts.next().ok_or_else(invalid)?;
    let check_id = parts.next().ok_or_else(invalid)?;
    Ok(Some((judged_at_ms, version_id.into(), check_id.into())))
}

pub(super) async fn run_dataset_health_checks(
    service: &SekaiServiceImpl,
    req: Request<RunDatasetHealthChecksRequest>,
) -> Result<Response<RunDatasetHealthChecksResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let inner = req.into_inner();
    let dataset = service
        .db
        .runtime()
        .get_dataset(&inner.dataset_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("dataset not found"))?;
    authorize_dataset_health(
        service,
        &principals,
        tenant_context.as_ref(),
        &dataset,
        true,
    )?;
    // A caller-chosen time could pass a stale dataset or lift a quarantine,
    // so only the server clock judges (#2533). Refused before the run writes.
    #[allow(deprecated)]
    let supplied_now_ms = inner.now_ms;
    if supplied_now_ms != 0 {
        return Err(Status::invalid_argument(
            "now_ms is not accepted; health runs use the server clock",
        ));
    }
    let results = service
        .db
        .runtime()
        .run_dataset_health_checks(&inner.dataset_id, crate::sekai::dataset_version::now_ms())
        .map_err(Status::internal)?;
    Ok(Response::new(RunDatasetHealthChecksResponse {
        results: results.iter().map(to_proto_health_result).collect(),
    }))
}

pub(super) async fn list_dataset_alerts(
    service: &SekaiServiceImpl,
    req: Request<ListDatasetAlertsRequest>,
) -> Result<Response<ListDatasetAlertsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let inner = req.into_inner();
    let dataset = service
        .db
        .runtime()
        .get_dataset(&inner.dataset_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("dataset not found"))?;
    authorize_dataset(
        service,
        &principals,
        tenant_context.as_ref(),
        &dataset,
        false,
    )?;
    let page_size = dataset_page_size(inner.page_size)?;
    let after = numeric_page_token::<usize>(&inner.page_token)?;
    // Alerts are append-only and only removed with their whole dataset; the
    // store returns them in insertion order, so a position resumes the same
    // list.
    let alerts = service
        .db
        .runtime()
        .list_dataset_alerts(&inner.dataset_id)
        .map_err(Status::internal)?;
    let (alerts, next) = keyed_page(positioned(alerts), page_size, after.as_ref(), |(at, _)| *at);
    Ok(Response::new(ListDatasetAlertsResponse {
        alerts: alerts
            .iter()
            .map(|(_, alert)| to_proto_dataset_alert(alert))
            .collect(),
        next_page_token: next.map(|at| at.to_string()).unwrap_or_default(),
    }))
}

pub(super) async fn list_consumer_violation_notifications(
    service: &SekaiServiceImpl,
    req: Request<ListConsumerViolationNotificationsRequest>,
) -> Result<Response<ListConsumerViolationNotificationsResponse>, Status> {
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let inner = req.into_inner();
    let page_size = crate::sekai::consumer_violation::clamp_page_size(inner.page_size)
        .map_err(Status::invalid_argument)?;
    let mut page_token = inner.page_token;
    let mut notifications = Vec::new();
    let mut next_page_token = String::new();
    loop {
        let remaining = page_size.saturating_sub(notifications.len() as i32);
        if remaining == 0 {
            break;
        }
        let (deliveries, storage_next) = service
            .db
            .runtime()
            .list_consumer_violation_deliveries(
                &crate::sekai::consumer_violation::ListViolationDeliveries {
                    recipients: principals.clone(),
                    page_token,
                    page_size: remaining,
                    include_acknowledged: inner.include_acknowledged,
                },
            )
            .map_err(Status::invalid_argument)?;
        if deliveries.is_empty() {
            break;
        }
        let mut filled = false;
        for (index, delivery) in deliveries.iter().enumerate() {
            if tenant_hides_violation_namespace(
                service,
                tenant_context.as_ref(),
                &delivery.namespace,
            ) {
                continue;
            }
            let evidence = visible_violation_evidence(
                service,
                &principals,
                tenant_context.as_ref(),
                delivery,
            )?;
            notifications.push(to_proto_violation_notification(delivery, evidence));
            if notifications.len() == page_size as usize {
                let more = deliveries[index + 1..].iter().any(|item| {
                    !tenant_hides_violation_namespace(
                        service,
                        tenant_context.as_ref(),
                        &item.namespace,
                    )
                }) || !storage_next.is_empty();
                if more {
                    next_page_token = crate::sekai::consumer_violation::encode_page_token(
                        delivery.created_at_ms,
                        &delivery.event_id,
                        &delivery.recipient,
                    );
                }
                filled = true;
                break;
            }
        }
        if filled || storage_next.is_empty() {
            break;
        }
        page_token = storage_next;
    }
    Ok(Response::new(ListConsumerViolationNotificationsResponse {
        notifications,
        next_page_token,
    }))
}

fn tenant_hides_violation_namespace(
    service: &SekaiServiceImpl,
    tenant_context: Option<&RequestEnterpriseContext>,
    namespace: &str,
) -> bool {
    tenant_context.is_some_and(|context| {
        enforce_namespace_tenant_context(service.db.runtime(), Some(context), namespace, false)
            .is_err()
    })
}

pub(super) async fn acknowledge_consumer_violation_notification(
    service: &SekaiServiceImpl,
    req: Request<AcknowledgeConsumerViolationNotificationRequest>,
) -> Result<Response<AcknowledgeConsumerViolationNotificationResponse>, Status> {
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let inner = req.into_inner();
    if inner.event_id.trim().is_empty() {
        return Err(Status::invalid_argument("event_id required"));
    }
    let existing = service
        .db
        .runtime()
        .get_consumer_violation_delivery(&principals, &inner.event_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("notification not found"))?;
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &existing.namespace,
            false,
        )?;
    }
    let now_ms = crate::sekai::dataset_version::now_ms();
    let delivery = service
        .db
        .runtime()
        .acknowledge_consumer_violation(&principals, &inner.event_id, now_ms)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("notification not found"))?;
    let evidence =
        visible_violation_evidence(service, &principals, tenant_context.as_ref(), &delivery)?;
    Ok(Response::new(
        AcknowledgeConsumerViolationNotificationResponse {
            notification: Some(to_proto_violation_notification(&delivery, evidence)),
        },
    ))
}

fn visible_violation_evidence(
    service: &SekaiServiceImpl,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    delivery: &crate::sekai::consumer_violation::ViolationDelivery,
) -> Result<String, Status> {
    let runtime = service.db.runtime();
    let object_id = match delivery.kind.as_str() {
        crate::sekai::consumer_violation::KIND_QUALITY => {
            crate::chisei::data_quality::dataset_object_id(&delivery.namespace, &delivery.member_id)
        }
        _ => match runtime
            .get_dataset(&delivery.member_id)
            .map_err(Status::internal)?
        {
            Some(dataset) if !dataset.object_id.is_empty() => dataset.object_id,
            _ => return Ok(String::new()),
        },
    };
    let Some(object) = runtime.get_object(&object_id).map_err(Status::internal)? else {
        return Ok(String::new());
    };
    let allowed = object_is_visible_for(
        runtime,
        &service.security,
        &object,
        principals,
        tenant_context,
        crate::sekai::object_security::ObjectSecurityOperation::Read,
    );
    Ok(if allowed {
        delivery.evidence.clone()
    } else {
        String::new()
    })
}

pub(super) async fn create_virtual_table(
    service: &SekaiServiceImpl,
    req: Request<CreateVirtualTableRequest>,
) -> Result<Response<CreateVirtualTableResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let table = req
        .into_inner()
        .table
        .ok_or(Status::invalid_argument("table required"))?;
    let parsed = from_proto_virtual_table(&table);
    let dataset = service
        .db
        .runtime()
        .get_dataset(&parsed.dataset_id)
        .map_err(Status::internal)?
        .ok_or(Status::not_found("dataset not found"))?;
    check_dataset_access(
        service.db.runtime(),
        &service.security,
        &principals,
        &dataset,
        true,
    )?;
    service
        .db
        .runtime()
        .create_virtual_table(&parsed)
        .map_err(Status::invalid_argument)?;
    Ok(Response::new(CreateVirtualTableResponse {
        table: Some(to_proto_virtual_table(&parsed)),
    }))
}
pub(super) async fn list_virtual_tables(
    service: &SekaiServiceImpl,
    req: Request<ListVirtualTablesRequest>,
) -> Result<Response<ListVirtualTablesResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tables = service
        .db
        .runtime()
        .list_virtual_tables()
        .map_err(Status::internal)?
        .into_iter()
        .filter(|table| {
            service
                .db
                .runtime()
                .get_dataset(&table.dataset_id)
                .ok()
                .flatten()
                .map(|dataset| {
                    check_dataset_access(
                        service.db.runtime(),
                        &service.security,
                        &principals,
                        &dataset,
                        false,
                    )
                    .is_ok()
                })
                .unwrap_or(false)
        })
        .collect::<Vec<_>>()
        .iter()
        .map(to_proto_virtual_table)
        .collect();
    Ok(Response::new(ListVirtualTablesResponse { tables }))
}
fn persist_created_grant(
    service: &SekaiServiceImpl,
    mut parsed: crate::sekai::security::Grant,
    actor: &str,
) -> Result<crate::sekai::security::Grant, Status> {
    let runtime = service.db.runtime();
    let now_ms = crate::sekai::security::unix_now_ms();
    let namespace = runtime
        .get_object(&parsed.object_id)
        .map_err(Status::internal)?
        .map(|object| {
            crate::sekai::security::policy_namespace_for_object(
                &object.kind,
                &object.namespace,
                &object.external_id,
            )
        })
        .filter(|namespace| !namespace.is_empty());
    let policy = match namespace.as_deref() {
        Some(namespace) => runtime
            .namespace_grant_policy(namespace)
            .map_err(Status::internal)?,
        None => None,
    };
    let term = parsed
        .term()
        .prepare(policy.as_ref(), now_ms)
        .map_err(|error| Status::invalid_argument(error.as_str()))?;
    parsed = parsed.with_term(term);
    let renew = runtime
        .list_grants(&parsed.object_id)
        .map_err(Status::internal)?
        .iter()
        .any(|grant| grant.principal == parsed.principal);
    let action = if renew { "grant.renew" } else { "grant.create" };
    let mut evidence = HashMap::new();
    evidence.insert("purpose".into(), parsed.purpose.clone());
    evidence.insert("not_after_ms".into(), parsed.not_after_ms.to_string());
    evidence.insert("exception_reason".into(), parsed.exception_reason.clone());
    evidence.insert("principal".into(), parsed.principal.clone());
    evidence.insert("role".into(), parsed.role.as_str().into());
    evidence.insert("grant_id".into(), parsed.id.clone());
    if let Some(namespace) = namespace {
        evidence.insert("namespace".into(), namespace);
    }
    let receipt_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    runtime
        .create_grant_with_decision(
            &parsed,
            &crate::sekai::audit::Decision {
                id: format!("{action}:{}:{receipt_ns}", parsed.id),
                timestamp: now_ms,
                actor: actor.into(),
                action: action.into(),
                reason: parsed.purpose.clone(),
                evidence,
                target_id: parsed.object_id.clone(),
                outcome: "allowed".into(),
            },
        )
        .map_err(Status::internal)?;
    service.security.add_grant(&parsed);
    Ok(parsed)
}

pub(super) async fn create_grant(
    service: &SekaiServiceImpl,
    req: Request<CreateGrantRequest>,
) -> Result<Response<CreateGrantResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let actor = principals.first().map(String::as_str).unwrap_or_default();
    let grant = req
        .into_inner()
        .grant
        .ok_or(Status::invalid_argument("grant required"))?;
    let parsed = from_proto_grant(&grant)?;
    if check_ontology_grant_target(
        service.db.runtime(),
        &service.security,
        &parsed.object_id,
        &principals,
    )? {
        let parsed = persist_created_grant(service, parsed, actor)?;
        return Ok(Response::new(CreateGrantResponse {
            grant: Some(to_proto_grant(&parsed)),
        }));
    }
    let target = service
        .db
        .runtime()
        .get_object(&parsed.object_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::invalid_argument("grant target object does not exist"))?;
    if target.kind == "namespace" {
        require_credential_admin(&principals)?;
    } else {
        check_team_namespace(service.db.runtime(), &principals, &target.namespace, true)?;
    }
    check_object_admin(
        service.db.runtime(),
        &service.security,
        &target,
        &principals,
    )?;
    let parsed = persist_created_grant(service, parsed, actor)?;
    Ok(Response::new(CreateGrantResponse {
        grant: Some(to_proto_grant(&parsed)),
    }))
}
pub(super) async fn delete_grant(
    service: &SekaiServiceImpl,
    req: Request<DeleteGrantRequest>,
) -> Result<Response<DeleteGrantResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let id = req.into_inner().id;
    let existing = service
        .db
        .runtime()
        .get_grant(&id)
        .map_err(Status::internal)?
        .ok_or(Status::not_found("grant not found"))?;
    if check_ontology_grant_target(
        service.db.runtime(),
        &service.security,
        &existing.object_id,
        &principals,
    )? {
        let deleted = service
            .db
            .runtime()
            .delete_grant(&id)
            .map_err(Status::internal)?;
        if let Some(grant) = deleted {
            service
                .security
                .remove_grant(&grant.object_id, &grant.principal);
        }
        return Ok(Response::new(DeleteGrantResponse {}));
    }
    let target = service
        .db
        .runtime()
        .get_object(&existing.object_id)
        .map_err(Status::internal)?;
    if target
        .as_ref()
        .is_some_and(|object| object.kind == "namespace")
    {
        require_credential_admin(&principals)?;
    } else if let Some(target) = &target {
        check_team_namespace(service.db.runtime(), &principals, &target.namespace, true)?;
    }
    let target = target.ok_or(Status::not_found("grant target not found"))?;
    check_object_admin(
        service.db.runtime(),
        &service.security,
        &target,
        &principals,
    )?;
    let deleted = service
        .db
        .runtime()
        .delete_grant(&id)
        .map_err(Status::internal)?;
    if let Some(grant) = deleted {
        service
            .security
            .remove_grant(&grant.object_id, &grant.principal);
    }
    Ok(Response::new(DeleteGrantResponse {}))
}
pub(super) async fn list_grants(
    service: &SekaiServiceImpl,
    req: Request<ListGrantsRequest>,
) -> Result<Response<ListGrantsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let object_id = req.into_inner().object_id;
    if check_ontology_grant_target(
        service.db.runtime(),
        &service.security,
        &object_id,
        &principals,
    )? {
        let grants = service
            .db
            .runtime()
            .list_grants(&object_id)
            .map_err(Status::internal)?
            .iter()
            .map(to_proto_grant)
            .collect();
        return Ok(Response::new(ListGrantsResponse { grants }));
    }
    let target = service
        .db
        .runtime()
        .get_object(&object_id)
        .map_err(Status::internal)?
        .ok_or(Status::not_found("grant target not found"))?;
    if target.kind == "namespace" {
        require_credential_admin(&principals)?;
    } else {
        check_team_namespace(service.db.runtime(), &principals, &target.namespace, true)?;
    }
    check_object_admin(
        service.db.runtime(),
        &service.security,
        &target,
        &principals,
    )?;
    let grants = service
        .db
        .runtime()
        .list_grants(&object_id)
        .map_err(Status::internal)?
        .iter()
        .map(to_proto_grant)
        .collect();
    Ok(Response::new(ListGrantsResponse { grants }))
}
pub(super) async fn check_access(
    service: &SekaiServiceImpl,
    req: Request<CheckAccessRequest>,
) -> Result<Response<CheckAccessResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let inner = req.into_inner();
    check_object_namespace_access(service.db.runtime(), &principals, &inner.object_id, false)?;
    check_read(&service.security, &inner.object_id, &principals)?;
    let refs: Vec<&str> = inner.principals.iter().map(String::as_str).collect();
    Ok(Response::new(CheckAccessResponse {
        allowed: service.security.can_access(&inner.object_id, &refs),
    }))
}
pub(super) async fn set_write_freeze(
    service: &SekaiServiceImpl,
    req: Request<SetWriteFreezeRequest>,
) -> Result<Response<SetWriteFreezeResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let actor = principals.first().map(String::as_str).unwrap_or_default();
    let proto = req
        .into_inner()
        .freeze
        .ok_or_else(|| Status::invalid_argument("freeze required"))?;
    let mut freeze = from_proto_write_freeze(proto);
    if freeze.updated_ms <= 0 {
        freeze.updated_ms = now_millis();
    }
    freeze.validate().map_err(Status::invalid_argument)?;
    let runtime = service.db.runtime();
    let mut evidence = HashMap::new();
    evidence.insert("scope_kind".into(), freeze.scope_kind.clone());
    evidence.insert("scope_value".into(), freeze.scope_value.clone());
    evidence.insert("mode".into(), freeze.mode.clone());
    evidence.insert("enabled".into(), freeze.enabled.to_string());
    runtime
        .set_write_freeze_with_decision(
            &freeze,
            &audit::Decision {
                id: format!(
                    "write_freeze:{}:{}:{}",
                    freeze.scope_kind,
                    freeze.scope_value,
                    uuid::Uuid::new_v4().simple()
                ),
                timestamp: freeze.updated_ms,
                actor: actor.into(),
                action: "write_freeze".into(),
                reason: freeze.reason.clone(),
                evidence,
                target_id: String::new(),
                outcome: if freeze.enabled {
                    "enabled".into()
                } else {
                    "disabled".into()
                },
            },
        )
        .map_err(Status::internal)?;
    Ok(Response::new(SetWriteFreezeResponse {
        freeze: Some(to_proto_write_freeze(&freeze)),
    }))
}
pub(super) async fn list_write_freezes(
    service: &SekaiServiceImpl,
    req: Request<ListWriteFreezesRequest>,
) -> Result<Response<ListWriteFreezesResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let _ = req.into_inner();
    let freezes = service
        .db
        .runtime()
        .list_write_freezes()
        .map_err(Status::internal)?
        .iter()
        .map(to_proto_write_freeze)
        .collect();
    Ok(Response::new(ListWriteFreezesResponse { freezes }))
}
pub(super) async fn ensure_team_namespace(
    service: &SekaiServiceImpl,
    req: Request<EnsureTeamNamespaceRequest>,
) -> Result<Response<EnsureTeamNamespaceResponse>, Status> {
    let principals = caller_principals(&req);
    require_credential_admin(&principals)?;
    let inner = req.into_inner();
    let namespace = validate_credential_principal(&inner.namespace)?;
    let principal = validate_team_principal(&inner.principal)?;
    let role = security::Role::parse(&inner.role)
        .ok_or_else(|| Status::invalid_argument("role must be viewer, editor, or admin"))?;
    let actor = principals.first().map(String::as_str).unwrap_or("root");
    let (namespace, grants) = service
        .db
        .runtime()
        .ensure_team_namespace(&namespace, &principal, role, actor)
        .map_err(Status::internal)?;
    for grant in &grants {
        service.security.add_grant(grant);
    }
    Ok(Response::new(EnsureTeamNamespaceResponse {
        namespace: Some(to_proto_obj(&namespace)),
        grants: grants.iter().map(to_proto_grant).collect(),
    }))
}
pub(super) async fn record_decision(
    service: &SekaiServiceImpl,
    req: Request<RecordDecisionRequest>,
) -> Result<Response<RecordDecisionResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let mut decision = req
        .into_inner()
        .decision
        .ok_or_else(|| Status::invalid_argument("decision required"))?;
    decision.actor = principals
        .first()
        .cloned()
        .ok_or(Status::unauthenticated("principal required"))?;
    if decision.target_id.is_empty() {
        if is_managed_team_principal(service.db.runtime(), &principals)? {
            return Err(Status::permission_denied(
                "team decisions require a namespace-bound target object",
            ));
        }
    } else {
        check_object_namespace_access(
            service.db.runtime(),
            &principals,
            &decision.target_id,
            true,
        )?;
        check_write(&service.security, &decision.target_id, &principals)?;
    }
    validate_record_decision_bounds(&decision)?;
    if decision.id.is_empty() {
        decision.id = uuid::Uuid::new_v4().to_string();
    }
    // Clamp to server time: a client-supplied future timestamp would sit
    // above every later entry in the ledger and pin the purgeable prefix
    // forever (retention would silently stop).
    let now = now_millis();
    if decision.timestamp <= 0 || decision.timestamp > now {
        decision.timestamp = now;
    }
    // Reserved keys: only the server-side attestation binding may claim
    // one, otherwise a caller could dress up an arbitrary decision as
    // policy-attested.
    decision
        .evidence
        .remove(attestation::EVIDENCE_ATTESTATION_ID);
    decision
        .evidence
        .remove(attestation::EVIDENCE_ATTESTATION_HASH);
    let mut record = audit::Decision {
        id: decision.id.clone(),
        timestamp: decision.timestamp,
        actor: decision.actor.clone(),
        action: decision.action.clone(),
        reason: decision.reason.clone(),
        evidence: decision.evidence.clone(),
        target_id: decision.target_id.clone(),
        outcome: decision.outcome.clone(),
    };
    audit::validate_decision(&record).map_err(Status::invalid_argument)?;
    let db = service.db.runtime();
    // A retry of the same decision id is idempotent: the stored decision is
    // returned when everything but the server-clamped timestamp matches.
    // Any other reuse of the id is refused without revealing the stored row.
    if let Some(stored) = db.get_decision(&record.id).map_err(Status::internal)? {
        if same_decision_ignoring_timestamp(&stored, &record) {
            record.timestamp = stored.timestamp;
        } else {
            return Err(decision_id_taken());
        }
    }
    db.record_decisions_idempotently(std::slice::from_ref(&record))
        .map_err(|error| {
            if error.starts_with("conflicting audit decision already exists") {
                decision_id_taken()
            } else {
                Status::internal(error)
            }
        })?;
    decision.timestamp = record.timestamp;
    Ok(Response::new(RecordDecisionResponse {
        decision: Some(decision),
    }))
}

/// Input bounds for `RecordDecision`. The decision log is append-only, so
/// every row a caller writes is kept until retention purges it.
const MAX_DECISION_ID_BYTES: usize = 128;
const MAX_DECISION_FIELD_BYTES: usize = 256;
const MAX_DECISION_REASON_BYTES: usize = 4096;
const MAX_DECISION_EVIDENCE_ENTRIES: usize = 64;
const MAX_DECISION_EVIDENCE_BYTES: usize = 32 * 1024;

fn validate_record_decision_bounds(decision: &Decision) -> Result<(), Status> {
    let too_long = |field: &str, limit: usize| {
        Status::invalid_argument(format!("decision {field} exceeds {limit} bytes"))
    };
    if decision.id.len() > MAX_DECISION_ID_BYTES {
        return Err(too_long("id", MAX_DECISION_ID_BYTES));
    }
    for (field, value) in [
        ("action", &decision.action),
        ("outcome", &decision.outcome),
        ("target_id", &decision.target_id),
    ] {
        if value.len() > MAX_DECISION_FIELD_BYTES {
            return Err(too_long(field, MAX_DECISION_FIELD_BYTES));
        }
    }
    if decision.reason.len() > MAX_DECISION_REASON_BYTES {
        return Err(too_long("reason", MAX_DECISION_REASON_BYTES));
    }
    if decision.evidence.len() > MAX_DECISION_EVIDENCE_ENTRIES {
        return Err(Status::invalid_argument(format!(
            "decision evidence exceeds {MAX_DECISION_EVIDENCE_ENTRIES} entries"
        )));
    }
    let evidence_bytes: usize = decision
        .evidence
        .iter()
        .map(|(key, value)| key.len() + value.len())
        .sum();
    if evidence_bytes > MAX_DECISION_EVIDENCE_BYTES {
        return Err(too_long("evidence", MAX_DECISION_EVIDENCE_BYTES));
    }
    Ok(())
}

fn same_decision_ignoring_timestamp(stored: &audit::Decision, requested: &audit::Decision) -> bool {
    audit::Decision {
        timestamp: requested.timestamp,
        ..stored.clone()
    } == *requested
}

fn decision_id_taken() -> Status {
    Status::already_exists("decision id already recorded with different content")
}
pub(super) async fn list_decisions(
    service: &SekaiServiceImpl,
    req: Request<ListDecisionsRequest>,
) -> Result<Response<ListDecisionsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let inner = req.into_inner();
    let visible_limit = if inner.limit > 0 {
        inner.limit as usize
    } else {
        100
    };
    let actor_filter = if inner.actor.is_empty() {
        None
    } else {
        Some(inner.actor.clone())
    };
    let action_filter = if inner.action.is_empty() {
        None
    } else {
        Some(inner.action.clone())
    };
    let target_filter = if inner.target_id.is_empty() {
        None
    } else {
        check_object_namespace_access(service.db.runtime(), &principals, &inner.target_id, false)?;
        check_read(&service.security, &inner.target_id, &principals)?;
        Some(inner.target_id.clone())
    };
    let managed_team_principal = is_managed_team_principal(service.db.runtime(), &principals)?;
    let decisions = scan_visible_page(
        visible_limit,
        0,
        |limit, offset| {
            service.db.runtime().list_decisions(&audit::DecisionFilter {
                actor: actor_filter.clone(),
                action: action_filter.clone(),
                target_id: target_filter.clone(),
                after: inner.after,
                limit,
                offset,
            })
        },
        |decision| {
            if decision.target_id.is_empty() {
                if managed_team_principal {
                    return false;
                }
            } else if check_object_namespace_access(
                service.db.runtime(),
                &principals,
                &decision.target_id,
                false,
            )
            .is_err()
                || check_read(&service.security, &decision.target_id, &principals).is_err()
            {
                return false;
            }
            true
        },
    )
    .map_err(|error| match error {
        VisiblePageError::Fetch(error) => Status::internal(error),
        VisiblePageError::ScanBudgetExhausted => {
            Status::resource_exhausted("decision visibility scan limit exceeded; refine filters")
        }
    })?
    .into_iter()
    .map(|decision| Decision {
        id: decision.id,
        timestamp: decision.timestamp,
        actor: decision.actor,
        action: decision.action,
        reason: decision.reason,
        evidence: decision.evidence,
        target_id: decision.target_id,
        outcome: decision.outcome,
    })
    .collect();
    let markers = service
        .db
        .runtime()
        .retention_list_markers()
        .map_err(Status::internal)?;
    Ok(Response::new(ListDecisionsResponse {
        decisions,
        earliest_retained_seq: markers.earliest_retained_seq,
        retained_from_ms: markers.retained_from_ms,
    }))
}
/// Read access to a live object's change history: its namespace and
/// collaboration scope, active read policy and marking. A denial reads as
/// missing. `operation` names the marking audit entry.
pub(super) fn authorize_live_object_history(
    service: &SekaiServiceImpl,
    principals: &[String],
    tenant_context: Option<&RequestEnterpriseContext>,
    object: &crate::domain::Object,
    operation: &str,
) -> Result<(), Status> {
    enforce_collaboration_namespace(
        service.db.runtime(),
        tenant_context,
        &object.namespace,
        false,
    )
    .map_err(|_| Status::not_found("not found"))?;
    if !collaboration_object_permitted(
        service.db.runtime(),
        tenant_context,
        object,
        crate::enterprise::NamespaceAction::Read,
    )? {
        return Err(Status::not_found("not found"));
    }
    if evaluate_active_object_policy(
        service.db.runtime(),
        object,
        principals,
        tenant_context,
        crate::sekai::object_security::ObjectSecurityOperation::Read,
        None,
    )? == Some(false)
    {
        return Err(Status::not_found("not found"));
    }
    enforce_object_marking_access(
        service.db.runtime(),
        object,
        principals,
        &format!("{operation}:{}", object.id),
    )?;
    Ok(())
}

pub(super) async fn list_object_changes(
    service: &SekaiServiceImpl,
    req: Request<ListObjectChangesRequest>,
) -> Result<Response<ListObjectChangesResponse>, Status> {
    let principals = caller_principals(&req);
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    require_authenticated(&principals)?;
    let inner = req.into_inner();
    check_object_namespace_access(service.db.runtime(), &principals, &inner.object_id, false)?;
    check_read(&service.security, &inner.object_id, &principals)?;
    let object = service
        .db
        .runtime()
        .get_object(&inner.object_id)
        .map_err(Status::internal)?;
    match object.as_ref() {
        // Reserved governance objects, such as comments, carry their own read
        // rules; their raw history is for credential admins only.
        Some(object)
            if is_reserved_governance_kind(&object.kind)
                && require_credential_admin(&principals).is_err() =>
        {
            return Err(Status::not_found("not found"));
        }
        Some(object) => authorize_live_object_history(
            service,
            &principals,
            tenant_context.as_ref(),
            object,
            "list_object_changes",
        )?,
        None if tenant_context.is_some() => {
            return Err(Status::not_found("not found"));
        }
        None => {
            // Deleted rows cannot be re-evaluated against the live object.
            // If the inferred namespace is activated, refuse rather than
            // leak field history under ACL-only residual access.
            let activated = match service
                .db
                .runtime()
                .object_change_namespace(&inner.object_id)
            {
                Ok(Some(namespace)) => service
                    .db
                    .runtime()
                    .get_object_security_activation(&namespace)
                    .map_err(|_| Status::unavailable("object authorization unavailable"))?
                    .is_some(),
                Ok(None) => false,
                Err(_) => service
                    .db
                    .runtime()
                    .has_object_security_activations()
                    .map_err(|_| Status::unavailable("object authorization unavailable"))?,
            };
            if activated {
                return Err(Status::not_found("not found"));
            }
        }
    }
    let object_kind = match object.as_ref() {
        Some(object) => Some(object.kind.clone()),
        None => service
            .db
            .runtime()
            .object_change_kind(&inner.object_id)
            .map_err(map_runtime_store_error)?,
    };
    let schema = service
        .schema_definitions
        .snapshot()
        .map_err(map_schema_definition_lifecycle_error)?;
    let property_policy = match object.as_ref() {
        Some(object) => service
            .db
            .runtime()
            .active_object_policy(&object.namespace, &object.kind)
            .map_err(|_| Status::unavailable("object authorization unavailable"))?,
        None => None,
    };
    let changes = match visible_collaboration_history_page(
        service.db.runtime(),
        tenant_context.as_ref(),
        object.as_ref(),
        inner.limit,
        inner.offset,
    )? {
        Some(changes) => changes,
        None => service
            .db
            .runtime()
            .list_visible_object_changes(&inner.object_id, inner.limit, inner.offset)
            .map_err(map_runtime_store_error)?,
    }
    .into_iter()
    .map(|change| {
        // Each change carries the operation (#1689) and writer (#1690)
        // stored with it; a row without a writer reads as unattributed.
        let operation_id = change.operation_id.clone();
        let writer_kind = if change.writer_kind.is_empty() {
            crate::sekai::audit::WRITER_UNATTRIBUTED.to_string()
        } else {
            change.writer_kind.clone()
        };
        let writer_ref = change.writer_ref.clone();
        let receipt_id = change.receipt_id.clone();
        let mut mapped = if let Some(kind) = object_kind.as_deref() {
            redact_object_change_values(
                change,
                &inner.object_id,
                kind,
                &schema,
                &service.security,
                &principal_policy_context_from(&principals, tenant_context.as_ref()),
                property_policy.as_ref(),
            )
        } else {
            ObjectChange {
                id: change.id,
                object_id: change.object_id,
                field: change.field,
                old_value: change.old_value,
                new_value: change.new_value,
                changed_by: change.changed_by,
                timestamp: change.timestamp,
                ..Default::default()
            }
        };
        mapped.operation_id = operation_id;
        mapped.writer_kind = writer_kind;
        mapped.writer_ref = writer_ref;
        mapped.receipt_id = receipt_id;
        mapped
    })
    .collect();
    let markers = service
        .db
        .runtime()
        .retention_list_markers()
        .map_err(Status::internal)?;
    Ok(Response::new(ListObjectChangesResponse {
        changes,
        earliest_retained_seq: markers.earliest_retained_seq,
        retained_from_ms: markers.retained_from_ms,
    }))
}
pub(super) async fn get_attestation(
    service: &SekaiServiceImpl,
    req: Request<GetAttestationRequest>,
) -> Result<Response<GetAttestationResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let id = req.into_inner().id;
    if id.trim().is_empty() {
        return Err(Status::invalid_argument("id required"));
    }
    let attestation = match service
        .db
        .runtime()
        .get_attestation(&id)
        .map_err(Status::internal)?
    {
        Some(attestation) => attestation,
        None => {
            // Receipts that cite an attestation id need to tell retention
            // from a missing record. The archived payload is not returned.
            if service
                .db
                .runtime()
                .get_archived_record("audit.attestations", &id)
                .map_err(Status::internal)?
                .is_some()
            {
                return Err(Status::failed_precondition("archived"));
            }
            return Err(Status::not_found("attestation not found"));
        }
    };
    // Attestations embed the full policy snapshot; reading policy content
    // is admin-gated like get_action_policy / list_action_policies.
    check_action_admin(&service.security, &attestation.policy_scope, &principals)?;
    Ok(Response::new(GetAttestationResponse {
        attestation: Some(to_proto_attestation(&attestation)),
    }))
}
pub(super) async fn list_attestations(
    service: &SekaiServiceImpl,
    req: Request<ListAttestationsRequest>,
) -> Result<Response<ListAttestationsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let inner = req.into_inner();
    let decision_id = (!inner.decision_id.trim().is_empty()).then_some(inner.decision_id);
    let policy_scope = (!inner.policy_scope.trim().is_empty()).then_some(inner.policy_scope);
    // Attestations embed full policy snapshots (admin-gated content).
    // With a scope filter the caller must be admin for that scope; without
    // one, only the scopes the caller administers are returned.
    if let Some(scope) = policy_scope.as_deref() {
        check_action_admin(&service.security, scope, &principals)?;
    }
    // Paginate over *visible* rows: scan the table in batches and apply
    // limit/offset after the admin filter, so partially-privileged
    // callers get stable pages (mirrors list_decisions). A scan cap
    // bounds the work when most rows are invisible to the caller.
    let visible_limit = if inner.limit > 0 {
        inner.limit as usize
    } else {
        100
    };
    let visible_offset = inner.offset.max(0) as usize;
    let attestations = scan_visible_page(
        visible_limit,
        visible_offset,
        |limit, offset| {
            service.db.runtime().list_attestations(
                decision_id.as_deref(),
                policy_scope.as_deref(),
                limit,
                offset,
            )
        },
        |attestation| {
            check_action_admin(&service.security, &attestation.policy_scope, &principals).is_ok()
        },
    )
    .map_err(|error| match error {
        VisiblePageError::Fetch(error) => Status::internal(error),
        VisiblePageError::ScanBudgetExhausted => {
            Status::resource_exhausted("attestation visibility scan limit exceeded; refine filters")
        }
    })?
    .iter()
    .map(to_proto_attestation)
    .collect();
    Ok(Response::new(ListAttestationsResponse { attestations }))
}
pub(super) async fn verify_attestation(
    service: &SekaiServiceImpl,
    req: Request<VerifyAttestationRequest>,
) -> Result<Response<VerifyAttestationResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let id = req.into_inner().id;
    if id.trim().is_empty() {
        return Err(Status::invalid_argument("id required"));
    }
    // Verification results expose the replayed decision for a scope's
    // policy; gate like the other attestation reads.
    if let Some(attestation) = service
        .db
        .runtime()
        .get_attestation(&id)
        .map_err(Status::internal)?
    {
        check_action_admin(&service.security, &attestation.policy_scope, &principals)?;
        let report = service
            .db
            .runtime()
            .verify_attestation(&id)
            .map_err(Status::internal)?;
        return Ok(Response::new(VerifyAttestationResponse {
            ok: report.ok,
            found: report.found,
            hash_ok: report.hash_ok,
            replay_ok: report.replay_ok,
            replayed_decision: report.replayed_decision,
            decision_linked: report.decision_linked,
            error: report.error,
            archived: false,
            archived_at_ms: 0,
        }));
    }
    // Archived presence is the same distinction GetAttestation makes;
    // hash_ok is the archive payload hash, not a policy snapshot.
    if let Some(record) = service
        .db
        .runtime()
        .get_archived_record("audit.attestations", &id)
        .map_err(Status::internal)?
    {
        let hash_ok = record.hash_ok();
        return Ok(Response::new(VerifyAttestationResponse {
            ok: false,
            found: true,
            hash_ok,
            replay_ok: false,
            replayed_decision: String::new(),
            decision_linked: false,
            error: if hash_ok {
                "archived".into()
            } else {
                "archived payload hash mismatch".into()
            },
            archived: true,
            archived_at_ms: record.archived_at_ms,
        }));
    }
    let report = service
        .db
        .runtime()
        .verify_attestation(&id)
        .map_err(Status::internal)?;
    Ok(Response::new(VerifyAttestationResponse {
        ok: report.ok,
        found: report.found,
        hash_ok: report.hash_ok,
        replay_ok: report.replay_ok,
        replayed_decision: report.replayed_decision,
        decision_linked: report.decision_linked,
        error: report.error,
        archived: false,
        archived_at_ms: 0,
    }))
}
pub(super) async fn create_credential(
    service: &SekaiServiceImpl,
    req: Request<CreateCredentialRequest>,
) -> Result<Response<CreateCredentialResponse>, Status> {
    credential_admin_actor(service.db.runtime(), &req, "")?;
    let request = req.into_inner();
    let principal = if request.managed_team_principal {
        validate_team_principal(&request.principal)?
    } else {
        validate_new_credential_principal(&request.principal)?
    };
    let existing = service
        .db
        .runtime()
        .list_unbound_credentials(Some(&principal), Some("active"));
    if !existing.map_err(Status::internal)?.is_empty() {
        return Err(Status::already_exists(format!(
            "active credential already exists for {principal:?}; rotate it instead"
        )));
    }
    let token = new_credential_token();
    let token_hash = hash_gateway_key(&token);
    let now = chrono::Utc::now().timestamp_millis();
    let credential = if request.managed_team_principal {
        service
            .db
            .runtime()
            .create_managed_team_credential(&principal, &token_hash, now)
    } else {
        service
            .db
            .runtime()
            .create_principal_credential(&principal, &token_hash, now)
    }
    .map_err(Status::internal)?;
    Ok(Response::new(CreateCredentialResponse {
        token,
        credential: Some(to_proto_credential(credential)),
    }))
}
pub(super) async fn rotate_credential(
    service: &SekaiServiceImpl,
    req: Request<RotateCredentialRequest>,
) -> Result<Response<RotateCredentialResponse>, Status> {
    credential_admin_actor(service.db.runtime(), &req, "")?;
    let request = req.into_inner();
    let principal = if request.managed_team_principal {
        validate_team_principal(&request.principal)?
    } else {
        validate_new_credential_principal(&request.principal)?
    };
    let existing = service
        .db
        .runtime()
        .list_unbound_credentials(Some(&principal), Some("active"));
    if existing.map_err(Status::internal)?.is_empty() {
        return Err(Status::not_found(format!(
            "no active credential for {principal:?}"
        )));
    }
    let token = new_credential_token();
    let token_hash = hash_gateway_key(&token);
    let credential = if request.managed_team_principal {
        service
            .db
            .runtime()
            .rotate_managed_team_credential(&principal, &token_hash)
            .map_err(Status::internal)
    } else {
        service
            .db
            .runtime()
            .rotate_principal_credential(&principal, &token_hash)
            .map_err(Status::internal)
    }?;
    Ok(Response::new(RotateCredentialResponse {
        token,
        credential: Some(to_proto_credential(credential)),
    }))
}
pub(super) async fn revoke_credential(
    service: &SekaiServiceImpl,
    req: Request<RevokeCredentialRequest>,
) -> Result<Response<RevokeCredentialResponse>, Status> {
    credential_admin_actor(service.db.runtime(), &req, "")?;
    let request = req.into_inner();
    let principal = validate_credential_principal(&request.principal)?;
    let credential = service
        .db
        .runtime()
        .revoke_principal_credential(&principal)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found(format!("no active credential for {principal:?}")))?;
    Ok(Response::new(RevokeCredentialResponse {
        credential: Some(to_proto_credential(credential)),
    }))
}
pub(super) async fn list_credentials(
    service: &SekaiServiceImpl,
    req: Request<ListCredentialsRequest>,
) -> Result<Response<ListCredentialsResponse>, Status> {
    credential_admin_actor(service.db.runtime(), &req, "")?;
    let credentials = service
        .db
        .runtime()
        .list_unbound_credentials(None, None)
        .map_err(Status::internal)?
        .into_iter()
        .map(to_proto_credential)
        .collect();
    Ok(Response::new(ListCredentialsResponse { credentials }))
}
pub(super) async fn register_evidence_schema(
    service: &SekaiServiceImpl,
    req: Request<RegisterEvidenceSchemaRequest>,
) -> Result<Response<RegisterEvidenceSchemaResponse>, Status> {
    let principals = caller_principals(&req);
    require_evidence_admin(&service.security, &principals)?;
    let definition = req
        .into_inner()
        .definition
        .ok_or_else(|| Status::invalid_argument("definition required"))?;
    service
        .db
        .runtime()
        .register_evidence_schema(
            &DomainEvidenceSchemaDefinition {
                schema_id: definition.schema_id,
                schema_version: definition.schema_version,
                evidence_type: definition.evidence_type,
                compatible_versions: definition.compatible_versions,
            },
            now_millis(),
        )
        .map_err(Status::invalid_argument)?;
    Ok(Response::new(RegisterEvidenceSchemaResponse {}))
}
pub(super) async fn list_evidence_adapters(
    service: &SekaiServiceImpl,
    req: Request<crate::grpc::pb::sekai::ListEvidenceAdaptersRequest>,
) -> Result<Response<crate::grpc::pb::sekai::ListEvidenceAdaptersResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let registered_only = req.into_inner().registered_only;
    let mut adapters = Vec::new();
    for profile in crate::evidence_adapter_catalog::built_in_evidence_adapters() {
        let schema_registered = service
            .db
            .runtime()
            .is_evidence_schema_registered(&profile.schema_id, &profile.schema_version)
            .map_err(Status::internal)?;
        if registered_only && !schema_registered {
            continue;
        }
        adapters.push(crate::grpc::pb::sekai::EvidenceAdapterProfile {
            adapter_id: profile.adapter_id,
            family: profile.family,
            evidence_type: profile.evidence_type,
            schema_id: profile.schema_id,
            schema_version: profile.schema_version,
            source_type: profile.source_type,
            signal: profile.signal,
            delivery: profile.delivery,
            requires_expiry: profile.requires_expiry,
            reference_example: profile.reference_example,
            description: profile.description,
            schema_registered,
        });
    }
    let families = crate::evidence_adapter_catalog::built_in_evidence_adapter_families()
        .into_iter()
        .filter(|family| {
            !registered_only
                || family.adapter_ids.iter().any(|adapter_id| {
                    adapters
                        .iter()
                        .any(|adapter| adapter.adapter_id == *adapter_id)
                })
        })
        .map(|family| crate::grpc::pb::sekai::EvidenceAdapterFamily {
            family: family.family,
            display_name: family.display_name,
            description: family.description,
            adapter_ids: family.adapter_ids,
        })
        .collect();
    Ok(Response::new(
        crate::grpc::pb::sekai::ListEvidenceAdaptersResponse { adapters, families },
    ))
}
pub(super) async fn submit_evidence(
    service: &SekaiServiceImpl,
    req: Request<SubmitEvidenceRequest>,
) -> Result<Response<SubmitEvidenceResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let envelope = req
        .into_inner()
        .envelope
        .ok_or_else(|| Status::invalid_argument("envelope required"))?;
    let envelope = from_proto_evidence_envelope(envelope)?;
    if !principals.contains(&envelope.producer_identity) {
        return Err(Status::permission_denied(
            "authenticated producer must match envelope attribution",
        ));
    }
    let result = EvidenceAdmissionLifecycle::new(service.db.runtime())
        .admit(&envelope, &envelope.producer_identity, now_millis())
        .map_err(map_evidence_admission_lifecycle_error)?;
    if let Some(object_id) = result
        .projection
        .as_ref()
        .and_then(|projection| projection.evidence_object_id.as_deref())
    {
        for grant in service
            .db
            .runtime()
            .list_grants(object_id)
            .map_err(Status::internal)?
        {
            service.security.add_grant(&grant);
        }
    }
    Ok(Response::new(SubmitEvidenceResponse {
        result: Some(to_proto_evidence_submission_result(result)),
    }))
}
pub(super) async fn get_evidence_submission(
    service: &SekaiServiceImpl,
    req: Request<GetEvidenceSubmissionRequest>,
) -> Result<Response<GetEvidenceSubmissionResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let submission_id = req.into_inner().submission_id;
    let submission = service
        .db
        .runtime()
        .get_evidence_submission(&submission_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("evidence submission not found"))?;
    if !can_operate_evidence_submission(&service.security, &submission, &principals) {
        return Err(Status::permission_denied("evidence access denied"));
    }
    let history = service
        .db
        .runtime()
        .evidence_lifecycle_history(&submission_id)
        .map_err(Status::internal)?
        .into_iter()
        .map(|state| state.as_str().to_string())
        .collect();
    Ok(Response::new(GetEvidenceSubmissionResponse {
        submission: Some(to_proto_evidence_submission(&submission)),
        lifecycle_history: history,
    }))
}
pub(super) async fn list_evidence_submissions(
    service: &SekaiServiceImpl,
    req: Request<ListEvidenceSubmissionsRequest>,
) -> Result<Response<ListEvidenceSubmissionsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let is_admin = require_evidence_admin(&service.security, &principals).is_ok();
    let request = req.into_inner();
    let producer_identity = if is_admin {
        optional_nonempty(request.producer_identity)
    } else {
        let requested = optional_nonempty(request.producer_identity);
        if requested
            .as_ref()
            .is_some_and(|producer| !principals.contains(producer))
        {
            return Err(Status::permission_denied("evidence access denied"));
        }
        requested.or_else(|| {
            principals
                .iter()
                .find(|principal| principal.as_str() != "anonymous")
                .cloned()
        })
    };
    let lifecycle_state = if request.lifecycle_state.trim().is_empty() {
        None
    } else {
        Some(
            evidence_domain::EvidenceLifecycleState::parse(request.lifecycle_state.trim())
                .ok_or_else(|| Status::invalid_argument("invalid lifecycle_state"))?,
        )
    };
    let submissions = service
        .db
        .runtime()
        .list_evidence_submissions(&EvidenceSubmissionFilter {
            producer_identity,
            source_instance: optional_nonempty(request.source_instance),
            namespace: optional_nonempty(request.namespace),
            lifecycle_state,
            target_external_id: optional_nonempty(request.target_external_id),
            evidence_type: optional_nonempty(request.evidence_type),
            limit: request.limit,
            offset: request.offset,
        })
        .map_err(Status::internal)?
        .iter()
        .map(to_proto_evidence_submission)
        .collect();
    Ok(Response::new(ListEvidenceSubmissionsResponse {
        submissions,
    }))
}
pub(super) async fn get_provenance_report(
    service: &SekaiServiceImpl,
    req: Request<GetProvenanceReportRequest>,
) -> Result<Response<GetProvenanceReportResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let work_unit_id = req.into_inner().work_unit_id.trim().to_string();
    if work_unit_id.is_empty() {
        return Err(Status::invalid_argument("work_unit_id required"));
    }
    let work_unit = service
        .db
        .runtime()
        .get_work_unit(&work_unit_id)
        .map_err(Status::internal)?
        .ok_or(Status::not_found("work unit not found"))?;
    check_work_unit_read(
        service.db.runtime(),
        &service.security,
        &work_unit,
        &principals,
    )?;
    let report = crate::provenance::assemble_report(service.db.runtime(), &work_unit_id)
        .map_err(Status::internal)?;
    Ok(Response::new(GetProvenanceReportResponse {
        report: crate::provenance::render_text(&report),
    }))
}
pub(super) async fn put_governed_transform(
    service: &SekaiServiceImpl,
    req: Request<PutGovernedTransformRequest>,
) -> Result<Response<PutGovernedTransformResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let scoped_put = service.db.runtime().enterprise_extension().is_some()
        && tenant_context.as_ref().is_some_and(|context| {
            context.credential_kind == crate::enterprise::CredentialKind::HumanSession
                && context.tenant.is_some()
        });
    if !scoped_put {
        require_credential_admin(&principals)?;
    }
    let proto = req
        .into_inner()
        .transform
        .ok_or_else(|| Status::invalid_argument("transform required"))?;
    let transform = governed_transform_from_proto(proto)?
        .prepare()
        .map_err(|error| Status::invalid_argument(error.message()))?;
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &transform.namespace,
            true,
        )?;
    }
    if scoped_put {
        check_team_namespace(
            service.db.runtime(),
            &principals,
            &transform.namespace,
            true,
        )?;
        // A schedule or trigger runs later as this caller (#3580), checked
        // then without a session, so only a context the run can stand for
        // may arrange it: the caller's own tenant, no space, no delegation.
        if (transform.schedule.is_some() || transform.trigger.is_some())
            && tenant_context.as_ref().is_some_and(|context| {
                context.guest_home_tenant().is_some()
                    || context.space.is_some()
                    || context.act.is_some()
            })
        {
            return Err(Status::permission_denied(
                "only a member session of the owning tenant can schedule or trigger execution",
            ));
        }
        authorize_transform_dataset_reads(
            service,
            &principals,
            tenant_context.as_ref(),
            &transform,
        )?;
    }
    let owner_tenant = tenant_context
        .as_ref()
        .and_then(|context| context.tenant.as_ref())
        .map(|tenant| tenant.tenant_id.as_str())
        .unwrap_or("");
    super::model_version_rpc::authorize_model_inputs(service, &principals, &transform)?;
    // Object-set inputs are read as the caller, now to refuse a set they may
    // not read, and on every run as the principal recorded here (ADR 0140).
    // A scoped put that schedules or triggers runs records the caller too:
    // those runs run as it and check its access first (#3580). A republish
    // replaces the record, so the last editor is in charge.
    if !transform.object_set_inputs().is_empty() {
        service.evaluate_object_set_inputs(&transform, &principals, tenant_context.as_ref())?;
    }
    let runs_as = !transform.object_set_inputs().is_empty()
        || (scoped_put && (transform.schedule.is_some() || transform.trigger.is_some()));
    let run_as = runs_as.then(|| principals.first().cloned().unwrap_or_default());
    service
        .db
        .runtime()
        .put_governed_transform_read_as(&transform, now_millis(), owner_tenant, run_as.as_deref())
        .map_err(Status::internal)?;
    Ok(Response::new(PutGovernedTransformResponse {
        transform: Some(to_proto_transform(&transform)),
    }))
}

/// The definition a request carries, not yet prepared.
fn governed_transform_from_proto(
    proto: GovernedTransform,
) -> Result<crate::sekai::governed_transform::GovernedTransform, Status> {
    let analytical = from_proto_analytical(&proto);
    let isolated_process = from_proto_isolated(&proto)?;
    Ok(crate::sekai::governed_transform::GovernedTransform {
        contract_version: proto.contract_version,
        namespace: proto.namespace,
        transform_id: proto.transform_id,
        input_dataset_id: proto.input_dataset_id,
        output_dataset_id: proto.output_dataset_id,
        steps: proto
            .steps
            .into_iter()
            .map(|step| crate::sekai::governed_transform::TransformStep {
                kind: step.kind,
                column: step.column,
                op: step.op,
                value: step.value,
                columns: step.columns,
            })
            .collect(),
        quality_rule: proto.quality_rule,
        definition_digest: proto.definition_digest,
        analytical,
        isolated_process,
        schedule: (proto.schedule_every_ms > 0).then_some(
            crate::sekai::governed_transform::TransformSchedule {
                every_ms: proto.schedule_every_ms,
            },
        ),
        trigger: proto.trigger_on_input_commit.then_some(
            crate::sekai::governed_transform::TransformTrigger {
                on_input_commit: true,
                debounce_ms: proto.trigger_debounce_ms,
            },
        ),
    })
}

/// Runs an inline definition once with the caller's read authority into a
/// scratch output only the caller may read (ADR 0138, #1964). Inputs pass
/// the preview read checks; a row carrying a column the caller may not read
/// refuses the run, since a full run would expose it.
pub(super) async fn run_adhoc_governed_transform(
    service: &SekaiServiceImpl,
    req: Request<RunAdHocGovernedTransformRequest>,
) -> Result<Response<RunAdHocGovernedTransformResponse>, Status> {
    use crate::sekai::adhoc_transform::{
        ADHOC_COLUMN_DENIED, ADHOC_IDENTITY_CONFLICT, ADHOC_OUTPUT_BUDGET, AdHocRequest,
        DEFAULT_SCRATCH_RETENTION_MS, OutputBudget, scratch_grant,
    };
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let input = req.into_inner();
    let proto = input
        .transform
        .ok_or_else(|| Status::invalid_argument("transform required"))?;
    let request = AdHocRequest {
        namespace: proto.namespace.clone(),
        caller: principals.first().cloned().unwrap_or_default(),
        session_label: input.session_label,
        idempotency_key: input.idempotency_key,
    };
    request.validate().map_err(Status::invalid_argument)?;
    let transform = request
        .bind(governed_transform_from_proto(proto)?)
        .prepare()
        .map_err(|error| Status::invalid_argument(error.message()))?;
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &transform.namespace,
            false,
        )?;
    }
    check_team_namespace(
        service.db.runtime(),
        &principals,
        &transform.namespace,
        false,
    )?;
    let isolated = transform.is_isolated_process();
    // The analytical profile carries the input memory and time budgets that
    // bound an in-process reader-callable run before its output is checked;
    // an isolated run is bounded by its JobSpec envelope (#1966).
    if !isolated && transform.analytical.is_none() {
        return Err(Status::invalid_argument(
            "ad-hoc runs need the analytical profile",
        ));
    }
    // Read limits per input; the run refuses a row with any other key.
    let column_allowlists =
        authorize_preview_inputs(service, &principals, tenant_context.as_ref(), &transform)?;
    super::model_version_rpc::authorize_model_inputs(service, &principals, &transform)?;
    // Object sets read as the caller on every request, a replay included:
    // the run pins row digests, not members, so a replay returns only while
    // the caller still reads exactly the rows it pinned (ADR 0140).
    let object_sets =
        service.evaluate_object_set_inputs(&transform, &principals, tenant_context.as_ref())?;
    // A committed identity replays without spending execution quota.
    if let Some(outcome) =
        crate::sekai::adhoc_transform::committed(service.db.runtime(), &request, &transform)
            .map_err(|error| {
                if error == ADHOC_IDENTITY_CONFLICT {
                    Status::already_exists(error)
                } else {
                    Status::internal(error)
                }
            })?
    {
        refuse_changed_object_sets(&object_sets, &outcome.run)?;
        return Ok(Response::new(adhoc_response(
            service,
            &principals,
            outcome,
        )?));
    }
    let quota = service.quota_runtime();
    let gate = transform_quota_gate(quota.clone())?;
    // Isolated work is admitted against quota when a worker claims it, as
    // for stored runs.
    let held = if isolated {
        None
    } else {
        admit_tenant_transform(
            quota.as_ref(),
            &gate,
            tenant_context.as_ref(),
            &request.namespace,
            &format!("transform-adhoc:{}", request.identity()),
            false,
        )?
    };
    let owner_tenant = tenant_context
        .as_ref()
        .and_then(|context| context.tenant.as_ref())
        .map(|tenant| tenant.tenant_id.as_str())
        .unwrap_or("");
    let now = now_millis();
    let outcome = match crate::sekai::adhoc_transform::run(
        service.db.runtime(),
        &crate::sekai::adhoc_transform::AdHocSubmission {
            request: &request,
            transform: &transform,
            budget: &OutputBudget::default(),
            column_allowlists: &column_allowlists,
            expires_at_ms: now.saturating_add(DEFAULT_SCRATCH_RETENTION_MS),
            tenant_id: owner_tenant,
            object_sets: &object_sets,
        },
        now,
    ) {
        Ok(outcome) => outcome,
        Err(error) => {
            abandon_tenant_transform(service.db.runtime(), &gate, held.as_ref())?;
            return Err(if error == ADHOC_COLUMN_DENIED {
                Status::permission_denied("access denied")
            } else if error == ADHOC_OUTPUT_BUDGET
                || error == crate::sekai::adhoc_transform::ADHOC_QUEUE_FULL
                || error == crate::sekai::transform_engine::BUDGET_MEMORY
                || error == crate::sekai::transform_engine::BUDGET_TIME
            {
                Status::resource_exhausted(error)
            } else if error == ADHOC_IDENTITY_CONFLICT {
                Status::already_exists(error)
            } else {
                transform_work_status(error)
            });
        }
    };
    if outcome.replayed {
        abandon_tenant_transform(service.db.runtime(), &gate, held.as_ref())?;
        // The store's own replay, when a concurrent request committed first.
        refuse_changed_object_sets(&object_sets, &outcome.run)?;
    } else {
        // The store holds the scratch grant; this plane's cache learns it now.
        service.security.add_grant(&scratch_grant(&request, now));
    }
    if !outcome.replayed && !isolated {
        let recorded = record_tenant_transform_usage(
            quota.as_ref(),
            tenant_context
                .as_ref()
                .and_then(|context| context.tenant.as_ref())
                .map(|tenant| tenant.tenant_id.as_str()),
            &outcome.run,
            &request.caller,
            now_millis(),
        );
        release_tenant_transform(
            service.db.runtime(),
            &gate,
            &outcome.run.run_id,
            held.as_ref(),
        )?;
        if recorded? {
            ack_transform_usage_pending(service.db.runtime(), &outcome.run.run_id)?;
        }
    }
    Ok(Response::new(adhoc_response(
        service,
        &principals,
        outcome,
    )?))
}

/// A replayed ad-hoc run returns only while each object set the caller reads
/// now matches the digest the run pinned (ADR 0140).
fn refuse_changed_object_sets(
    object_sets: &[crate::sekai::object_set_input::PinnedObjectSet],
    run: &crate::sekai::governed_transform::TransformRun,
) -> Result<(), Status> {
    if object_sets
        .iter()
        .all(|set| run.input_versions.get(&set.pin_key()) == Some(&set.digest()))
    {
        Ok(())
    } else {
        Err(Status::failed_precondition(
            "the object sets this run read have changed; use a new idempotency key",
        ))
    }
}

fn adhoc_response(
    service: &SekaiServiceImpl,
    principals: &[String],
    outcome: crate::sekai::adhoc_transform::AdHocRun,
) -> Result<RunAdHocGovernedTransformResponse, Status> {
    Ok(RunAdHocGovernedTransformResponse {
        run: Some(with_run_outcome(
            service,
            &outcome.run,
            to_proto_transform_run(
                &outcome.run,
                caller_can_read_run_datasets(service, principals, &outcome.run),
            ),
        )?),
        scratch_dataset_id: outcome.scratch_dataset_id,
        expires_at_ms: outcome.expires_at_ms,
        replayed: outcome.replayed,
    })
}

fn preview_response(
    result: crate::sekai::governed_transform::PreviewGovernedTransformResult,
) -> PreviewGovernedTransformResponse {
    PreviewGovernedTransformResponse {
        preview_id: result.preview_id,
        output_schema_json: result.output_schema_json,
        rows: result
            .rows
            .into_iter()
            .map(|values| PreviewGovernedTransformRow { values })
            .collect(),
        inputs: result
            .inputs
            .into_iter()
            .map(|input| PreviewGovernedTransformInputStat {
                alias: input.alias,
                dataset_id: input.dataset_id,
                rows_read: input.rows_read,
            })
            .collect(),
        error: result.error,
    }
}

fn authorize_transform_dataset_reads(
    service: &SekaiServiceImpl,
    principals: &[String],
    tenant_context: Option<&crate::enterprise::AuthenticatedContext>,
    transform: &crate::sekai::governed_transform::GovernedTransform,
) -> Result<(), Status> {
    let mut dataset_ids: Vec<String> = transform
        .input_bindings()
        .into_iter()
        .map(|(_, dataset_id)| dataset_id)
        .collect();
    if !transform.output_dataset_id.is_empty() {
        dataset_ids.push(transform.output_dataset_id.clone());
    }
    dataset_ids.sort();
    dataset_ids.dedup();
    for dataset_id in dataset_ids {
        let dataset = service
            .db
            .runtime()
            .get_dataset(&dataset_id)
            .map_err(Status::internal)?
            .ok_or_else(|| Status::not_found("dataset not found"))?;
        authorize_dataset(service, principals, tenant_context, &dataset, false)?;
    }
    Ok(())
}

fn authorize_preview_inputs(
    service: &SekaiServiceImpl,
    principals: &[String],
    tenant_context: Option<&crate::enterprise::AuthenticatedContext>,
    transform: &crate::sekai::governed_transform::GovernedTransform,
) -> Result<std::collections::HashMap<String, Vec<String>>, Status> {
    let mut column_allowlists = std::collections::HashMap::new();
    for (_, dataset_id) in transform.input_bindings() {
        let dataset = service
            .db
            .runtime()
            .get_dataset(&dataset_id)
            .map_err(Status::internal)?
            .ok_or_else(|| Status::not_found("dataset not found"))?;
        let access =
            authorize_dataset_access(service, principals, tenant_context, &dataset, false)?;
        if let Some(allowed) = preview_column_allowlist_for(service, &dataset, &access)? {
            column_allowlists.insert(dataset_id, allowed);
        }
    }
    Ok(column_allowlists)
}

fn retrieve_preview_governed_transform(
    service: &SekaiServiceImpl,
    principals: &[String],
    tenant_context: Option<&crate::enterprise::AuthenticatedContext>,
    preview_id: &str,
    session_namespace: Option<&str>,
) -> Result<Response<PreviewGovernedTransformResponse>, Status> {
    if !crate::sekai::governed_transform::is_preview_id(preview_id) {
        return Err(Status::invalid_argument(
            "preview_id is not a preview identity",
        ));
    }
    let transform = service
        .db
        .runtime()
        .admitted_isolated_transform(preview_id)
        .map_err(transform_work_status)?
        .ok_or_else(|| Status::not_found("preview not found"))?;
    // An MCP session reads only its own namespace's previews; another one
    // looks absent rather than refused.
    if session_namespace.is_some_and(|namespace| namespace != transform.namespace) {
        return Err(Status::not_found("preview not found"));
    }
    if let Some(context) = tenant_context {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &transform.namespace,
            false,
        )?;
    }
    check_team_namespace(
        service.db.runtime(),
        principals,
        &transform.namespace,
        false,
    )?;
    let column_allowlists =
        authorize_preview_inputs(service, principals, tenant_context, &transform)?;
    let admitted = service
        .db
        .runtime()
        .get_preview_column_allowlists(preview_id)
        .map_err(Status::internal)?;
    if !crate::sekai::governed_transform::current_preview_auth_covers_admitted(
        &admitted,
        &column_allowlists,
    ) {
        return Err(Status::permission_denied("access denied"));
    }
    let result = service
        .db
        .runtime()
        .get_preview_governed_transform(preview_id)
        .map_err(Status::internal)?
        .unwrap_or(
            crate::sekai::governed_transform::PreviewGovernedTransformResult {
                preview_id: preview_id.to_string(),
                ..Default::default()
            },
        );
    Ok(Response::new(preview_response(result)))
}

pub(super) async fn preview_governed_transform(
    service: &SekaiServiceImpl,
    req: Request<PreviewGovernedTransformRequest>,
) -> Result<Response<PreviewGovernedTransformResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let session_namespace = SekaiServiceImpl::mcp_session_namespace(&req);
    let input = req.into_inner();
    if !input.preview_id.is_empty() {
        return retrieve_preview_governed_transform(
            service,
            &principals,
            tenant_context.as_ref(),
            &input.preview_id,
            session_namespace.as_deref(),
        );
    }
    let proto = input
        .transform
        .ok_or_else(|| Status::invalid_argument("transform required"))?;
    let transform = crate::sekai::governed_transform::GovernedTransform {
        schedule: None,
        trigger: None,
        ..governed_transform_from_proto(proto)?
    }
    .prepare()
    .map_err(|error| Status::invalid_argument(error.message()))?;
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &transform.namespace,
            false,
        )?;
    }
    check_team_namespace(
        service.db.runtime(),
        &principals,
        &transform.namespace,
        false,
    )?;
    let row_cap = crate::sekai::governed_transform::resolve_preview_row_cap(input.row_cap)
        .map_err(preview_transform_status)?;
    let column_allowlists =
        authorize_preview_inputs(service, &principals, tenant_context.as_ref(), &transform)?;
    let object_sets =
        service.evaluate_object_set_inputs(&transform, &principals, tenant_context.as_ref())?;
    let owner_tenant = tenant_context
        .as_ref()
        .and_then(|context| context.tenant.as_ref())
        .map(|tenant| tenant.tenant_id.as_str())
        .unwrap_or("");
    // Isolated previews admit claimable work and return preview_id immediately.
    // After write-back, the same RPC with that preview_id returns stored rows.
    // GetGovernedTransformRun stays unavailable for preview identities.
    let result = service
        .db
        .runtime()
        .preview_governed_transform(
            &transform,
            row_cap,
            now_millis(),
            owner_tenant,
            &column_allowlists,
            &object_sets,
        )
        .map_err(preview_transform_status)?;
    Ok(Response::new(preview_response(result)))
}
pub(super) async fn run_governed_transform(
    service: &SekaiServiceImpl,
    req: Request<RunGovernedTransformRequest>,
) -> Result<Response<RunGovernedTransformResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let actor = principals.first().cloned().unwrap_or_default();
    let input = req.into_inner();
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &input.namespace,
            true,
        )?;
    }
    let transform = service
        .db
        .runtime()
        .get_governed_transform(&input.namespace, &input.transform_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("governed transform not found"))?;
    let isolated = transform.isolated_process.is_some();
    let stored_owner = service
        .db
        .runtime()
        .transform_quota_owner(&input.namespace, &input.transform_id)
        .map_err(Status::internal)?;
    let caller_has_tenant = tenant_context
        .as_ref()
        .and_then(|context| context.tenant.as_ref())
        .is_some();
    // Put owner is the tenantless runner/admin fallback. An authenticated
    // caller tenant pays for this Run and cannot spend the Put owner's quota.
    let owner_ctx = if caller_has_tenant {
        tenant_context.clone()
    } else if let Some(tenant_id) = stored_owner.as_deref() {
        Some(crate::provider_credentials::tenant_context(
            tenant_id, "local",
        ))
    } else {
        tenant_context.clone()
    };
    let quota = service.quota_runtime();
    let gate = transform_quota_gate(quota.clone())?;
    let held = if isolated {
        None
    } else {
        admit_tenant_transform(
            quota.as_ref(),
            &gate,
            owner_ctx.as_ref(),
            &input.namespace,
            &format!(
                "transform-run:{}:{}:{}",
                input.namespace,
                input.transform_id,
                now_millis()
            ),
            false,
        )?
    };
    let owner_tenant = owner_ctx
        .as_ref()
        .and_then(|context| context.tenant.as_ref())
        .map(|tenant| tenant.tenant_id.as_str())
        .unwrap_or("");
    // Object-set inputs are read as the principal that put the definition
    // (ADR 0140); without one recorded the run is refused.
    let object_sets = if transform.object_set_inputs().is_empty() {
        None
    } else {
        // The putter's authenticated context is not kept, and an enterprise
        // read needs one; such runs are refused until it can be (ADR 0140).
        if service.db.runtime().enterprise_extension().is_some() {
            abandon_tenant_transform(service.db.runtime(), &gate, held.as_ref())?;
            return Err(Status::failed_precondition(
                "stored runs with object-set inputs need an authenticated reader context; use an ad-hoc run",
            ));
        }
        // The reader recorded with this exact definition, or none.
        let reader = service
            .db
            .runtime()
            .transform_reader(&input.namespace, &input.transform_id)
            .map_err(Status::internal)?
            .filter(|(_, digest)| *digest == transform.definition_digest)
            .map(|(principal, _)| principal);
        let Some(reader) = reader else {
            abandon_tenant_transform(service.db.runtime(), &gate, held.as_ref())?;
            return Err(Status::permission_denied("access denied"));
        };
        match service.evaluate_object_set_inputs(&transform, &[reader], None) {
            Ok(sets) => Some(sets),
            Err(status) => {
                abandon_tenant_transform(service.db.runtime(), &gate, held.as_ref())?;
                return Err(status);
            }
        }
    };
    let ran = match &object_sets {
        Some(sets) => service
            .db
            .runtime()
            .run_governed_transform_with_object_sets(
                &input.namespace,
                &input.transform_id,
                sets,
                now_millis(),
                owner_tenant,
                &transform.definition_digest,
            ),
        None => service.db.runtime().run_governed_transform_owned(
            &input.namespace,
            &input.transform_id,
            input.incremental,
            now_millis(),
            owner_tenant,
            &transform.definition_digest,
        ),
    };
    let run = match ran {
        Ok(run) => run,
        Err(error) => {
            abandon_tenant_transform(service.db.runtime(), &gate, held.as_ref())?;
            return Err(transform_work_status(error));
        }
    };
    if !isolated {
        let recorded = record_tenant_transform_usage(
            quota.as_ref(),
            owner_ctx
                .as_ref()
                .and_then(|context| context.tenant.as_ref())
                .map(|tenant| tenant.tenant_id.as_str()),
            &run,
            &actor,
            now_millis(),
        );
        release_tenant_transform(service.db.runtime(), &gate, &run.run_id, held.as_ref())?;
        if recorded? {
            ack_transform_usage_pending(service.db.runtime(), &run.run_id)?;
        }
    }
    Ok(Response::new(RunGovernedTransformResponse {
        run: Some(with_run_outcome(
            service,
            &run,
            to_proto_transform_run(
                &run,
                caller_can_read_run_datasets(service, &principals, &run),
            ),
        )?),
    }))
}
pub(super) async fn get_governed_transform_run(
    service: &SekaiServiceImpl,
    req: Request<GetGovernedTransformRunRequest>,
) -> Result<Response<GetGovernedTransformRunResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let run = service
        .db
        .runtime()
        .get_governed_transform_run(&req.into_inner().run_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("not found"))?;
    // Another tenant's run reads as missing, not as denied.
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &run.namespace,
            false,
        )
        .map_err(|_| Status::not_found("not found"))?;
    }
    check_team_namespace(service.db.runtime(), &principals, &run.namespace, false)?;
    let reveal = caller_can_read_run_datasets(service, &principals, &run);
    Ok(Response::new(GetGovernedTransformRunResponse {
        run: Some(with_run_outcome(
            service,
            &run,
            to_proto_transform_run(&run, reveal),
        )?),
    }))
}

pub(super) async fn put_transform_chain(
    service: &SekaiServiceImpl,
    req: Request<PutTransformChainRequest>,
) -> Result<Response<PutTransformChainResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let proto = req
        .into_inner()
        .chain
        .ok_or_else(|| Status::invalid_argument("chain required"))?;
    let chain = transform_chain_from_proto(proto)
        .prepare()
        .map_err(|error| Status::invalid_argument(error.message()))?;
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &chain.namespace,
            true,
        )?;
    }
    check_team_namespace(service.db.runtime(), &principals, &chain.namespace, true)?;
    let stored = service
        .db
        .runtime()
        .put_transform_chain(&chain, now_millis())
        .map_err(|error| {
            if error.contains("not found") || error.contains("named chain edge") {
                Status::invalid_argument(error)
            } else {
                Status::internal(error)
            }
        })?;
    Ok(Response::new(PutTransformChainResponse {
        chain: Some(to_proto_transform_chain(&stored)),
    }))
}

pub(super) async fn run_transform_chain(
    service: &SekaiServiceImpl,
    req: Request<RunTransformChainRequest>,
) -> Result<Response<RunTransformChainResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let actor = principals.first().cloned().unwrap_or_default();
    let input = req.into_inner();
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &input.namespace,
            true,
        )?;
    }
    check_team_namespace(service.db.runtime(), &principals, &input.namespace, true)?;
    let existing = if input.idempotency_key.trim().is_empty() {
        None
    } else {
        service
            .db
            .runtime()
            .peek_transform_chain_run_by_identity(
                &input.namespace,
                &input.chain_id,
                &crate::sekai::transform_chain::chain_run_identity(&input.idempotency_key),
            )
            .map_err(Status::internal)?
    };
    let admit = !matches!(
        existing.as_ref().map(|run| run.status.as_str()),
        Some(crate::sekai::transform_chain::CHAIN_WORK_COMPLETED)
            | Some(crate::sekai::transform_chain::CHAIN_WORK_RUNNING)
    );
    let quota = service.quota_runtime();
    let gate = transform_quota_gate(quota.clone())?;
    let held = if admit {
        admit_tenant_transform(
            quota.as_ref(),
            &gate,
            tenant_context.as_ref(),
            &input.namespace,
            &format!(
                "transform-chain:{}:{}:{}",
                input.namespace, input.chain_id, input.idempotency_key
            ),
            false,
        )?
    } else {
        None
    };
    let owner_tenant = tenant_context
        .as_ref()
        .and_then(|context| context.tenant.as_ref())
        .map(|tenant| tenant.tenant_id.as_str())
        .unwrap_or("");
    let (run, replayed) = match service.db.runtime().run_transform_chain(
        &input.namespace,
        &input.chain_id,
        &input.idempotency_key,
        owner_tenant,
        now_millis(),
    ) {
        Ok(outcome) => outcome,
        Err(error) => {
            abandon_tenant_transform(service.db.runtime(), &gate, held.as_ref())?;
            return Err(if error.contains("not found") {
                Status::not_found(error)
            } else {
                Status::internal(error)
            });
        }
    };
    if replayed {
        abandon_tenant_transform(service.db.runtime(), &gate, held.as_ref())?;
    } else if run.is_terminal() {
        let receipt = crate::sekai::transform_chain::chain_receipt(&run, "", "");
        let recorded = record_tenant_transform_usage(
            quota.as_ref(),
            Some(owner_tenant).filter(|tenant| !tenant.is_empty()),
            &receipt,
            &actor,
            now_millis(),
        );
        release_tenant_transform(service.db.runtime(), &gate, &run.run_id, held.as_ref())?;
        if recorded? {
            ack_transform_usage_pending(service.db.runtime(), &run.run_id)?;
        }
    } else {
        release_tenant_transform(service.db.runtime(), &gate, &run.run_id, held.as_ref())?;
    }
    Ok(Response::new(RunTransformChainResponse {
        run: Some(to_proto_transform_chain_run(service, &principals, &run)?),
        replayed,
    }))
}

pub(super) async fn get_transform_chain_run(
    service: &SekaiServiceImpl,
    req: Request<GetTransformChainRunRequest>,
) -> Result<Response<GetTransformChainRunResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let run_id = req.into_inner().run_id;
    let peeked = service
        .db
        .runtime()
        .peek_transform_chain_run(&run_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("not found"))?;
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &peeked.namespace,
            false,
        )
        .map_err(|_| Status::not_found("not found"))?;
    }
    check_team_namespace(service.db.runtime(), &principals, &peeked.namespace, false)?;
    let run = if peeked.status == crate::sekai::transform_chain::CHAIN_WORK_RUNNING {
        service
            .db
            .runtime()
            .get_transform_chain_run(&run_id, now_millis())
            .map_err(Status::internal)?
            .unwrap_or(peeked)
    } else {
        peeked
    };
    Ok(Response::new(GetTransformChainRunResponse {
        run: Some(to_proto_transform_chain_run(service, &principals, &run)?),
    }))
}

fn transform_chain_from_proto(
    proto: TransformChain,
) -> crate::sekai::transform_chain::TransformChain {
    crate::sekai::transform_chain::TransformChain {
        contract_version: proto.contract_version,
        namespace: proto.namespace,
        chain_id: proto.chain_id,
        steps: proto
            .steps
            .into_iter()
            .map(|step| crate::sekai::transform_chain::ChainStep {
                name: step.name,
                transform_id: step.transform_id,
                transform_digest: step.transform_digest,
                assertions: step
                    .assertions
                    .into_iter()
                    .map(|assertion| crate::sekai::transform_chain::ChainAssertion {
                        kind: assertion.kind,
                        column: assertion.column,
                        value: assertion.value,
                    })
                    .collect(),
            })
            .collect(),
        edges: proto
            .edges
            .into_iter()
            .map(|edge| crate::sekai::transform_chain::ChainEdge {
                from_step: edge.from_step,
                output: edge.output,
                to_step: edge.to_step,
                input: edge.input,
            })
            .collect(),
        definition_digest: proto.definition_digest,
    }
}

pub(super) fn to_proto_transform_chain(
    chain: &crate::sekai::transform_chain::TransformChain,
) -> TransformChain {
    TransformChain {
        contract_version: chain.contract_version.clone(),
        namespace: chain.namespace.clone(),
        chain_id: chain.chain_id.clone(),
        steps: chain
            .steps
            .iter()
            .map(|step| TransformChainStep {
                name: step.name.clone(),
                transform_id: step.transform_id.clone(),
                transform_digest: step.transform_digest.clone(),
                assertions: step
                    .assertions
                    .iter()
                    .map(|assertion| TransformChainAssertion {
                        kind: assertion.kind.clone(),
                        column: assertion.column.clone(),
                        value: assertion.value.clone(),
                    })
                    .collect(),
            })
            .collect(),
        edges: chain
            .edges
            .iter()
            .map(|edge| TransformChainEdge {
                from_step: edge.from_step.clone(),
                output: edge.output.clone(),
                to_step: edge.to_step.clone(),
                input: edge.input.clone(),
            })
            .collect(),
        definition_digest: chain.definition_digest.clone(),
    }
}

pub(super) fn to_proto_transform_chain_run(
    service: &SekaiServiceImpl,
    principals: &[String],
    run: &crate::sekai::transform_chain::TransformChainRun,
) -> Result<TransformChainRun, Status> {
    let mut proto = TransformChainRun {
        run_id: run.run_id.clone(),
        namespace: run.namespace.clone(),
        chain_id: run.chain_id.clone(),
        definition_digest: run.definition_digest.clone(),
        status: run.status.clone(),
        failed_step: run.failed_step.clone(),
        error: run.error.clone(),
        steps: run
            .steps
            .iter()
            .map(|step| TransformChainStepRun {
                step: step.step.clone(),
                transform_run_id: step.transform_run_id.clone(),
                status: step.status.clone(),
            })
            .collect(),
        created_at_ms: run.created_at_ms,
        completed_at_ms: run.completed_at_ms,
        receipt: None,
    };
    if run.is_terminal() {
        let receipt = crate::sekai::transform_chain::chain_receipt(
            run,
            &run.input_digest,
            &run.output_digest,
        );
        let reveal = caller_can_read_run_datasets(service, principals, &receipt);
        proto.receipt = Some(to_proto_transform_run(&receipt, reveal));
    }
    Ok(proto)
}

pub(super) async fn list_governed_transforms(
    service: &SekaiServiceImpl,
    req: Request<ListGovernedTransformsRequest>,
) -> Result<Response<ListGovernedTransformsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let namespace = req.into_inner().namespace;
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(service.db.runtime(), Some(context), &namespace, false)?;
    }
    check_team_namespace(service.db.runtime(), &principals, &namespace, false)?;
    let transforms = service
        .db
        .runtime()
        .list_governed_transforms(&namespace)
        .map_err(Status::internal)?
        .iter()
        .map(to_proto_transform)
        .collect();
    Ok(Response::new(ListGovernedTransformsResponse { transforms }))
}
pub(super) async fn list_governed_transform_runs(
    service: &SekaiServiceImpl,
    req: Request<ListGovernedTransformRunsRequest>,
) -> Result<Response<ListGovernedTransformRunsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let input = req.into_inner();
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &input.namespace,
            false,
        )?;
    }
    check_team_namespace(service.db.runtime(), &principals, &input.namespace, false)?;
    let limit = if input.limit <= 0 {
        50
    } else {
        i64::from(input.limit.min(MAX_LIST_LIMIT))
    };
    let runs = service
        .db
        .runtime()
        .list_governed_transform_runs(&input.namespace, limit)
        .map_err(Status::internal)?
        .iter()
        .map(|run| {
            let reveal = caller_can_read_run_datasets(service, &principals, run);
            with_run_outcome(service, run, to_proto_transform_run(run, reveal))
        })
        .collect::<Result<_, Status>>()?;
    Ok(Response::new(ListGovernedTransformRunsResponse { runs }))
}
pub(super) async fn list_claimable_transform_work(
    service: &SekaiServiceImpl,
    req: Request<ListClaimableTransformWorkRequest>,
) -> Result<Response<ListClaimableTransformWorkResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let input = req.into_inner();
    check_team_namespace(service.db.runtime(), &principals, &input.namespace, true)?;
    let limit = if input.limit <= 0 {
        50
    } else {
        i64::from(input.limit.min(MAX_LIST_LIMIT))
    };
    let work = service
        .db
        .runtime()
        .list_claimable_transform_work(&input.namespace, &input.runtime_id, now_millis(), limit)
        .map_err(Status::internal)?
        .iter()
        .map(to_proto_transform_work)
        .collect();
    Ok(Response::new(ListClaimableTransformWorkResponse { work }))
}
/// The claimed definition with each stage-pinned model input replaced by the
/// version its run admitted (#3023), so the runner scores with exactly the
/// version the run receipt names, even after the stage moves on.
fn with_resolved_model_inputs(
    service: &SekaiServiceImpl,
    run_id: &str,
    mut transform: crate::sekai::governed_transform::GovernedTransform,
) -> Result<crate::sekai::governed_transform::GovernedTransform, Status> {
    let Some(spec) = transform.isolated_process.as_mut() else {
        return Ok(transform);
    };
    if !spec
        .model_inputs
        .values()
        .any(|pinned| crate::sekai::model_stage::parse_stage_pin(pinned).is_some())
    {
        return Ok(transform);
    }
    let run = service
        .db
        .runtime()
        .get_governed_transform_run(run_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::internal("claimed run vanished"))?;
    for (name, pinned) in &mut spec.model_inputs {
        let key = format!(
            "{}{name}",
            crate::sekai::governed_transform::MODEL_PIN_PREFIX
        );
        *pinned = run
            .input_versions
            .get(&key)
            .cloned()
            .ok_or_else(|| Status::internal("claimed run has no model pin"))?;
    }
    Ok(transform)
}

pub(super) async fn claim_transform_work(
    service: &SekaiServiceImpl,
    req: Request<ClaimTransformWorkRequest>,
) -> Result<Response<ClaimTransformWorkResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let input = req.into_inner();
    check_team_namespace(service.db.runtime(), &principals, &input.namespace, true)?;
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &input.namespace,
            true,
        )?;
    }
    let targeted = !input.run_id.trim().is_empty();
    let mut skipped = Vec::new();
    let mut exhausted = false;
    loop {
        let outcome = match service.db.runtime().claim_transform_work_outcome(
            &input.namespace,
            &input.runtime_id,
            &input.run_id,
            input.ttl_ms,
            now_millis(),
            &skipped,
        ) {
            Ok(outcome) => outcome,
            Err(error) => return Err(transform_work_status(error)),
        };
        let quota = service.quota_runtime();
        release_failed_transform_quota(
            service.db.runtime(),
            quota.clone(),
            &outcome.failed_run_ids,
        )?;
        match outcome.claimed {
            Some((mut work, transform)) => {
                // TenantQuotaGate and transform-work live on separate stores.
                // Folding the gate into the claim transaction is out of this slice.
                let owner = if work.tenant_id.trim().is_empty() {
                    tenant_context.clone()
                } else {
                    Some(crate::provider_credentials::tenant_context(
                        &work.tenant_id,
                        "local",
                    ))
                };
                // A terminal refusal ends the run before any admission (#1701):
                // the extension's, else a budget the run could never fit (#3044).
                // A scheduled or triggered run is refused, too, when the
                // principal it runs as lost what publishing it needed (#3580).
                let refusal = match extension_refusal(service, owner.as_ref(), &work) {
                    Some(refusal) => Some(refusal),
                    None => match scheduled_run_as_refusal(service, &work, &transform)? {
                        Some(refusal) => Some(refusal),
                        None => tenant_budget_refusal(&quota, owner.as_ref(), &work)?,
                    },
                };
                if let Some(refusal) = refusal {
                    refuse_claimed_run(service, quota.clone(), &work, &refusal, targeted)?;
                    continue;
                }
                let prior_admission = if work.claim_generation > 1 {
                    match service.db.runtime().reclaim_transform_quota_hold(
                        &work.run_id,
                        work.claim_generation,
                        &work.fencing_token,
                    ) {
                        Ok(Some(hold)) => {
                            // The lost claim's compute never ran here: refund it.
                            release_stored_quota_hold(
                                service.db.runtime(),
                                quota.clone(),
                                &work.run_id,
                                &hold,
                                None,
                            )?;
                            true
                        }
                        Ok(None) => service
                            .db
                            .runtime()
                            .peek_transform_quota_hold(&work.run_id, work.claim_generation)
                            .map_err(Status::internal)?
                            .is_some(),
                        Err(error) => return Err(Status::internal(error)),
                    }
                } else {
                    false
                };
                match admit_claimed_isolated_process(
                    service,
                    quota.as_ref(),
                    owner.as_ref(),
                    &work,
                    prior_admission,
                ) {
                    Ok(ClaimAdmission::Refused(refusal)) => {
                        refuse_claimed_run(service, quota.clone(), &work, &refusal, targeted)?;
                        continue;
                    }
                    Ok(ClaimAdmission::Queued { scope_id }) => {
                        if prior_admission {
                            restore_request_admission_hold(
                                service.db.runtime(),
                                &work,
                                owner.as_ref(),
                            )?;
                        }
                        match service.db.runtime().hold_transform_claim(
                            &work.run_id,
                            &work.claim_owner,
                            work.claim_generation,
                            &work.fencing_token,
                            &scope_id,
                            outcome.counted_lease_expiry,
                        ) {
                            Ok(()) => {}
                            // Another claimant moved the run on and owns it now.
                            Err(error)
                                if error
                                    == crate::sekai::governed_transform::STALE_TRANSFORM_CLAIM => {}
                            Err(error) => return Err(Status::internal(error)),
                        }
                        if targeted
                            || skipped.len()
                                >= crate::sekai::governed_transform::MAX_TRANSFORM_CLAIM_QUOTA_SKIPS
                        {
                            return Err(Status::resource_exhausted(
                                "transform run queued behind a full concurrency limit",
                            ));
                        }
                        skipped.push(work.run_id.clone());
                        exhausted = true;
                        continue;
                    }
                    Ok(ClaimAdmission::Admitted(held)) => {
                        let gate = transform_quota_gate(quota.clone())?;
                        let bind_tenant = held
                            .as_ref()
                            .map(|admission| admission.tenant_id.as_str())
                            .or_else(|| {
                                owner
                                    .as_ref()
                                    .and_then(|context| context.tenant.as_ref())
                                    .map(|tenant| tenant.tenant_id.as_str())
                            });
                        if work.tenant_id.trim().is_empty()
                            && let Some(tenant_id) = bind_tenant
                        {
                            match service.db.runtime().bind_transform_work_tenant(
                                &work.run_id,
                                tenant_id,
                                work.claim_generation,
                                &work.fencing_token,
                            ) {
                                Ok(Some(persisted)) => work.tenant_id = persisted,
                                Ok(None) => {
                                    if let Some(admission) = held.as_ref() {
                                        if prior_admission {
                                            report_complete_transform_run(&gate, admission);
                                            restore_request_admission_hold(
                                                service.db.runtime(),
                                                &work,
                                                owner.as_ref(),
                                            )?;
                                        } else {
                                            abandon_or_persist_quota_hold(
                                                service.db.runtime(),
                                                &gate,
                                                admission,
                                            )?;
                                        }
                                    }
                                    service
                                        .db
                                        .runtime()
                                        .release_transform_claim(
                                            &work.run_id,
                                            &work.claim_owner,
                                            work.claim_generation,
                                            &work.fencing_token,
                                            now_millis(),
                                            outcome.counted_lease_expiry,
                                        )
                                        .map_err(transform_work_status)?;
                                    return Err(Status::failed_precondition(
                                        crate::sekai::governed_transform::STALE_TRANSFORM_CLAIM,
                                    ));
                                }
                                Err(error) => {
                                    if let Some(admission) = held.as_ref() {
                                        if prior_admission {
                                            report_complete_transform_run(&gate, admission);
                                            restore_request_admission_hold(
                                                service.db.runtime(),
                                                &work,
                                                owner.as_ref(),
                                            )?;
                                        } else {
                                            abandon_or_persist_quota_hold(
                                                service.db.runtime(),
                                                &gate,
                                                admission,
                                            )?;
                                        }
                                    }
                                    service
                                        .db
                                        .runtime()
                                        .release_transform_claim(
                                            &work.run_id,
                                            &work.claim_owner,
                                            work.claim_generation,
                                            &work.fencing_token,
                                            now_millis(),
                                            outcome.counted_lease_expiry,
                                        )
                                        .map_err(transform_work_status)?;
                                    return Err(Status::internal(error));
                                }
                            }
                        }
                        if let Some(admission) = held {
                            match service.db.runtime().put_transform_quota_hold(
                                &work.run_id,
                                &admission.tenant_id,
                                &admission.scope_id,
                                admission.reserved_concurrency,
                                admission.reserved_compute_seconds,
                                work.claim_generation,
                                &work.fencing_token,
                            ) {
                                Ok(true) => {}
                                Ok(false) => {
                                    if prior_admission {
                                        crate::composition::transform_run_admission::complete_transform_run(
                                        &gate, &admission,
                                    )
                                    .map_err(map_quota_error)?;
                                        restore_request_admission_hold(
                                            service.db.runtime(),
                                            &work,
                                            owner.as_ref(),
                                        )?;
                                    } else {
                                        abandon_or_persist_quota_hold(
                                            service.db.runtime(),
                                            &gate,
                                            &admission,
                                        )?;
                                    }
                                    service
                                        .db
                                        .runtime()
                                        .release_transform_claim(
                                            &work.run_id,
                                            &work.claim_owner,
                                            work.claim_generation,
                                            &work.fencing_token,
                                            now_millis(),
                                            outcome.counted_lease_expiry,
                                        )
                                        .map_err(transform_work_status)?;
                                    return Err(Status::failed_precondition(
                                        crate::sekai::governed_transform::STALE_TRANSFORM_CLAIM,
                                    ));
                                }
                                Err(error) => {
                                    if prior_admission {
                                        report_complete_transform_run(&gate, &admission);
                                        restore_request_admission_hold(
                                            service.db.runtime(),
                                            &work,
                                            owner.as_ref(),
                                        )?;
                                    } else {
                                        abandon_or_persist_quota_hold(
                                            service.db.runtime(),
                                            &gate,
                                            &admission,
                                        )?;
                                    }
                                    service
                                        .db
                                        .runtime()
                                        .release_transform_claim(
                                            &work.run_id,
                                            &work.claim_owner,
                                            work.claim_generation,
                                            &work.fencing_token,
                                            now_millis(),
                                            outcome.counted_lease_expiry,
                                        )
                                        .map_err(transform_work_status)?;
                                    return Err(Status::internal(error));
                                }
                            }
                        }
                    }
                    Err(status) => {
                        if prior_admission {
                            restore_request_admission_hold(
                                service.db.runtime(),
                                &work,
                                owner.as_ref(),
                            )?;
                        }
                        service
                            .db
                            .runtime()
                            .release_transform_claim(
                                &work.run_id,
                                &work.claim_owner,
                                work.claim_generation,
                                &work.fencing_token,
                                now_millis(),
                                outcome.counted_lease_expiry,
                            )
                            .map_err(transform_work_status)?;
                        if status.code() == tonic::Code::ResourceExhausted
                            && !targeted
                            && skipped.len()
                                < crate::sekai::governed_transform::MAX_TRANSFORM_CLAIM_QUOTA_SKIPS
                        {
                            skipped.push(work.run_id.clone());
                            exhausted = true;
                            service
                                .db
                                .runtime()
                                .defer_transform_work(&work.run_id, now_millis())
                                .map_err(Status::internal)?;
                            continue;
                        }
                        return Err(status);
                    }
                }
                let transform = with_resolved_model_inputs(service, &work.run_id, transform)?;
                return Ok(Response::new(ClaimTransformWorkResponse {
                    work: Some(to_proto_transform_work(&work)),
                    transform: Some(to_proto_transform(&transform)),
                }));
            }
            None => {
                if exhausted {
                    return Err(Status::resource_exhausted("tenant quota exceeded"));
                }
                return Err(Status::not_found("no claimable transform work"));
            }
        }
    }
}
/// Ends a claimed run for good with `refusal` and releases what its quota
/// hold still owns. A targeted claim reports the refusal; an untargeted one
/// returns `Ok` so the caller moves on to the next run.
/// [`run_as_refusal`] for a claimed isolated-process run that a schedule or
/// trigger admitted; a manual run is checked by whoever started it.
fn scheduled_run_as_refusal(
    service: &SekaiServiceImpl,
    work: &crate::sekai::governed_transform::TransformWork,
    transform: &crate::sekai::governed_transform::GovernedTransform,
) -> Result<Option<crate::enterprise::IsolatedProcessRefusal>, Status> {
    use crate::sekai::governed_transform::{
        TRANSFORM_TRIGGER_SCHEDULE, TRANSFORM_TRIGGER_SOURCE_BATCH, TRANSFORM_TRIGGER_UPSTREAM,
    };
    let cause = service
        .db
        .runtime()
        .get_governed_transform_run(&work.run_id)
        .map_err(Status::internal)?
        .map(|run| run.trigger_cause)
        .unwrap_or_default();
    if ![
        TRANSFORM_TRIGGER_SCHEDULE,
        TRANSFORM_TRIGGER_UPSTREAM,
        TRANSFORM_TRIGGER_SOURCE_BATCH,
    ]
    .contains(&cause.as_str())
    {
        return Ok(None);
    }
    run_as_refusal(service, transform, &work.tenant_id)
}

fn refuse_claimed_run(
    service: &SekaiServiceImpl,
    quota: std::sync::Arc<crate::db::runtime_db::RuntimeDb>,
    work: &crate::sekai::governed_transform::TransformWork,
    refusal: &crate::enterprise::IsolatedProcessRefusal,
    targeted: bool,
) -> Result<(), Status> {
    match service.db.runtime().refuse_transform_claim(
        &work.run_id,
        &work.claim_owner,
        work.claim_generation,
        &work.fencing_token,
        refusal,
        now_millis(),
    ) {
        Ok(()) => release_failed_transform_quota(
            service.db.runtime(),
            quota,
            std::slice::from_ref(&work.run_id),
        )?,
        // Another claimant moved the run on: it owns the run and its quota now.
        Err(error) if error == crate::sekai::governed_transform::STALE_TRANSFORM_CLAIM => {}
        Err(error) => return Err(Status::internal(error)),
    }
    if targeted {
        return Err(Status::failed_precondition(format!(
            "isolated-process run refused: {}",
            refusal.code
        )));
    }
    Ok(())
}
pub(super) async fn heartbeat_transform_claim(
    service: &SekaiServiceImpl,
    req: Request<HeartbeatTransformClaimRequest>,
) -> Result<Response<HeartbeatTransformClaimResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let input = req.into_inner();
    let run = load_transform_run_or_preview(service, &input.run_id)?;
    check_team_namespace(service.db.runtime(), &principals, &run.namespace, true)?;
    let work = service
        .db
        .runtime()
        .heartbeat_transform_work(
            &input.run_id,
            &input.runtime_id,
            input.claim_generation,
            &input.fencing_token,
            input.ttl_ms,
            now_millis(),
        )
        .map_err(transform_work_status)?;
    Ok(Response::new(HeartbeatTransformClaimResponse {
        work: Some(to_proto_transform_work(&work)),
    }))
}
/// A worker ends its claimed isolated-process run for good with a typed
/// reason (`AckWork` with outcome `failed`, #3075): the run reads `refused`
/// with that code, writes no output, and releases its quota. Fenced and
/// authorized as the heartbeat is.
pub(super) fn fail_transform_claim(
    service: &SekaiServiceImpl,
    req: &Request<()>,
    run_id: &str,
    fence: crate::sekai::work_claim::Fence<'_>,
    reason: &str,
) -> Result<(), Status> {
    let principals = caller_principals(req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let run = load_transform_run_or_preview(service, run_id)?;
    check_team_namespace(service.db.runtime(), &principals, &run.namespace, true)?;
    let refusal = crate::enterprise::IsolatedProcessRefusal {
        code: reason.trim().to_string(),
        details: Default::default(),
    };
    refusal.validate().map_err(|error| {
        Status::invalid_argument(format!(
            "a failed transform needs a reason code of lowercase letters, digits and _: {error}"
        ))
    })?;
    service
        .db
        .runtime()
        .refuse_transform_claim(
            run_id,
            fence.owner,
            fence.generation,
            fence.token,
            &refusal,
            now_millis(),
        )
        .map_err(transform_work_status)?;
    release_failed_transform_quota(
        service.db.runtime(),
        service.quota_runtime(),
        &[run_id.to_string()],
    )
}
pub(super) async fn read_transform_run_inputs(
    service: &SekaiServiceImpl,
    req: Request<ReadTransformRunInputsRequest>,
) -> Result<
    Response<
        std::pin::Pin<
            Box<
                dyn futures_util::Stream<Item = Result<ReadTransformRunInputsResponse, Status>>
                    + Send,
            >,
        >,
    >,
    Status,
> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let input = req.into_inner();
    let run = load_transform_run_or_preview(service, &input.run_id)?;
    check_team_namespace(service.db.runtime(), &principals, &run.namespace, true)?;
    check_isolated_transform_datasets(service, &principals, &run, false)?;
    let command = crate::sekai::governed_transform::WriteTransformRunCommand {
        run_id: input.run_id,
        runtime_id: input.runtime_id,
        claim_generation: input.claim_generation,
        fencing_token: input.fencing_token,
        partition_key: input.partition_key,
        max_bytes: input.max_bytes,
        ..crate::sekai::governed_transform::WriteTransformRunCommand::default()
    };
    let rows = service
        .db
        .runtime()
        .read_transform_run_input(
            &command,
            &input.alias,
            &input.after_alias,
            input.after_row_id,
            i64::from(input.limit),
            now_millis(),
        )
        .map_err(transform_work_status)?;
    let stream = futures_util::stream::iter(rows.into_iter().map(|row| {
        Ok(ReadTransformRunInputsResponse {
            row: Some(TransformRunInputRow {
                alias: row.alias,
                dataset_id: row.dataset_id,
                row_id: row.row_id,
                values: row.values,
                partition_key: row.partition_key,
            }),
        })
    }));
    Ok(Response::new(Box::pin(stream)))
}
pub(super) async fn write_transform_run_result(
    service: &SekaiServiceImpl,
    req: Request<WriteTransformRunResultRequest>,
) -> Result<Response<WriteTransformRunResultResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let actor = principals.first().cloned().unwrap_or_default();
    let input = req.into_inner();
    let preview = crate::sekai::governed_transform::is_preview_id(&input.run_id);
    let run = load_transform_run_or_preview(service, &input.run_id)?;
    check_team_namespace(service.db.runtime(), &principals, &run.namespace, true)?;
    check_isolated_transform_datasets(service, &principals, &run, !preview)?;
    let command = crate::sekai::governed_transform::WriteTransformRunCommand {
        run_id: input.run_id,
        runtime_id: input.runtime_id,
        claim_generation: input.claim_generation,
        fencing_token: input.fencing_token,
        rows: input.rows.into_iter().map(|row| row.values).collect(),
        output_digest: input.output_digest,
        quarantined: input.quarantined,
        quality_rule: input.quality_rule,
        replaced_partitions: input
            .partitions
            .into_iter()
            .map(
                |partition| crate::sekai::governed_transform::TransformPartitionWrite {
                    partition_key: partition.partition_key,
                    rows: partition.rows.into_iter().map(|row| row.values).collect(),
                },
            )
            .collect(),
        model_outputs: input
            .model_outputs
            .into_iter()
            .map(super::model_version_rpc::model_output_from_proto)
            .collect::<Result<_, _>>()?,
        ..crate::sekai::governed_transform::WriteTransformRunCommand::default()
    };
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &run.namespace,
            true,
        )?;
    }
    let claim_generation = command.claim_generation;
    let owner_tenant = service
        .db
        .runtime()
        .transform_work_tenant(&command.run_id)
        .map_err(Status::internal)?;
    let run = service
        .db
        .runtime()
        .write_transform_run(command, now_millis())
        .map_err(transform_work_status)?;
    if preview {
        let hold = service
            .db
            .runtime()
            .take_transform_quota_hold(&run.run_id, Some(claim_generation), false)
            .map_err(Status::internal)?;
        if let Some(hold) = hold.as_ref() {
            release_stored_quota_hold(
                service.db.runtime(),
                service.quota_runtime(),
                &run.run_id,
                hold,
                Some(measured_compute_seconds(service, &run.run_id, hold)?),
            )?;
        }
        return Ok(Response::new(WriteTransformRunResultResponse {
            run: Some(with_run_outcome(
                service,
                &run,
                to_proto_transform_run(&run, true),
            )?),
        }));
    }
    // Hold consume and TenantQuotaGate.complete stay on separate stores.
    // Folding them into the write transaction is out of this slice. A crash
    // between take and complete leaves reserved concurrency until the budget
    // period rolls; that window is accepted here. A complete error after
    // take restores the hold so a retry can release concurrency.
    let hold = service
        .db
        .runtime()
        .take_transform_quota_hold(&run.run_id, Some(claim_generation), false)
        .map_err(Status::internal)?;
    let caller_tenant = tenant_context
        .as_ref()
        .and_then(|context| context.tenant.as_ref())
        .map(|tenant| tenant.tenant_id.clone());
    let usage_tenant = hold
        .as_ref()
        .map(|hold| hold.tenant_id.as_str())
        .or(owner_tenant.as_deref())
        .or(caller_tenant.as_deref());
    let quota = service.quota_runtime();
    let completed_at_ms = service
        .db
        .runtime()
        .transform_usage_pending(&run.run_id)
        .map_err(Status::internal)?
        .map(|(_, completed_at_ms)| completed_at_ms)
        .unwrap_or_else(now_millis);
    let usage =
        record_tenant_transform_usage(quota.as_ref(), usage_tenant, &run, &actor, completed_at_ms);
    if let Some(hold) = hold.as_ref() {
        release_stored_quota_hold(
            service.db.runtime(),
            quota,
            &run.run_id,
            hold,
            Some(measured_compute_seconds(service, &run.run_id, hold)?),
        )?;
    }
    if usage? {
        ack_transform_usage_pending(service.db.runtime(), &run.run_id)?;
    }
    Ok(Response::new(WriteTransformRunResultResponse {
        run: Some(with_run_outcome(
            service,
            &run,
            to_proto_transform_run(
                &run,
                caller_can_read_run_datasets(service, &principals, &run),
            ),
        )?),
    }))
}

pub(super) async fn apply_streaming_transform_batch(
    service: &SekaiServiceImpl,
    req: Request<ApplyStreamingTransformBatchRequest>,
) -> Result<Response<ApplyStreamingTransformBatchResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let actor = principals.first().cloned().unwrap_or_default();
    let input = req.into_inner();
    let run = load_transform_run_or_preview(service, &input.run_id)?;
    check_team_namespace(service.db.runtime(), &principals, &run.namespace, true)?;
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &run.namespace,
            true,
        )?;
    }
    for edit in &input.edits {
        let object_id = edit.object_id.trim();
        if object_id.is_empty() {
            continue;
        }
        let exists = service
            .db
            .runtime()
            .get_object(object_id)
            .map_err(Status::internal)?
            .is_some();
        check_object_acl_with_audit(
            service.db.runtime(),
            &service.security,
            object_id,
            &principals,
            tenant_context.as_ref(),
            if exists {
                crate::sekai::object_security::ObjectSecurityOperation::Update
            } else {
                crate::sekai::object_security::ObjectSecurityOperation::Create
            },
        )?;
    }
    let request = crate::sekai::streaming_transform_apply::StreamingTransformApplyRequest {
        run_id: input.run_id,
        runtime_id: input.runtime_id,
        claim_generation: input.claim_generation,
        fencing_token: input.fencing_token,
        checkpoint: input.checkpoint,
        action_type_id: input.action_type_id,
        action_type_version: input.action_type_version,
        edits: input
            .edits
            .into_iter()
            .map(
                |edit| crate::sekai::streaming_transform_apply::StreamingObjectEdit {
                    object_id: edit.object_id,
                    name: edit.name,
                    properties: edit.properties,
                },
            )
            .collect(),
        input_positions: input
            .input_positions
            .into_iter()
            .map(
                |position| crate::sekai::streaming_transform_apply::StreamingInputPosition {
                    source: position.source,
                    position: position.position,
                },
            )
            .collect(),
    };
    let resource_tenant = shared_space_resource_tenant(
        service.db.runtime(),
        tenant_context.as_ref(),
        &run.namespace,
        crate::enterprise::NamespaceAction::Write,
    )
    .unwrap_or_default();
    let policy_context = principal_policy_context_from(&principals, tenant_context.as_ref());
    let receipt = crate::sekai::streaming_transform_apply::apply(
        service.db.runtime(),
        request,
        now_millis(),
        crate::sekai::streaming_transform_apply::StreamingApplyAuth {
            actor: &actor,
            tenant: acting_tenant(tenant_context.as_ref()),
            resource_tenant: &resource_tenant,
            delegating_actor: tenant_context
                .as_ref()
                .and_then(|context| context.act.as_deref()),
            machine_credential: freeze_machine_credential(tenant_context.as_ref()),
            policy_context: Some(&policy_context),
        },
        |existing, object, create| {
            if let Some(existing) = existing {
                enforce_object_operation_access(
                    service.db.runtime(),
                    existing,
                    &principals,
                    tenant_context.as_ref(),
                    crate::sekai::object_security::ObjectSecurityOperation::Update,
                    &format!("apply_streaming_transform_batch_existing:{}", existing.id),
                    None,
                )
                .map(|_| ())
                .map_err(streaming_object_access_status)?;
            }
            enforce_object_operation_access(
                service.db.runtime(),
                object,
                &principals,
                tenant_context.as_ref(),
                if create {
                    crate::sekai::object_security::ObjectSecurityOperation::Create
                } else {
                    crate::sekai::object_security::ObjectSecurityOperation::Update
                },
                &format!("apply_streaming_transform_batch:{}", object.id),
                None,
            )
            .map(|_| ())
            .map_err(streaming_object_access_status)?;
            enforce_marking_declassify(
                service.db.runtime(),
                existing,
                object,
                &principals,
                tenant_context.as_ref(),
            )
            .map_err(streaming_object_access_status)
        },
    )
    .map_err(streaming_apply_status)?;
    Ok(Response::new(ApplyStreamingTransformBatchResponse {
        receipt: Some(to_proto_streaming_apply_receipt(receipt)),
    }))
}

fn to_proto_streaming_apply_receipt(
    receipt: crate::sekai::streaming_transform_apply::StreamingTransformApplyReceipt,
) -> StreamingTransformApplyReceipt {
    StreamingTransformApplyReceipt {
        run_id: receipt.run_id,
        claim_generation: receipt.claim_generation,
        checkpoint: receipt.checkpoint,
        input_positions: receipt
            .input_positions
            .into_iter()
            .map(|position| StreamingTransformInputPosition {
                source: position.source,
                position: position.position,
            })
            .collect(),
        objects: receipt
            .objects
            .into_iter()
            .map(|object| StreamingTransformObjectVersion {
                object_id: object.object_id,
                version: object.version,
            })
            .collect(),
        transform_version: receipt.transform_version,
        action_type_id: receipt.action_type_id,
        action_type_version: receipt.action_type_version,
        replay: receipt.replay,
    }
}

fn streaming_apply_status(
    error: crate::sekai::streaming_transform_apply::StreamingApplyError,
) -> Status {
    use crate::sekai::streaming_transform_apply::StreamingApplyError;
    match error {
        StreamingApplyError::InvalidArgument(message) => Status::invalid_argument(message),
        StreamingApplyError::FailedPrecondition(message) => Status::failed_precondition(message),
        StreamingApplyError::NotFound(message) => Status::not_found(message),
        StreamingApplyError::PermissionDenied(message) => Status::permission_denied(message),
        StreamingApplyError::Internal(message) => Status::internal(message),
    }
}

fn streaming_object_access_status(
    status: Status,
) -> crate::sekai::streaming_transform_apply::StreamingApplyError {
    use crate::sekai::streaming_transform_apply::StreamingApplyError;
    match status.code() {
        tonic::Code::PermissionDenied => {
            StreamingApplyError::PermissionDenied(status.message().into())
        }
        tonic::Code::FailedPrecondition => {
            StreamingApplyError::FailedPrecondition(status.message().into())
        }
        tonic::Code::InvalidArgument => {
            StreamingApplyError::InvalidArgument(status.message().into())
        }
        tonic::Code::NotFound => StreamingApplyError::NotFound(status.message().into()),
        _ => StreamingApplyError::Internal(status.message().into()),
    }
}

// Authorize the admitted JobSpec dataset bindings. Snapshot rows stay claim-fenced
// to this run; dataset-id reuse under a live claim is outside this check.
fn check_isolated_transform_datasets(
    service: &SekaiServiceImpl,
    principals: &[String],
    run: &crate::sekai::governed_transform::TransformRun,
    write_output: bool,
) -> Result<(), Status> {
    let transform = service
        .db
        .runtime()
        .admitted_isolated_transform(&run.run_id)
        .map_err(transform_work_status)?
        .ok_or_else(|| Status::not_found("admitted transform not found"))?;
    let dataset_ids: Vec<String> = if write_output {
        vec![transform.output_dataset_id]
    } else {
        transform
            .input_bindings()
            .into_iter()
            .map(|(_, dataset_id)| dataset_id)
            .collect()
    };
    let adhoc = run.trigger_cause == crate::sekai::adhoc_transform::TRANSFORM_TRIGGER_ADHOC;
    for dataset_id in dataset_ids {
        // Scratch datasets are granted to the ad-hoc run's caller only, who
        // was authorized for them at submission; the worker reads the
        // admitted snapshot and writes the output under the run's fenced
        // claim, even once an input's retention has removed it (ADR 0138).
        if adhoc && crate::sekai::adhoc_transform::is_scratch_dataset_id(&dataset_id) {
            continue;
        }
        let dataset = service
            .db
            .runtime()
            .get_dataset(&dataset_id)
            .map_err(Status::internal)?
            .ok_or_else(|| Status::not_found("dataset not found"))?;
        check_dataset_access(
            service.db.runtime(),
            &service.security,
            principals,
            &dataset,
            write_output,
        )?;
    }
    Ok(())
}

fn report_complete_transform_run(
    gate: &crate::chisei::tenant_quota::TenantQuotaGate,
    admission: &crate::chisei::tenant_quota::TenantQuotaAdmission,
) {
    if let Err(error) =
        crate::composition::transform_run_admission::complete_transform_run(gate, admission)
    {
        tracing::error!(
            error = %error,
            tenant_id = %admission.tenant_id,
            run_key = %admission.idempotency_key,
            "tenant concurrency release failed; hold remains until expiry"
        );
    }
}

fn transform_quota_gate(
    runtime: std::sync::Arc<crate::db::runtime_db::RuntimeDb>,
) -> Result<crate::chisei::tenant_quota::TenantQuotaGate, Status> {
    crate::composition::transform_run_admission::quota_gate(runtime).map_err(Status::unavailable)
}

fn map_quota_error(error: crate::chisei::tenant_quota::TenantQuotaError) -> Status {
    use crate::chisei::tenant_quota::TenantQuotaError;
    match error {
        TenantQuotaError::TenantRequired => Status::unauthenticated(error.to_string()),
        TenantQuotaError::StaleAssignment { .. } => Status::failed_precondition(error.to_string()),
        TenantQuotaError::Exhausted { .. } => Status::resource_exhausted(error.to_string()),
        TenantQuotaError::Storage(message) => Status::internal(message),
    }
}

/// Wall-clock seconds reserved when the isolated-process spec carries no
/// time limit. Matches the runner's default wall clock. A claim reserves this
/// much of the compute budget (#3044, ADR 0168 part 2b).
const DEFAULT_ISOLATED_PROCESS_ESTIMATE_SECONDS: i32 = 30;

/// What admitting a claimed isolated-process run decided.
enum ClaimAdmission {
    /// The run may start, holding this admission (`None`: no assignment).
    Admitted(Option<crate::chisei::tenant_quota::TenantQuotaAdmission>),
    /// A spent budget ends the run for good; nothing stays reserved (#3044).
    Refused(crate::enterprise::IsolatedProcessRefusal),
    /// A full concurrency limit, or an older run already queued in the same
    /// scope: the run is held in that scope's FIFO queue (#3044, part 3).
    Queued { scope_id: String },
}

/// Admits a claimed run, reserving its estimated compute seconds. A full
/// concurrency limit, or an older run held in one of the run's queues,
/// queues it; a spent budget refuses it. A reclaim reserves no request, only
/// compute, so only a spent compute budget refuses it.
fn admit_claimed_isolated_process(
    service: &SekaiServiceImpl,
    quota: &crate::db::runtime_db::RuntimeDb,
    owner: Option<&crate::enterprise::AuthenticatedContext>,
    work: &crate::sekai::governed_transform::TransformWork,
    reclaim: bool,
) -> Result<ClaimAdmission, Status> {
    admit_extension_isolated_process(service, owner, work)?;
    if let Some(scope_id) = queued_ahead(service, quota, owner, work)? {
        return Ok(ClaimAdmission::Queued { scope_id });
    }
    match tenant_transform_admission(
        quota,
        &transform_quota_gate(service.quota_runtime())?,
        owner,
        &work.namespace,
        &claim_run_key(&work.run_id),
        DEFAULT_ISOLATED_PROCESS_ESTIMATE_SECONDS,
        reclaim,
    )? {
        Ok(held) => Ok(ClaimAdmission::Admitted(held)),
        Err(crate::chisei::tenant_quota::TenantQuotaError::Exhausted {
            metric, scope_id, ..
        }) if metric == crate::chisei::tenant_quota::METRIC_CONCURRENCY => {
            Ok(ClaimAdmission::Queued { scope_id })
        }
        Err(error) => {
            match crate::composition::transform_run_admission::refusal_budget_exhausted(&error) {
                Some(refusal) => Ok(ClaimAdmission::Refused(refusal)),
                None => Err(map_quota_error(error)),
            }
        }
    }
}

/// The queue scope in which an older held run waits ahead of `work`, so it
/// queues behind that run instead of overtaking it. Only scopes that still
/// have a concurrency limit queue. A report-only tenant records the queue
/// and does not wait.
fn queued_ahead(
    service: &SekaiServiceImpl,
    quota: &crate::db::runtime_db::RuntimeDb,
    owner: Option<&crate::enterprise::AuthenticatedContext>,
    work: &crate::sekai::governed_transform::TransformWork,
) -> Result<Option<String>, Status> {
    let Some(tenant_id) = owner
        .and_then(|context| context.tenant.as_ref())
        .map(|tenant| tenant.tenant_id.as_str())
    else {
        return Ok(None);
    };
    let limits = crate::composition::transform_run_admission::configured_run_limits(
        quota,
        tenant_id,
        &work.namespace,
    )
    .map_err(Status::internal)?;
    for scope_id in limits.concurrency_queue_scopes(tenant_id) {
        let ahead = service
            .db
            .runtime()
            .transform_queue_ahead(&scope_id, work.created_at_ms, &work.run_id)
            .map_err(Status::internal)?;
        if ahead == 0 {
            continue;
        }
        if limits.mode == crate::chisei::tenant_quota::QuotaMode::Enforce {
            return Ok(Some(scope_id));
        }
        transform_quota_gate(service.quota_runtime())?
            .report_breaches(
                tenant_id,
                &claim_run_key(&work.run_id),
                &[crate::composition::transform_run_admission::queue_breach(
                    &scope_id,
                )],
            )
            .map_err(map_quota_error)?;
    }
    Ok(None)
}

/// The extension's terminal refusal of this claim, if any, bounded and with
/// secret-like text withheld before it is stored on the run.
fn extension_refusal(
    service: &SekaiServiceImpl,
    owner: Option<&crate::enterprise::AuthenticatedContext>,
    work: &crate::sekai::governed_transform::TransformWork,
) -> Option<crate::enterprise::IsolatedProcessRefusal> {
    let extension = service.db.runtime().enterprise_extension()?;
    let refusal = extension.refuse_isolated_process_job(
        owner?,
        &crate::enterprise::IsolatedProcessJob {
            run_id: work.run_id.clone(),
            namespace: work.namespace.clone(),
            estimated_seconds: i64::from(DEFAULT_ISOLATED_PROCESS_ESTIMATE_SECONDS),
        },
    )?;
    // Each detail is checked as the `name=value` pair it reads as, and a
    // credential-like name is refused whatever its value.
    let secret = crate::sekai::object_sync::contains_secret_like_text(&refusal.code)
        || refusal.details.iter().any(|(key, value)| {
            credential_like_name(key)
                || crate::sekai::object_sync::contains_secret_like_text(value)
                || crate::sekai::object_sync::contains_secret_like_text(&format!("{key}={value}"))
        });
    Some(if secret || refusal.validate().is_err() {
        crate::enterprise::IsolatedProcessRefusal {
            code: REFUSAL_REASON_WITHHELD.into(),
            details: Default::default(),
        }
    } else {
        refusal
    })
}

/// A refusal detail name that suggests a credential rather than a usage figure.
fn credential_like_name(name: &str) -> bool {
    name.split('_').any(|part| {
        matches!(
            part,
            "secret" | "password" | "token" | "credential" | "key" | "authorization" | "bearer"
        )
    })
}

/// Stored in place of a refusal that is malformed or carries secret-like text.
const REFUSAL_REASON_WITHHELD: &str = "reason_withheld";

fn admit_extension_isolated_process(
    service: &SekaiServiceImpl,
    owner: Option<&crate::enterprise::AuthenticatedContext>,
    work: &crate::sekai::governed_transform::TransformWork,
) -> Result<(), Status> {
    let Some(extension) = service.db.runtime().enterprise_extension() else {
        return Ok(());
    };
    let Some(context) = owner else {
        return Ok(());
    };
    match extension.admit_isolated_process_job(
        context,
        &crate::enterprise::IsolatedProcessJob {
            run_id: work.run_id.clone(),
            namespace: work.namespace.clone(),
            estimated_seconds: i64::from(DEFAULT_ISOLATED_PROCESS_ESTIMATE_SECONDS),
        },
    ) {
        Ok(()) => Ok(()),
        Err(crate::enterprise::ExtensionError::PermissionDenied) => {
            Err(Status::resource_exhausted("tenant quota exceeded"))
        }
        Err(crate::enterprise::ExtensionError::Unavailable(message)) => {
            Err(Status::unavailable(message))
        }
        Err(_) => Err(Status::permission_denied(
            "isolated-process job not admitted",
        )),
    }
}

/// The refusal of a run larger than its tenant's or its namespace's whole
/// budget. A report-only tenant records it and is not refused. Store errors
/// refuse the claim, as admission does.
fn tenant_budget_refusal(
    quota: &std::sync::Arc<crate::db::runtime_db::RuntimeDb>,
    tenant_context: Option<&crate::enterprise::AuthenticatedContext>,
    work: &crate::sekai::governed_transform::TransformWork,
) -> Result<Option<crate::enterprise::IsolatedProcessRefusal>, Status> {
    let Some(tenant) = tenant_context.and_then(|context| context.tenant.as_ref()) else {
        return Ok(None);
    };
    let limits = crate::composition::transform_run_admission::configured_run_limits(
        quota,
        &tenant.tenant_id,
        &work.namespace,
    )
    .map_err(Status::internal)?;
    if limits.mode == crate::chisei::tenant_quota::QuotaMode::Enforce {
        return Ok(limits.refusal_larger_than_budget(DEFAULT_ISOLATED_PROCESS_ESTIMATE_SECONDS));
    }
    if let Some(breach) = limits
        .breach_larger_than_budget(&tenant.tenant_id, DEFAULT_ISOLATED_PROCESS_ESTIMATE_SECONDS)
    {
        transform_quota_gate(quota.clone())?
            .report_breaches(&tenant.tenant_id, &claim_run_key(&work.run_id), &[breach])
            .map_err(map_quota_error)?;
    }
    Ok(None)
}

/// The quota idempotency key of a claim of the run `run_id`, and the target of
/// its report-only decisions.
fn claim_run_key(run_id: &str) -> String {
    format!("transform-claim:{run_id}")
}

/// Admits a transform run in `namespace` against its tenant's and its
/// namespace's assignments (#3044). `None` when neither has one.
fn admit_tenant_transform(
    db: &crate::db::runtime_db::RuntimeDb,
    gate: &crate::chisei::tenant_quota::TenantQuotaGate,
    tenant_context: Option<&crate::enterprise::AuthenticatedContext>,
    namespace: &str,
    run_key: &str,
    reclaim: bool,
) -> Result<Option<crate::chisei::tenant_quota::TenantQuotaAdmission>, Status> {
    tenant_transform_admission(db, gate, tenant_context, namespace, run_key, 0, reclaim)?
        .map_err(map_quota_error)
}

/// [`admit_tenant_transform`] with the gate's own error, so a caller can tell
/// a spent budget from a full concurrency limit, reserving `compute_seconds`.
/// The outer error is a store read that refuses the admission.
fn tenant_transform_admission(
    db: &crate::db::runtime_db::RuntimeDb,
    gate: &crate::chisei::tenant_quota::TenantQuotaGate,
    tenant_context: Option<&crate::enterprise::AuthenticatedContext>,
    namespace: &str,
    run_key: &str,
    compute_seconds: i32,
    reclaim: bool,
) -> Result<
    Result<
        Option<crate::chisei::tenant_quota::TenantQuotaAdmission>,
        crate::chisei::tenant_quota::TenantQuotaError,
    >,
    Status,
> {
    let Some(context) = tenant_context else {
        return Ok(Ok(None));
    };
    let Some(tenant_id) = context
        .tenant
        .as_ref()
        .map(|tenant| tenant.tenant_id.as_str())
    else {
        return Ok(Ok(None));
    };
    let limits = crate::composition::transform_run_admission::configured_run_limits(
        db, tenant_id, namespace,
    )
    .map_err(Status::internal)?;
    if limits.is_unlimited() {
        return Ok(Ok(None));
    }
    Ok(
        crate::composition::transform_run_admission::admit_transform_run(
            gate,
            context,
            &limits,
            run_key,
            compute_seconds,
            reclaim,
        )
        .map(Some),
    )
}

fn release_tenant_transform(
    _db: &crate::db::runtime_db::RuntimeDb,
    gate: &crate::chisei::tenant_quota::TenantQuotaGate,
    run_id: &str,
    held: Option<&crate::chisei::tenant_quota::TenantQuotaAdmission>,
) -> Result<(), Status> {
    let Some(admission) = held else {
        return Ok(());
    };
    match crate::composition::transform_run_admission::complete_transform_run(gate, admission) {
        Ok(()) => Ok(()),
        Err(error) => {
            tracing::error!(
                error = %error,
                tenant_id = %admission.tenant_id,
                run_id,
                "tenant concurrency release failed; hold remains until expiry"
            );
            Err(map_quota_error(error))
        }
    }
}

fn abandon_or_persist_quota_hold(
    db: &crate::db::runtime_db::RuntimeDb,
    gate: &crate::chisei::tenant_quota::TenantQuotaGate,
    admission: &crate::chisei::tenant_quota::TenantQuotaAdmission,
) -> Result<(), Status> {
    match gate.abandon(admission) {
        Ok(()) => Ok(()),
        Err(failed)
            if failed.remaining.reserved_concurrency
                || failed.remaining.reserved_request
                || failed.remaining.reserved_tokens > 0
                || failed.remaining.reserved_compute_seconds > 0 =>
        {
            db.restore_abandoned_quota_hold(
                &failed.remaining.idempotency_key,
                &failed.remaining.tenant_id,
                &failed.remaining.scope_id,
                failed.remaining.reserved_concurrency,
                failed.remaining.reserved_request,
                failed.remaining.reserved_tokens,
                failed.remaining.reserved_compute_seconds,
            )
            .map_err(Status::internal)?;
            Ok(())
        }
        Err(failed) => Err(map_quota_error(failed.error)),
    }
}

fn abandon_tenant_transform(
    db: &crate::db::runtime_db::RuntimeDb,
    gate: &crate::chisei::tenant_quota::TenantQuotaGate,
    held: Option<&crate::chisei::tenant_quota::TenantQuotaAdmission>,
) -> Result<(), Status> {
    let Some(admission) = held else {
        return Ok(());
    };
    abandon_or_persist_quota_hold(db, gate, admission)
}

fn release_failed_transform_quota(
    db: &crate::db::runtime_db::RuntimeDb,
    runtime: std::sync::Arc<crate::db::runtime_db::RuntimeDb>,
    failed_run_ids: &[String],
) -> Result<(), Status> {
    for run_id in failed_run_ids {
        release_claimed_transform_quota(db, runtime.clone(), run_id, None, false)?;
    }
    Ok(())
}

fn release_claimed_transform_quota(
    db: &crate::db::runtime_db::RuntimeDb,
    runtime: std::sync::Arc<crate::db::runtime_db::RuntimeDb>,
    run_id: &str,
    claim_generation: Option<i64>,
    older_than: bool,
) -> Result<bool, Status> {
    let mut released = false;
    loop {
        let Some(hold) = db
            .take_transform_quota_hold(run_id, claim_generation, older_than)
            .map_err(Status::internal)?
        else {
            return Ok(released);
        };
        released = true;
        release_stored_quota_hold(db, runtime.clone(), run_id, &hold, None)?;
    }
}

fn release_retryable_transform_quota(
    db: &crate::db::runtime_db::RuntimeDb,
    runtime: std::sync::Arc<crate::db::runtime_db::RuntimeDb>,
    run_id: &str,
    claim_generation: i64,
) -> Result<bool, Status> {
    let Some(hold) = db
        .take_retryable_quota_hold(run_id, claim_generation)
        .map_err(Status::internal)?
    else {
        return Ok(false);
    };
    if hold.refund_request || hold.refund_tokens > 0 {
        // A hold an older plane wrote has no scope and refunds the tenant.
        let admission = crate::chisei::tenant_quota::TenantQuotaAdmission {
            reserved_tokens: hold.refund_tokens,
            reserved_request: hold.refund_request,
            reserved_compute_seconds: hold.reserved_compute_seconds,
            reserved_concurrency: hold.reserved_concurrency,
            ..crate::chisei::tenant_quota::TenantQuotaAdmission::from_hold(
                &hold.tenant_id,
                &hold.quota_scope,
                run_id,
            )
        };
        match transform_quota_gate(runtime.clone())?.abandon(&admission) {
            Ok(()) => return Ok(true),
            Err(failed) => {
                let _ = db.restore_abandoned_quota_hold(
                    run_id,
                    &failed.remaining.tenant_id,
                    &failed.remaining.scope_id,
                    failed.remaining.reserved_concurrency,
                    failed.remaining.reserved_request,
                    failed.remaining.reserved_tokens,
                    failed.remaining.reserved_compute_seconds,
                );
                return Err(map_quota_error(failed.error));
            }
        }
    }
    release_stored_quota_hold(db, runtime, run_id, &hold, None)?;
    Ok(true)
}

fn restore_request_admission_hold(
    db: &crate::db::runtime_db::RuntimeDb,
    work: &crate::sekai::governed_transform::TransformWork,
    owner: Option<&crate::enterprise::AuthenticatedContext>,
) -> Result<(), Status> {
    let tenant_id = if !work.tenant_id.trim().is_empty() {
        work.tenant_id.trim()
    } else if let Some(tenant_id) = owner
        .and_then(|context| context.tenant.as_ref())
        .map(|tenant| tenant.tenant_id.as_str())
    {
        tenant_id
    } else {
        return Ok(());
    };
    db.put_transform_quota_hold(
        &work.run_id,
        tenant_id,
        "",
        false,
        0,
        work.claim_generation,
        &work.fencing_token,
    )
    .map(|_| ())
    .map_err(Status::internal)
}

/// Gives back what a stored hold still owns: its compute seconds settled to
/// `settle_to` (refunded when `None`), then the concurrency holds of the
/// tenant and, when it recorded a namespace scope, the namespace's. On an
/// error the hold is put back with what it still owns, so a retry finishes
/// the release without adjusting compute twice.
fn release_stored_quota_hold(
    db: &crate::db::runtime_db::RuntimeDb,
    runtime: std::sync::Arc<crate::db::runtime_db::RuntimeDb>,
    run_id: &str,
    hold: &crate::db::governed_transform::TransformQuotaHold,
    settle_to: Option<i32>,
) -> Result<(), Status> {
    if !hold.reserved_concurrency && hold.reserved_compute_seconds <= 0 {
        return Ok(());
    }
    let restore = |compute_seconds: i32| {
        let _ = db.restore_transform_quota_hold(
            run_id,
            &hold.tenant_id,
            &hold.quota_scope,
            hold.reserved_concurrency,
            compute_seconds,
            hold.claim_generation,
        );
    };
    let admission = crate::chisei::tenant_quota::TenantQuotaAdmission {
        reserved_compute_seconds: hold.reserved_compute_seconds,
        reserved_concurrency: hold.reserved_concurrency,
        ..crate::chisei::tenant_quota::TenantQuotaAdmission::from_hold(
            &hold.tenant_id,
            &hold.quota_scope,
            &format!("transform-claim:{run_id}"),
        )
    };
    let gate = transform_quota_gate(runtime)?;
    if let Err(error) = gate.settle_compute(&admission, settle_to.unwrap_or(0)) {
        restore(hold.reserved_compute_seconds);
        return Err(map_quota_error(error));
    }
    if hold.reserved_concurrency
        && let Err(error) =
            crate::composition::transform_run_admission::complete_transform_run(&gate, &admission)
    {
        restore(0);
        return Err(map_quota_error(error));
    }
    Ok(())
}

/// Whole seconds the finished run measured, rounded up, or the hold's
/// reservation when the run recorded no measurement.
fn measured_compute_seconds(
    service: &SekaiServiceImpl,
    run_id: &str,
    hold: &crate::db::governed_transform::TransformQuotaHold,
) -> Result<i32, Status> {
    let measured = service
        .db
        .runtime()
        .transform_run_finish(run_id)
        .map_err(Status::internal)?
        .and_then(|(_, compute_ms)| compute_ms)
        .map(|ms| i32::try_from(ms.max(0).saturating_add(999) / 1000).unwrap_or(i32::MAX));
    Ok(measured.unwrap_or(hold.reserved_compute_seconds))
}

fn record_tenant_transform_usage(
    db: &crate::db::runtime_db::RuntimeDb,
    tenant_id: Option<&str>,
    run: &crate::sekai::governed_transform::TransformRun,
    actor: &str,
    completed_at_ms: i64,
) -> Result<bool, Status> {
    let Some(tenant_id) = tenant_id else {
        return Ok(true);
    };
    match crate::composition::transform_run_admission::record_transform_usage(
        db,
        tenant_id,
        run,
        actor,
        completed_at_ms,
    ) {
        Ok(_) => Ok(true),
        Err(_) => {
            // The run is already durable. Leave the pending row so a later
            // tick can meter it; do not fail the caller for usage persist.
            Ok(false)
        }
    }
}

fn ack_transform_usage_pending(
    db: &crate::db::runtime_db::RuntimeDb,
    run_id: &str,
) -> Result<(), Status> {
    db.take_transform_usage_pending(run_id)
        .map(|_| ())
        .map_err(Status::internal)
}

fn load_transform_run_or_preview(
    service: &SekaiServiceImpl,
    run_id: &str,
) -> Result<crate::sekai::governed_transform::TransformRun, Status> {
    if let Some(run) = service
        .db
        .runtime()
        .get_governed_transform_run(run_id)
        .map_err(Status::internal)?
    {
        return Ok(run);
    }
    if !crate::sekai::governed_transform::is_preview_id(run_id) {
        return Err(Status::not_found("transform run not found"));
    }
    let transform = service
        .db
        .runtime()
        .admitted_isolated_transform(run_id)
        .map_err(transform_work_status)?
        .ok_or_else(|| Status::not_found("admitted transform not found"))?;
    Ok(crate::sekai::governed_transform::TransformRun {
        input_versions: Default::default(),
        run_id: run_id.to_string(),
        namespace: transform.namespace,
        transform_id: transform.transform_id,
        definition_digest: transform.definition_digest,
        input_digest: String::new(),
        output_digest: String::new(),
        last_input_row_id: 0,
        incremental: false,
        quarantined: false,
        quality_rule: String::new(),
        rows_in: 0,
        rows_out: 0,
        lineage_parent: String::new(),
        created_at_ms: 0,
        markings_in: String::new(),
        markings_out: String::new(),
        profile: crate::sekai::governed_transform::ISOLATED_CLASS.into(),
        engine: String::new(),
        runtime_image: String::new(),
        dispatch_status: String::new(),
        trigger_cause: String::new(),
        trigger_ref: String::new(),
        input_partitions: Vec::new(),
        output_partitions: Vec::new(),
    })
}

pub(super) fn preview_column_allowlist(
    service: &SekaiServiceImpl,
    dataset: &crate::sekai::dataset::Dataset,
) -> Result<Option<Vec<String>>, Status> {
    preview_column_allowlist_for(
        service,
        dataset,
        &DatasetAuthorization {
            binding: None,
            policy: None,
            policy_resolved: false,
        },
    )
}

fn preview_column_allowlist_for(
    service: &SekaiServiceImpl,
    dataset: &crate::sekai::dataset::Dataset,
    access: &DatasetAuthorization,
) -> Result<Option<Vec<String>>, Status> {
    if dataset.object_id.is_empty() {
        return Ok(None);
    }
    let fetched_object;
    let object = match access.binding.as_ref() {
        Some(object) => object,
        None => {
            fetched_object = match service
                .db
                .runtime()
                .get_object(&dataset.object_id)
                .map_err(Status::internal)?
            {
                Some(object) => object,
                None => return Ok(None),
            };
            &fetched_object
        }
    };
    let fetched_policy;
    let policy = if access.policy_resolved {
        access.policy.as_ref()
    } else {
        fetched_policy = service
            .db
            .runtime()
            .active_object_policy(&object.namespace, &object.kind)
            .map_err(|error| {
                if error.starts_with("object_security_denied") {
                    Status::permission_denied("access denied")
                } else {
                    Status::unavailable("object authorization unavailable")
                }
            })?;
        fetched_policy.as_ref()
    };
    let Some(policy) = policy else {
        return Ok(None);
    };
    if !policy.property_grants_enforced() {
        return Ok(None);
    }
    Ok(Some(
        dataset
            .columns
            .iter()
            .map(|column| column.name.clone())
            .filter(|name| {
                policy.allows_property_access(
                    name,
                    crate::sekai::object_security::PropertyGrantAccess::Read,
                )
            })
            .collect(),
    ))
}

fn preview_transform_status(error: String) -> Status {
    if error == crate::sekai::governed_transform::PREVIEW_ROW_CAP
        || error == crate::sekai::transform_engine::BUDGET_TIME
        || error == crate::sekai::transform_engine::BUDGET_MEMORY
    {
        Status::failed_precondition(error)
    } else {
        transform_work_status(error)
    }
}

fn transform_work_status(error: String) -> Status {
    if error == crate::sekai::governed_transform::STALE_TRANSFORM_CLAIM
        || error == crate::sekai::governed_transform::STALE_TRANSFORM_ADMISSION
        || error == crate::sekai::governed_transform::TRANSFORM_DEFINITION_CHANGED
        || error == crate::sekai::governed_transform::PREVIEW_ROW_CAP
        || error == crate::sekai::transform_engine::BUDGET_TIME
        || error == crate::sekai::transform_engine::BUDGET_MEMORY
    {
        Status::failed_precondition(error)
    } else if error == crate::sekai::governed_transform::TRANSFORM_DIGEST_MISMATCH
        || error.contains("required")
    {
        Status::invalid_argument(error)
    } else if error.contains("not found") {
        Status::not_found(error)
    } else {
        Status::internal(error)
    }
}

fn to_proto_transform_work(
    work: &crate::sekai::governed_transform::TransformWork,
) -> TransformWork {
    TransformWork {
        run_id: work.run_id.clone(),
        namespace: work.namespace.clone(),
        transform_id: work.transform_id.clone(),
        definition_digest: work.definition_digest.clone(),
        engine: work.engine.clone(),
        runtime_image: work.runtime_image.clone(),
        status: work.status.clone(),
        claim_owner: work.claim_owner.clone(),
        claim_generation: work.claim_generation,
        fencing_token: work.fencing_token.clone(),
        claim_expires_at_ms: work.claim_expires_at_ms,
        lease_expiries: work.lease_expiries,
        created_at_ms: work.created_at_ms,
        tenant_id: work.tenant_id.clone(),
    }
}

fn to_proto_transform(
    transform: &crate::sekai::governed_transform::GovernedTransform,
) -> GovernedTransform {
    GovernedTransform {
        contract_version: transform.contract_version.clone(),
        namespace: transform.namespace.clone(),
        transform_id: transform.transform_id.clone(),
        input_dataset_id: transform.input_dataset_id.clone(),
        output_dataset_id: transform.output_dataset_id.clone(),
        steps: transform
            .steps
            .iter()
            .map(|step| TransformStep {
                kind: step.kind.clone(),
                column: step.column.clone(),
                op: step.op.clone(),
                value: step.value.clone(),
                columns: step.columns.clone(),
            })
            .collect(),
        quality_rule: transform.quality_rule.clone(),
        definition_digest: transform.definition_digest.clone(),
        profile: if transform.is_isolated_process() {
            crate::sekai::governed_transform::ISOLATED_CLASS.into()
        } else if transform.is_analytical() {
            crate::sekai::governed_transform::ANALYTICAL_CLASS.into()
        } else {
            String::new()
        },
        inputs: transform
            .isolated_process
            .as_ref()
            .map(|spec| spec.inputs.as_slice())
            .or_else(|| {
                transform
                    .analytical
                    .as_ref()
                    .map(|spec| spec.inputs.as_slice())
            })
            .unwrap_or(&[])
            .iter()
            .map(|input| TransformInput {
                alias: input.alias.clone(),
                dataset_id: input.dataset_id.clone(),
                object_set: input.object_set.clone(),
            })
            .collect(),
        sql: transform
            .analytical
            .as_ref()
            .map(|spec| spec.sql.clone())
            .unwrap_or_default(),
        memory_limit_bytes: transform
            .analytical
            .as_ref()
            .map(|spec| spec.memory_limit_bytes)
            .unwrap_or(0),
        time_limit_ms: transform
            .analytical
            .as_ref()
            .map(|spec| spec.time_limit_ms)
            .unwrap_or(0),
        engine: transform
            .isolated_process
            .as_ref()
            .map(|spec| spec.engine.clone())
            .unwrap_or_default(),
        runtime_image: transform
            .isolated_process
            .as_ref()
            .map(|spec| spec.runtime_image.clone())
            .unwrap_or_default(),
        schedule_every_ms: transform
            .schedule
            .as_ref()
            .map(|schedule| schedule.every_ms)
            .unwrap_or(0),
        trigger_on_input_commit: transform
            .trigger
            .as_ref()
            .is_some_and(|trigger| trigger.on_input_commit),
        trigger_debounce_ms: transform
            .trigger
            .as_ref()
            .map(|trigger| trigger.debounce_ms)
            .unwrap_or(0),
        requires: transform
            .isolated_process
            .as_ref()
            .map(|spec| super::transform_placement_rpc::labels_to_proto(&spec.requires))
            .unwrap_or_default(),
        code: transform
            .isolated_process
            .as_ref()
            .map(|spec| spec.code.clone())
            .unwrap_or_default(),
        model_inputs: transform
            .isolated_process
            .iter()
            .flat_map(|spec| &spec.model_inputs)
            .map(|(name, version_id)| TransformModelInput {
                name: name.clone(),
                version_id: version_id.clone(),
            })
            .collect(),
        model_outputs: transform
            .isolated_process
            .iter()
            .flat_map(|spec| spec.model_outputs.iter().cloned())
            .collect(),
        llm_step: transform
            .isolated_process
            .as_ref()
            .and_then(|spec| spec.llm_step.as_ref())
            .map(|step| TransformLlmStep {
                model: step.model.clone(),
                output_column: step.output_column.clone(),
                output_type: step.output_type.as_str().into(),
            }),
    }
}

fn from_proto_analytical(
    proto: &GovernedTransform,
) -> Option<crate::sekai::governed_transform::AnalyticalSpec> {
    let profile = proto.profile.trim().to_ascii_lowercase();
    if profile == crate::sekai::governed_transform::ISOLATED_CLASS {
        return None;
    }
    let has_spec = profile == crate::sekai::governed_transform::ANALYTICAL_CLASS
        || !proto.sql.trim().is_empty()
        || proto.memory_limit_bytes != 0
        || proto.time_limit_ms != 0
        || (profile != crate::sekai::governed_transform::ISOLATED_CLASS
            && !proto.inputs.is_empty()
            && proto.engine.trim().is_empty()
            && proto.runtime_image.trim().is_empty());
    if !has_spec {
        return None;
    }
    Some(crate::sekai::governed_transform::AnalyticalSpec {
        inputs: proto
            .inputs
            .iter()
            .map(|input| crate::sekai::governed_transform::TransformInput {
                alias: input.alias.clone(),
                dataset_id: input.dataset_id.clone(),
                object_set: input.object_set.clone(),
            })
            .collect(),
        sql: proto.sql.clone(),
        memory_limit_bytes: proto.memory_limit_bytes,
        time_limit_ms: proto.time_limit_ms,
    })
}

/// Placement `requires` belongs to the isolated-process profile only: on any
/// other profile it is refused rather than dropped.
fn from_proto_isolated(
    proto: &GovernedTransform,
) -> Result<Option<crate::sekai::governed_transform::IsolatedProcessSpec>, Status> {
    let profile = proto.profile.trim().to_ascii_lowercase();
    let has_spec = profile != crate::sekai::governed_transform::ANALYTICAL_CLASS
        && (profile == crate::sekai::governed_transform::ISOLATED_CLASS
            || !proto.engine.trim().is_empty()
            || !proto.runtime_image.trim().is_empty());
    if !has_spec {
        if !proto.requires.is_empty() {
            return Err(Status::invalid_argument(
                "requires applies only to the isolated_process profile",
            ));
        }
        if !proto.code.is_empty() {
            return Err(Status::invalid_argument(
                "code applies only to the isolated_process profile",
            ));
        }
        if !proto.model_inputs.is_empty() {
            return Err(Status::invalid_argument(
                "model_inputs apply only to the isolated_process profile",
            ));
        }
        if !proto.model_outputs.is_empty() {
            return Err(Status::invalid_argument(
                "model_outputs apply only to the isolated_process profile",
            ));
        }
        if proto.llm_step.is_some() {
            return Err(Status::invalid_argument(
                "llm_step applies only to the isolated_process profile",
            ));
        }
        return Ok(None);
    }
    // The engine needs something to run (#1605).
    if proto.code.trim().is_empty() {
        return Err(Status::invalid_argument(
            "an isolated_process transform requires code for its engine",
        ));
    }
    Ok(Some(
        crate::sekai::governed_transform::IsolatedProcessSpec {
            engine: proto.engine.clone(),
            runtime_image: proto.runtime_image.clone(),
            inputs: proto
                .inputs
                .iter()
                .map(|input| crate::sekai::governed_transform::TransformInput {
                    alias: input.alias.clone(),
                    dataset_id: input.dataset_id.clone(),
                    object_set: input.object_set.clone(),
                })
                .collect(),
            requires: super::transform_placement_rpc::labels_from_proto(
                "requires",
                &proto.requires,
            )?,
            code: proto.code.clone(),
            model_inputs: model_inputs_from_proto(&proto.model_inputs)?,
            model_outputs: model_outputs_from_proto(&proto.model_outputs)?,
            llm_step: proto
                .llm_step
                .as_ref()
                .map(llm_step_from_proto)
                .transpose()?,
        },
    ))
}

/// A model step with a known output type; an unknown type is refused.
fn llm_step_from_proto(
    step: &TransformLlmStep,
) -> Result<sekai_types::transform_llm_step::LlmRowStep, Status> {
    use sekai_types::transform_llm_step::{LlmOutputType, LlmRowStep};
    Ok(LlmRowStep {
        model: step.model.clone(),
        output_column: step.output_column.clone(),
        output_type: LlmOutputType::parse_name(&step.output_type).ok_or_else(|| {
            Status::invalid_argument(
                "llm_step.output_type must be string, integer, number or boolean",
            )
        })?,
    })
}

/// Model output names; a repeated name is refused rather than collapsed.
fn model_outputs_from_proto(
    names: &[String],
) -> Result<std::collections::BTreeSet<String>, Status> {
    let mut outputs = std::collections::BTreeSet::new();
    for name in names {
        if !outputs.insert(name.trim().to_string()) {
            return Err(Status::invalid_argument(
                "model output names must be unique",
            ));
        }
    }
    Ok(outputs)
}

/// Model inputs by name; a repeated name is refused rather than collapsed.
fn model_inputs_from_proto(
    inputs: &[TransformModelInput],
) -> Result<std::collections::BTreeMap<String, String>, Status> {
    let mut pins = std::collections::BTreeMap::new();
    for input in inputs {
        if pins
            .insert(input.name.trim().to_string(), input.version_id.clone())
            .is_some()
        {
            return Err(Status::invalid_argument("model input names must be unique"));
        }
    }
    Ok(pins)
}

pub(super) fn caller_can_read_run_datasets(
    service: &SekaiServiceImpl,
    principals: &[String],
    run: &crate::sekai::governed_transform::TransformRun,
) -> bool {
    // An ad-hoc run (ADR 0138) has no catalog definition; its inputs are
    // the datasets it pinned and its output is its scratch dataset.
    let dataset_ids: Vec<String> =
        if run.trigger_cause == crate::sekai::adhoc_transform::TRANSFORM_TRIGGER_ADHOC {
            run.input_versions
                .keys()
                // A pin key names an object set unless a dataset, made
                // before the prefix was reserved, holds that id.
                .filter(|key| {
                    !crate::sekai::object_set_input::is_pin_key(key)
                        || !matches!(service.db.runtime().get_dataset(key), Ok(None))
                })
                .cloned()
                .chain([run.transform_id.clone()])
                .collect()
        } else {
            match catalog_run_datasets(service, run) {
                Some(dataset_ids) => dataset_ids,
                None => return false,
            }
        };
    for dataset_id in dataset_ids {
        let Ok(Some(dataset)) = service.db.runtime().get_dataset(&dataset_id) else {
            return false;
        };
        if check_dataset_access(
            service.db.runtime(),
            &service.security,
            principals,
            &dataset,
            false,
        )
        .is_err()
        {
            return false;
        }
    }
    true
}

/// The input and output datasets of a run's catalog definition, when the
/// definition the run used is still the stored one.
fn catalog_run_datasets(
    service: &SekaiServiceImpl,
    run: &crate::sekai::governed_transform::TransformRun,
) -> Option<Vec<String>> {
    let transform = if run.profile == crate::sekai::governed_transform::ISOLATED_CLASS {
        service
            .db
            .runtime()
            .admitted_isolated_transform(&run.run_id)
            .ok()
            .flatten()
    } else {
        service
            .db
            .runtime()
            .get_governed_transform(&run.namespace, &run.transform_id)
            .ok()
            .flatten()
    }?;
    if transform.definition_digest != run.definition_digest {
        return None;
    }
    let mut dataset_ids: Vec<String> = transform
        .input_bindings()
        .into_iter()
        .map(|(_, dataset_id)| dataset_id)
        .collect();
    dataset_ids.push(transform.output_dataset_id);
    Some(dataset_ids)
}

fn to_proto_partition(
    partition: &crate::sekai::governed_transform::TransformPartition,
    reveal_partition_keys: bool,
) -> TransformPartition {
    let identity = if reveal_partition_keys {
        partition.partition_key.clone()
    } else {
        crate::sekai::governed_transform::REDACTED_PARTITION_IDENTITY.into()
    };
    TransformPartition {
        partition_key: identity.clone(),
        digest: if reveal_partition_keys {
            partition.digest.clone()
        } else {
            identity
        },
        rows: partition.rows,
    }
}

/// `proto` with what the run's side records hold: the refusal of a refused
/// run (#1701), and when a finished run finished and how long it computed
/// (#1651).
fn with_run_outcome(
    service: &SekaiServiceImpl,
    run: &crate::sekai::governed_transform::TransformRun,
    mut proto: TransformRun,
) -> Result<TransformRun, Status> {
    if run.dispatch_status == crate::sekai::governed_transform::TRANSFORM_RUN_REFUSED {
        proto.refusal = service
            .db
            .runtime()
            .transform_run_refusal(&run.run_id)
            .map_err(Status::internal)?
            .map(|refusal| TransformRunRefusal {
                code: refusal.code,
                details: refusal.details.into_iter().collect(),
            });
    }
    if let Some((finished_at_ms, compute_ms)) = service
        .db
        .runtime()
        .transform_run_finish(&run.run_id)
        .map_err(Status::internal)?
    {
        proto.finished_at_ms = Some(finished_at_ms);
        proto.compute_seconds = compute_ms.map(|ms| ms as f64 / 1000.0);
    }
    if let Some(position) = service
        .db
        .runtime()
        .transform_queue_position(&run.run_id)
        .map_err(Status::internal)?
    {
        proto.queue = Some(TransformRunQueue {
            reason: crate::sekai::governed_transform::TRANSFORM_QUEUE_CONCURRENCY.into(),
            position,
        });
    }
    proto.quota_breaches = reported_quota_breaches(service, &run.run_id)?;
    Ok(proto)
}

/// The limits report-only claims of `run_id` would have applied, from the
/// `tenant_quota_report_only` decisions they recorded (ADR 0168). Several
/// reasons for one scope and metric read as one breach.
fn reported_quota_breaches(
    service: &SekaiServiceImpl,
    run_id: &str,
) -> Result<Vec<TransformRunQuotaBreach>, Status> {
    let decisions = service
        .quota_runtime()
        .list_decisions(&crate::chisei::decision_ledger::DecisionFilter {
            action: Some(crate::chisei::tenant_quota::QUOTA_REPORT_ONLY_ACTION.into()),
            target_id: Some(claim_run_key(run_id)),
            ..Default::default()
        })
        .map_err(Status::internal)?;
    let breaches: std::collections::BTreeSet<_> = decisions
        .into_iter()
        .map(|mut decision| {
            let mut take = |key: &str| decision.evidence.remove(key).unwrap_or_default();
            (take("scope_id"), take("metric"), take("would"))
        })
        .collect();
    Ok(breaches
        .into_iter()
        .map(|(scope_id, metric, would)| TransformRunQuotaBreach {
            scope_id,
            metric,
            would,
        })
        .collect())
}

fn to_proto_transform_run(
    run: &crate::sekai::governed_transform::TransformRun,
    reveal_partition_keys: bool,
) -> TransformRun {
    TransformRun {
        run_id: run.run_id.clone(),
        namespace: run.namespace.clone(),
        transform_id: run.transform_id.clone(),
        definition_digest: run.definition_digest.clone(),
        input_digest: run.input_digest.clone(),
        output_digest: run.output_digest.clone(),
        last_input_row_id: run.last_input_row_id,
        incremental: run.incremental,
        quarantined: run.quarantined,
        quality_rule: run.quality_rule.clone(),
        rows_in: run.rows_in,
        rows_out: run.rows_out,
        lineage_parent: run.lineage_parent.clone(),
        created_at_ms: run.created_at_ms,
        markings_in: run.markings_in.clone(),
        markings_out: run.markings_out.clone(),
        profile: run.profile.clone(),
        engine: run.engine.clone(),
        runtime_image: run.runtime_image.clone(),
        dispatch_status: run.dispatch_status.clone(),
        trigger_cause: run.trigger_cause.clone(),
        trigger_ref: run.trigger_ref.clone(),
        input_partitions: run
            .input_partitions
            .iter()
            .map(|partition| to_proto_partition(partition, reveal_partition_keys))
            .collect(),
        output_partitions: run
            .output_partitions
            .iter()
            .map(|partition| to_proto_partition(partition, reveal_partition_keys))
            .collect(),
        refusal: None,
        finished_at_ms: None,
        compute_seconds: None,
        input_versions: run.input_versions.clone().into_iter().collect(),
        queue: None,
        quota_breaches: Vec::new(),
    }
}

pub(super) async fn tick_governed_transforms(
    service: &SekaiServiceImpl,
    req: Request<TickGovernedTransformsRequest>,
) -> Result<Response<TickGovernedTransformsResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let actor = principals.first().cloned().unwrap_or_default();
    let now_ms = {
        let requested = req.into_inner().now_ms;
        if requested > 0 {
            requested
        } else {
            now_millis()
        }
    };
    let runs = run_schedule_tick(service, now_ms, &actor).await?;
    let runs = runs
        .iter()
        .map(|run| {
            let reveal = caller_can_read_run_datasets(service, &principals, run);
            with_run_outcome(service, run, to_proto_transform_run(run, reveal))
        })
        .collect::<Result<_, Status>>()?;
    Ok(Response::new(TickGovernedTransformsResponse { runs }))
}

/// Code of a scheduled or triggered run refused because the principal it
/// runs as no longer holds what publishing it needed (#3580). Its `reason`
/// detail names the failed check.
const RUN_AS_REFUSED: &str = "run_as_refused";

/// The principal scheduled and triggered runs of `transform` run as: the
/// one recorded by its put (ADR 0140, #3580), or `None`, in which case they
/// run as they always have.
fn run_as_principal(
    runtime: &crate::db::runtime_db::RuntimeDb,
    transform: &crate::sekai::governed_transform::GovernedTransform,
) -> Result<Option<(String, String)>, Status> {
    runtime
        .transform_reader(&transform.namespace, &transform.transform_id)
        .map_err(Status::internal)
}

/// Checks, at run time and from live facts, that the principal a scheduled
/// or triggered run of `transform` runs as still holds what a scoped put of
/// it needed (#3580): membership of tenant `tenant_id` and namespace write
/// through the identity extension, the tenant's namespace write, and read of
/// every input and the output. `None` admits the run, also when no principal
/// is recorded. Every failure, an unavailable extension included, refuses
/// the run; only a store failure is an error, which fails the tick visibly.
fn run_as_refusal(
    service: &SekaiServiceImpl,
    transform: &crate::sekai::governed_transform::GovernedTransform,
    tenant_id: &str,
) -> Result<Option<crate::enterprise::IsolatedProcessRefusal>, Status> {
    use crate::enterprise::DelegatorApplyRefusal;
    let runtime = service.db.runtime();
    let Some((principal, digest)) = run_as_principal(runtime, transform)? else {
        return Ok(None);
    };
    let refusal = |reason: &str| {
        Some(crate::enterprise::IsolatedProcessRefusal {
            code: RUN_AS_REFUSED.into(),
            details: [("reason".to_string(), reason.to_string())].into(),
        })
    };
    // The record names the definition it was put with; one without a tenant
    // cannot be checked against one.
    if digest != transform.definition_digest || tenant_id.trim().is_empty() {
        return Ok(refusal("stale"));
    }
    let Ok(state) = crate::sekai::delegating_principal::current_delegating_principal_state(
        runtime,
        &principal,
        &transform.namespace,
        crate::enterprise::NamespaceAction::Write,
    ) else {
        return Ok(refusal("unverified"));
    };
    if let Err(refused) =
        crate::enterprise::revalidate_delegating_principal(Some(&principal), state)
    {
        return Ok(refusal(match refused {
            DelegatorApplyRefusal::Disabled => "disabled",
            DelegatorApplyRefusal::NotMember => "not_member",
            _ => "grant_missing",
        }));
    }
    // The put-time checks, with the recorded principal standing in for the
    // session it no longer has.
    let mut context = crate::enterprise::AuthenticatedContext::machine(
        crate::enterprise::AuthenticatedPrincipal {
            subject: principal.clone(),
            credential_id: format!("run-as:{tenant_id}:{principal}"),
        },
    );
    context.tenant = Some(crate::enterprise::TenantContext {
        tenant_id: tenant_id.into(),
        subject: principal.clone(),
    });
    let principals = [principal];
    let checked = |result: Result<(), Status>, reason: &str| match result {
        Ok(()) => Ok(None),
        Err(status) if status.code() == tonic::Code::Internal => Err(status),
        Err(_) => Ok(refusal(reason)),
    };
    let namespace =
        enforce_namespace_tenant_context(runtime, Some(&context), &transform.namespace, true)
            .and_then(|()| check_team_namespace(runtime, &principals, &transform.namespace, true));
    if let Some(refused) = checked(namespace, "namespace_denied")? {
        return Ok(Some(refused));
    }
    let reads = authorize_transform_dataset_reads(service, &principals, Some(&context), transform)
        .and_then(|()| {
            super::model_version_rpc::authorize_model_inputs(service, &principals, transform)
        });
    checked(reads, "dataset_unreadable")
}

/// Records the refusal of a due owned in-process run and adds the refused
/// run to `runs`, unless another plane already ran or refused it.
fn refuse_due_run(
    runtime: &crate::db::runtime_db::RuntimeDb,
    item: &crate::sekai::governed_transform::DueOwnedInProcessTransform,
    now_ms: i64,
    refusal: &crate::enterprise::IsolatedProcessRefusal,
    runs: &mut Vec<crate::sekai::governed_transform::TransformRun>,
) -> Result<(), Status> {
    if let Some(run) = runtime
        .refuse_due_owned_in_process_transform(
            &item.namespace,
            &item.transform_id,
            now_ms,
            &item.tenant_id,
            refusal,
        )
        .map_err(Status::internal)?
    {
        runs.push(run);
    }
    Ok(())
}

/// One pass of the schedule graph at `now_ms`, acting as `actor`: due
/// transform runs, export schedules, agent wakes, the scratch sweep,
/// quota releases, pending usage, and the health, Source and scheduled
/// Action binding members.
/// The `TickGovernedTransforms` RPC and the background schedule tick on
/// every replica both call it. Each step claims or keys its due work in
/// the store, so replicas ticking at once do each due bucket once.
/// Returns the transform runs admitted.
pub(crate) async fn run_schedule_tick(
    service: &SekaiServiceImpl,
    now_ms: i64,
    actor: &str,
) -> Result<Vec<crate::sekai::governed_transform::TransformRun>, Status> {
    let actor = actor.to_string();
    let runtime = service.db.runtime();
    let quota = service.quota_runtime();
    let mut runs = runtime
        .tick_governed_transforms(now_ms)
        .map_err(Status::internal)?;
    let export_service = service.clone();
    tokio::task::spawn_blocking(move || export_service.tick_export_schedules(now_ms))
        .await
        .map_err(|_| Status::internal("export schedule tick failed"))?
        .map_err(Status::internal)?;
    // Schedule and change wakes of site agent instances share this tick
    // (ADR 0137).
    let wake_service = service.clone();
    let wake_actor = actor.clone();
    tokio::task::spawn_blocking(move || {
        crate::sekai::agent_wake::tick(wake_service.db.runtime(), now_ms, &wake_actor)?;
        wake_service.tick_change_wakes(now_ms, &wake_actor)
    })
    .await
    .map_err(|_| Status::internal("agent wake tick failed"))?
    .map_err(Status::internal)?;
    // Expired ad-hoc scratch outputs leave on the same tick (ADR 0138).
    let sweep_service = service.clone();
    tokio::task::spawn_blocking(move || {
        crate::sekai::adhoc_transform::sweep(
            sweep_service.db.runtime(),
            now_ms,
            crate::sekai::adhoc_transform::SWEEP_BATCH,
        )
    })
    .await
    .map_err(|_| Status::internal("scratch sweep failed"))?
    .map_err(Status::internal)?;
    let gate = transform_quota_gate(quota.clone())?;
    for (run_id, _, _, generation) in runtime
        .list_retryable_quota_holds()
        .map_err(Status::internal)?
    {
        if let Err(_status) =
            release_retryable_transform_quota(runtime, quota.clone(), &run_id, generation)
        {
            continue;
        }
    }
    for (run_id, tenant_id, completed_at_ms) in runtime
        .list_transform_usage_pending()
        .map_err(Status::internal)?
    {
        let Some(run) = runtime
            .get_governed_transform_run(&run_id)
            .map_err(Status::internal)?
        else {
            let _ = runtime.take_transform_usage_pending(&run_id);
            continue;
        };
        if record_tenant_transform_usage(
            quota.as_ref(),
            Some(tenant_id.as_str()),
            &run,
            &actor,
            completed_at_ms,
        )? {
            ack_transform_usage_pending(runtime, &run_id)?;
        }
    }
    for item in runtime
        .list_due_owned_in_process_transforms(now_ms)
        .map_err(Status::internal)?
    {
        let Some(transform) = runtime
            .get_governed_transform(&item.namespace, &item.transform_id)
            .map_err(Status::internal)?
        else {
            continue;
        };
        let runs_as = run_as_principal(runtime, &transform)?.is_some();
        if let Some(refusal) = run_as_refusal(service, &transform, &item.tenant_id)? {
            refuse_due_run(runtime, &item, now_ms, &refusal, &mut runs)?;
            continue;
        }
        let owner = crate::provider_credentials::tenant_context(&item.tenant_id, "local");
        let admission = tenant_transform_admission(
            quota.as_ref(),
            &gate,
            Some(&owner),
            &item.namespace,
            &format!(
                "transform-tick:{}:{}:{}:{}",
                item.namespace, item.transform_id, item.cause, item.cause_ref
            ),
            0,
            false,
        )?;
        let held = match admission {
            Ok(held) => held,
            // A run that runs as its publisher is refused, visibly, on a
            // spent budget, as an interactive run is (#3580). A full
            // concurrency limit, and any other owned run, waits for a later
            // tick.
            Err(error) => {
                match crate::composition::transform_run_admission::refusal_budget_exhausted(&error)
                {
                    Some(refusal) if runs_as => {
                        refuse_due_run(runtime, &item, now_ms, &refusal, &mut runs)?;
                        continue;
                    }
                    _ => match map_quota_error(error) {
                        status if status.code() == tonic::Code::ResourceExhausted => continue,
                        status => return Err(status),
                    },
                }
            }
        };
        match runtime.commit_due_owned_in_process_transform(
            &item.namespace,
            &item.transform_id,
            now_ms,
            &item.tenant_id,
        ) {
            Ok(Some(run)) => {
                let recorded = record_tenant_transform_usage(
                    quota.as_ref(),
                    Some(item.tenant_id.as_str()),
                    &run,
                    &actor,
                    now_ms,
                );
                release_tenant_transform(runtime, &gate, &run.run_id, held.as_ref())?;
                if recorded? {
                    ack_transform_usage_pending(runtime, &run.run_id)?;
                }
                runs.push(run);
            }
            Ok(None) => abandon_tenant_transform(runtime, &gate, held.as_ref())?,
            Err(error) => {
                abandon_tenant_transform(runtime, &gate, held.as_ref())?;
                return Err(Status::internal(error));
            }
        }
    }
    // Scheduled dataset health checks (#2187), ontology health snapshots
    // (#2192) and Source syncs (ADR 0148) join the same graph. Last, and all
    // always run, so a failing member fails the tick visibly without holding
    // back other work.
    let health_runtime = runtime.clone();
    let datasets =
        tokio::task::spawn_blocking(move || health_runtime.tick_dataset_health_checks(now_ms))
            .await
            .map_err(|_| Status::internal("dataset health tick failed"))?
            .map_err(Status::internal);
    let sync_runtime = runtime.clone();
    let sources =
        tokio::task::spawn_blocking(move || crate::sekai::source_sync::tick(&sync_runtime, now_ms))
            .await
            .map_err(|_| Status::internal("source sync tick failed"))?
            .map_err(Status::internal);
    // Expired discovery requests and their samples leave too (#3091).
    let discovery_runtime = runtime.clone();
    let discoveries = tokio::task::spawn_blocking(move || {
        crate::sekai::source_discovery::sweep(&discovery_runtime, now_ms)
    })
    .await
    .map_err(|_| Status::internal("source discovery sweep failed"))?
    .map_err(Status::internal);
    let ontology =
        super::ontology_health_rpc::tick_ontology_health_schedules(service, now_ms).await;
    // Scheduled Action bindings (#3033).
    let binding_service = service.clone();
    let bindings =
        tokio::task::spawn_blocking(move || binding_service.tick_scheduled_action_bindings(now_ms))
            .await
            .map_err(|_| Status::internal("action binding tick failed"))?
            .map_err(Status::internal);
    datasets?;
    sources?;
    discoveries?;
    ontology?;
    bindings?;
    Ok(runs)
}

pub(super) async fn get_transform_output_state(
    service: &SekaiServiceImpl,
    req: Request<GetTransformOutputStateRequest>,
) -> Result<Response<GetTransformOutputStateResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let input = req.into_inner();
    check_team_namespace(service.db.runtime(), &principals, &input.namespace, false)?;
    let state = service
        .db
        .runtime()
        .get_transform_output_state(&input.namespace, &input.dataset_id)
        .map_err(Status::internal)?;
    Ok(Response::new(GetTransformOutputStateResponse {
        state: state.map(|state| TransformOutputState {
            namespace: state.namespace,
            dataset_id: state.dataset_id,
            freshness: state.freshness,
            upstream_version: state.upstream_version,
            blocked_run_id: state.blocked_run_id,
            updated_at_ms: state.updated_at_ms,
        }),
    }))
}

pub(super) async fn cancel_governed_transform_run(
    service: &SekaiServiceImpl,
    req: Request<CancelGovernedTransformRunRequest>,
) -> Result<Response<CancelGovernedTransformRunResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let run_id = req.into_inner().run_id;
    let prior = service
        .db
        .runtime()
        .get_governed_transform_run(&run_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("governed transform run not found"))?;
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &prior.namespace,
            true,
        )?;
    }
    let run = service
        .db
        .runtime()
        .cancel_governed_transform_run(&run_id, now_millis())
        .map_err(|error| {
            if error.contains("not found") {
                Status::not_found(error)
            } else {
                Status::internal(error)
            }
        })?;
    release_claimed_transform_quota(
        service.db.runtime(),
        service.quota_runtime(),
        &run.run_id,
        None,
        false,
    )?;
    Ok(Response::new(CancelGovernedTransformRunResponse {
        run: Some(with_run_outcome(
            service,
            &run,
            to_proto_transform_run(
                &run,
                caller_can_read_run_datasets(service, &principals, &run),
            ),
        )?),
    }))
}

fn map_document_error(error: String) -> Status {
    use crate::sekai::document::{
        DOCUMENT_HELD, DOCUMENT_UNAVAILABLE, FORMAT_UNSUPPORTED, REVISION_UNSUPPORTED,
    };
    if error == DOCUMENT_UNAVAILABLE {
        Status::not_found(error)
    } else if error == DOCUMENT_HELD || error == FORMAT_UNSUPPORTED || error == REVISION_UNSUPPORTED
    {
        Status::failed_precondition(error)
    } else {
        Status::invalid_argument(error)
    }
}

fn caller_actor(principals: &[String]) -> Result<&str, Status> {
    require_authenticated(principals)?;
    principals
        .first()
        .map(String::as_str)
        .ok_or_else(|| Status::unauthenticated("principal required"))
}

fn from_proto_content_ref(proto: ContentReference) -> crate::sekai::document::ContentReference {
    crate::sekai::document::ContentReference {
        scheme: proto.scheme,
        digest: proto.digest,
        media_type: proto.media_type,
        byte_length: proto.byte_length,
        media_reference: proto.media_reference,
    }
}

fn to_proto_content_ref(reference: &crate::sekai::document::ContentReference) -> ContentReference {
    ContentReference {
        scheme: reference.scheme.clone(),
        digest: reference.digest.clone(),
        media_type: reference.media_type.clone(),
        byte_length: reference.byte_length,
        media_reference: reference.media_reference.clone(),
    }
}

fn from_proto_admission(
    proto: GovernedDocumentAdmission,
) -> Result<crate::sekai::document::DocumentAdmission, Status> {
    let content_ref = proto
        .content_ref
        .map(from_proto_content_ref)
        .ok_or_else(|| Status::invalid_argument("content_ref required"))?;
    Ok(crate::sekai::document::DocumentAdmission {
        contract_version: proto.contract_version,
        document_id: proto.document_id,
        namespace: proto.namespace,
        owner: proto.owner,
        type_revision: proto.type_revision,
        purpose: proto.purpose,
        classification: proto.classification,
        title: proto.title,
        metadata: proto.metadata.into_iter().collect(),
        content_ref,
        content_digest: proto.content_digest,
        expires_at_ms: proto.expires_at_ms,
        hold_id: proto.hold_id,
        hold_reason: proto.hold_reason,
    })
}

fn to_proto_document(document: &crate::sekai::document::GovernedDocument) -> GovernedDocument {
    GovernedDocument {
        contract_version: document.contract_version.clone(),
        document_id: document.document_id.clone(),
        namespace: document.namespace.clone(),
        owner: document.owner.clone(),
        type_revision: document.type_revision.clone(),
        purpose: document.purpose.clone(),
        classification: document.classification.clone(),
        title: document.title.clone(),
        metadata: document.metadata.clone().into_iter().collect(),
        content_ref: Some(to_proto_content_ref(&document.content_ref)),
        content_digest: document.content_digest.clone(),
        expires_at_ms: document.expires_at_ms,
        hold_id: document.hold_id.clone(),
        hold_reason: document.hold_reason.clone(),
        admitted_by: document.admitted_by.clone(),
        admitted_at_ms: document.admitted_at_ms,
        deleted_at_ms: document.deleted_at_ms,
    }
}

fn from_proto_attachment(
    proto: DocumentRenditionAttachment,
) -> Result<crate::sekai::document::RenditionAttachment, Status> {
    let content_ref = proto
        .content_ref
        .map(from_proto_content_ref)
        .ok_or_else(|| Status::invalid_argument("content_ref required"))?;
    Ok(crate::sekai::document::RenditionAttachment {
        namespace: proto.namespace,
        document_id: proto.document_id,
        rendition_id: proto.rendition_id,
        class: proto.class,
        parent_content_digest: proto.parent_content_digest,
        content_ref,
        extractor_id: proto.extractor_id,
        extractor_profile_digest: proto.extractor_profile_digest,
    })
}

fn to_proto_rendition(rendition: &crate::sekai::document::DocumentRendition) -> DocumentRendition {
    DocumentRendition {
        namespace: rendition.namespace.clone(),
        document_id: rendition.document_id.clone(),
        rendition_id: rendition.rendition_id.clone(),
        class: rendition.class.clone(),
        parent_content_digest: rendition.parent_content_digest.clone(),
        content_ref: Some(to_proto_content_ref(&rendition.content_ref)),
        extractor_id: rendition.extractor_id.clone(),
        extractor_profile_digest: rendition.extractor_profile_digest.clone(),
        attached_by: rendition.attached_by.clone(),
        attached_at_ms: rendition.attached_at_ms,
    }
}

fn to_proto_document_view(view: crate::sekai::document::DocumentView) -> DocumentView {
    let has_metadata = view.metadata.is_some();
    let has_renditions = view.renditions.is_some();
    DocumentView {
        contract_version: view.contract_version,
        document_id: view.document_id,
        namespace: view.namespace,
        type_revision: view.type_revision,
        lifecycle: view.lifecycle,
        definition_digest: view.definition_digest,
        content_ref: view.content_ref.as_ref().map(to_proto_content_ref),
        title: view.title,
        metadata: view.metadata.unwrap_or_default().into_iter().collect(),
        purpose: view.purpose,
        classification: view.classification,
        expires_at_ms: view.expires_at_ms,
        hold_id: view.hold_id,
        renditions: view
            .renditions
            .unwrap_or_default()
            .iter()
            .map(to_proto_rendition)
            .collect(),
        has_metadata,
        has_renditions,
    }
}

/// Namespace authorization for a document RPC: the sequence object writes
/// and `Search` run (tenant context and service-principal scope, shared
/// space, then team-namespace membership), before the store is touched.
fn authorize_document_namespace<T: 'static>(
    service: &SekaiServiceImpl,
    req: &Request<T>,
    principals: &[String],
    namespace: &str,
    write: bool,
) -> Result<(), Status> {
    let db = service.db.runtime();
    let tenant_context = request_tenant_context(db, req)?;
    enforce_collaboration_namespace(db, tenant_context.as_ref(), namespace, write)?;
    check_team_namespace(db, principals, namespace, write)
}

pub(super) async fn admit_governed_document(
    service: &SekaiServiceImpl,
    req: Request<AdmitGovernedDocumentRequest>,
) -> Result<Response<AdmitGovernedDocumentResponse>, Status> {
    let principals = caller_principals(&req);
    let actor = caller_actor(&principals)?;
    let namespace = req
        .get_ref()
        .document
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("document required"))?
        .namespace
        .clone();
    authorize_document_namespace(service, &req, &principals, &namespace, true)?;
    let admission = from_proto_admission(
        req.get_ref()
            .document
            .clone()
            .ok_or_else(|| Status::invalid_argument("document required"))?,
    )?;
    if admission.content_ref.bound_media().is_some() {
        let prepared = crate::sekai::document::prepare_admission(
            service.db.runtime(),
            actor,
            &admission,
            now_millis(),
        )
        .map_err(map_document_error)?;
        super::media_upload_rpc::bind_document_media(
            service,
            &req,
            &prepared.namespace,
            &prepared.content_ref,
            &prepared.classification,
            &crate::sekai::media_upload::MediaBinding {
                document_id: prepared.document_id,
                rendition_id: String::new(),
                bound_at_ms: 0,
            },
        )?;
    }
    let admitted = crate::sekai::document::admit_document(
        service.db.runtime(),
        actor,
        &admission,
        now_millis(),
    )
    .map_err(map_document_error)?;
    Ok(Response::new(AdmitGovernedDocumentResponse {
        document: Some(to_proto_document(&admitted)),
    }))
}

pub(super) async fn attach_governed_document_rendition(
    service: &SekaiServiceImpl,
    req: Request<AttachGovernedDocumentRenditionRequest>,
) -> Result<Response<AttachGovernedDocumentRenditionResponse>, Status> {
    let principals = caller_principals(&req);
    let actor = caller_actor(&principals)?;
    let namespace = req
        .get_ref()
        .rendition
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("rendition required"))?
        .namespace
        .clone();
    authorize_document_namespace(service, &req, &principals, &namespace, true)?;
    let attachment = from_proto_attachment(
        req.get_ref()
            .rendition
            .clone()
            .ok_or_else(|| Status::invalid_argument("rendition required"))?,
    )?;
    if attachment.content_ref.bound_media().is_some() {
        let (document, prepared) = crate::sekai::document::prepare_rendition(
            service.db.runtime(),
            actor,
            &attachment,
            now_millis(),
        )
        .map_err(map_document_error)?;
        super::media_upload_rpc::bind_document_media(
            service,
            &req,
            &document.namespace,
            &prepared.content_ref,
            &document.classification,
            &crate::sekai::media_upload::MediaBinding {
                document_id: prepared.document_id,
                rendition_id: prepared.rendition_id,
                bound_at_ms: 0,
            },
        )?;
    }
    let attached = crate::sekai::document::attach_rendition(
        service.db.runtime(),
        actor,
        &attachment,
        now_millis(),
    )
    .map_err(map_document_error)?;
    Ok(Response::new(AttachGovernedDocumentRenditionResponse {
        rendition: Some(to_proto_rendition(&attached)),
    }))
}

pub(super) async fn get_governed_document(
    service: &SekaiServiceImpl,
    req: Request<GetGovernedDocumentRequest>,
) -> Result<Response<GetGovernedDocumentResponse>, Status> {
    let principals = caller_principals(&req);
    let actor = caller_actor(&principals)?;
    authorize_document_namespace(service, &req, &principals, &req.get_ref().namespace, false)?;
    let input = req.into_inner();
    let view = crate::sekai::document::retrieve_document(
        service.db.runtime(),
        actor,
        &crate::sekai::document::DocumentRetrieve {
            namespace: input.namespace,
            document_id: input.document_id,
            purpose: (!input.purpose.is_empty()).then_some(input.purpose),
            fields: input.fields,
            classification_ceiling: (!input.classification_ceiling.is_empty())
                .then_some(input.classification_ceiling),
        },
        now_millis(),
    )
    .map_err(map_document_error)?;
    Ok(Response::new(GetGovernedDocumentResponse {
        view: Some(to_proto_document_view(view)),
    }))
}

pub(super) async fn hold_governed_document(
    service: &SekaiServiceImpl,
    req: Request<HoldGovernedDocumentRequest>,
) -> Result<Response<HoldGovernedDocumentResponse>, Status> {
    let principals = caller_principals(&req);
    let actor = caller_actor(&principals)?;
    authorize_document_namespace(service, &req, &principals, &req.get_ref().namespace, true)?;
    let input = req.into_inner();
    let document = crate::sekai::document::place_hold(
        service.db.runtime(),
        actor,
        &input.namespace,
        &input.document_id,
        &input.hold_id,
        &input.reason,
        now_millis(),
    )
    .map_err(map_document_error)?;
    Ok(Response::new(HoldGovernedDocumentResponse {
        document: Some(to_proto_document(&document)),
    }))
}

pub(super) async fn release_governed_document_hold(
    service: &SekaiServiceImpl,
    req: Request<ReleaseGovernedDocumentHoldRequest>,
) -> Result<Response<ReleaseGovernedDocumentHoldResponse>, Status> {
    let principals = caller_principals(&req);
    let actor = caller_actor(&principals)?;
    authorize_document_namespace(service, &req, &principals, &req.get_ref().namespace, true)?;
    let input = req.into_inner();
    let document = crate::sekai::document::release_hold(
        service.db.runtime(),
        actor,
        &input.namespace,
        &input.document_id,
        &input.hold_id,
        now_millis(),
    )
    .map_err(map_document_error)?;
    Ok(Response::new(ReleaseGovernedDocumentHoldResponse {
        document: Some(to_proto_document(&document)),
    }))
}

pub(super) async fn expire_governed_document(
    service: &SekaiServiceImpl,
    req: Request<ExpireGovernedDocumentRequest>,
) -> Result<Response<ExpireGovernedDocumentResponse>, Status> {
    let principals = caller_principals(&req);
    let actor = caller_actor(&principals)?;
    authorize_document_namespace(service, &req, &principals, &req.get_ref().namespace, true)?;
    let input = req.into_inner();
    let document = crate::sekai::document::expire_document(
        service.db.runtime(),
        actor,
        &input.namespace,
        &input.document_id,
        now_millis(),
    )
    .map_err(map_document_error)?;
    Ok(Response::new(ExpireGovernedDocumentResponse {
        document: Some(to_proto_document(&document)),
    }))
}

pub(super) async fn delete_governed_document(
    service: &SekaiServiceImpl,
    req: Request<DeleteGovernedDocumentRequest>,
) -> Result<Response<DeleteGovernedDocumentResponse>, Status> {
    let principals = caller_principals(&req);
    let actor = caller_actor(&principals)?;
    authorize_document_namespace(service, &req, &principals, &req.get_ref().namespace, true)?;
    let input = req.into_inner();
    let document = crate::sekai::document::delete_document(
        service.db.runtime(),
        actor,
        &input.namespace,
        &input.document_id,
        now_millis(),
    )
    .map_err(map_document_error)?;
    Ok(Response::new(DeleteGovernedDocumentResponse {
        document: Some(to_proto_document(&document)),
    }))
}

// Dataset branches (ADR 0119). The tenant always comes from the caller's
// authenticated context; another tenant's branch reads as missing.

pub(super) fn branch_status(error: String) -> Status {
    use crate::sekai::dataset_branch as branch;
    match error.as_str() {
        branch::BRANCH_NOT_FOUND | branch::PROPOSAL_NOT_FOUND => Status::not_found(error),
        branch::BRANCH_EXISTS => Status::already_exists(error),
        branch::BRANCH_NAME_INVALID => Status::invalid_argument(error),
        branch::PROPOSAL_SELF_MERGE => Status::permission_denied(error),
        branch::PROPOSAL_NOT_OPEN
        | branch::PROPOSAL_STALE_PARENT
        | branch::PROPOSAL_STALE_BRANCH
        | branch::PROPOSAL_ATTACHED
        | branch::BRANCH_RUN_ISOLATED
        | branch::BRANCH_RUN_RAISES_MARKING => Status::failed_precondition(error),
        _ if error.starts_with("branch run") => Status::failed_precondition(error),
        _ => map_dataset_version_error(error),
    }
}

pub(super) fn context_tenant(context: Option<&RequestEnterpriseContext>) -> String {
    context
        .and_then(|context| context.tenant.as_ref())
        .map(|tenant| tenant.tenant_id.clone())
        .unwrap_or_default()
}

/// Whether the caller may read `attachment`, a dataset branch proposal
/// attached to a definition proposal (#2222): the read check of every dataset
/// branch read, in the tenant the proposal was pinned in. A refusal or a
/// missing dataset hides it; a store failure stays an error.
pub(super) fn attached_dataset_proposal_readable(
    service: &SekaiServiceImpl,
    principals: &[String],
    context: Option<&RequestEnterpriseContext>,
    attachment: &definition_proposal_domain::DatasetProposalAttachment,
) -> Result<bool, Status> {
    if attachment.tenant != context_tenant(context) {
        return Ok(false);
    }
    let Some(dataset) = service
        .db
        .runtime()
        .get_dataset(&attachment.dataset_id)
        .map_err(Status::internal)?
    else {
        return Ok(false);
    };
    match authorize_dataset(service, principals, context, &dataset, false) {
        Ok(()) => Ok(true),
        Err(status)
            if matches!(
                status.code(),
                tonic::Code::Internal | tonic::Code::Unavailable
            ) =>
        {
            Err(status)
        }
        Err(_) => Ok(false),
    }
}

/// The caller's tenant once it may write every dataset in `dataset_ids`:
/// attaching a dataset branch proposal to a definition proposal, or merging
/// one that attaches it (#2199). A missing dataset reads as unavailable.
pub(super) fn authorize_attached_datasets<'a>(
    service: &SekaiServiceImpl,
    principals: &[String],
    context: Option<&RequestEnterpriseContext>,
    dataset_ids: impl IntoIterator<Item = &'a str>,
) -> Result<String, Status> {
    for dataset_id in dataset_ids {
        let dataset = service
            .db
            .runtime()
            .get_dataset(dataset_id)
            .map_err(Status::internal)?
            .ok_or_else(|| Status::not_found("definition resource unavailable"))?;
        authorize_dataset(service, principals, context, &dataset, true)?;
    }
    Ok(context_tenant(context))
}

/// The caller, its tenant, and the dataset after the read or write check.
pub(super) fn branch_caller<T: 'static>(
    service: &SekaiServiceImpl,
    req: &Request<T>,
    dataset_id: &str,
    write: bool,
) -> Result<(String, String), Status> {
    let principals = caller_principals(req);
    require_authenticated(&principals)?;
    let context = request_tenant_context(service.db.runtime(), req)?;
    let tenant = context_tenant(context.as_ref());
    let dataset = service
        .db
        .runtime()
        .get_dataset(dataset_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("dataset not found"))?;
    let access = authorize_dataset_access(service, &principals, context.as_ref(), &dataset, write)?;
    // An MCP session reaches only datasets bound in its namespace; any other
    // dataset looks absent, even one the principal may use over gRPC.
    if let Some(session) = SekaiServiceImpl::mcp_session_namespace(req)
        && access
            .binding
            .as_ref()
            .is_none_or(|binding| binding.namespace != session)
    {
        return Err(Status::not_found("dataset not found"));
    }
    let actor = principals
        .first()
        .cloned()
        .ok_or_else(|| Status::unauthenticated("principal required"))?;
    Ok((actor, tenant))
}

fn to_proto_branch(branch: crate::sekai::dataset_branch::DatasetBranch) -> DatasetBranch {
    DatasetBranch {
        dataset_id: branch.dataset_id,
        name: branch.name,
        base_version_id: branch.base_version_id,
        written: branch.written,
        created_by: branch.created_by,
        created_at_ms: branch.created_at_ms,
    }
}

fn to_proto_proposal(
    proposal: crate::sekai::dataset_branch::DatasetBranchProposal,
) -> DatasetBranchProposal {
    DatasetBranchProposal {
        id: proposal.id,
        dataset_id: proposal.dataset_id,
        branch: proposal.branch,
        parent_version_id: proposal.parent_version_id,
        branch_digest: proposal.branch_digest,
        proposer: proposal.proposer,
        status: proposal.status,
        merged_by: proposal.merged_by,
        merged_version_id: proposal.merged_version_id,
        receipt_id: proposal.receipt_id,
        created_at_ms: proposal.created_at_ms,
        merged_at_ms: proposal.merged_at_ms,
    }
}

use crate::sekai::dataset_branch::BUNDLE_BRANCH_PREFIX;

fn refuse_reserved_branch_name(name: &str) -> Result<(), Status> {
    if name.starts_with(BUNDLE_BRANCH_PREFIX) {
        return Err(Status::invalid_argument(format!(
            "dataset branch names starting with {BUNDLE_BRANCH_PREFIX} are reserved for change bundle dry runs"
        )));
    }
    Ok(())
}

pub(super) async fn create_dataset_branch(
    service: &SekaiServiceImpl,
    req: Request<CreateDatasetBranchRequest>,
) -> Result<Response<CreateDatasetBranchResponse>, Status> {
    let dataset_id = req.get_ref().dataset_id.clone();
    refuse_reserved_branch_name(&req.get_ref().name)?;
    let (actor, tenant) = branch_caller(service, &req, &dataset_id, true)?;
    let inner = req.into_inner();
    let branch = service
        .db
        .runtime()
        .create_dataset_branch(&crate::sekai::dataset_branch::CreateDatasetBranch {
            dataset_id,
            name: inner.name,
            from_version_id: inner.from_version_id,
            actor,
            tenant,
        })
        .map_err(branch_status)?;
    Ok(Response::new(CreateDatasetBranchResponse {
        branch: Some(to_proto_branch(branch)),
    }))
}

pub(super) async fn list_dataset_branches(
    service: &SekaiServiceImpl,
    req: Request<ListDatasetBranchesRequest>,
) -> Result<Response<ListDatasetBranchesResponse>, Status> {
    let dataset_id = req.get_ref().dataset_id.clone();
    let (_, tenant) = branch_caller(service, &req, &dataset_id, false)?;
    let branches = service
        .db
        .runtime()
        .list_dataset_branches(&dataset_id)
        .map_err(branch_status)?
        .into_iter()
        .filter(|branch| branch.tenant == tenant)
        .map(to_proto_branch)
        .collect();
    Ok(Response::new(ListDatasetBranchesResponse { branches }))
}

pub(super) async fn delete_dataset_branch(
    service: &SekaiServiceImpl,
    req: Request<DeleteDatasetBranchRequest>,
) -> Result<Response<DeleteDatasetBranchResponse>, Status> {
    let dataset_id = req.get_ref().dataset_id.clone();
    let (_, tenant) = branch_caller(service, &req, &dataset_id, true)?;
    let name = req.into_inner().name;
    service
        .db
        .runtime()
        .delete_dataset_branch(&dataset_id, &name, &tenant)
        .map_err(branch_status)?;
    Ok(Response::new(DeleteDatasetBranchResponse {}))
}

pub(super) async fn compare_dataset_branch(
    service: &SekaiServiceImpl,
    req: Request<CompareDatasetBranchRequest>,
) -> Result<Response<CompareDatasetBranchResponse>, Status> {
    let dataset_id = req.get_ref().dataset_id.clone();
    let (_, tenant) = branch_caller(service, &req, &dataset_id, false)?;
    let name = req.into_inner().name;
    let diff = service
        .db
        .runtime()
        .compare_dataset_branch(&dataset_id, &name, &tenant)
        .map_err(branch_status)?;
    Ok(Response::new(CompareDatasetBranchResponse {
        columns_added: diff.columns_added,
        columns_removed: diff.columns_removed,
        parent_rows: diff.parent_rows,
        branch_rows: diff.branch_rows,
        parent_digest: diff.parent_digest,
        branch_digest: diff.branch_digest,
    }))
}

pub(super) async fn propose_dataset_branch_merge(
    service: &SekaiServiceImpl,
    req: Request<ProposeDatasetBranchMergeRequest>,
) -> Result<Response<ProposeDatasetBranchMergeResponse>, Status> {
    let dataset_id = req.get_ref().dataset_id.clone();
    // A dry-run branch is a preview: applying a bundle is a later, governed
    // step, and its copied fields carry no classification to merge under.
    if req.get_ref().name.starts_with(BUNDLE_BRANCH_PREFIX) {
        return Err(Status::failed_precondition(
            "definition change bundle dry-run branches are not merged",
        ));
    }
    let (actor, tenant) = branch_caller(service, &req, &dataset_id, true)?;
    let proposal = service
        .db
        .runtime()
        .propose_dataset_branch(&crate::sekai::dataset_branch::ProposeDatasetBranch {
            expected_incarnation: None,
            dataset_id,
            branch: req.into_inner().name,
            actor,
            tenant,
        })
        .map_err(branch_status)?;
    Ok(Response::new(ProposeDatasetBranchMergeResponse {
        proposal: Some(to_proto_proposal(proposal)),
    }))
}

pub(super) async fn merge_dataset_branch(
    service: &SekaiServiceImpl,
    req: Request<MergeDatasetBranchRequest>,
) -> Result<Response<MergeDatasetBranchResponse>, Status> {
    let dataset_id = req.get_ref().dataset_id.clone();
    let (actor, tenant) = branch_caller(service, &req, &dataset_id, true)?;
    let inner = req.into_inner();
    if let Ok(proposal) = service
        .db
        .runtime()
        .get_dataset_branch_proposal(&dataset_id, &inner.proposal_id)
    {
        refuse_bundle_branch_merge(&proposal)?;
    }
    let proposal = service
        .db
        .runtime()
        .merge_dataset_branch(&crate::sekai::dataset_branch::MergeDatasetBranch {
            dataset_id,
            proposal_id: inner.proposal_id,
            actor,
            tenant,
            reason: inner.reason,
        })
        .map_err(branch_status)?;
    Ok(Response::new(MergeDatasetBranchResponse {
        proposal: Some(to_proto_proposal(proposal)),
    }))
}

/// A bundle branch merges only through its approved definition proposal,
/// which checks the bundle's column rules at the merge.
fn refuse_bundle_branch_merge(
    proposal: &crate::sekai::dataset_branch::DatasetBranchProposal,
) -> Result<(), Status> {
    if proposal.branch.starts_with(BUNDLE_BRANCH_PREFIX) {
        return Err(Status::failed_precondition(
            "definition change bundle branches merge only through ApplyDefinitionChangeBundle",
        ));
    }
    Ok(())
}

/// Whether `principals` may merge the open `proposal` of a dataset bound in
/// `namespace` through `MergeDatasetBranch`, by its checks before freshness:
/// write access to the dataset, not a change-bundle branch, not `attached`
/// to an open definition proposal, and [`check_mergeable`] (another
/// principal, the same tenant). A refusal is `false`; a store failure is an
/// error. Used by the pending-decision listing (#2203).
///
/// [`check_mergeable`]: crate::db::dataset_branch::check_mergeable
pub(super) fn may_merge_dataset_proposal(
    service: &SekaiServiceImpl,
    principals: &[String],
    context: Option<&RequestEnterpriseContext>,
    namespace: &str,
    proposal: &crate::sekai::dataset_branch::DatasetBranchProposal,
    attached: bool,
) -> Result<bool, Status> {
    let Some(actor) = principals.first() else {
        return Ok(false);
    };
    if attached || refuse_bundle_branch_merge(proposal).is_err() {
        return Ok(false);
    }
    let request = crate::sekai::dataset_branch::MergeDatasetBranch {
        dataset_id: proposal.dataset_id.clone(),
        proposal_id: proposal.id.clone(),
        actor: actor.clone(),
        tenant: context_tenant(context),
        reason: String::new(),
    };
    if crate::db::dataset_branch::check_mergeable(proposal, &request).is_err() {
        return Ok(false);
    }
    let Some(dataset) = service
        .db
        .runtime()
        .get_dataset(&proposal.dataset_id)
        .map_err(Status::internal)?
    else {
        return Ok(false);
    };
    match authorize_dataset_access(service, principals, context, &dataset, true) {
        Ok(access) => Ok(access
            .binding
            .is_some_and(|binding| binding.namespace == namespace)),
        Err(status)
            if matches!(
                status.code(),
                tonic::Code::Internal | tonic::Code::Unavailable
            ) =>
        {
            Err(status)
        }
        Err(_) => Ok(false),
    }
}

/// Admitted like a parent run (credential admin, namespace tenant, transform
/// quota gate). A successful run keeps its request charge; a branch run
/// leaves no run receipt, so no usage row is recorded.
pub(super) async fn run_governed_transform_on_branch(
    service: &SekaiServiceImpl,
    req: Request<RunGovernedTransformOnBranchRequest>,
) -> Result<Response<RunGovernedTransformOnBranchResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let actor = principals.first().cloned().unwrap_or_default();
    let input = req.into_inner();
    refuse_reserved_branch_name(&input.branch)?;
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(
            service.db.runtime(),
            Some(context),
            &input.namespace,
            true,
        )?;
    }
    // Charge the caller's tenant, or for a tenantless operator the stored
    // quota owner, as a parent run does. Branch ownership stays with the
    // caller's tenant.
    let owner_ctx = if tenant_context
        .as_ref()
        .and_then(|context| context.tenant.as_ref())
        .is_some()
    {
        tenant_context.clone()
    } else {
        match service
            .db
            .runtime()
            .transform_quota_owner(&input.namespace, &input.transform_id)
            .map_err(Status::internal)?
        {
            Some(tenant_id) => Some(crate::provider_credentials::tenant_context(
                &tenant_id, "local",
            )),
            None => tenant_context.clone(),
        }
    };
    let quota = service.quota_runtime();
    let gate = transform_quota_gate(quota.clone())?;
    let admission_id = format!(
        "transform-branch-run:{}:{}:{}:{}",
        input.namespace,
        input.transform_id,
        input.branch,
        now_millis()
    );
    let held = admit_tenant_transform(
        quota.as_ref(),
        &gate,
        owner_ctx.as_ref(),
        &input.namespace,
        &admission_id,
        false,
    )?;
    let result = service.db.runtime().run_governed_transform_on_branch(
        &input.namespace,
        &input.transform_id,
        &input.branch,
        &actor,
        &context_tenant(tenant_context.as_ref()),
        now_millis(),
    );
    // A run that wrote its branch keeps its request charge; a failed one is
    // refunded.
    let run = match result {
        Ok(run) => {
            release_tenant_transform(service.db.runtime(), &gate, &admission_id, held.as_ref())?;
            run
        }
        Err(error) => {
            abandon_tenant_transform(service.db.runtime(), &gate, held.as_ref())?;
            return Err(branch_status(error));
        }
    };
    Ok(Response::new(RunGovernedTransformOnBranchResponse {
        output_dataset_id: run.output_dataset_id,
        rows_written: run.rows_written,
        branch_inputs: run.branch_inputs,
        markings_out: run.markings_out,
    }))
}

/// What a replay or shadow was admitted with.
struct ReplayAdmission {
    stored: crate::sekai::governed_transform::GovernedTransform,
    actor: String,
    tenant: String,
    owner_ctx: Option<crate::enterprise::AuthenticatedContext>,
}

/// Admit a replay of `namespace`/`transform_id`, as stored or as
/// `definition_json`, like a branch run (credential admin, namespace
/// tenant); the caller must read every input, the stored and candidate
/// alike, and write the output, where the replay branch is created. The
/// owner context is whom the transform quota gate charges.
fn admit_replay<T: 'static>(
    service: &SekaiServiceImpl,
    req: &Request<T>,
    namespace: &str,
    transform_id: &str,
    definition_json: &str,
) -> Result<ReplayAdmission, Status> {
    let principals = caller_principals(req);
    require_authenticated(&principals)?;
    require_credential_admin(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), req)?;
    if let Some(context) = tenant_context.as_ref() {
        enforce_namespace_tenant_context(service.db.runtime(), Some(context), namespace, true)?;
    }
    let stored = service
        .db
        .runtime()
        .get_governed_transform(namespace, transform_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("governed transform not found"))?;
    let transform = crate::db::transform_replay::candidate_or_stored(&stored, definition_json)
        .map_err(Status::invalid_argument)?;
    let mut readable: Vec<String> = stored
        .input_bindings()
        .into_iter()
        .chain(transform.input_bindings())
        .map(|(_, dataset_id)| dataset_id)
        .collect();
    readable.sort();
    readable.dedup();
    for dataset_id in &readable {
        branch_caller(service, req, dataset_id, false)?;
    }
    let (actor, tenant) = branch_caller(service, req, &transform.output_dataset_id, true)?;
    // The run, its branch and the diff samples carry whole rows, including
    // fields of older versions; property read grants are not applied to
    // them, so any dataset under enforced grants is refused.
    for dataset_id in readable.iter().chain([&transform.output_dataset_id]) {
        let dataset = service
            .db
            .runtime()
            .get_dataset(dataset_id)
            .map_err(Status::internal)?
            .ok_or_else(|| Status::not_found("dataset not found"))?;
        if preview_column_allowlist(service, &dataset)?.is_some() {
            return Err(Status::failed_precondition(
                crate::sekai::transform_replay::REPLAY_PROPERTY_RESTRICTED,
            ));
        }
    }
    let owner_ctx = if tenant_context
        .as_ref()
        .and_then(|context| context.tenant.as_ref())
        .is_some()
    {
        tenant_context.clone()
    } else {
        match service
            .db
            .runtime()
            .transform_quota_owner(namespace, transform_id)
            .map_err(Status::internal)?
        {
            Some(tenant_id) => Some(crate::provider_credentials::tenant_context(
                &tenant_id, "local",
            )),
            None => tenant_context.clone(),
        }
    };
    Ok(ReplayAdmission {
        stored,
        actor,
        tenant,
        owner_ctx,
    })
}

/// Run `work` under one transform quota admission for `owner_ctx`: kept on
/// success, given back on failure.
fn with_transform_quota<R>(
    service: &SekaiServiceImpl,
    owner_ctx: Option<&crate::enterprise::AuthenticatedContext>,
    namespace: &str,
    admission_id: String,
    work: impl FnOnce() -> Result<R, String>,
) -> Result<R, Status> {
    let quota = service.quota_runtime();
    let gate = transform_quota_gate(quota.clone())?;
    let held = admit_tenant_transform(
        quota.as_ref(),
        &gate,
        owner_ctx,
        namespace,
        &admission_id,
        false,
    )?;
    match work() {
        Ok(result) => {
            release_tenant_transform(service.db.runtime(), &gate, &admission_id, held.as_ref())?;
            Ok(result)
        }
        Err(error) => {
            abandon_tenant_transform(service.db.runtime(), &gate, held.as_ref())?;
            Err(branch_status(error))
        }
    }
}

/// Replay a transform over pinned input versions (#1585), admitted as
/// [`admit_replay`] says.
pub(super) async fn replay_governed_transform(
    service: &SekaiServiceImpl,
    req: Request<ReplayGovernedTransformRequest>,
) -> Result<Response<ReplayGovernedTransformResponse>, Status> {
    let input = req.get_ref().clone();
    let admission = admit_replay(
        service,
        &req,
        &input.namespace,
        &input.transform_id,
        &input.definition_json,
    )?;
    let input_versions: std::collections::BTreeMap<String, String> =
        input.input_versions.into_iter().collect();
    // Pinned object sets are read back and re-authorized for the caller.
    let object_sets = service.replay_object_sets(
        &admission.stored,
        &input_versions,
        input.as_of_ms,
        &caller_principals(&req),
        request_tenant_context(service.db.runtime(), &req)?.as_ref(),
    )?;
    let admission_id = format!(
        "transform-replay:{}:{}:{}",
        input.namespace,
        input.transform_id,
        uuid::Uuid::new_v4()
    );
    let replay = with_transform_quota(
        service,
        admission.owner_ctx.as_ref(),
        &input.namespace.clone(),
        admission_id,
        || {
            service
                .db
                .runtime()
                .replay_governed_transform_with_object_sets(
                    &crate::sekai::transform_replay::ReplayTransform {
                        namespace: input.namespace,
                        transform_id: input.transform_id,
                        input_versions,
                        as_of_ms: input.as_of_ms,
                        definition_json: input.definition_json,
                        baseline_version_id: input.baseline_version_id,
                        key_column: input.key_column,
                        // The definition whose inputs and output were checked.
                        expected_definition_digest: admission.stored.definition_digest.clone(),
                        actor: admission.actor,
                        tenant: admission.tenant,
                    },
                    &object_sets,
                    now_millis(),
                )
        },
    )?;
    Ok(Response::new(ReplayGovernedTransformResponse {
        replay: Some(to_proto_replay(replay)),
    }))
}

/// Shadow a candidate revision against the active one (#1795): admitted as
/// a replay of the candidate, under one transform quota admission for all
/// the runs it replays.
pub(super) async fn shadow_governed_transform(
    service: &SekaiServiceImpl,
    req: Request<ShadowGovernedTransformRequest>,
) -> Result<Response<ShadowGovernedTransformResponse>, Status> {
    let input = req.get_ref().clone();
    if input.definition_json.trim().is_empty() {
        return Err(Status::invalid_argument(
            crate::sekai::transform_shadow::SHADOW_NEEDS_CANDIDATE,
        ));
    }
    let admission = admit_replay(
        service,
        &req,
        &input.namespace,
        &input.transform_id,
        &input.definition_json,
    )?;
    let admission_id = format!(
        "transform-shadow:{}:{}:{}",
        input.namespace,
        input.transform_id,
        uuid::Uuid::new_v4()
    );
    let report = with_transform_quota(
        service,
        admission.owner_ctx.as_ref(),
        &input.namespace.clone(),
        admission_id,
        || {
            service.db.runtime().shadow_governed_transform(
                &crate::sekai::transform_shadow::ShadowTransform {
                    namespace: input.namespace,
                    transform_id: input.transform_id,
                    definition_json: input.definition_json,
                    run_ids: input.run_ids,
                    limit: input.limit as usize,
                    key_column: input.key_column,
                    expected_definition_digest: admission.stored.definition_digest.clone(),
                    require_for_promotion: input.require_for_promotion,
                    actor: admission.actor,
                    tenant: admission.tenant,
                },
                now_millis(),
            )
        },
    )?;
    Ok(Response::new(ShadowGovernedTransformResponse {
        report: Some(to_proto_shadow_report(report)),
    }))
}

fn to_proto_shadow_report(
    report: crate::sekai::transform_shadow::TransformShadowReport,
) -> TransformShadowReport {
    TransformShadowReport {
        namespace: report.namespace,
        transform_id: report.transform_id,
        active_definition_digest: report.active_definition_digest,
        candidate_definition_digest: report.candidate_definition_digest,
        runs: report
            .runs
            .into_iter()
            .map(|run| ShadowRunComparison {
                run_id: run.run_id,
                replay_id: run.replay_id,
                branch: run.branch,
                baseline_version_id: run.baseline_version_id,
                skipped: run.skipped,
                rows_compared: run.rows_compared,
                rows_matched: run.rows_matched,
                rows_added: run.rows_added,
                rows_removed: run.rows_removed,
                rows_changed: run.rows_changed,
                changed_keys: run.changed_keys,
                active_compute_ms: run.active_compute_ms,
                active_latency_ms: run.active_latency_ms,
                shadow_ms: run.shadow_ms,
            })
            .collect(),
        runs_compared: report.runs_compared,
        rows_compared: report.rows_compared,
        rows_matched: report.rows_matched,
        rows_added: report.rows_added,
        rows_removed: report.rows_removed,
        rows_changed: report.rows_changed,
        match_rate: report.match_rate,
        samples: report
            .samples
            .into_iter()
            .map(|sample| ShadowRowSample {
                run_id: sample.run_id,
                change: Some(to_proto_row_change(sample.change)),
            })
            .collect(),
        active_compute_ms: report.active_compute_ms,
        shadow_compute_ms: report.shadow_compute_ms,
        active_latency_ms: report.active_latency_ms,
        shadow_latency_ms: report.shadow_latency_ms,
        id: report.id,
        candidate_member_digest: report.candidate_member_digest,
        passing: report.passing,
    }
}

fn to_proto_row_change(change: crate::sekai::transform_replay::ReplayRowChange) -> ReplayRowChange {
    ReplayRowChange {
        key: change.key,
        before: change.before.into_iter().collect(),
        after: change.after.into_iter().collect(),
    }
}

/// A replay record, for a caller of its tenant who may read its output and
/// every input; another tenant's reads as missing.
pub(super) async fn get_transform_replay(
    service: &SekaiServiceImpl,
    req: Request<GetTransformReplayRequest>,
) -> Result<Response<GetTransformReplayResponse>, Status> {
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let missing = || Status::not_found(crate::sekai::transform_replay::REPLAY_NOT_FOUND);
    let replay = service
        .db
        .runtime()
        .get_transform_replay(&req.get_ref().id)
        .map_err(Status::internal)?
        .ok_or_else(missing)?;
    let (_, tenant) = branch_caller(service, &req, &replay.output_dataset_id, false)?;
    if tenant != replay.tenant {
        return Err(missing());
    }
    for input in &replay.inputs {
        branch_caller(service, &req, &input.dataset_id, false)?;
    }
    Ok(Response::new(GetTransformReplayResponse {
        replay: Some(to_proto_replay(replay)),
    }))
}

fn to_proto_replay(replay: crate::sekai::transform_replay::TransformReplay) -> TransformReplay {
    let reproduced = replay.diff.reproduced();
    let diff = replay.diff;
    TransformReplay {
        id: replay.id,
        namespace: replay.namespace,
        transform_id: replay.transform_id,
        output_dataset_id: replay.output_dataset_id,
        branch: replay.branch,
        inputs: replay
            .inputs
            .into_iter()
            .map(|input| ReplayInput {
                alias: input.alias,
                dataset_id: input.dataset_id,
                version_id: input.version_id,
                rows: input.rows,
                digest: input.digest,
                columns: input.columns,
            })
            .collect(),
        definition_digest: replay.definition_digest,
        candidate: replay.candidate,
        engine_version: replay.engine_version,
        as_of_ms: replay.as_of_ms,
        baseline_version_id: replay.baseline_version_id,
        non_deterministic: replay.non_deterministic,
        markings_out: replay.markings_out,
        output_digest: replay.output_digest,
        diff: Some(ReplayDiff {
            key_column: diff.key_column,
            columns_added: diff.columns_added,
            columns_removed: diff.columns_removed,
            baseline_rows: diff.baseline_rows,
            replay_rows: diff.replay_rows,
            baseline_digest: diff.baseline_digest,
            replay_digest: diff.replay_digest,
            rows_added: diff.rows_added,
            rows_removed: diff.rows_removed,
            rows_changed: diff.rows_changed,
            changed_keys: diff.changed_keys,
            samples: diff.samples.into_iter().map(to_proto_row_change).collect(),
            reproduced,
        }),
        downstream: replay
            .downstream
            .into_iter()
            .map(|impact| ReplayDownstream {
                dataset_id: impact.dataset_id,
                via_transform: impact.via_transform,
                object_types: impact.object_types,
            })
            .collect(),
        actor: replay.actor,
        created_at_ms: replay.created_at_ms,
    }
}

/// Dry run of a definition change bundle's backfill (#1692, ADR 0125): per
/// object type with a backfill and a backing dataset, the backfill runs on a
/// branch named for the bundle digest, forked from the dataset's latest
/// version, never on the dataset itself. The branch rows are a pure function
/// of the bundle and the fork, so a rerun, a retry after a crash, or a
/// concurrent call converges on the same rows.
pub(super) async fn dry_run_definition_change_bundle(
    service: &SekaiServiceImpl,
    req: Request<DryRunDefinitionChangeBundleRequest>,
) -> Result<Response<DryRunDefinitionChangeBundleResponse>, Status> {
    use crate::sekai::definition_change_bundle::generate_change_bundle;
    const MAX_SAMPLES: usize = 5;
    let principals = caller_principals(&req);
    require_authenticated(&principals)?;
    let tenant_context = request_tenant_context(service.db.runtime(), &req)?;
    let purpose = request_purpose_presentation(&req, &principals);
    let input = req.get_ref().clone();
    authorize_source_sync_namespace(
        service,
        &principals,
        tenant_context.as_ref(),
        &input.namespace,
        true,
    )?;
    let (from, from_members, to, to_members) = load_authorized_definition_revisions(
        service,
        &principals,
        &input.namespace,
        &input.from_revision_digest,
        &input.to_revision_digest,
    )?;
    let bundle = generate_change_bundle(
        &from,
        &from_members,
        &to,
        &to_members,
        &super::definition_change_bundle_rpc::hints_from_proto(input.hints.clone()),
    )
    .map_err(Status::invalid_argument)?;
    if !input.bundle_digest.is_empty() && input.bundle_digest != bundle.bundle_digest {
        return Err(Status::failed_precondition(
            "definition_change_bundle_changed: the regenerated bundle has another digest",
        ));
    }
    let branch_name = bundle_branch_name(&bundle.bundle_digest);
    let (backings, unbacked, _) = bundle_backings(service, &input.namespace, &bundle)?;
    let mut runs = Vec::new();
    for (object_type, source) in &backings {
        let dataset_id = source.dataset_id.as_str();
        let dataset = service
            .db
            .runtime()
            .get_dataset(dataset_id)
            .map_err(Status::internal)?
            .ok_or_else(|| Status::not_found("dataset not found"))?;
        let (base, expected) = fill_bundle_branch(
            service,
            &req,
            &bundle,
            object_type,
            source,
            &branch_name,
            &std::collections::BTreeSet::new(),
        )?;
        let changed = base
            .iter()
            .zip(&expected)
            .filter(|(before, after)| before != after)
            .collect::<Vec<_>>();
        // The rows are governed by the dataset's bound object: samples only
        // for a caller who may read it under the full object read policy
        // (namespace, ACL, marking, active security policy with the
        // request's purpose).
        let readable = match dataset.object_id.as_str() {
            "" => true,
            object_id => service
                .db
                .runtime()
                .get_object(object_id)
                .map_err(Status::internal)?
                .is_some_and(|object| {
                    object_is_visible_for_purpose(
                        service.db.runtime(),
                        &service.security,
                        &object,
                        &principals,
                        tenant_context.as_ref(),
                        crate::sekai::object_security::ObjectSecurityOperation::Read,
                        purpose.as_ref(),
                    )
                }),
        };
        runs.push(DefinitionBackfillDryRun {
            object_type: object_type.clone(),
            dataset_id: dataset_id.into(),
            branch: branch_name.clone(),
            rows: expected.len() as i64,
            rows_changed: changed.len() as i64,
            samples: if readable {
                changed
                    .iter()
                    .take(MAX_SAMPLES)
                    .map(|(before, after)| DefinitionBackfillSample {
                        key: before.get(&source.key_column).cloned().unwrap_or_default(),
                        before: (*before).clone().into_iter().collect(),
                        after: (*after).clone().into_iter().collect(),
                    })
                    .collect()
            } else {
                Vec::new()
            },
            samples_withheld: !readable,
        });
    }
    Ok(Response::new(DryRunDefinitionChangeBundleResponse {
        bundle_digest: bundle.bundle_digest,
        runs,
        unbacked_object_types: unbacked,
    }))
}

/// The reserved dataset branch a bundle's backfill is written to.
pub(super) fn bundle_branch_name(bundle_digest: &str) -> String {
    let digest_hex = bundle_digest
        .strip_prefix("sha256:")
        .unwrap_or(bundle_digest);
    format!(
        "{BUNDLE_BRANCH_PREFIX}{}",
        &digest_hex[..digest_hex.len().min(24)]
    )
}

/// Backed object types with their datasources, the unbacked ones, and every
/// backfilled object type's datasource as read (none when unregistered): one
/// snapshot, so a plan and its fingerprints never come from two reads.
pub(super) type BundleBackings = (
    Vec<(
        String,
        crate::sekai::object_type_index::ObjectTypeDatasource,
    )>,
    Vec<String>,
    std::collections::BTreeMap<
        String,
        Option<crate::sekai::object_type_index::ObjectTypeDatasource>,
    >,
);

/// The object types a bundle backfills with the datasource backing each,
/// and those with no dataset to run on (none registered, or edits-only). A
/// dataset backing any other object type, in any namespace, is refused: one
/// branch holds one object type's backfill, and a rename could drop a column
/// another binding reads.
pub(super) fn bundle_backings(
    service: &SekaiServiceImpl,
    namespace: &str,
    bundle: &crate::sekai::definition_change_bundle::DefinitionChangeBundle,
) -> Result<BundleBackings, Status> {
    let object_types = bundle
        .backfill
        .iter()
        .map(|assignment| assignment.object_type.clone())
        .collect::<std::collections::BTreeSet<_>>();
    let mut backings = Vec::new();
    let mut unbacked = Vec::new();
    let mut snapshot = std::collections::BTreeMap::new();
    for object_type in object_types {
        let registered = service
            .db
            .runtime()
            .get_object_type_datasource(namespace, &object_type)
            .map_err(Status::internal)?;
        snapshot.insert(object_type.clone(), registered.clone());
        let source =
            registered.filter(|source| !source.edits_only && !source.dataset_id.is_empty());
        let Some(source) = source else {
            unbacked.push(object_type);
            continue;
        };
        let bindings = service
            .db
            .runtime()
            .dataset_bindings(&source.dataset_id)
            .map_err(Status::internal)?;
        if bindings
            .iter()
            .any(|(bound_namespace, kind)| bound_namespace != namespace || kind != &object_type)
        {
            return Err(Status::failed_precondition(
                "definition_change_bundle_shared_dataset: another object type is backed by the same dataset",
            ));
        }
        backings.push((object_type, source));
    }
    Ok((backings, unbacked, snapshot))
}

/// Fill a bundle's branch of one backing dataset (#1692): create it from the
/// dataset's latest version if missing, then write the backfill once. Returns
/// the base rows and the branch rows. The base read, backfill and write share
/// one storage transaction fenced on the branch incarnation and serialized
/// with redaction; a branch already written is returned as it stands.
pub(super) fn fill_bundle_branch<T: 'static>(
    service: &SekaiServiceImpl,
    req: &Request<T>,
    bundle: &crate::sekai::definition_change_bundle::DefinitionChangeBundle,
    object_type: &str,
    source: &crate::sekai::object_type_index::ObjectTypeDatasource,
    branch_name: &str,
    owned: &std::collections::BTreeSet<String>,
) -> Result<
    (
        crate::sekai::dataset_branch::BranchRows,
        crate::sekai::dataset_branch::BranchRows,
    ),
    Status,
> {
    use crate::sekai::definition_change_bundle::apply_backfill;
    let dataset_id = source.dataset_id.as_str();
    let (actor, tenant) = branch_caller(service, req, dataset_id, true)?;
    let dataset = service
        .db
        .runtime()
        .get_dataset(dataset_id)
        .map_err(Status::internal)?
        .ok_or_else(|| Status::not_found("dataset not found"))?;
    // Rows are written and sampled whole; property read grants are not
    // applied to them, so a dataset under enforced grants is refused, as for
    // replays.
    if preview_column_allowlist(service, &dataset)?.is_some() {
        return Err(Status::failed_precondition(
            crate::sekai::transform_replay::REPLAY_PROPERTY_RESTRICTED,
        ));
    }
    let find = || {
        service
            .db
            .runtime()
            .list_dataset_branches(dataset_id)
            .map(|branches| {
                branches
                    .into_iter()
                    .find(|branch| branch.name == branch_name && branch.tenant == tenant)
            })
            .map_err(branch_status)
    };
    let branch = match find()? {
        Some(branch) => branch,
        None => match service.db.runtime().create_dataset_branch(
            &crate::sekai::dataset_branch::CreateDatasetBranch {
                dataset_id: dataset_id.into(),
                name: branch_name.into(),
                from_version_id: String::new(),
                actor: actor.clone(),
                tenant: tenant.clone(),
            },
        ) {
            Ok(branch) => branch,
            Err(error) if error == crate::sekai::dataset_branch::BRANCH_EXISTS => find()?
                .ok_or_else(|| {
                    Status::failed_precondition(
                        "the bundle's branch name is held by another tenant",
                    )
                })?,
            Err(error) => return Err(branch_status(error)),
        },
    };
    let column = |property: &str| {
        source
            .property_mapping
            .get(property)
            .cloned()
            .unwrap_or_else(|| property.to_string())
    };
    service
        .db
        .runtime()
        .fill_dataset_branch_from_base(
            dataset_id,
            branch_name,
            &branch.incarnation,
            &|columns, base| {
                // Checked against the column definitions read in the fill's
                // transaction, so a concurrent reclassification cannot slip in
                // between.
                check_backfill_columns(
                    bundle,
                    object_type,
                    columns,
                    &source.key_column,
                    column,
                    owned,
                )?;
                Ok(apply_backfill(bundle, object_type, base, column))
            },
        )
        .map_err(|error| {
            if error == crate::sekai::dataset_branch::BRANCH_CHANGED {
                Status::aborted(error)
            } else if error.starts_with("definition_change_bundle_") {
                Status::failed_precondition(error)
            } else {
                branch_status(error)
            }
        })
}

/// Checks a backfill against the dataset's column definitions as stored in
/// the fill's transaction (#1692). It only writes columns the dataset does
/// not define (so never the key), or that an apply of this bundle defined
/// itself (`owned`, #1693): a changed identifier or field, even an
/// empty one filled in, would let filtered redaction or erasure miss the
/// row. It copies only from columns classified public: redaction finds
/// values by column definition, and a copy under a new name would escape it.
pub(super) fn check_backfill_columns(
    bundle: &crate::sekai::definition_change_bundle::DefinitionChangeBundle,
    object_type: &str,
    columns: &[crate::sekai::dataset::ColumnDef],
    key_column: &str,
    column: impl Fn(&str) -> String,
    owned: &std::collections::BTreeSet<String>,
) -> Result<(), String> {
    let definition = |name: &str| columns.iter().find(|definition| definition.name == name);
    for assignment in bundle
        .backfill
        .iter()
        .filter(|a| a.object_type == object_type)
    {
        let target = column(&assignment.property);
        // A column this bundle defined may be filled again only while it is
        // still classified as the bundle defined it: a reclassified (perhaps
        // redacted) column is never overwritten by a refill.
        let refillable = |name: &str| {
            owned.contains(name)
                && definition(name).is_some_and(|defined| {
                    matches!(
                        defined.classification.trim().to_ascii_lowercase().as_str(),
                        "" | "public"
                    )
                })
        };
        if target == key_column || (definition(&target).is_some() && !refillable(&target)) {
            return Err(format!(
                "definition_change_bundle_overwrites_column: {target} already holds data"
            ));
        }
        if assignment.mode == "copy" {
            let source = column(&assignment.source);
            let classification = definition(&source)
                .map(|definition| definition.classification.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if !matches!(classification.as_str(), "" | "public") {
                return Err(format!(
                    "definition_change_bundle_classified_copy: column {source} is classified {classification}"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod function_budget_tests {
    use super::*;

    #[test]
    fn caller_budget_is_clamped_to_the_server_ceiling() {
        let budget = function_budget(Some(FunctionBudget {
            max_time_ms: u64::MAX,
            max_output_bytes: u64::MAX,
            max_steps: u32::MAX,
        }));

        assert_eq!(budget.max_time_ms, MAX_FUNCTION_TIME_MS);
        assert_eq!(budget.max_output_bytes, MAX_FUNCTION_OUTPUT_BYTES);
        assert_eq!(budget.max_steps, MAX_FUNCTION_STEPS);
    }

    #[test]
    fn zero_or_missing_budget_fields_take_the_defaults() {
        let defaults = crate::sekai::function::FunctionBudget::default();
        let zero = function_budget(Some(FunctionBudget::default()));
        let missing = function_budget(None);

        for budget in [zero, missing] {
            assert_eq!(budget.max_time_ms, defaults.max_time_ms);
            assert_eq!(budget.max_output_bytes, defaults.max_output_bytes);
            assert_eq!(budget.max_steps, defaults.max_steps);
        }
    }
}
