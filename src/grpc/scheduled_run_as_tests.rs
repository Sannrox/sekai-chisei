//! Scheduled and triggered runs of a tenant-published governed transform run
//! as their publisher (#3580): a member session publishes through the
//! authenticated server, and the schedule tick or the isolated-process claim
//! checks the publisher's live access and the tenant's quota before each run.

use super::*;
use crate::identity_assertion::{
    AssertionAuthority, IDENTITY_ASSERTION_VERSION, IdentityAssertion,
};
use crate::sekai::dataset::{ColumnDef, Dataset};
use crate::sekai::governed_transform::{ANALYTICAL_CLASS, CONTRACT_VERSION, ISOLATED_CLASS};
use std::collections::HashSet;
use std::sync::Mutex;
use tower::Layer;

const TENANT: &str = "tenant-test";
/// The transform's namespace; its output is bound here.
const NAMESPACE: &str = "allowed";
/// The namespace its input is bound in, which the tenant only reads.
const SHARED: &str = "shared";
const ACTOR: &str = "system:transform-scheduler";

/// What the identity extension answers right now.
#[derive(Default)]
struct Access {
    members: HashSet<String>,
    writers: HashSet<String>,
    tenant_readable: HashSet<String>,
}

/// An identity extension whose membership and grants change between ticks.
struct LiveAccess(Arc<Mutex<Access>>);

impl crate::enterprise::EnterpriseExtension for LiveAccess {
    fn authenticate_bearer(
        &self,
        _bearer_token: &str,
    ) -> Result<crate::enterprise::AuthenticatedPrincipal, crate::enterprise::ExtensionError> {
        Err(crate::enterprise::ExtensionError::CredentialNotFound)
    }

    fn authenticate_context(
        &self,
        _bearer_token: &str,
    ) -> Result<crate::enterprise::AuthenticatedContext, crate::enterprise::ExtensionError> {
        Err(crate::enterprise::ExtensionError::CredentialNotFound)
    }

    fn tenant_context(
        &self,
        _principal: &crate::enterprise::AuthenticatedPrincipal,
    ) -> Result<crate::enterprise::TenantContext, crate::enterprise::ExtensionError> {
        Err(crate::enterprise::ExtensionError::Unauthenticated)
    }

    fn authorize_namespace(
        &self,
        context: &crate::enterprise::TenantContext,
        namespace: &str,
        action: crate::enterprise::NamespaceAction,
    ) -> Result<(), crate::enterprise::ExtensionError> {
        let access = self.0.lock().unwrap();
        let permitted = context.tenant_id == TENANT
            && (namespace == NAMESPACE
                || (action != crate::enterprise::NamespaceAction::Write
                    && access.tenant_readable.contains(namespace)));
        permitted
            .then_some(())
            .ok_or(crate::enterprise::ExtensionError::PermissionDenied)
    }

    fn authorize_unscoped_namespace(
        &self,
        _principal: &crate::enterprise::AuthenticatedPrincipal,
        _namespace: &str,
        _action: crate::enterprise::NamespaceAction,
    ) -> Result<(), crate::enterprise::ExtensionError> {
        Err(crate::enterprise::ExtensionError::PermissionDenied)
    }

    fn authorize_delegating_principal(
        &self,
        principal: &str,
        _namespace: &str,
        action: crate::enterprise::NamespaceAction,
    ) -> Result<(), crate::enterprise::ExtensionError> {
        let access = self.0.lock().unwrap();
        if !access.members.contains(principal) {
            return Err(crate::enterprise::ExtensionError::MembershipRevoked);
        }
        if action == crate::enterprise::NamespaceAction::Write
            && !access.writers.contains(principal)
        {
            return Err(crate::enterprise::ExtensionError::PermissionDenied);
        }
        Ok(())
    }
}

/// A plane behind the authenticated server, with `subject-a` and
/// `subject-b` members and editors of the tenant, which reads `SHARED`.
struct Plane {
    svc: SekaiServiceImpl,
    client:
        crate::grpc::pb::sekai::sekai_service_client::SekaiServiceClient<tonic::transport::Channel>,
    authority: Arc<AssertionAuthority>,
    access: Arc<Mutex<Access>>,
    stop: tokio::sync::oneshot::Sender<()>,
    server: tokio::task::JoinHandle<()>,
}

impl Plane {
    /// The identity facts every plane starts from.
    fn access() -> Arc<Mutex<Access>> {
        Arc::new(Mutex::new(Access {
            members: ["subject-a".into(), "subject-b".into()].into(),
            writers: ["subject-a".into(), "subject-b".into()].into(),
            tenant_readable: [SHARED.into()].into(),
        }))
    }

    /// A plane on in-memory SQLite.
    async fn start() -> Self {
        let access = Self::access();
        let runtime = Arc::new(RuntimeDb::Sqlite(Arc::new(
            SekaiDb::new_with_enterprise_extension(
                ":memory:",
                Some(Arc::new(LiveAccess(access.clone()))),
            )
            .unwrap(),
        )));
        Self::start_on(runtime, access).await
    }

    /// A plane on `runtime`, whose identity extension answers from `access`.
    async fn start_on(runtime: Arc<RuntimeDb>, access: Arc<Mutex<Access>>) -> Self {
        crate::chisei_store::apply_chisei_schema(&runtime);
        for (id, namespace) in [("in", SHARED), ("mid", NAMESPACE), ("out", NAMESPACE)] {
            let object_id = format!("{id}-object");
            runtime
                .create_object(&crate::domain::Object {
                    id: object_id.clone(),
                    kind: "widget".into(),
                    name: id.into(),
                    namespace: namespace.into(),
                    external_id: format!("widget:{object_id}"),
                    properties: HashMap::new(),
                    created: 0,
                    updated: 0,
                })
                .unwrap();
            runtime
                .create_dataset(&Dataset {
                    id: id.into(),
                    name: id.into(),
                    columns: vec![ColumnDef {
                        name: "id".into(),
                        col_type: "string".into(),
                        classification: "public".into(),
                    }],
                    object_id,
                    created: 1,
                    partition_keys: Vec::new(),
                })
                .unwrap();
        }
        runtime
            .append_rows("in", &[HashMap::from([("id".into(), "1".into())])])
            .unwrap();
        let store = crate::db::store::SekaiStore::from_shared_runtime(runtime);
        let svc = SekaiServiceImpl::new(store.clone());
        let authority = Arc::new(AssertionAuthority::new(
            "https://issuer.test",
            "https://sekai.test",
            b"synthetic-scheduled-run-as-test-key",
        ));
        let interceptor = crate::grpc::TokenAuthInterceptor::from_runtime(
            Arc::new(crate::sekai::credentials::PrincipalCredentialStore::new()),
            store,
            Some(authority.clone()),
        );
        let service = crate::grpc::rpc_identity::RpcIdentityService::new(
            tonic::service::interceptor::InterceptedService::new(
                crate::rpc_maturity::RpcMaturityLayer::new(true).layer(
                    crate::grpc::pb::sekai::sekai_service_server::SekaiServiceServer::new(
                        svc.clone(),
                    ),
                ),
                interceptor,
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming_shutdown(
                    tokio_stream::wrappers::TcpListenerStream::new(listener),
                    async {
                        let _ = stopped.await;
                    },
                )
                .await
                .unwrap();
        });
        let client =
            crate::grpc::pb::sekai::sekai_service_client::SekaiServiceClient::connect(endpoint)
                .await
                .unwrap();
        Self {
            svc,
            client,
            authority,
            access,
            stop,
            server,
        }
    }

    /// A request from `subject`'s member session in the tenant.
    fn as_member<T>(&self, subject: &str, body: T) -> Request<T> {
        let claims = IdentityAssertion {
            contract_version: IDENTITY_ASSERTION_VERSION.into(),
            issuer: "https://issuer.test".into(),
            audience: "https://sekai.test".into(),
            subject: subject.into(),
            credential_id: format!("credential-{subject}"),
            credential_kind: "human_session".into(),
            space: None,
            space_role: None,
            act: None,
            tenant_id: Some(TENANT.into()),
            scopes: vec!["sekai.read".into(), "sekai.write".into()],
            expires_at: chrono::Utc::now().timestamp() + 30,
            nonce: uuid::Uuid::new_v4().to_string(),
            device: None,
        };
        let mut request = Request::new(body);
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", self.authority.sign(&claims).unwrap())
                .parse()
                .unwrap(),
        );
        request
    }

    /// `subject` publishes `transform` through its session.
    async fn publish(&mut self, subject: &str, transform: GovernedTransform) {
        let request = self.as_member(
            subject,
            PutGovernedTransformRequest {
                transform: Some(transform),
            },
        );
        self.client.put_governed_transform(request).await.unwrap();
    }

    /// One schedule tick at `now_ms`, as the background scheduler runs it.
    async fn tick(&self, now_ms: i64) -> Vec<crate::sekai::governed_transform::TransformRun> {
        rpc_data::run_schedule_tick(&self.svc, now_ms, ACTOR)
            .await
            .unwrap()
    }

    /// The refusal the publisher's session reads on `run_id`, as
    /// `code:reason`, or `code` when it names no reason.
    async fn refusal_reason(&mut self, run_id: &str) -> Option<String> {
        let request = self.as_member(
            "subject-a",
            ListGovernedTransformRunsRequest {
                namespace: NAMESPACE.into(),
                limit: 50,
            },
        );
        let runs = self
            .client
            .list_governed_transform_runs(request)
            .await
            .unwrap()
            .into_inner()
            .runs;
        let run = runs.into_iter().find(|run| run.run_id == run_id).unwrap();
        run.refusal
            .map(|refusal| match refusal.details.get("reason") {
                Some(reason) => format!("{}:{reason}", refusal.code),
                None => refusal.code,
            })
    }

    fn requests_charged(&self) -> i64 {
        let RuntimeDb::Sqlite(sqlite) = self.svc.db.runtime() else {
            panic!("sqlite");
        };
        sqlite
            .aggregate_usage_for_tenant(
                TENANT,
                crate::chisei::usage_ledger::UsageUnit::Requests,
                0,
                i64::MAX,
            )
            .unwrap()
            .measured
    }

    async fn shutdown(self) {
        self.stop.send(()).unwrap();
        self.server.await.unwrap();
    }
}

/// An in-process transform from `in` to `out`, every second.
fn scheduled(transform_id: &str) -> GovernedTransform {
    GovernedTransform {
        contract_version: CONTRACT_VERSION.into(),
        namespace: NAMESPACE.into(),
        transform_id: transform_id.into(),
        input_dataset_id: "in".into(),
        output_dataset_id: "out".into(),
        profile: ANALYTICAL_CLASS.into(),
        sql: "SELECT id FROM input".into(),
        schedule_every_ms: 1_000,
        ..GovernedTransform::default()
    }
}

#[tokio::test]
async fn tenant_schedule_runs_as_its_publisher_while_access_lasts() {
    let mut plane = Plane::start().await;
    plane.publish("subject-a", scheduled("hourly")).await;

    let ran = plane.tick(1_500).await;
    assert_eq!((ran.len(), ran[0].rows_out), (1, 1));
    assert_eq!(plane.requests_charged(), 1);

    // Each lost right refuses the next due run, once, and visibly; restoring
    // it lets the run after that start again.
    type Change = fn(&mut Access);
    let losses: [(Change, Change, &str); 3] = [
        (
            |access| _ = access.writers.remove("subject-a"),
            |access| _ = access.writers.insert("subject-a".into()),
            "grant_missing",
        ),
        (
            |access| _ = access.members.remove("subject-a"),
            |access| _ = access.members.insert("subject-a".into()),
            "not_member",
        ),
        (
            |access| _ = access.tenant_readable.remove(SHARED),
            |access| _ = access.tenant_readable.insert(SHARED.into()),
            "dataset_unreadable",
        ),
    ];
    let mut now_ms = 2_500;
    for (lose, restore, reason) in losses {
        lose(&mut plane.access.lock().unwrap());
        let refused = plane.tick(now_ms).await;
        assert_eq!(refused.len(), 1, "{reason}");
        assert_eq!(
            refused[0].dispatch_status,
            crate::sekai::governed_transform::TRANSFORM_RUN_REFUSED
        );
        let reason_read = plane.refusal_reason(&refused[0].run_id).await;
        assert_eq!(
            reason_read.as_deref(),
            Some(&*format!("run_as_refused:{reason}"))
        );
        assert!(plane.tick(now_ms + 100).await.is_empty(), "{reason}");
        restore(&mut plane.access.lock().unwrap());
        now_ms += 1_000;
        let ran = plane.tick(now_ms).await;
        assert_eq!((ran.len(), ran[0].dispatch_status.as_str()), (1, ""));
        now_ms += 1_000;
    }
    // Refused runs are not charged.
    assert_eq!(plane.requests_charged(), 4);

    // The publisher still cannot start a run itself.
    let request = plane.as_member(
        "subject-a",
        RunGovernedTransformRequest {
            namespace: NAMESPACE.into(),
            transform_id: "hourly".into(),
            incremental: false,
        },
    );
    let denied = plane
        .client
        .run_governed_transform(request)
        .await
        .unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied);
    plane.shutdown().await;
}

#[tokio::test]
async fn tenant_schedule_is_refused_once_the_tenant_budget_is_spent() {
    use crate::chisei::budget::PeriodType;
    use crate::chisei::tenant_quota::TenantQuotaLimits;
    let mut plane = Plane::start().await;
    crate::composition::transform_run_admission::quota_gate(plane.svc.db.runtime_arc())
        .unwrap()
        .configure(
            TENANT,
            &TenantQuotaLimits {
                version: 1,
                max_requests_per_period: Some(1),
                max_tokens_per_period: None,
                max_compute_seconds_per_period: None,
                max_concurrency: None,
                max_storage_bytes: None,
                period: PeriodType::Daily,
            },
        )
        .unwrap();
    plane.publish("subject-a", scheduled("budgeted")).await;
    assert_eq!(plane.tick(1_500).await.len(), 1);
    let refused = plane.tick(2_500).await;
    assert_eq!(refused.len(), 1);
    assert_eq!(
        plane.refusal_reason(&refused[0].run_id).await.as_deref(),
        Some(crate::composition::transform_run_admission::REFUSAL_BUDGET_EXHAUSTED)
    );
    assert_eq!(plane.requests_charged(), 1);
    plane.shutdown().await;
}

#[tokio::test]
async fn a_republish_by_another_editor_puts_that_editor_in_charge() {
    republish_puts_the_new_editor_in_charge(Plane::start().await).await;
}

async fn republish_puts_the_new_editor_in_charge(mut plane: Plane) {
    plane.publish("subject-a", scheduled("handed-over")).await;
    plane.publish("subject-b", scheduled("handed-over")).await;
    plane.access.lock().unwrap().members.remove("subject-a");
    assert_eq!(plane.tick(1_500).await[0].dispatch_status, "");
    plane.access.lock().unwrap().members.remove("subject-b");
    let refused = plane.tick(2_500).await;
    assert_eq!(
        plane.refusal_reason(&refused[0].run_id).await.as_deref(),
        Some("run_as_refused:not_member")
    );
    plane.shutdown().await;
}

#[tokio::test]
async fn a_triggered_run_is_refused_once_its_publisher_left_the_tenant() {
    triggered_run_refused_once_the_publisher_left(Plane::start().await).await;
}

async fn triggered_run_refused_once_the_publisher_left(mut plane: Plane) {
    let project = |transform_id: &str, input: &str, output: &str| GovernedTransform {
        input_dataset_id: input.into(),
        output_dataset_id: output.into(),
        schedule_every_ms: 0,
        ..scheduled(transform_id)
    };
    plane
        .svc
        .put_governed_transform(with_tenant_admin(
            PutGovernedTransformRequest {
                transform: Some(project("upstream", "in", "mid")),
            },
            TENANT,
        ))
        .await
        .unwrap();
    plane
        .publish(
            "subject-a",
            GovernedTransform {
                trigger_on_input_commit: true,
                ..project("downstream", "mid", "out")
            },
        )
        .await;
    plane.access.lock().unwrap().members.remove("subject-a");
    plane
        .svc
        .run_governed_transform(with_tenant_admin(
            RunGovernedTransformRequest {
                namespace: NAMESPACE.into(),
                transform_id: "upstream".into(),
                incremental: false,
            },
            TENANT,
        ))
        .await
        .unwrap();
    // The pending trigger is stamped with the wall clock.
    let now_ms = chrono::Utc::now().timestamp_millis() + 1_000;
    let refused = plane.tick(now_ms).await;
    assert_eq!(
        (refused.len(), refused[0].trigger_cause.as_str()),
        (
            1,
            crate::sekai::governed_transform::TRANSFORM_TRIGGER_UPSTREAM
        )
    );
    assert_eq!(
        plane.refusal_reason(&refused[0].run_id).await.as_deref(),
        Some("run_as_refused:not_member")
    );
    assert!(plane.tick(now_ms + 1_000).await.is_empty());
    plane.shutdown().await;
}

#[tokio::test]
async fn an_isolated_scheduled_run_is_refused_at_claim_once_its_publisher_lost_access() {
    let mut plane = Plane::start().await;
    plane
        .publish(
            "subject-a",
            GovernedTransform {
                profile: ISOLATED_CLASS.into(),
                sql: String::new(),
                code: "SELECT * FROM input".into(),
                engine: "python".into(),
                runtime_image: "runner:1".into(),
                ..scheduled("isolated")
            },
        )
        .await;
    let queued = plane.tick(1_500).await;
    assert_eq!(queued.len(), 1);
    plane.access.lock().unwrap().writers.remove("subject-a");
    let refused = plane
        .svc
        .claim_transform_work(with_tenant_admin(
            ClaimTransformWorkRequest {
                namespace: NAMESPACE.into(),
                runtime_id: "runner-a".into(),
                run_id: String::new(),
                ttl_ms: 60_000,
            },
            TENANT,
        ))
        .await
        .unwrap_err();
    assert_eq!(
        refused.code(),
        tonic::Code::NotFound,
        "nothing left to claim"
    );
    assert_eq!(
        plane.refusal_reason(&queued[0].run_id).await.as_deref(),
        Some("run_as_refused:grant_missing")
    );
    plane.shutdown().await;
}

/// The refusal record and the run-as transfer on PostgreSQL, which keeps
/// them in its own transactions (#3580).
#[test]
#[ignore = "requires SEKAI_TEST_POSTGRES_URL for a TLS PostgreSQL server the test may create databases on"]
fn postgres_scheduled_runs_run_as_their_publisher() {
    let scratches = [
        crate::db::ScratchDatabase::create(),
        crate::db::ScratchDatabase::create(),
    ];
    // The PostgreSQL clients connect and drop outside the async runtime.
    let planes = scratches.each_ref().map(|scratch| {
        let access = Plane::access();
        let postgres = scratch
            .connect()
            .with_enterprise_extension(Some(Arc::new(LiveAccess(access.clone()))));
        (Arc::new(RuntimeDb::Postgres(Arc::new(postgres))), access)
    });
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let [(republish, republish_access), (trigger, trigger_access)] = planes.clone();
            republish_puts_the_new_editor_in_charge(
                Plane::start_on(republish, republish_access).await,
            )
            .await;
            triggered_run_refused_once_the_publisher_left(
                Plane::start_on(trigger, trigger_access).await,
            )
            .await;
        });
    drop(planes);
}
