//! The shipped `sekai-chisei` binary on SIGTERM and SIGINT (#3633): it exits
//! with code 0, lets running gRPC requests finish, keeps committed writes, and
//! never outlasts a 30 second stop timeout.
//!
//! Outside a container an unhandled SIGTERM ends the process by signal, so
//! `status.code()` is `None` without the listener.

#![cfg(unix)]

use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use sekai_chisei::grpc::client::{GatewayClient, connect_sekai};
use sekai_chisei::grpc::pb::chisei::chisei_service_client::ChiseiServiceClient;
use sekai_chisei::grpc::pb::chisei::{
    ChatMessage, ExecutePlanRequest, ExecutionInput, PlanExecutionRequest,
    SetModelFamilyEnablementRequest,
};
use sekai_chisei::grpc::pb::sekai::sekai_service_client::SekaiServiceClient;
use sekai_chisei::grpc::pb::sekai::{CreateObjectRequest, ListFilter, ListObjectsRequest, Object};
use serde_json::json;
use tokio::sync::{mpsc, watch};

const READY_BUDGET: Duration = Duration::from_secs(30);
/// What a container runtime waits before it kills the process.
const STOP_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the server lets running requests finish.
const DRAIN_LIMIT: Duration = Duration::from_secs(10);
const REPLY: &str = "finished while stopping";

struct Server {
    child: Child,
    socket: PathBuf,
    port: u16,
    log_path: PathBuf,
}

impl Server {
    /// Starts the binary on `dir`'s stores, listening on a kernel-picked TCP
    /// port and a Unix socket.
    fn start(dir: &Path, provider: Option<&str>) -> Self {
        let socket = dir.join("sekai.sock");
        let log_path = dir.join("server.log");
        let log = std::fs::File::create(&log_path).expect("server log");
        let mut command = Command::new(env!("CARGO_BIN_EXE_sekai-chisei"));
        for key in [
            "CHISEI_DATABASE_URL",
            "CHISEI_PROVIDER_REGISTRY_STATE_PATH",
            "DATABASE_URL",
            "DB_PATH",
            "OLLAMA_URL",
            "SEKAI_CREDENTIAL",
            "SEKAI_DATABASE_URL",
            "SEKAI_DB_BACKEND",
            "SEKAI_SHARED_STORE",
            "SEKAI_TLS_CERT",
            "SEKAI_TLS_KEY",
        ] {
            command.env_remove(key);
        }
        command
            .env("SEKAI_DB_PATH", dir.join("sekai.db"))
            .env("CHISEI_DB_PATH", dir.join("chisei.db"))
            .env("SEKAI_INSECURE", "1")
            // The model review that enables the fake provider is experimental.
            .env("SEKAI_EXPERIMENTAL_RPCS", "1")
            .env("SEKAI_BIND", "127.0.0.1")
            .env("GRPC_PORT", "0")
            .env("SEKAI_SOCKET", &socket)
            .env("OPS_PORT", "")
            .env("SEKAI_HTTP_PORT", "")
            // Longer than the stop timeout: only the drain limit may end a
            // held provider call.
            .env("LLM_HTTP_READ_TIMEOUT_SECS", "120")
            .env("LLM_HTTP_REQUEST_TIMEOUT_SECS", "120")
            .env("RUST_LOG", "error,sekai_chisei=info")
            .stdout(Stdio::from(log.try_clone().expect("clone log")))
            .stderr(Stdio::from(log));
        if let Some(url) = provider {
            command.env("OLLAMA_URL", url);
        }
        crate::isolate_object_log(&mut command, dir);
        let mut server = Self {
            child: command.spawn().expect("spawn sekai-chisei"),
            socket,
            port: 0,
            log_path,
        };
        server.port = crate::bound_port::wait_for_logged_port(
            &mut server.child,
            &server.log_path,
            crate::bound_port::GRPC_LISTENING,
            READY_BUDGET,
        );
        let deadline = Instant::now() + READY_BUDGET;
        while UnixStream::connect(&server.socket).is_err() {
            assert!(Instant::now() < deadline, "no socket\n{}", server.logs());
            std::thread::sleep(Duration::from_millis(25));
        }
        server
    }

    fn tcp_target(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn socket_target(&self) -> String {
        self.socket.to_str().expect("utf8 socket").to_string()
    }

    fn logs(&self) -> String {
        crate::bound_port::read_log(&self.log_path)
    }

    fn signal(&self, name: &str) {
        let sent = Command::new("kill")
            .args(["-s", name, &self.child.id().to_string()])
            .status()
            .expect("run kill");
        assert!(sent.success(), "kill -s {name}");
    }

    /// Waits for the process to end by itself and requires exit code 0.
    async fn exits_cleanly_within(&mut self, budget: Duration) {
        let deadline = Instant::now() + budget;
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("poll server") {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "still running {budget:?} after the signal\n{}",
                self.logs()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert_eq!(status.code(), Some(0), "{status}\n{}", self.logs());
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// An Ollama-compatible provider that announces each chat call and answers
/// only once released.
struct HeldProvider {
    url: String,
    arrived: mpsc::UnboundedReceiver<()>,
    release: watch::Sender<bool>,
}

type HeldState = (mpsc::UnboundedSender<()>, watch::Receiver<bool>);

impl HeldProvider {
    async fn start() -> Self {
        let (announce, arrived) = mpsc::unbounded_channel();
        let (release, released) = watch::channel(false);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind provider");
        let url = format!("http://{}", listener.local_addr().expect("provider addr"));
        let app = Router::new()
            .route(
                "/api/tags",
                get(|| async {
                    axum::Json(json!({"models": [{
                        "name": "llama3.2:latest",
                        "details": {"parameter_size": "3B", "context_length": 8192},
                        "capabilities": ["completion"]
                    }]}))
                }),
            )
            .route("/v1/chat/completions", post(held_chat))
            .with_state((announce, released));
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self {
            url,
            arrived,
            release,
        }
    }

    async fn wait_for_call(&mut self) {
        tokio::time::timeout(READY_BUDGET, self.arrived.recv())
            .await
            .expect("the provider was called in time")
            .expect("provider is running");
    }
}

async fn held_chat(State((announce, mut released)): State<HeldState>) -> impl IntoResponse {
    let _ = announce.send(());
    let _ = released.wait_for(|released| *released).await;
    let delta = json!({
        "id": "held", "object": "chat.completion.chunk",
        "choices": [{"index": 0, "delta": {"content": REPLY}, "finish_reason": null}]
    });
    let done = json!({
        "id": "held", "object": "chat.completion.chunk",
        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 8, "completion_tokens": 6}
    });
    (
        [(CONTENT_TYPE, "text/event-stream")],
        format!("data: {delta}\n\ndata: {done}\n\ndata: [DONE]\n\n"),
    )
}

async fn chisei(target: &str) -> ChiseiServiceClient<GatewayClient> {
    ChiseiServiceClient::new(connect_sekai(target).await.expect("connect"))
}

async fn sekai(target: &str) -> SekaiServiceClient<GatewayClient> {
    SekaiServiceClient::new(connect_sekai(target).await.expect("connect"))
}

async fn enable_provider(server: &Server) {
    chisei(&server.tcp_target())
        .await
        .set_model_family_enablement(SetModelFamilyEnablementRequest {
            family_id: "ollama".into(),
            status: "enabled".into(),
            reason: "graceful stop test".into(),
            ..Default::default()
        })
        .await
        .unwrap_or_else(|error| panic!("enable ollama: {error}\n{}", server.logs()));
}

/// Plans and runs one model call over `target`; returns the reply.
async fn model_call(target: String) -> Result<String, tonic::Status> {
    let mut chisei = chisei(&target).await;
    let plan = chisei
        .plan_execution(PlanExecutionRequest {
            input: Some(ExecutionInput {
                request_id: format!("stop-{}", uuid::Uuid::new_v4().simple()),
                namespace: "demo".into(),
                spec: "Reply.".into(),
                preferred_model: "ollama/llama3.2:latest".into(),
                task_type: "question".into(),
                user_id: "stop-user".into(),
                max_tokens: 32,
                messages: vec![ChatMessage {
                    role: "user".into(),
                    content: "Reply.".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        })
        .await?
        .into_inner()
        .plan;
    let mut events = chisei
        .execute_plan_stream(ExecutePlanRequest { plan })
        .await?
        .into_inner();
    let mut reply = String::new();
    while let Some(event) = events.message().await? {
        if let Some(response) = event.response {
            reply = response.content;
        }
    }
    Ok(reply)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_committed_write_survives_sigterm_and_is_read_once_after_a_restart() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut server = Server::start(dir.path(), None);
    let mut client = sekai(&server.tcp_target()).await;
    client
        .create_object(CreateObjectRequest {
            object: Some(Object {
                id: "kept".into(),
                kind: "component".into(),
                name: "kept".into(),
                namespace: "demo".into(),
                external_id: "component:kept".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap_or_else(|error| panic!("create: {error}\n{}", server.logs()));

    // `client` stays connected: an idle connection must not use up the drain.
    server.signal("TERM");
    server.exits_cleanly_within(DRAIN_LIMIT).await;
    drop(client);

    let mut server = Server::start(dir.path(), None);
    let listed = sekai(&server.tcp_target())
        .await
        .list_objects(ListObjectsRequest {
            filter: Some(ListFilter {
                kind: "component".into(),
                namespace: "demo".into(),
                limit: 10,
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap_or_else(|error| panic!("list: {error}\n{}", server.logs()))
        .into_inner();
    let ids: Vec<_> = listed.objects.iter().map(|object| &object.id).collect();
    assert_eq!(ids, ["kept"]);

    server.signal("INT");
    server.exits_cleanly_within(DRAIN_LIMIT).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn running_requests_finish_over_tcp_and_the_socket_while_new_ones_are_refused() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut provider = HeldProvider::start().await;
    let mut server = Server::start(dir.path(), Some(&provider.url));
    enable_provider(&server).await;
    let over_tcp = tokio::spawn(model_call(server.tcp_target()));
    let over_socket = tokio::spawn(model_call(server.socket_target()));
    provider.wait_for_call().await;
    provider.wait_for_call().await;

    server.signal("TERM");
    let deadline = Instant::now() + DRAIN_LIMIT / 2;
    while TcpStream::connect(("127.0.0.1", server.port)).is_ok()
        || UnixStream::connect(&server.socket).is_ok()
    {
        assert!(Instant::now() < deadline, "still accepting connections");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    provider.release.send(true).expect("release the provider");

    for call in [over_tcp, over_socket] {
        let reply = call.await.expect("join");
        let reply = reply.unwrap_or_else(|error| panic!("cut off: {error}\n{}", server.logs()));
        assert_eq!(reply, REPLY);
    }
    server.exits_cleanly_within(DRAIN_LIMIT).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stuck_request_and_a_stuck_background_task_do_not_outlast_the_stop_timeout() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut provider = HeldProvider::start().await;
    let mut server = Server::start(dir.path(), Some(&provider.url));
    enable_provider(&server).await;
    let request = tokio::spawn(model_call(server.tcp_target()));
    provider.wait_for_call().await;
    // The health task takes this lock every ten seconds on a blocking thread,
    // which the runtime cannot cancel, so the drain ends with it waiting here.
    let registry_lock = std::fs::File::options()
        .write(true)
        .open(dir.path().join("provider-registry-state.json.lock.v2"))
        .expect("open the registry lock");
    registry_lock.lock().expect("hold the registry lock");

    let signalled = Instant::now();
    server.signal("TERM");
    server.exits_cleanly_within(STOP_TIMEOUT).await;
    assert!(
        signalled.elapsed() >= DRAIN_LIMIT,
        "the running request was not given the drain limit"
    );
    assert!(request.await.expect("join").is_err());
}
