//! `sekaictl ontology draft` through the shipped binaries (#2296).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::routing::{get, post};
use axum::{Json, Router};
use sekai_chisei::grpc::pb::chisei::SetModelFamilyEnablementRequest;
use sekai_chisei::grpc::pb::sekai::{
    ClassificationLattice, ClassificationParentEdge, CreateObjectRequest,
    EnsureTeamNamespaceRequest, Object, PutClassificationLatticeRequest,
};
use serde_json::{Value, json};

use crate::product_loop_backend_conformance::{Backend, LoopServer};

fn fixture(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/sekaictl/tests/fixtures/ontology-draft")
        .join(name)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unedited_draft_imports_without_an_error_lint_the_draft_could_have_avoided() {
    let server = LoopServer::spawn(&Backend::Sqlite);
    let dir = tempfile::tempdir().unwrap();
    let tree = dir.path().join("tree");
    let discovery = fixture("discovery.json");
    server.sekaictl_ok(&[
        "ontology",
        "draft",
        "--discovery",
        discovery.to_str().unwrap(),
        "--out",
        tree.to_str().unwrap(),
        "--target",
        &server.socket_str(),
    ]);

    let output = server.sekaictl_ok(&[
        "ontology",
        "import",
        "--namespace",
        "draft-a",
        "--dir",
        tree.to_str().unwrap(),
        "--source-commit",
        "abcdef1",
        "--target",
        &server.socket_str(),
    ]);
    assert!(
        output.contains("0 blocking the merge"),
        "unedited draft must not introduce an error lint it could have avoided: {output}"
    );
}

/// A model that records each prompt and describes `tax_ref` when it sees it.
async fn fake_model() -> (String, Arc<Mutex<Vec<String>>>) {
    let prompts = Arc::new(Mutex::new(Vec::new()));
    let seen = prompts.clone();
    let tags = json!({"models": [{
        "name": "llama3.2:latest",
        "details": {"parameter_size": "3B", "context_length": 8192},
        "capabilities": ["completion"],
    }]});
    let app = Router::new()
        .route("/api/tags", get(async move || Json(tags)))
        .route(
            "/v1/chat/completions",
            post(async move |Json(body): Json<Value>| {
                let prompt = body["messages"].to_string();
                let mut properties = json!({"name": {"description": "Who to call."}});
                if prompt.contains("tax_ref") {
                    properties["tax_ref"] = json!({"description": "The tax account."});
                }
                seen.lock().unwrap().push(prompt);
                let reply = json!({"object_types": {"Contact": {"properties": properties}}});
                let delta = json!({"id": "c", "object": "chat.completion.chunk", "choices": [
                    {"index": 0, "delta": {"content": reply.to_string()}, "finish_reason": null}]});
                let done = json!({"id": "c", "object": "chat.completion.chunk", "choices": [
                    {"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 8, "completion_tokens": 6}});
                (
                    [("content-type", "text/event-stream")],
                    format!("data: {delta}\n\ndata: {done}\n\ndata: [DONE]\n\n"),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, prompts)
}

/// `Contact.tax_ref` is sensitive and also the reference to `Account`.
fn sensitive_discovery() -> Value {
    let column = |name: &str, sensitive: bool| {
        json!({"name": name, "data_type": "string", "nullable": false, "profile": {
            "distinct_ratio_bp": 10000, "null_ratio_bp": 0, "possibly_sensitive": sensitive}})
    };
    json!({
        "contract_version": "sekai.source-discovery/v1",
        "source": "fake.crm",
        "record_kinds": [
            {"record_kind": "Account", "schema_revision": "v1", "columns": [column("id", false)],
             "key_candidates": [["id"]], "references": [], "value_findings": []},
            {"record_kind": "Contact", "schema_revision": "v1",
             "columns": [column("id", false), column("name", false), column("tax_ref", true)],
             "key_candidates": [["id"]],
             "references": [{"columns": ["tax_ref"], "target_record_kind": "Account",
                "target_key": ["id"], "basis": "declared", "evidence": {
                    "sampled": 2, "matched": 2, "null_ratio_bp": 0, "nullable": false}}],
             "value_findings": []},
        ],
    })
}

/// #3598: describe runs as the supplied identity, so a property it is not
/// cleared for reaches neither the model nor the proposals, and an identity
/// the plane refuses never becomes the operator's run.
#[tokio::test(flavor = "multi_thread")]
async fn describe_shows_the_model_only_what_the_supplied_identity_may_read() {
    let (model, prompts) = fake_model().await;
    let server = LoopServer::spawn_with_env(&Backend::Sqlite, &[("OLLAMA_URL", &model)]);
    server
        .chisei()
        .await
        .set_model_family_enablement(SetModelFamilyEnablementRequest {
            family_id: "ollama".into(),
            status: "enabled".into(),
            reason: "test".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut sekai = server.sekai().await;
    let dir = tempfile::tempdir().unwrap();
    let discovery = dir.path().join("discovery.json");
    std::fs::write(&discovery, sensitive_discovery().to_string()).unwrap();
    for (principal, ceiling) in [("cleared", "secret"), ("uncleared", "public")] {
        sekai
            .ensure_team_namespace(EnsureTeamNamespaceRequest {
                namespace: "crm".into(),
                principal: principal.into(),
                role: "editor".into(),
            })
            .await
            .unwrap();
        sekai
            .create_object(CreateObjectRequest {
                object: Some(Object {
                    id: format!("profile-{principal}"),
                    kind: "principal_profile".into(),
                    name: principal.into(),
                    namespace: "crm".into(),
                    external_id: format!("principal:{principal}"),
                    properties: HashMap::from([("classification_ceiling".into(), ceiling.into())]),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        std::fs::write(dir.path().join(principal), server.token(principal)).unwrap();
    }
    std::fs::write(dir.path().join("invalid"), "not-a-credential").unwrap();
    std::fs::write(dir.path().join("empty"), "\n").unwrap();
    sekai
        .put_classification_lattice(PutClassificationLatticeRequest {
            lattice: Some(ClassificationLattice {
                contract_version: "sekai.classification-lattice/v1".into(),
                namespace: "crm".into(),
                tokens: vec!["public".into(), "secret".into()],
                parents: vec![ClassificationParentEdge {
                    child: "public".into(),
                    parent: "secret".into(),
                }],
                ..Default::default()
            }),
        })
        .await
        .unwrap();

    let path = |name: &str| dir.path().join(name).display().to_string();
    let socket = server.socket_str();
    let draft = |out: &str, credential: &[&str]| {
        let (discovery, out) = (path("discovery.json"), path(out));
        let mut args = vec![
            "ontology",
            "draft",
            "--discovery",
            &discovery,
            "--out",
            &out,
        ];
        args.extend(["--namespace", "crm", "--describe", "--target", &socket]);
        args.extend(credential);
        server.sekaictl(None, &args)
    };
    let read = |file: &str| -> Value {
        serde_json::from_slice(&std::fs::read(dir.path().join(file)).unwrap()).unwrap()
    };

    for (principal, sees) in [("cleared", true), ("uncleared", false)] {
        let out = format!("tree-{principal}");
        let output = draft(&out, &["--credential-file", &path(principal)]);
        assert!(output.status.success(), "{output:?}\n{}", server.logs());
        let prompt = prompts.lock().unwrap().pop().expect("one model call");
        assert!(prompt.contains("Contact"), "{prompt}");
        assert_eq!(prompt.contains("tax_ref"), sees, "{principal}: {prompt}");
        let texts = &read(&format!("{out}/object_type/Contact.json"))["property_descriptions"];
        assert_eq!(texts["name"], "Who to call.");
        assert_eq!(texts.get("tax_ref").is_some(), sees, "{principal}: {texts}");
        let report = read(&format!("{out}/draft-report.json"));
        assert_eq!(report["describe"]["requested_by"], principal);
    }

    for credential in [
        &["--credential-file", &path("invalid")][..],
        &["--credential-file", &path("empty")],
        &["--credential-file", &path("absent")],
        &["--credential-file"],
    ] {
        let output = draft("tree-refused", credential);
        assert!(!output.status.success(), "{credential:?}: {output:?}");
        assert!(!dir.path().join("tree-refused").exists(), "{credential:?}");
    }
    assert!(
        prompts.lock().unwrap().is_empty(),
        "a refused run reached the model"
    );

    let output = draft("tree-operator", &[]);
    assert!(output.status.success(), "{output:?}\n{}", server.logs());
    assert!(prompts.lock().unwrap().pop().unwrap().contains("tax_ref"));
    let report = read("tree-operator/draft-report.json");
    assert!(report["describe"].get("requested_by").is_none(), "{report}");
}
