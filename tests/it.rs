//! Grouped integration-test source set (#1308).
//!
//! Reference build-system analog: one Test task per source set. Each
//! self-contained `tests/*.rs` file is a module of this binary. Process-global
//! Prometheus recorder tests and `crate::`-coupled adapter, example, and
//! ratchet tests stay separate `[[test]]` targets.

fn sekaictl_bin() -> std::path::PathBuf {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;

    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let mut bin = PathBuf::from(env!("CARGO_BIN_EXE_sekai-chisei"));
            bin.set_file_name("sekaictl");
            if bin.is_file() {
                return bin;
            }
            let target_dir = bin
                .parent()
                .and_then(Path::parent)
                .expect("cargo target dir");
            let mut cmd = Command::new(env!("CARGO"));
            cmd.args([
                "build",
                "-p",
                "sekaictl",
                "--bin",
                "sekaictl",
                "--target-dir",
            ])
            .arg(target_dir)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .stderr(Stdio::inherit());
            if !cfg!(debug_assertions) {
                cmd.arg("--release");
            }
            let status = cmd.status().expect("build sekaictl");
            assert!(status.success(), "failed to build sekaictl");
            assert!(bin.is_file(), "sekaictl missing at {}", bin.display());
            bin
        })
        .clone()
}

/// Combined/Sekai default the object log under `SEKAI_DATA_DIR`. Spawned
/// processes must not share `./data/objects.mikura` under the test CWD.
fn isolate_object_log(command: &mut std::process::Command, dir: &std::path::Path) {
    command
        .env("SEKAI_DATA_DIR", dir)
        .env_remove("SEKAI_OBJECT_LOG")
        .env_remove("SEKAI_OBJECT_LOG_HOST");
}

/// Run a server `command` that must refuse to boot and return its combined
/// stdout and stderr. A child still running at the deadline is killed and the
/// test fails, so a regression that lets the server start fails instead of
/// hanging on a process that never exits.
fn refused_boot_output(mut command: std::process::Command, label: &str) -> String {
    use std::time::{Duration, Instant};

    let log = tempfile::NamedTempFile::new().expect("refusal log");
    let file = log.as_file();
    command
        .stdout(file.try_clone().expect("clone refusal log"))
        .stderr(file.try_clone().expect("clone refusal log"));
    let mut child = command.spawn().expect("spawn refused server");
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll refused server") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let output = std::fs::read_to_string(log.path()).unwrap_or_default();
            panic!("{label} started instead of refusing boot\n{output}");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let output = std::fs::read_to_string(log.path()).expect("read refusal log");
    assert!(
        !status.success(),
        "{label} exited {status} instead of refusing boot\n{output}"
    );
    output
}

mod action_binding_backend_conformance;
mod action_binding_client;
mod action_claim_impact_backend_conformance;
mod action_governance_backend_conformance;
mod action_policy_dry_run_backend_conformance;
mod agent_instruction_sync;
mod audit_export_conformance;
mod binary_argument_refusal;
mod capability_authoring;
mod capability_package_backend_conformance;
mod chisei_budget_backend_conformance;
mod chisei_eval_backend_conformance;
mod chisei_evaluation_execution_backend_conformance;
mod chisei_evaluation_manifest_backend_conformance;
mod chisei_evaluation_plan_backend_conformance;
mod chisei_execution_backend_conformance;
mod chisei_external_action_backend_conformance;
mod chisei_external_permit_backend_conformance;
mod chisei_gateway_audit_backend_conformance;
mod chisei_governed_subject_provenance_backend_conformance;
mod chisei_gunshi_backend_conformance;
mod chisei_kioku_backend_conformance;
mod chisei_model_release_evidence_backend_conformance;
mod chisei_model_review_backend_conformance;
mod chisei_policy_backend_conformance;
mod chisei_policy_shadow_backend_conformance;
mod chisei_portfolio_backend_conformance;
mod chisei_postgres_inventory_conformance;
mod chisei_routing_profile_backend_conformance;
mod client_package_backend_conformance;
mod combined_two_store;
mod compatibility_matrix;
mod concurrent_source_ingestion;
mod connector_certification_backend_conformance;
mod connector_runtime;
mod connector_runtime_effects;
mod connector_runtime_mysql_capture;
mod connector_runtime_ordered;
mod connector_runtime_postgres_capture;
mod connector_runtime_rest;
mod connector_template;
mod coordination_backend_conformance;
mod data_dir_store_layout;
mod dataset_health_backend_conformance;
mod dataset_rows_backend_conformance;
mod decision_backend_conformance;
mod definition_branch_backend_conformance;
mod definition_branch_rebase_conformance;
mod definition_lifecycle_backend_conformance;
mod definition_migration_backend_conformance;
mod deploy_tenkai_manifest;
mod enterprise_identity_contract;
mod epistemic_descriptor_proto;
mod epistemic_federation_conformance;
mod epistemic_interop_conformance;
mod epistemic_metadata_conformance;
mod evidence_backend_conformance;
mod execution_telemetry_backend_conformance;
mod experimental_rpc_operator_docs;
mod federation_backend_conformance;
mod game_ai_players;
mod game_demo_report;
mod game_governance_pack;
mod game_reference_actions;
mod gateway_admin_setup;
mod gateway_http_smoke;
mod gateway_log_reader;
mod governed_fact_backend_conformance;
mod governed_image_backend_conformance;
mod graceful_stop;
mod graph_backend_conformance;
mod graph_changes_backend_conformance;
mod grpc_tls_boot;
mod guarded_mutation_backend_conformance;
mod host_executor_permit_conformance;
mod hosted_provider_smoke;
mod identity_assertion_conformance;
mod index_range_filter_conformance;
mod integration_contract;
mod lease_rpc_backend_conformance;
mod managed_shikigami_routing_fixture;
mod mcp_adapter;
mod mcp_definition_branch;
mod native_server_smoke;
mod object_change_operation_backend_conformance;
mod object_security_backend_conformance;
mod object_sync_backend_conformance;
mod ollama_e2e;
mod ontology_draft;
mod ontology_export;
mod ontology_import;
mod open_table_backend_conformance;
mod parked_work_backend_conformance;
mod performance_manifest;
mod policy_decision_pdp;
mod postgres_bind_hygiene;
mod probe_runner;
mod product_loop_backend_conformance;
mod reference_workload_sharing;
mod replica_safety_budget;
mod replica_safety_closeout;
mod replica_safety_credentials;
mod replica_safety_eval;
mod replica_safety_harness;
mod replica_safety_leases;
mod replica_safety_postgres;
mod retention_dedup_backend_conformance;
mod reusable_sekai_backend_conformance;
mod runtime_claim_client;
mod sdk_external_consumer;
mod sekai_postgres_inventory_conformance;
mod sekaictl_alias_removal;
mod sekaictl_evaluation_compare;
mod sekaictl_evaluation_plan;
mod sekaictl_learning_pin;
mod sekaictl_semantic_reads;
mod sekaictl_unmarked_fence;
mod service_file_ceilings;
mod service_principal_backend_conformance;
mod source_ingestion_benchmark;
mod source_registry_backend_conformance;
mod source_type_descriptor_catalog;
mod source_type_descriptor_research;
mod source_type_registered_batches;
mod split_pool_budget;
mod store_relocate_online;
mod team_namespace_backend_conformance;
mod tenant_isolation_conformance;
mod transform_backend_conformance;
mod transform_llm_step;
mod two_plane_processes;

#[path = "support/bound_port.rs"]
mod bound_port;
#[path = "support/postgres_scratch.rs"]
mod postgres_scratch;

const SEPARATE_TARGETS: &[&str] = &[
    "auth_signals",
    "chisei_runtime_db_ratchet",
    "db_signals",
    "dedup_signals",
    "definition_change_tracer_example",
    "deploy_kubernetes_manifest",
    "emit_git_version",
    "epistemic_replication_example",
    "ezu_adapter",
    "feedback_adapters",
    "gateway_cache_signals",
    "object_log_differential",
    "object_sync_adapters",
    "observability",
    "resilience_load",
    "sekai_chisei_import_ratchet",
    "source_writeback_example",
    "warehouse_table_ingest",
    "warehouse_table_writeback",
    "workflow_action_adapters",
];

/// Former self-contained `tests/*.rs` files compile as modules of `it`.
/// The `mod` declarations above are the grouped list; `SEPARATE_TARGETS`
/// mirrors the manifest's `[[test]]` targets. A `tests/*.rs` file that is
/// neither is a silent miss under `autotests = false`, so it fails by name.
#[test]
fn grouped_it_target_discovers_former_self_contained_tests() {
    use std::collections::BTreeSet;

    assert_eq!(
        env!("CARGO_CRATE_NAME"),
        "it",
        "this file must be the `it` test binary, not a leftover autodiscovered crate"
    );

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert!(
        manifest.contains("autotests = false"),
        "root package must disable integration-test autodiscovery"
    );

    let mut declared_tests = BTreeSet::new();
    let mut in_test = false;
    let mut current_name: Option<String> = None;
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_test = trimmed == "[[test]]";
            current_name = None;
            continue;
        }
        if !in_test {
            continue;
        }
        if let Some(name) = trimmed
            .strip_prefix("name = \"")
            .and_then(|s| s.strip_suffix('"'))
        {
            current_name = Some(name.to_string());
        }
        if trimmed.starts_with("path = \"tests/")
            && let Some(name) = current_name.take()
        {
            declared_tests.insert(name);
        }
    }
    assert!(
        declared_tests.remove("it"),
        "Cargo.toml must declare the grouped `it` target"
    );

    // `mod name;` lines of this file, minus `#[path]` support modules.
    let it_src = std::fs::read_to_string(root.join("tests/it.rs")).unwrap();
    let mut grouped = BTreeSet::new();
    let mut after_path_attr = false;
    for line in it_src.lines() {
        if let Some(name) = line.strip_prefix("mod ").and_then(|s| s.strip_suffix(';'))
            && !after_path_attr
        {
            grouped.insert(name.to_string());
        }
        after_path_attr = line.starts_with("#[path");
    }

    let files: BTreeSet<String> = std::fs::read_dir(root.join("tests"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("rs"))
        .map(|path| path.file_stem().unwrap().to_str().unwrap().to_string())
        .filter(|name| name != "it")
        .collect();
    let separate: BTreeSet<String> = SEPARATE_TARGETS.iter().map(|s| s.to_string()).collect();

    let unlisted: Vec<_> = files
        .iter()
        .filter(|name| !grouped.contains(*name) && !declared_tests.contains(*name))
        .collect();
    let both: Vec<_> = grouped.intersection(&declared_tests).collect();
    let targets_without_file: Vec<_> = declared_tests.difference(&files).collect();
    let separate_not_in_manifest: Vec<_> = separate.difference(&declared_tests).collect();
    let manifest_not_in_separate: Vec<_> = declared_tests.difference(&separate).collect();
    assert!(
        unlisted.is_empty()
            && both.is_empty()
            && targets_without_file.is_empty()
            && separate_not_in_manifest.is_empty()
            && manifest_not_in_separate.is_empty(),
        "integration-test layout drift:\n  \
         neither `mod` in tests/it.rs nor [[test]]: {unlisted:?}\n  \
         both grouped and [[test]]: {both:?}\n  \
         [[test]] without tests/<name>.rs: {targets_without_file:?}\n  \
         SEPARATE_TARGETS missing from Cargo.toml: {separate_not_in_manifest:?}\n  \
         [[test]] missing from SEPARATE_TARGETS: {manifest_not_in_separate:?}"
    );
}
