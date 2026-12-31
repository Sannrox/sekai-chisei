//! Shared startup for combined, Sekai-only, and Chisei-only processes.

use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt;

use crate::combined_stores::CombinedStoreLayout;
use crate::config::Config;
use crate::plane::{ProcessPlane, plane_registry_anchor, plane_store_identity};

/// How long running gRPC requests may finish after the stop signal.
const DRAIN_LIMIT: Duration = Duration::from_secs(10);
/// How long blocking work, such as a store transaction, may finish after the
/// drain. With the drain and the telemetry flush of up to five seconds, a stop
/// stays inside the 30 seconds Kubernetes waits before it kills a container.
const BLOCKING_LIMIT: Duration = Duration::from_secs(10);

pub fn run(plane: ProcessPlane) -> Result<(), Box<dyn std::error::Error>> {
    let mut telemetry = crate::obs::logging::init("sekai-chisei");
    // Refuse retired single-store variables before anything touches the data dir.
    crate::combined_stores::refuse_legacy_store_env().map_err(std::io::Error::other)?;
    crate::config::require_valid_site_env().map_err(std::io::Error::other)?;
    let config = Config::from_env();
    // Before any store opens or migrates.
    crate::grpc::refuse_insecure_network_bind(&config).map_err(std::io::Error::other)?;
    plane
        .require_sekai_endpoint(config.sekai_endpoint.as_deref())
        .map_err(std::io::Error::other)?;
    // Model calls price their receipts from this table; one that does not
    // parse refuses boot rather than leaving every receipt unpriced.
    if plane != ProcessPlane::Sekai {
        crate::cost_estimate::pricing_from_env().map_err(|error| {
            std::io::Error::other(format!("invalid CHISEI_GATEWAY_PRICING: {error}"))
        })?;
    }
    tracing::info!(
        version = crate::build_info::PKG_VERSION,
        git_version = crate::build_info::GIT_VERSION,
        git_commit = crate::build_info::GIT_COMMIT,
        plane = plane.as_str(),
        "control plane starting"
    );

    let provider_registry_state_path = crate::provider_profile::provider_registry_state_path(
        &plane_registry_anchor(plane, &config.db_path),
    );
    crate::provider_profile::validate_provider_registry_storage(&provider_registry_state_path)
        .map_err(std::io::Error::other)?;
    crate::provider_profile::refresh_provider_registry(&provider_registry_state_path)
        .map_err(std::io::Error::other)?;

    let stores = Arc::new(
        plane
            .open_layout(&config.db_path)
            .map_err(std::io::Error::other)?,
    );
    if plane.serves_sekai() {
        crate::object_log_boot::require_object_log(plane, stores.sekai_runtime().as_ref())
            .map_err(std::io::Error::other)?;
    }
    // Principal credentials are Sekai-owned. A Chisei-only dest does not
    // migrate that table; this process authenticates callers without a local
    // credential catalog (insecure local, or a later hop to Sekai).
    let (credential_db, active_credentials) = match plane {
        ProcessPlane::Chisei => (stores.chisei_runtime(), Vec::new()),
        ProcessPlane::Combined | ProcessPlane::Sekai => {
            let db = stores.sekai_runtime();
            let credentials = db.list_active_credentials()?;
            (db, credentials)
        }
    };
    let external_credentials_active = active_credentials
        .iter()
        .any(|credential| !matches!(credential.principal.as_str(), "local-onboarding"));
    let grpc_tcp_mode = config.grpc_tcp_mode(external_credentials_active);

    if config.insecure && grpc_tcp_mode.auth_configured {
        tracing::warn!("SEKAI_INSECURE=1 disables token-auth mode for local development");
    }
    if grpc_tcp_mode.bind_inferred_from_active_credentials {
        tracing::warn!(
            "binding 0.0.0.0 because active credentials exist; set SEKAI_BIND to make this explicit"
        );
    }

    if grpc_tcp_mode.token_auth_mode {
        tracing::info!(
            bind = %grpc_tcp_mode.bind_addr,
            port = config.grpc_port,
            "gRPC TCP listener enabled"
        );
    } else if config.insecure {
        tracing::info!(
            bind = %grpc_tcp_mode.bind_addr,
            port = config.grpc_port,
            "gRPC TCP listener enabled"
        );
    } else {
        tracing::info!("gRPC TCP listener disabled");
    }

    if let Some(socket_path) = &config.sekai_socket {
        tracing::info!(
            socket_path,
            "gRPC UDS listener enabled (socket mode 0600; protect the socket directory; unauthenticated identity is forced to local)"
        );
    }
    let identity = plane_store_identity(plane, &stores);
    tracing::info!(
        db_path = %config.db_path,
        plane = plane.as_str(),
        store_mode = stores.mode_name(),
        store = %identity,
        sekai_store = %stores.sekai_identity(),
        chisei_store = %stores.chisei_identity(),
        db_lock_poisoned_total = credential_db.db_lock_poisoned_total(),
        "durable stores configured"
    );
    tracing::info!(
        anthropic = config.anthropic_api_key.is_some(),
        openai = config.openai_api_key.is_some(),
        ollama_url = %config.ollama_url,
        "LLM providers configured"
    );

    let async_runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let stop = {
        let _runtime_guard = async_runtime.enter();
        sekai_shutdown::shutdown_signal()?
    };
    let stop = async move {
        stop.await;
        tracing::info!("shutting down");
    }
    .shared();
    let server = crate::grpc::run_until(
        config,
        Arc::clone(&stores),
        active_credentials,
        grpc_tcp_mode,
        plane,
        stop.clone(),
    )?;
    let result = {
        let _runtime_guard = async_runtime.enter();
        async_runtime.block_on(run_server(server, stop))
    };
    telemetry.shutdown();
    // A plain drop would wait for blocking work without a limit.
    async_runtime.shutdown_timeout(BLOCKING_LIMIT);
    drop(stores);
    result
}

/// Runs `server`, which drains and returns on `stop`, and cuts it off when
/// requests still run [`DRAIN_LIMIT`] later.
async fn run_server(
    server: impl Future<Output = Result<(), Box<dyn std::error::Error>>>,
    stop: impl Future<Output = ()>,
) -> Result<(), Box<dyn std::error::Error>> {
    let drain_limit = async {
        stop.await;
        tokio::time::sleep(DRAIN_LIMIT).await;
    };
    tokio::select! {
        result = server => result,
        () = drain_limit => {
            tracing::warn!("requests still running at the drain limit are cut off");
            Ok(())
        }
    }
}

pub fn run_gateway_report(config: &Config) -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(2).collect();
    if !args.iter().any(|arg| arg == "--egress") {
        return Err("gateway-report currently requires --egress".into());
    }

    let format = arg_value(&args, "--format").unwrap_or("csv");
    let after: i64 = parsed_arg(&args, "--after", 0)?;
    let limit: i32 = parsed_arg(&args, "--limit", 500)?;

    let stores = open_gateway_report_layout(&config.db_path).map_err(std::io::Error::other)?;
    let db = stores.sekai_runtime();
    let rows = crate::gateway_report::egress_rows(&db, after, limit)?;

    match format {
        "html" => println!("{}", crate::gateway_report::render_egress_html(&rows)),
        "csv" => print!("{}", crate::gateway_report::render_egress_csv(&rows)),
        other => return Err(format!("unsupported report format {other:?}").into()),
    }
    Ok(())
}

fn arg_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].as_str())
}

/// Parses `flag`'s value, or returns `default` when the flag is absent. A
/// supplied value that does not parse, or a trailing flag with no value, is an
/// error naming the flag, so a typo never silently becomes the default.
fn parsed_arg<T: std::str::FromStr>(args: &[String], flag: &str, default: T) -> Result<T, String> {
    match arg_value(args, flag) {
        None if args.iter().any(|arg| arg == flag) => Err(format!("{flag} requires a value")),
        None => Ok(default),
        Some(value) => value
            .parse()
            .map_err(|_| format!("{flag} must be a number, got {value:?}")),
    }
}

fn open_gateway_report_layout(db_path: &str) -> Result<CombinedStoreLayout, String> {
    crate::store_relocate::open_layout_or_fence(db_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_report_numeric_flags_refuse_unparsable_values() {
        let args = |raw: &[&str]| raw.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        let err =
            parsed_arg::<i32>(&args(&["--egress", "--limit", "5k"]), "--limit", 500).unwrap_err();
        assert!(err.contains("--limit"), "{err}");
        let err = parsed_arg::<i64>(&args(&["--after", "x"]), "--after", 0).unwrap_err();
        assert!(err.contains("--after"), "{err}");
        let err = parsed_arg::<i32>(&args(&["--egress", "--limit"]), "--limit", 500).unwrap_err();
        assert!(err.contains("--limit"), "{err}");

        assert_eq!(
            parsed_arg::<i32>(&args(&["--egress"]), "--limit", 500),
            Ok(500)
        );
        assert_eq!(parsed_arg::<i64>(&args(&["--egress"]), "--after", 0), Ok(0));
        assert_eq!(
            parsed_arg::<i32>(&args(&["--limit", "25"]), "--limit", 500),
            Ok(25)
        );
    }

    #[test]
    fn gateway_report_refuses_a_legacy_single_store() {
        static STORE_ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = STORE_ENV.lock().unwrap();
        let keys = [
            "DB_PATH",
            "DATABASE_URL",
            "SEKAI_DB_PATH",
            "CHISEI_DB_PATH",
            "SEKAI_DATABASE_URL",
            "CHISEI_DATABASE_URL",
            "SEKAI_DB_BACKEND",
            "SEKAI_SHARED_STORE",
        ];
        struct RestoreEnv(Vec<(String, Option<String>)>);
        impl Drop for RestoreEnv {
            fn drop(&mut self) {
                for (key, value) in self.0.drain(..) {
                    match value {
                        Some(value) => unsafe { std::env::set_var(&key, value) },
                        None => unsafe { std::env::remove_var(&key) },
                    }
                }
            }
        }
        let saved = RestoreEnv(
            keys.iter()
                .map(|key| ((*key).to_string(), std::env::var(key).ok()))
                .collect(),
        );
        for key in keys {
            unsafe { std::env::remove_var(key) };
        }
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("legacy.db");
        let source_s = source.to_str().unwrap();
        unsafe { std::env::set_var("DB_PATH", source_s) };

        let err = open_gateway_report_layout(source_s).unwrap_err();
        drop(saved);
        assert!(err.contains("DB_PATH is no longer supported"), "{err}");
        assert!(err.contains("store relocate"), "{err}");
        assert!(
            !source.exists(),
            "a refused boot must not create the legacy file"
        );
    }
}
