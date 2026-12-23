use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use chisei_provider::provider_profile::ProviderRegistry;
use sekai_core::db::sekai::SekaiDb;
use sekai_domain::gateway_keys::hash_gateway_key;

pub const DEFAULT_STATE_DIR: &str = "./data";
pub const DEFAULT_CREDENTIAL_PATH: &str = "./data/local-credential.json";
const LOCAL_PRINCIPAL: &str = "local-onboarding";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalCredential {
    pub principal: String,
    pub token: String,
    pub database: String,
    pub socket: String,
}

pub fn ensure_local_credential(
    db_path: &str,
    socket: &str,
    credential_path: &Path,
) -> Result<LocalCredential, String> {
    let db = SekaiDb::new(db_path).map_err(|error| format!("initialize database: {error}"))?;
    let database_identity = canonical_path(db_path)?;
    if credential_path.exists() {
        let credential: LocalCredential = serde_json::from_slice(
            &std::fs::read(credential_path)
                .map_err(|error| format!("read {}: {error}", credential_path.display()))?,
        )
        .map_err(|error| format!("parse {}: {error}", credential_path.display()))?;
        if credential.database != database_identity || credential.socket != socket {
            return Err(format!(
                "{} belongs to a different local state directory; remove it or pass matching --database and --socket values",
                credential_path.display()
            ));
        }
        if db
            .get_principal_credential(&hash_gateway_key(&credential.token))?
            .is_some_and(|record| record.principal == LOCAL_PRINCIPAL)
        {
            return Ok(credential);
        }
    }
    issue_local_credential(&db, &database_identity, socket, credential_path)
}

/// Issues a new local credential without ever leaving the old file as the only
/// copy of a token the database no longer accepts: the replacement is staged
/// in a private temp file first, the database is rotated second, and the
/// staged file is renamed over the old one last. A failure before the rotation
/// leaves both unchanged; a crash after it leaves the old file, which the next
/// run finds invalid and replaces again.
fn issue_local_credential(
    db: &SekaiDb,
    database_identity: &str,
    socket: &str,
    credential_path: &Path,
) -> Result<LocalCredential, String> {
    let credential = new_local_credential(database_identity, socket);
    let staged = StagedPrivateFile::write(credential_path, &credential)?;
    if db
        .list_credentials(Some(LOCAL_PRINCIPAL), Some("active"))?
        .is_empty()
    {
        db.create_principal_credential(
            LOCAL_PRINCIPAL,
            &hash_gateway_key(&credential.token),
            chrono::Utc::now().timestamp_millis(),
        )?;
    } else {
        db.rotate_principal_credential(LOCAL_PRINCIPAL, &hash_gateway_key(&credential.token))?;
    }
    staged.commit()?;
    Ok(credential)
}

fn new_local_credential(db_path: &str, socket: &str) -> LocalCredential {
    LocalCredential {
        principal: LOCAL_PRINCIPAL.into(),
        token: format!(
            "sekai_{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        ),
        database: db_path.into(),
        socket: socket.into(),
    }
}

pub fn default_credential_path() -> PathBuf {
    std::env::var_os("CHISEI_LOCAL_CREDENTIAL_FILE")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CREDENTIAL_PATH))
}

pub fn load_local_credential() -> Option<LocalCredential> {
    let path = default_credential_path();
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn canonical_path(path: &str) -> Result<String, String> {
    std::fs::canonicalize(path)
        .map_err(|error| format!("resolve database path {path:?}: {error}"))?
        .to_str()
        .map(str::to_string)
        .ok_or_else(|| format!("database path {path:?} is not valid UTF-8"))
}

/// A private (0600 on unix) file written and synced next to its destination,
/// renamed over it only on `commit`. Dropping it uncommitted removes it.
struct StagedPrivateFile {
    temporary: PathBuf,
    path: PathBuf,
    committed: bool,
}

impl StagedPrivateFile {
    fn write(path: &Path, value: &impl Serialize) -> Result<Self, String> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("create {}: {error}", parent.display()))?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("local-credential.json");
        let staged = Self {
            temporary: parent.join(format!(".{name}.{}.tmp", Uuid::new_v4().simple())),
            path: path.to_path_buf(),
            committed: false,
        };
        let bytes = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let write = || {
            use std::io::Write;
            let mut file = options.open(&staged.temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()
        };
        write().map_err(|error| format!("write {}: {error}", path.display()))?;
        Ok(staged)
    }

    fn commit(mut self) -> Result<(), String> {
        std::fs::rename(&self.temporary, &self.path)
            .map_err(|error| format!("replace {}: {error}", self.path.display()))?;
        self.committed = true;
        #[cfg(unix)]
        if let Some(parent) = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|error| format!("sync {}: {error}", parent.display()))?;
        }
        Ok(())
    }
}

impl Drop for StagedPrivateFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.temporary);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckStatus {
    Ok,
    Warning,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub boundary: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    pub fix: Option<String>,
}

impl DoctorCheck {
    fn ok(boundary: &'static str, detail: impl Into<String>) -> Self {
        Self {
            boundary,
            status: CheckStatus::Ok,
            detail: detail.into(),
            fix: None,
        }
    }

    fn warning(boundary: &'static str, detail: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            boundary,
            status: CheckStatus::Warning,
            detail: detail.into(),
            fix: Some(fix.into()),
        }
    }

    fn failed(boundary: &'static str, detail: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            boundary,
            status: CheckStatus::Failed,
            detail: detail.into(),
            fix: Some(fix.into()),
        }
    }
}

pub fn run_doctor(agent: Option<&str>) -> Vec<DoctorCheck> {
    let mut checks = vec![
        check_client(agent),
        check_socket(),
        check_gateway_port(),
        check_database(),
        check_transport_security(),
    ];
    checks.extend(check_providers());
    checks.push(check_harness_contract(agent));
    checks
}

pub fn render_doctor(checks: &[DoctorCheck]) -> String {
    let mut out = String::new();
    for check in checks {
        let status = match check.status {
            CheckStatus::Ok => "ok",
            CheckStatus::Warning => "warn",
            CheckStatus::Failed => "fail",
        };
        out.push_str(&format!(
            "[{status}] {}: {}\n",
            check.boundary, check.detail
        ));
        if let Some(fix) = &check.fix {
            out.push_str(&format!("       fix: {fix}\n"));
        }
    }
    let failures = checks
        .iter()
        .filter(|check| check.status == CheckStatus::Failed)
        .count();
    let warnings = checks
        .iter()
        .filter(|check| check.status == CheckStatus::Warning)
        .count();
    out.push_str(&format!("doctor: {failures} failed, {warnings} warnings\n"));
    out
}

fn check_client(agent: Option<&str>) -> DoctorCheck {
    let Some((agent, binary)) = agent.map(|agent| {
        (
            agent,
            match agent {
                "codex-app" => "codex",
                "claude-code" => "claude",
                other => other,
            },
        )
    }) else {
        return DoctorCheck::warning(
            "client",
            "no harness selected",
            "rerun `sekaictl doctor codex-app` or `sekaictl doctor claude-code`",
        );
    };
    if command_exists(binary) {
        DoctorCheck::ok("client", format!("{agent} client `{binary}` is available"))
    } else {
        DoctorCheck::failed(
            "client",
            format!("{agent} client `{binary}` is missing"),
            format!("install `{binary}` and ensure it is on PATH"),
        )
    }
}

fn command_exists(binary: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|path| {
            let candidate = path.join(binary);
            executable_file(&candidate)
        })
    })
}

fn executable_file(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    true
}

fn check_socket() -> DoctorCheck {
    let socket = std::env::var("SEKAI_SOCKET").unwrap_or_else(|_| "./data/sekai.sock".into());
    let path = Path::new(&socket);
    if !path.exists() {
        return DoctorCheck::ok(
            "control-plane socket",
            format!("{socket} is ready to be created"),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if !std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false)
        {
            return DoctorCheck::failed(
                "control-plane socket",
                format!("{socket} exists but is not a Unix socket"),
                "move the file away, then rerun `sekaictl launch`; do not delete it until its contents are understood",
            );
        }
    }
    DoctorCheck::warning(
        "control-plane socket",
        format!("{socket} exists; liveness will be verified during launch"),
        format!("if launch reports it stale, stop the old server and remove {socket}"),
    )
}

fn check_gateway_port() -> DoctorCheck {
    let bind = std::env::var("GATEWAY_BIND").unwrap_or_else(|_| {
        format!(
            "127.0.0.1:{}",
            std::env::var("GATEWAY_PORT").unwrap_or_else(|_| "8788".into())
        )
    });
    let address = match bind.parse::<std::net::SocketAddr>() {
        Ok(address) => address,
        Err(error) => {
            return DoctorCheck::failed(
                "gateway port",
                format!("GATEWAY_BIND {bind:?} is invalid: {error}"),
                "set GATEWAY_BIND to a loopback address such as 127.0.0.1:8788",
            );
        }
    };
    match std::net::TcpListener::bind(address) {
        Ok(listener) => {
            drop(listener);
            DoctorCheck::ok("gateway port", format!("{bind} is available"))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => DoctorCheck::warning(
            "gateway port",
            format!("{bind} is occupied: {error}"),
            "reuse the running Chisei gateway or set GATEWAY_BIND to an unused loopback port",
        ),
        Err(error) => DoctorCheck::failed(
            "gateway port",
            format!("{bind} cannot be bound: {error}"),
            "choose an available loopback address and check local socket permissions",
        ),
    }
}

fn check_database() -> DoctorCheck {
    let path = chisei_core::combined_stores::default_sekai_sqlite_path();
    if !Path::new(&path).exists() {
        return DoctorCheck::ok(
            "database and migrations",
            format!("{path} does not exist and will be created by launch"),
        );
    }
    let result =
        rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| error.to_string())
            .and_then(|connection| {
                let integrity: String = connection
                    .query_row("PRAGMA quick_check", [], |row| row.get(0))
                    .map_err(|error| error.to_string())?;
                if integrity == "ok" {
                    Ok(())
                } else {
                    Err(format!("SQLite quick_check: {integrity}"))
                }
            });
    match result {
        Ok(()) => DoctorCheck::ok(
            "database and migrations",
            format!(
                "{path} opens read-only and passes SQLite quick_check; launch applies pending migrations"
            ),
        ),
        Err(error) => DoctorCheck::failed(
            "database and migrations",
            error,
            format!(
                "check directory permissions and SQLite integrity for {path}; restore from backup rather than deleting durable state"
            ),
        ),
    }
}

fn check_transport_security() -> DoctorCheck {
    let cert = std::env::var("SEKAI_TLS_CERT")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let key = std::env::var("SEKAI_TLS_KEY")
        .ok()
        .filter(|v| !v.trim().is_empty());
    if cert.is_some() != key.is_some() {
        return DoctorCheck::failed(
            "TLS/auth",
            "SEKAI_TLS_CERT and SEKAI_TLS_KEY must be configured together",
            "set both TLS paths or unset both and use the default local Unix socket",
        );
    }
    let client_ca = std::env::var("SEKAI_TLS_CLIENT_CA")
        .ok()
        .filter(|v| !v.trim().is_empty());
    if client_ca.is_some() && (cert.is_none() || key.is_none()) {
        return DoctorCheck::failed(
            "TLS/auth",
            "SEKAI_TLS_CLIENT_CA requires SEKAI_TLS_CERT and SEKAI_TLS_KEY",
            "set server TLS files before requiring a client certificate",
        );
    }
    if std::env::var("SEKAI_INSECURE").ok().as_deref() == Some("1") {
        return DoctorCheck::warning(
            "TLS/auth",
            "SEKAI_INSECURE=1 is set and launch will override it",
            "remove SEKAI_INSECURE from the shell or .env",
        );
    }
    DoctorCheck::ok("TLS/auth", "secure local socket defaults are active")
}

#[expect(
    clippy::expect_used,
    reason = "the built-in registry carries these four providers"
)]
fn check_providers() -> Vec<DoctorCheck> {
    let registry = ProviderRegistry::built_in();
    ["openai", "anthropic", "xai", "meta"].into_iter().map(|provider| {
        let profile = registry.profile(provider).expect("built-in profile");
        let credential = profile.endpoint.api_key_env.as_deref().and_then(|key| std::env::var(key).ok()).is_some_and(|value| !value.trim().is_empty());
        if credential || matches!(provider, "openai" | "anthropic") {
            DoctorCheck::ok("provider", format!("{provider} profile {} is available ({})", profile.profile_version, if credential { "credential configured" } else { "client passthrough supported" }))
        } else {
            DoctorCheck::warning("provider", format!("{provider} profile {} has no verified credential", profile.profile_version), format!("set {} only after the provider endpoint and required capabilities are verified", profile.endpoint.api_key_env.as_deref().unwrap_or("the provider API key")))
        }
    }).collect()
}

fn check_harness_contract(agent: Option<&str>) -> DoctorCheck {
    match agent {
        Some("codex-app") => DoctorCheck::ok(
            "harness contract",
            "codex-app supports the Responses v1 gateway profile",
        ),
        Some("claude-code") => DoctorCheck::ok(
            "harness contract",
            "claude-code supports the Anthropic Messages gateway profile",
        ),
        Some(other) => DoctorCheck::failed(
            "harness contract",
            format!("{other} has no published onboarding adapter"),
            "use codex-app, claude-code, or a client conforming to docs/responses-harness-profile.md",
        ),
        None => DoctorCheck::warning(
            "harness contract",
            "no harness capability set was selected",
            "pass a harness name to doctor",
        ),
    }
}

pub async fn run_smoke(model: &str) -> Result<String, String> {
    let openai_model = model.starts_with("gpt-") || model.starts_with("openai/");
    let gateway_credential_known = ["OPENAI_API_KEY", "CHISEI_OPENAI_API_KEY_SECRET"]
        .into_iter()
        .any(|key| {
            std::env::var(key)
                .ok()
                .is_some_and(|value| !value.trim().is_empty())
        })
        || std::env::var("CHISEI_SMOKE_ASSUME_GATEWAY_CREDENTIAL")
            .ok()
            .as_deref()
            == Some("1");
    if openai_model && !gateway_credential_known {
        return Err("direct smoke uses gateway-key authentication, but no gateway-owned OpenAI credential is visible. For Codex subscription passthrough, launch codex-app and send: Reply with exactly: chisei onboarding ok. If the running gateway owns a credential from another environment, set CHISEI_SMOKE_ASSUME_GATEWAY_CREDENTIAL=1".into());
    }
    let bind = std::env::var("GATEWAY_BIND").unwrap_or_else(|_| {
        format!(
            "127.0.0.1:{}",
            std::env::var("GATEWAY_PORT").unwrap_or_else(|_| "8788".into())
        )
    });
    let address = bind.replace("0.0.0.0", "127.0.0.1");
    let request_id = format!("first-hour-smoke-{}", Uuid::new_v4().simple());
    let response = reqwest::Client::new()
        .post(format!("http://{address}/v1/responses"))
        .bearer_auth(chisei_provider::gateway_keys::default_virtual_key(
            "codex-app",
        ))
        .header("x-chisei-request-id", request_id)
        .json(&serde_json::json!({
            "model": model,
            "input": "Reply with exactly: chisei onboarding ok",
            "stream": false,
            "store": false
        }))
        .send()
        .await
        .map_err(|error| {
            format!("gateway request failed: {error}; run `sekaictl doctor codex-app`")
        })?;
    let status = response.status();
    let operation_id = response
        .headers()
        .get("x-chisei-operation-id")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unavailable")
        .to_string();
    let body: serde_json::Value = response
        .json()
        .await
        .map_err(|error| format!("gateway returned an invalid response: {error}"))?;
    if !status.is_success() {
        return Err(format!(
            "smoke operation was denied or failed ({status}): {body}; verify the running gateway owns a credential for {model}"
        ));
    }
    let text = body
        .get("output")
        .and_then(|value| value.as_array())
        .into_iter()
        .flatten()
        .filter_map(|item| item.get("content").and_then(|value| value.as_array()))
        .flatten()
        .filter_map(|content| content.get("text").and_then(|value| value.as_str()))
        .collect::<String>();
    if text.trim() != "chisei onboarding ok" {
        return Err(format!(
            "smoke response text did not match the deterministic contract: {text:?}"
        ));
    }
    let usage = body
        .get("usage")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    Ok(format!(
        "governed response: ok\noperation_id: {operation_id}\nreceipt: canonical control-plane receipt\npolicy: allowed\nusage: {usage}\ninspect: sekaictl receipt {operation_id}\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_and_reuses_private_local_credential() {
        let root = std::env::temp_dir().join(format!("chisei-onboarding-{}", Uuid::new_v4()));
        let db = root.join("sekai.db");
        let credential_path = root.join("credential.json");
        let first =
            ensure_local_credential(db.to_str().unwrap(), "./data/sekai.sock", &credential_path)
                .unwrap();
        let second =
            ensure_local_credential(db.to_str().unwrap(), "./data/sekai.sock", &credential_path)
                .unwrap();
        assert_eq!(first.token, second.token);
        assert_eq!(first.principal, LOCAL_PRINCIPAL);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&credential_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replaces_a_revoked_local_credential() {
        let root = std::env::temp_dir().join(format!("chisei-onboarding-{}", Uuid::new_v4()));
        let db_path = root.join("sekai.db");
        let credential_path = root.join("credential.json");
        let first = ensure_local_credential(
            db_path.to_str().unwrap(),
            "./data/sekai.sock",
            &credential_path,
        )
        .unwrap();
        let db = SekaiDb::new(db_path.to_str().unwrap()).unwrap();
        db.revoke_principal_credential(LOCAL_PRINCIPAL).unwrap();
        let second = ensure_local_credential(
            db_path.to_str().unwrap(),
            "./data/sekai.sock",
            &credential_path,
        )
        .unwrap();
        assert_ne!(first.token, second.token);
        assert!(
            db.get_principal_credential(&hash_gateway_key(&second.token))
                .unwrap()
                .is_some()
        );
        let stored: LocalCredential =
            serde_json::from_slice(&std::fs::read(&credential_path).unwrap()).unwrap();
        assert_eq!(stored.token, second.token);
        let staged: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with(".credential.json."))
            .collect();
        assert!(staged.is_empty(), "staged files left behind: {staged:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&credential_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A replacement that cannot be written leaves the old file and the
    /// database credential as they were (#2835).
    #[cfg(unix)]
    #[test]
    fn a_failed_replacement_write_rotates_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("chisei-onboarding-{}", Uuid::new_v4()));
        let state = root.join("state");
        let db_path = root.join("sekai.db");
        let credential_path = state.join("credential.json");
        ensure_local_credential(
            db_path.to_str().unwrap(),
            "./data/sekai.sock",
            &credential_path,
        )
        .unwrap();
        let db = SekaiDb::new(db_path.to_str().unwrap()).unwrap();
        db.revoke_principal_credential(LOCAL_PRINCIPAL).unwrap();
        let before = std::fs::read(&credential_path).unwrap();
        let active_before = db
            .list_credentials(Some(LOCAL_PRINCIPAL), Some("active"))
            .unwrap()
            .len();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o500)).unwrap();
        // A privileged runner can write into a read-only directory; nothing to prove then.
        let writable = std::fs::File::create(state.join("probe")).is_ok();
        let result = (!writable).then(|| {
            ensure_local_credential(
                db_path.to_str().unwrap(),
                "./data/sekai.sock",
                &credential_path,
            )
        });
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        if let Some(result) = result {
            assert!(result.is_err());
            assert_eq!(std::fs::read(&credential_path).unwrap(), before);
            assert_eq!(
                db.list_credentials(Some(LOCAL_PRINCIPAL), Some("active"))
                    .unwrap()
                    .len(),
                active_before
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
