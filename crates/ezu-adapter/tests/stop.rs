//! The built `ezu-adapter` binary exits with code 0 on SIGTERM (#3633), both
//! while it idles without an Ezu engine and while it retries a plane that does
//! not answer.

#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const BUDGET: Duration = Duration::from_secs(20);

/// Starts the adapter, waits for `line` in its log, sends SIGTERM and returns
/// the exit code; `None` means the signal killed it.
fn exit_code_after(line: &str, env: &[(&str, &str)]) -> Option<i32> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ezu-adapter"));
    command.env_clear().env("OPS_PORT", "0").envs(env.to_vec());
    let mut child = command
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn ezu-adapter");
    let stdout = child.stdout.take().expect("stdout");
    let (lines, logged) = mpsc::channel();
    // Reads to the end, so the child never blocks on a full pipe.
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = lines.send(line);
        }
    });
    let deadline = Instant::now() + BUDGET;
    let mut log = String::new();
    while !log.contains(line) {
        match logged.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(next) => log = log + &next + "\n",
            Err(error) => {
                let _ = child.kill();
                panic!("no {line:?} ({error}):\n{log}");
            }
        }
    }
    let sent = Command::new("kill")
        .args(["-s", "TERM", &child.id().to_string()])
        .status()
        .expect("run kill");
    assert!(sent.success());
    let deadline = Instant::now() + BUDGET;
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll ezu-adapter") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("still running {BUDGET:?} after SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    reader.join().expect("log reader");
    status.code()
}

#[test]
fn sigterm_stops_an_idle_adapter() {
    let dir = tempfile::tempdir().expect("temp dir");
    let missing = dir.path().join("dependencies.json");
    let code = exit_code_after(
        "adapter idle",
        &[("TENKAI_DEPENDENCIES_FILE", missing.to_str().unwrap())],
    );
    assert_eq!(code, Some(0));
}

#[test]
fn sigterm_stops_an_adapter_that_retries_an_unreachable_plane() {
    let dir = tempfile::tempdir().expect("temp dir");
    let document = dir.path().join("dependencies.json");
    let present = r#"{"state":"present","product":"ezu","release":"0.1.0","contract":"0.1.0"}"#;
    std::fs::write(
        &document,
        format!(r#"{{"version":1,"contracts":{{"ezu.query":{present},"ezu.events":{present}}}}}"#),
    )
    .expect("write document");
    let code = exit_code_after(
        "plane is unreachable",
        &[
            ("TENKAI_DEPENDENCIES_FILE", document.to_str().unwrap()),
            // Port 1 on loopback refuses the connection.
            ("SEKAI_ENDPOINT", "http://127.0.0.1:1"),
            ("SEKAI_CREDENTIAL", "test"),
            ("EZU_URL", "http://127.0.0.1:1"),
            ("EZU_TOKEN", "test"),
        ],
    );
    assert_eq!(code, Some(0));
}
