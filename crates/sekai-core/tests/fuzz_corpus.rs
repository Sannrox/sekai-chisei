//! Replays every fuzz seed and saved failing input on the stable toolchain,
//! under the heap limit the fuzz job applies. The job itself is
//! `scripts/ci/fuzz.py`; an input it finds is committed with its fix under
//! `fuzz/regressions/<target>/`.

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

#[path = "../../../fuzz/src/lib.rs"]
mod targets;

/// A hang, not a slow run: these inputs parse in milliseconds.
const INPUT_TIMEOUT: Duration = Duration::from_secs(60);

fn files(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|error| panic!("{dir:?}: {error}"));
    let mut files: Vec<_> = entries
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.file_name().is_some_and(|name| name != ".gitkeep"))
        .collect();
    files.sort();
    files
}

#[test]
fn seeds_and_saved_failures_replay_within_the_limits() {
    let fuzz = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz");
    for (name, target) in targets::TARGETS {
        let seeds = files(&fuzz.join("corpus").join(name));
        assert!(!seeds.is_empty(), "fuzz/corpus/{name} has no seed");
        for input in seeds
            .into_iter()
            .chain(files(&fuzz.join("regressions").join(name)))
        {
            // Printed first: going over the heap limit aborts the process.
            eprintln!("replaying {}", input.display());
            let data = std::fs::read(&input).unwrap();
            let (done, finished) = mpsc::channel();
            std::thread::spawn(move || {
                target(&data);
                let _ = done.send(());
            });
            match finished.recv_timeout(INPUT_TIMEOUT) {
                Ok(()) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => panic!("{} hangs", input.display()),
                Err(mpsc::RecvTimeoutError::Disconnected) => panic!("{} panics", input.display()),
            }
        }
    }
}
