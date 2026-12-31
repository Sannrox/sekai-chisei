//! The stop signal the long-running processes share: SIGTERM, which a
//! container runtime sends, and SIGINT.

use std::future::Future;
use std::io;

/// Resolves on SIGINT or SIGTERM (unix) or Ctrl-C (Windows).
///
/// The handlers are installed by this call, inside a tokio runtime, so a
/// signal that arrives before the future is polled is kept. A process that
/// cannot listen gets an error instead of a stop it would never notice.
pub fn shutdown_signal() -> io::Result<impl Future<Output = ()> + Send + 'static> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::SignalKind;
        let mut sigterm = unix_signal(SignalKind::terminate(), "SIGTERM")?;
        let mut sigint = unix_signal(SignalKind::interrupt(), "SIGINT")?;
        Ok(async move {
            tokio::select! {
                _ = sigterm.recv() => {}
                _ = sigint.recv() => {}
            }
        })
    }
    #[cfg(windows)]
    {
        let mut interrupt = tokio::signal::windows::ctrl_c()?;
        Ok(async move {
            interrupt.recv().await;
        })
    }
}

#[cfg(unix)]
fn unix_signal(
    kind: tokio::signal::unix::SignalKind,
    name: &'static str,
) -> io::Result<tokio::signal::unix::Signal> {
    tokio::signal::unix::signal(kind)
        .map_err(|error| io::Error::new(error.kind(), format!("listen for {name}: {error}")))
}

#[cfg(all(test, unix))]
mod tests {
    use super::shutdown_signal;

    fn raise(signal: &str) {
        let ok = std::process::Command::new("kill")
            .args(["-s", signal, &std::process::id().to_string()])
            .status()
            .expect("run kill")
            .success();
        assert!(ok, "kill -s {signal}");
    }

    #[tokio::test]
    async fn unix_term_and_int_resolve_the_shutdown_future() {
        let term = shutdown_signal().expect("install SIGTERM listener");
        raise("TERM");
        tokio::time::timeout(std::time::Duration::from_secs(2), term)
            .await
            .expect("SIGTERM should resolve shutdown");

        let interrupt = shutdown_signal().expect("install SIGINT listener");
        raise("INT");
        tokio::time::timeout(std::time::Duration::from_secs(2), interrupt)
            .await
            .expect("SIGINT should resolve shutdown");
    }

    #[tokio::test]
    async fn a_failed_signal_handler_install_is_an_error() {
        // SIGKILL cannot be caught; the OS refuses the handler.
        let error = super::unix_signal(tokio::signal::unix::SignalKind::from_raw(9), "SIGKILL")
            .expect_err("SIGKILL cannot be caught");
        assert!(error.to_string().contains("listen for SIGKILL"), "{error}");
    }
}
