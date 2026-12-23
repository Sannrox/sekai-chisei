//! What every database family shares: TLS over the socket the runtime
//! dialed, the named [`Refusal`], and writing [`Line`]s.

use std::io::{self, ErrorKind, Write};
use std::net::TcpStream;
use std::time::Duration;

use native_tls::{Certificate, Protocol, TlsConnector, TlsStream};
use serde::Serialize;

use crate::output::Line;

/// How long a setup step (TLS, authentication, a query) may wait for the
/// server.
pub const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Why the session stopped, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal(pub &'static str);

impl From<crate::replication::DecodeError> for Refusal {
    fn from(error: crate::replication::DecodeError) -> Self {
        Self(error.reason())
    }
}

/// Bounds every read and write of the socket during setup.
pub(crate) fn bound_setup(socket: &TcpStream) -> Result<(), Refusal> {
    socket
        .set_read_timeout(Some(SETUP_TIMEOUT))
        .and_then(|()| socket.set_write_timeout(Some(SETUP_TIMEOUT)))
        .map_err(|_| Refusal("connection_closed"))
}

/// TLS 1.2 or newer, the server's certificate verified for `server_name`
/// against the system roots plus the operator's CA.
pub(crate) fn secure(
    socket: TcpStream,
    server_name: &str,
    ca_pem: Option<&str>,
) -> Result<TlsStream<TcpStream>, Refusal> {
    let mut builder = TlsConnector::builder();
    builder.min_protocol_version(Some(Protocol::Tlsv12));
    if let Some(pem) = ca_pem {
        let ca = Certificate::from_pem(pem.as_bytes()).map_err(|_| Refusal("invalid_ca"))?;
        builder.add_root_certificate(ca);
    }
    builder
        .build()
        .map_err(|_| Refusal("tls_unavailable"))?
        .connect(server_name, socket)
        .map_err(|_| Refusal("tls_handshake_failed"))
}

/// Writes one line and flushes it, so the runtime reads it at once.
pub(crate) fn emit<P: Serialize>(out: &mut impl Write, line: &Line<P>) -> Result<(), Refusal> {
    let text = line.encode()?;
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|_| Refusal("output_closed"))
}

pub(crate) fn is_timeout(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}
