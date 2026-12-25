//! Bare-metal PostgreSQL v3 transport adapter ([`MetalPgStream`]) and
//! [`connect_metal_postgres`] helper bridging [`glommio_metal_net::MetalClientStream`]
//! to [`pg_client_core::portable::PgClient`].
//!
//! Pure Layer 4 SDK transport module with zero dependency on any example or
//! leaf application crate.

use alloc::{format, rc::Rc, string::String, sync::Arc};
use core::{cell::RefCell, time::Duration};

use glommio_metal_net::{
    MetalClientStream, MetalDnsResolver, MetalNetError, MetalNetStack, MetalTcpStream,
    fill_metal_random, rustls::ClientConfig, rustls_pki_types::ServerName,
};
pub use pg_client_core::portable::{
    LocalPgPool, LocalPgSession, PgAsyncStream, PgClient, PgColumn, PgConnectConfig, PgParam,
    PgRow, PgServerError, PgSslMode, PgWireError, SqlExecutor, SqlPool, SqlSession,
    TransactionStatus,
};

/// Default per-operation TCP/TLS timeout for bare-metal PostgreSQL connections.
pub const DEFAULT_PG_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Bare-metal PostgreSQL [`PgClient`] backed by [`MetalPgStream`].
pub type MetalPgClient = PgClient<MetalPgStream>;

/// [`PgAsyncStream`] implementation over [`MetalClientStream`] supporting
/// plaintext TCP, hardware CSPRNG `SCRAM-SHA-256` nonces, and in-place
/// PostgreSQL `SSLRequest` -> TLS 1.3 (`STARTTLS`) upgrades.
#[derive(Debug)]
pub struct MetalPgStream {
    stream: Option<MetalClientStream>,
    tls_config: Option<Arc<ClientConfig>>,
    io_timeout: Duration,
}

impl MetalPgStream {
    /// Wraps an established [`MetalTcpStream`] with optional WebPKI / custom
    /// TLS 1.3 [`ClientConfig`] for `SSLRequest` STARTTLS upgrades.
    #[must_use]
    pub fn new(
        tcp: MetalTcpStream,
        tls_config: Option<Arc<ClientConfig>>,
        io_timeout: Duration,
    ) -> Self {
        Self {
            stream: Some(MetalClientStream::Plain(tcp)),
            tls_config,
            io_timeout,
        }
    }

    /// Returns `true` if this stream has upgraded to TLS 1.3.
    #[inline]
    #[must_use]
    pub fn is_tls(&self) -> bool {
        self.stream.as_ref().is_some_and(MetalClientStream::is_tls)
    }
}

fn map_net_err(err: MetalNetError) -> PgWireError {
    match err {
        MetalNetError::Closed => PgWireError::Closed,
        MetalNetError::TlsError(msg) => PgWireError::TlsRequired(msg),
        other => PgWireError::Io(format!("{other}")),
    }
}

impl PgAsyncStream for MetalPgStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, PgWireError> {
        let Some(stream) = self.stream.as_mut() else {
            return Err(PgWireError::Closed);
        };
        stream
            .read(buf, Some(self.io_timeout))
            .await
            .map_err(map_net_err)
    }

    async fn write_all(&mut self, data: &[u8]) -> Result<(), PgWireError> {
        let Some(stream) = self.stream.as_mut() else {
            return Err(PgWireError::Closed);
        };
        stream
            .write_all(data, Some(self.io_timeout))
            .await
            .map_err(map_net_err)
    }

    async fn upgrade_tls(&mut self, server_name: &str) -> Result<(), PgWireError> {
        let tls_cfg = self.tls_config.clone().ok_or_else(|| {
            PgWireError::TlsRequired(String::from("no TLS 1.3 ClientConfig provided"))
        })?;
        let sni = ServerName::try_from(String::from(server_name))
            .map_err(|_| PgWireError::TlsRequired(format!("invalid TLS SNI `{server_name}`")))?;
        let Some(stream) = self.stream.take() else {
            return Err(PgWireError::Closed);
        };
        let upgraded = stream
            .upgrade_tls(tls_cfg, sni, self.io_timeout)
            .await
            .map_err(map_net_err)?;
        self.stream = Some(upgraded);
        Ok(())
    }

    fn random_bytes(&mut self, dst: &mut [u8]) {
        fill_metal_random(dst);
    }

    fn close(&mut self) {
        if let Some(mut s) = self.stream.take() {
            s.close();
        }
    }
}

/// Resolves `connstr`, opens an outbound bare-metal TCP connection via
/// `resolver`, negotiates optional `SSLRequest` TLS 1.3, and authenticates
/// (`SCRAM-SHA-256`, `md5`, cleartext, or trust) to PostgreSQL.
pub async fn connect_metal_postgres(
    resolver: &MetalDnsResolver,
    tls_config: Option<Arc<ClientConfig>>,
    connstr: &str,
    timeout: Duration,
) -> Result<MetalPgClient, PgWireError> {
    let cfg = PgConnectConfig::parse_connstr(connstr)?;
    let tcp = MetalTcpStream::connect_host(resolver, &cfg.host, cfg.port, timeout)
        .await
        .map_err(map_net_err)?;
    let stream = MetalPgStream::new(tcp, tls_config, timeout);
    PgClient::connect(stream, &cfg).await
}

/// Convenience helper constructing a [`MetalDnsResolver`] from `net` and
/// connecting to PostgreSQL.
pub async fn connect_metal_postgres_on_stack(
    net: Rc<RefCell<MetalNetStack<'static>>>,
    tls_config: Option<Arc<ClientConfig>>,
    connstr: &str,
    timeout: Duration,
) -> Result<MetalPgClient, PgWireError> {
    let resolver = MetalDnsResolver::new(net, None);
    connect_metal_postgres(&resolver, tls_config, connstr, timeout).await
}
