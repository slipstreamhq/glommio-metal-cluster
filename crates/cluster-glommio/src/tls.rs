//! Zero-Tokio, `#![forbid(unsafe_code)]` TLS 1.3 mutual-TLS (`mTLS`) stream and
//! configuration helpers for [`crate::GlommioTransportKind::MtlsMux`] and
//! encrypted HTTPS/mTLS cross-node forwarding over Glommio `io_uring` [`TcpStream`].

use std::{
    fmt,
    io::{self, Cursor, Read as _, Write as _},
    sync::Arc,
};

use futures_lite::io::{AsyncReadExt, AsyncWriteExt};
use glommio::net::TcpStream;
use rustls::{
    ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection,
    server::WebPkiClientVerifier, version::TLS13,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};

/// Default ALPN protocol identifier negotiated by `glommio-cluster-glommio` 1-port mTLS mux links.
pub const DEFAULT_CLUSTER_MUX_ALPN: &[u8] = b"cluster-core-mux/1";

const MAX_TLS_ENC_BUF_BYTES: usize = 256 * 1024;
const TLS_READ_CHUNK_BYTES: usize = 16 * 1024;
const MAX_HANDSHAKE_ITERS: usize = 256;

/// Strict TLS 1.3 mutual-TLS configuration for [`crate::GlommioTransportKind::MtlsMux`]
/// and optional encrypted app forwarding.
#[derive(Clone)]
pub struct GlommioTlsConfig {
    /// Server-side [`rustls::ServerConfig`] requiring client certificate verification.
    pub server_config: Arc<ServerConfig>,
    /// Client-side [`rustls::ClientConfig`] presenting this node's client certificate.
    pub client_config: Arc<ClientConfig>,
    /// Verified server DNS or IP [`ServerName`] for outbound dials.
    pub server_name: ServerName<'static>,
}

impl fmt::Debug for GlommioTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GlommioTlsConfig")
            .field("server_name", &self.server_name)
            .finish()
    }
}

impl GlommioTlsConfig {
    /// Wraps pre-built [`ServerConfig`], [`ClientConfig`], and [`ServerName`].
    #[must_use]
    pub fn new(
        server_config: Arc<ServerConfig>,
        client_config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Self {
        Self {
            server_config,
            client_config,
            server_name,
        }
    }

    /// Builds a strict TLS 1.3 mutual-TLS configuration from PEM CA, node certificate
    /// chain, and private key material.
    pub fn from_pem_mtls(
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
        server_name: impl AsRef<str>,
    ) -> io::Result<Self> {
        let ca_certs = parse_pem_certs(ca_pem)?;
        let node_certs = parse_pem_certs(cert_pem)?;
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("key pem: {e}")))?;
        Self::from_der_mtls(ca_certs, node_certs, key, server_name)
    }

    /// Builds a strict TLS 1.3 mutual-TLS configuration from DER CA, node certificate
    /// chain, and private key material.
    pub fn from_der_mtls(
        ca_certs: Vec<CertificateDer<'static>>,
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
        server_name: impl AsRef<str>,
    ) -> io::Result<Self> {
        let sni = ServerName::try_from(server_name.as_ref().to_owned()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("server name: {e}"))
        })?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut root_store = RootCertStore::empty();
        for cert in ca_certs {
            root_store.add(cert).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("add ca cert: {e}"))
            })?;
        }
        let root_arc = Arc::new(root_store);
        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::clone(&root_arc),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("client verifier: {e}"),
            )
        })?;

        let mut server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&TLS13])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("tls13: {e}")))?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(cert_chain.clone(), private_key.clone_key())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("server cert: {e}")))?;
        server_cfg.alpn_protocols = vec![DEFAULT_CLUSTER_MUX_ALPN.to_vec()];
        server_cfg.max_early_data_size = 0;

        let mut client_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("tls13: {e}")))?
            .with_root_certificates(root_arc)
            .with_client_auth_cert(cert_chain, private_key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("client cert: {e}")))?;
        client_cfg.alpn_protocols = vec![DEFAULT_CLUSTER_MUX_ALPN.to_vec()];

        Ok(Self::new(Arc::new(server_cfg), Arc::new(client_cfg), sni))
    }
}

fn parse_pem_certs(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut out = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem) {
        let cert = item
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("cert pem: {e}")))?;
        out.push(cert);
    }
    if out.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PEM contained zero certificates",
        ));
    }
    Ok(out)
}

/// Shard-local Glommio `io_uring` TLS 1.3 stream driving [`rustls::Connection`]
/// directly over [`TcpStream`].
pub(crate) struct GlommioTlsStream {
    tcp: TcpStream,
    conn: Box<Connection>,
    enc_in: Vec<u8>,
    io_tmp: Vec<u8>,
    eof: bool,
}

impl GlommioTlsStream {
    pub(crate) async fn connect(
        tcp: TcpStream,
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
    ) -> io::Result<Self> {
        let client = ClientConnection::new(config, server_name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let mut tls = Self {
            tcp,
            conn: Box::new(Connection::Client(client)),
            enc_in: Vec::new(),
            io_tmp: vec![0u8; TLS_READ_CHUNK_BYTES],
            eof: false,
        };
        tls.complete_handshake().await?;
        Ok(tls)
    }

    pub(crate) async fn accept(tcp: TcpStream, config: Arc<ServerConfig>) -> io::Result<Self> {
        let server = ServerConnection::new(config)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let mut tls = Self {
            tcp,
            conn: Box::new(Connection::Server(server)),
            enc_in: Vec::new(),
            io_tmp: vec![0u8; TLS_READ_CHUNK_BYTES],
            eof: false,
        };
        tls.complete_handshake().await?;
        Ok(tls)
    }

    async fn complete_handshake(&mut self) -> io::Result<()> {
        for _ in 0..MAX_HANDSHAKE_ITERS {
            self.flush_pending_tls_writes().await?;
            if !self.conn.is_handshaking() {
                return Ok(());
            }
            if !self.enc_in.is_empty() {
                let res = drain_enc_into_rustls(&mut self.conn, &mut self.enc_in, true);
                let flush_res = self.flush_pending_tls_writes().await;
                let consumed = res?;
                flush_res?;
                if !self.conn.is_handshaking() {
                    return Ok(());
                }
                if consumed > 0 {
                    continue;
                }
            }
            if self.enc_in.len() >= MAX_TLS_ENC_BUF_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS handshake buffer exceeded limit",
                ));
            }
            let n = self.tcp.read(&mut self.io_tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF during TLS 1.3 handshake",
                ));
            }
            self.enc_in.extend_from_slice(&self.io_tmp[..n]);
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS 1.3 handshake exceeded maximum steps",
        ))
    }

    pub(crate) async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.conn.reader().read(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e),
            }
            if self.eof {
                return Ok(0);
            }
            if !self.enc_in.is_empty() {
                let res = drain_enc_into_rustls(&mut self.conn, &mut self.enc_in, false);
                let flush_res = self.flush_pending_tls_writes().await;
                let consumed = res?;
                flush_res?;
                if consumed > 0 {
                    continue;
                }
            }
            if !self.conn.wants_read() {
                return Ok(0);
            }
            if self.enc_in.len() >= MAX_TLS_ENC_BUF_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS encrypted read buffer exceeded limit",
                ));
            }
            let n = self.tcp.read(&mut self.io_tmp).await?;
            if n == 0 {
                self.eof = true;
                match self.conn.reader().read(buf) {
                    Ok(m) => return Ok(m),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::UnexpectedEof
                        ) =>
                    {
                        return Ok(0);
                    }
                    Err(e) => return Err(e),
                }
            }
            self.enc_in.extend_from_slice(&self.io_tmp[..n]);
            let res = drain_enc_into_rustls(&mut self.conn, &mut self.enc_in, false);
            let flush_res = self.flush_pending_tls_writes().await;
            let _ = res?;
            flush_res?;
        }
    }

    pub(crate) async fn write_all(&mut self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.conn.writer().write(buf)?;
            buf = &buf[n..];
            self.flush_pending_tls_writes().await?;
        }
        Ok(())
    }

    pub(crate) async fn flush(&mut self) -> io::Result<()> {
        self.conn.writer().flush()?;
        self.flush_pending_tls_writes().await?;
        self.tcp.flush().await
    }

    async fn flush_pending_tls_writes(&mut self) -> io::Result<()> {
        let mut out = Vec::new();
        while self.conn.wants_write() {
            let n = self.conn.write_tls(&mut out)?;
            if n == 0 {
                break;
            }
        }
        if !out.is_empty() {
            self.tcp.write_all(&out).await?;
            self.tcp.flush().await?;
        }
        Ok(())
    }
}

fn drain_enc_into_rustls(
    conn: &mut Connection,
    enc_in: &mut Vec<u8>,
    stop_on_handshake_done: bool,
) -> io::Result<usize> {
    let mut total_consumed = 0usize;
    while !enc_in.is_empty() {
        let mut cur = Cursor::new(enc_in.as_slice());
        let n = conn.read_tls(&mut cur)?;
        if n == 0 {
            break;
        }
        enc_in.drain(..n);
        total_consumed += n;
        conn.process_new_packets()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if stop_on_handshake_done && !conn.is_handshaking() {
            break;
        }
    }
    Ok(total_consumed)
}
