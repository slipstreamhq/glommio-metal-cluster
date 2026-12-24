//! Zero-Tokio, `#![forbid(unsafe_code)]` TLS 1.3 mutual-TLS (`mTLS`) stream and
//! configuration helpers for [`crate::GlommioTransportKind::MtlsMux`] and
//! encrypted HTTPS/mTLS cross-node forwarding over Glommio `io_uring` [`TcpStream`].

use std::{
    io::{self, Cursor, Read as _, Write as _},
    sync::{Arc, OnceLock},
};

pub use cluster_core::{ClusterTlsConfig as GlommioTlsConfig, DEFAULT_CLUSTER_MUX_ALPN};
use futures_lite::io::{AsyncReadExt, AsyncWriteExt};
use glommio::net::TcpStream;
use rustls::{
    ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection,
    version::TLS13,
};
use rustls_pki_types::ServerName;

const MAX_TLS_ENC_BUF_BYTES: usize = 256 * 1024;
const TLS_READ_CHUNK_BYTES: usize = 16 * 1024;
const MAX_HANDSHAKE_ITERS: usize = 256;

/// Returns a cached WebPKI TLS 1.3 [`ClientConfig`] for outbound HTTPS S3 requests.
pub(crate) fn default_https_client_config() -> Arc<ClientConfig> {
    static CLIENT: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CLIENT.get_or_init(|| {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .expect("TLS 1.3 supported by ring provider")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(cfg)
    }))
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
