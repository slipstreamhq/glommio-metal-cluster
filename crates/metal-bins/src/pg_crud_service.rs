//! Thin [`MetalAsyncService`] binding [`glommio_metal_pg_crud_app`] onto
//! [`glommio_metal_node::pg::MetalPgClient`] (zero actors, zero Raft/SWIM).

use alloc::{format, string::String, sync::Arc};
use core::fmt::Write as _;

use glommio_metal_node::{
    ClientConfig, MetalAsyncService, MetalDnsResolver, MetalSerial, OwnedServiceRequest,
    ServiceBootContext, ServiceResponse,
    pg::{DEFAULT_PG_IO_TIMEOUT, MetalPgClient, PgWireError, connect_metal_postgres},
};

/// Ready-to-run [`MetalAsyncService`] hosting [`glommio_metal_pg_crud_app`]
/// over [`MetalPgClient`] with zero actor or Raft/SWIM dependencies.
pub struct PgCrudMetalService {
    dns: MetalDnsResolver,
    tls_config: Option<Arc<ClientConfig>>,
    connstr: String,
    client: Option<MetalPgClient>,
}

impl PgCrudMetalService {
    async fn ensure_connected(&mut self) -> Result<&mut MetalPgClient, PgWireError> {
        if self.client.is_none() {
            let mut client = connect_metal_postgres(
                &self.dns,
                self.tls_config.clone(),
                &self.connstr,
                DEFAULT_PG_IO_TIMEOUT,
            )
            .await?;
            glommio_metal_pg_crud_app::ensure_schema(&mut client).await?;
            self.client = Some(client);
        }
        Ok(self.client.as_mut().expect("just initialized"))
    }
}

impl MetalAsyncService for PgCrudMetalService {
    async fn init(ctx: ServiceBootContext) -> Result<Self, String> {
        let connstr = ctx
            .user_data_kv("pg_url")
            .or_else(|| ctx.user_data_kv("database_url"))
            .unwrap_or(
                "host=10.0.42.1 port=5432 user=postgres password=metalpass dbname=postgres sslmode=disable",
            );
        let connstr = String::from(connstr);
        let mut s = MetalSerial::new();
        let _ = writeln!(s, "[metal-pg-crud] connecting to PostgreSQL...");
        let mut svc = Self {
            dns: ctx.dns,
            tls_config: ctx.tls_config,
            connstr,
            client: None,
        };
        match svc.ensure_connected().await {
            Ok(client) => {
                let ver = client
                    .server_params()
                    .get("server_version")
                    .map(String::as_str)
                    .unwrap_or("unknown");
                let _ = writeln!(
                    s,
                    "[metal-pg-crud] connected to PostgreSQL {ver} (pid={}), schema ready",
                    client.process_id()
                );
            }
            Err(err) => {
                let _ = writeln!(
                    s,
                    "[metal-pg-crud] initial PostgreSQL connect failed ({err}); will retry on request"
                );
            }
        }
        Ok(svc)
    }

    async fn handle(&mut self, req: OwnedServiceRequest) -> ServiceResponse {
        match self.ensure_connected().await {
            Ok(client) => {
                let resp = glommio_metal_pg_crud_app::handle_http_request(
                    client,
                    &req.method,
                    &req.path,
                    &req.body,
                )
                .await;
                if resp.status.starts_with("50")
                    && let Some(c) = self.client.take()
                {
                    let _ = c.terminate().await;
                }
                ServiceResponse {
                    status: resp.status,
                    content_type: resp.content_type,
                    body: resp.body,
                }
            }
            Err(err) => ServiceResponse {
                status: "503 Service Unavailable",
                content_type: "application/json",
                body: format!("{{\"error\":\"database connect failed: {err}\"}}").into_bytes(),
            },
        }
    }

    async fn on_shutdown(&mut self) {
        if let Some(client) = self.client.take() {
            let _ = client.terminate().await;
        }
    }
}
