//! Thin [`MetalAsyncService`] binding [`glommio_metal_pg_crud_app`] onto
//! [`glommio_metal_node::pg::MetalPgClient`] (zero actors, zero Raft/SWIM).

use alloc::{format, rc::Rc, string::String, sync::Arc};
use core::{cell::RefCell, fmt::Write as _};

use glommio_metal_node::{
    ClientConfig, MetalAsyncService, MetalDnsResolver, MetalSerial, OwnedServiceRequest, Semaphore,
    ServiceBootContext, ServiceResponse,
    pg::{DEFAULT_PG_IO_TIMEOUT, MetalPgClient, PgWireError, connect_metal_postgres},
};

/// Ready-to-run [`MetalAsyncService`] hosting [`glommio_metal_pg_crud_app`]
/// over [`MetalPgClient`] with zero actor or Raft/SWIM dependencies.
///
/// Serializes wire queries over its single PostgreSQL TCP session with a
/// cancel-safe [`Semaphore`] permit while allowing concurrent HTTP ingress
/// buffering across all hardware RSS queues.
pub struct PgCrudMetalService {
    dns: MetalDnsResolver,
    tls_config: Option<Arc<ClientConfig>>,
    connstr: String,
    pg_lock: Rc<Semaphore>,
    client: RefCell<Option<MetalPgClient>>,
}

impl PgCrudMetalService {
    async fn take_or_connect(&self) -> Result<MetalPgClient, PgWireError> {
        if let Some(existing) = self.client.borrow_mut().take() {
            return Ok(existing);
        }
        let mut client = connect_metal_postgres(
            &self.dns,
            self.tls_config.clone(),
            &self.connstr,
            DEFAULT_PG_IO_TIMEOUT,
        )
        .await?;
        glommio_metal_pg_crud_app::ensure_schema(&mut client).await?;
        Ok(client)
    }
}

impl MetalAsyncService for PgCrudMetalService {
    fn service_name(&self) -> &'static str {
        "glommio-metal-pg-crud"
    }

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
        let svc = Self {
            dns: ctx.dns,
            tls_config: ctx.tls_config,
            connstr,
            pg_lock: Rc::new(Semaphore::new(1)),
            client: RefCell::new(None),
        };
        match svc.take_or_connect().await {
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
                *svc.client.borrow_mut() = Some(client);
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

    async fn handle(&self, req: OwnedServiceRequest) -> ServiceResponse {
        let Ok(_permit) = self.pg_lock.acquire_permit(1).await else {
            return ServiceResponse::service_unavailable("database service shutting down");
        };
        match self.take_or_connect().await {
            Ok(mut client) => {
                let resp = glommio_metal_pg_crud_app::handle_http_request(
                    &mut client,
                    &req.method,
                    &req.path,
                    &req.body,
                )
                .await;
                if resp.status.starts_with("50") {
                    let _ = client.terminate().await;
                } else {
                    *self.client.borrow_mut() = Some(client);
                }
                resp
            }
            Err(err) => {
                ServiceResponse::service_unavailable(&format!("database connect failed: {err}"))
            }
        }
    }

    async fn on_shutdown(&self) {
        let _permit = self.pg_lock.acquire_permit(1).await;
        let client = self.client.borrow_mut().take();
        if let Some(client) = client {
            let _ = client.terminate().await;
        }
    }
}
