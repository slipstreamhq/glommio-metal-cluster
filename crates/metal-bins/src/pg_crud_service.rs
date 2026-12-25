//! Thin per-core [`MetalAsyncService`] binding [`glommio_metal_pg_crud_app::pg_crud_router`]
//! onto a core-local [`LocalPgPool<MetalPgStream>`] (zero actors, zero Raft/SWIM,
//! zero Core-0 request funnel).

use alloc::{rc::Rc, string::String, sync::Arc};
use core::{
    fmt::Write as _,
    sync::atomic::{AtomicBool, Ordering},
};

use glommio_metal_node::{
    ClientConfig, MetalAsyncService, MetalDnsResolver, MetalSerial, OwnedServiceRequest, Semaphore,
    ServiceBootContext, ServiceResponse,
    http1_core::PortableRouter,
    pg::{
        DEFAULT_PG_IO_TIMEOUT, LocalPgPool, LocalPgSession, MetalPgStream, PgWireError, SqlPool,
        connect_metal_postgres,
    },
};

/// Default per-core PostgreSQL connection pool size on each RSS shard.
const DEFAULT_PER_CORE_PG_POOL_SIZE: usize = 2;

/// Global one-shot guard ensuring `CREATE TABLE IF NOT EXISTS metal_items` runs
/// once across the unikernel without cross-core PostgreSQL DDL races.
static SCHEMA_READY: AtomicBool = AtomicBool::new(false);

/// Core-local lazy-reconnecting [`SqlPool`] wrapping [`LocalPgPool<MetalPgStream>`]
/// on one RSS core's disjoint ephemeral port partition.
#[derive(Clone)]
struct MetalPgPool {
    dns: MetalDnsResolver,
    tls_config: Option<Arc<ClientConfig>>,
    connstr: Rc<String>,
    max_conns: usize,
    connect_lock: Rc<Semaphore>,
    pool: LocalPgPool<MetalPgStream>,
}

impl MetalPgPool {
    fn new(
        dns: MetalDnsResolver,
        tls_config: Option<Arc<ClientConfig>>,
        connstr: String,
        max_conns: usize,
    ) -> Self {
        Self {
            dns,
            tls_config,
            connstr: Rc::new(connstr),
            max_conns: max_conns.max(1),
            connect_lock: Rc::new(Semaphore::new(1)),
            pool: LocalPgPool::from_clients(core::iter::empty()),
        }
    }

    async fn ensure_connected(&self) -> Result<(), PgWireError> {
        if self.pool.is_closed() {
            return Err(PgWireError::Closed);
        }
        if self.pool.idle_len() > 0 || self.pool.total_clients() >= self.max_conns {
            return Ok(());
        }
        let Ok(_guard) = self.connect_lock.acquire_permit(1).await else {
            return Err(PgWireError::Closed);
        };
        if self.pool.is_closed() {
            return Err(PgWireError::Closed);
        }
        if self.pool.idle_len() > 0 || self.pool.total_clients() >= self.max_conns {
            return Ok(());
        }
        let mut client = connect_metal_postgres(
            &self.dns,
            self.tls_config.clone(),
            &self.connstr,
            DEFAULT_PG_IO_TIMEOUT,
        )
        .await?;
        if !SCHEMA_READY.load(Ordering::Acquire) {
            glommio_metal_pg_crud_app::ensure_schema(&mut client).await?;
            SCHEMA_READY.store(true, Ordering::Release);
        }
        self.pool.add_client(client);
        Ok(())
    }

    fn close(&self) {
        self.pool.close();
    }
}

impl SqlPool for MetalPgPool {
    type Session<'a> = LocalPgSession<MetalPgStream>;

    async fn checkout(&self) -> Result<Self::Session<'_>, PgWireError> {
        self.ensure_connected().await?;
        self.pool.checkout().await
    }
}

/// Ready-to-run per-core [`MetalAsyncService`] hosting
/// [`glommio_metal_pg_crud_app::pg_crud_router`] over a core-local
/// [`LocalPgPool<MetalPgStream>`] with zero actor, Raft/SWIM, or Core-0
/// request-funnel dependencies.
pub struct PgCrudMetalService {
    pool: MetalPgPool,
    router: PortableRouter<MetalPgPool>,
}

impl MetalAsyncService for PgCrudMetalService {
    fn service_name(&self) -> &'static str {
        "glommio-metal-pg-crud"
    }

    async fn init(ctx: ServiceBootContext) -> Result<Self, String> {
        let core_id = ctx.core_id;
        let connstr = String::from(
            ctx.user_data_kv("pg_url")
                .or_else(|| ctx.user_data_kv("database_url"))
                .unwrap_or(
                    "host=10.0.42.1 port=5432 user=postgres password=metalpass dbname=postgres sslmode=disable",
                ),
        );
        let max_conns = ctx
            .user_data_kv("pg_pool_size")
            .and_then(|v| v.parse::<usize>().ok())
            .map(|n| n.clamp(1, 8))
            .unwrap_or(DEFAULT_PER_CORE_PG_POOL_SIZE);
        let pool = MetalPgPool::new(ctx.dns, ctx.tls_config, connstr, max_conns);

        let mut s = MetalSerial::new();
        let _ = writeln!(
            s,
            "[metal-pg-crud] core{core_id} connecting PostgreSQL LocalPgPool (max_conns={max_conns})..."
        );
        match pool.ensure_connected().await {
            Ok(()) => {
                let _ = writeln!(
                    s,
                    "[metal-pg-crud] core{core_id} PostgreSQL pool ready (conns={}, schema_ready={})",
                    pool.pool.total_clients(),
                    SCHEMA_READY.load(Ordering::Acquire),
                );
            }
            Err(err) => {
                let _ = writeln!(
                    s,
                    "[metal-pg-crud] core{core_id} initial PostgreSQL connect failed ({err}); will retry lazily"
                );
            }
        }
        Ok(Self {
            pool,
            router: glommio_metal_pg_crud_app::pg_crud_router::<MetalPgPool>(),
        })
    }

    async fn handle(&self, req: OwnedServiceRequest) -> ServiceResponse {
        self.router.dispatch(req, &self.pool).await
    }

    async fn on_shutdown(&self) {
        self.pool.close();
    }
}
