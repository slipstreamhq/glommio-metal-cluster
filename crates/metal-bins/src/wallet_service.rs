//! Thin per-core [`MetalAsyncService`] binding [`glommio_metal_wallet_app::WalletActor`]
//! onto [`glommio_metal_node::actor_host`] (`MetalActorRuntime` + `actor-store-s3`)
//! with independent per-core RSS execution and optimistic S3 CAS conflict protection.

use alloc::{boxed::Box, string::String};
use core::{fmt::Write as _, net::IpAddr};

use glommio_metal_node::{
    ActorInspectState, MetalAsyncService, MetalS3Client, MetalSerial, OwnedServiceRequest,
    ServiceBootContext, ServiceResponse,
    actor_host::{
        MetalActorRuntime,
        actor_core::{
            DurableStateAdapter, EntityConfig, LocalShardRegion, NoCatchBoundary, NodeId, ShardId,
        },
        actor_store_s3::{S3StateStore, S3StoreBundle, S3StoreConfig},
    },
};
use glommio_metal_wallet_app::{
    WalletActor, WalletFactory, WalletIdCodec, WalletState, WalletStateCodec, handle_wallet_http,
};

type MetalWalletStore =
    S3StateStore<MetalS3Client, String, WalletState, WalletIdCodec, WalletStateCodec>;
type MetalWalletFactory = Box<dyn Fn(&String) -> DurableStateAdapter<WalletActor, MetalWalletStore>>;
type MetalWalletRegion = LocalShardRegion<
    String,
    DurableStateAdapter<WalletActor, MetalWalletStore>,
    MetalWalletFactory,
    MetalActorRuntime,
    NoCatchBoundary,
>;

/// Standalone per-core [`MetalAsyncService`] hosting portable [`WalletActor`]
/// entities inside each RSS core's own `actor-core` [`LocalShardRegion`] over
/// its core-local `actor-store-s3` (`ETag` conditional-PUT CAS + automatic
/// `ConflictAction::Reload` across cores and nodes).
pub struct WalletActorMetalService {
    region: MetalWalletRegion,
}

impl MetalAsyncService for WalletActorMetalService {
    fn service_name(&self) -> &'static str {
        "glommio-metal-wallet"
    }

    async fn init(ctx: ServiceBootContext) -> Result<Self, String> {
        let core_id = ctx.core_id;
        let node_id = ctx.parsed_boot.resolve_node_id(IpAddr::V4(ctx.local_ip));
        let s3_client = ctx.s3_client.clone().ok_or_else(|| {
            String::from(
                "WalletActorMetalService requires S3 configuration (s3_bucket=...) in user-data",
            )
        })?;
        let prefix = ctx.user_data_kv("actor_s3_prefix").unwrap_or("wallets/");
        let bundle = S3StoreBundle::new(s3_client, S3StoreConfig::new(prefix));
        let store = bundle.state_store(WalletIdCodec, WalletStateCodec);
        let factory = WalletFactory::new(store);
        let boxed_factory: MetalWalletFactory = Box::new(move |id: &String| factory.build(id));
        let region = LocalShardRegion::new(
            NodeId(node_id),
            ShardId(core_id as u16),
            EntityConfig::default(),
            boxed_factory,
            MetalActorRuntime,
            NoCatchBoundary,
        );
        let mut s = MetalSerial::new();
        let _ = writeln!(
            s,
            "[metal-wallet] core{core_id} actor-core LocalShardRegion initialized (node={node_id} shard={core_id} prefix={prefix})"
        );
        Ok(Self { region })
    }

    async fn handle(&self, req: OwnedServiceRequest) -> ServiceResponse {
        handle_wallet_http(&self.region, &req.method, &req.path, &req.body).await
    }

    fn route_core(req: &OwnedServiceRequest, local_shards: usize) -> Option<usize> {
        if local_shards <= 1 {
            return None;
        }
        let rest = req.path.strip_prefix("/wallets/")?;
        let wallet_id = rest.split('/').next()?;
        if wallet_id.is_empty() {
            return None;
        }
        // Deterministic FNV-1a entity affinity: every wallet ID executes strictly
        // on its single owning RSS shard with linearizable in-memory actor state.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in wallet_id.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        Some((h as usize) % local_shards)
    }

    fn actor_inspect(&self) -> Option<ActorInspectState> {
        let snap = self.region.observer_snapshot(64);
        let queued_messages: usize = snap
            .top_entities
            .iter()
            .map(|e| e.mailbox.user_len + e.mailbox.system_len)
            .sum();
        Some(ActorInspectState {
            active_actors: snap.active_entities,
            active_entities: snap.active_entities,
            queued_messages,
            dead_letters: 0,
            shards: 1,
            ..Default::default()
        })
    }

    async fn on_shutdown(&self) {
        self.region.shutdown().await;
    }
}
