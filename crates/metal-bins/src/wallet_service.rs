//! Thin [`MetalAsyncService`] binding [`glommio_metal_wallet_app::WalletActor`]
//! onto [`glommio_metal_node::actor_host`] (`MetalActorRuntime` + `actor-store-s3`).

use alloc::{boxed::Box, string::String};
use core::fmt::Write as _;

use glommio_metal_node::{
    MetalAsyncService, MetalS3Client, MetalSerial, OwnedServiceRequest, ServiceBootContext,
    ServiceResponse,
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

/// Standalone [`MetalAsyncService`] hosting portable [`WalletActor`] entities
/// inside an `actor-core` [`LocalShardRegion`] over `actor-store-s3`.
pub struct WalletActorMetalService {
    region: MetalWalletRegion,
}

impl MetalAsyncService for WalletActorMetalService {
    async fn init(ctx: ServiceBootContext) -> Result<Self, String> {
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
            NodeId(0),
            ShardId(0),
            EntityConfig::default(),
            boxed_factory,
            MetalActorRuntime,
            NoCatchBoundary,
        );
        let mut s = MetalSerial::new();
        let _ = writeln!(
            s,
            "[metal-wallet] actor-core LocalShardRegion initialized over actor-store-s3 (prefix={prefix})"
        );
        Ok(Self { region })
    }

    async fn handle(&mut self, req: OwnedServiceRequest) -> ServiceResponse {
        let resp = handle_wallet_http(&self.region, &req.method, &req.path, &req.body).await;
        ServiceResponse {
            status: resp.status,
            content_type: resp.content_type,
            body: resp.body,
        }
    }

    async fn on_shutdown(&mut self) {
        self.region.shutdown().await;
    }
}
