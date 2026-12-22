//! Thin bare-metal UEFI portable actor binary (`glommio-metal-wallet-node`,
//! opt-in `feature = "actor"`) hosting `glommio-metal-wallet-app::WalletActor`
//! on `MetalActorRuntime` + `actor-store-s3` over `glommio-metal-net::S3Client`.

#![no_std]
#![no_main]

glommio_metal_node::metal_service_main!(
    glommio_metal_bins::wallet_service::WalletActorMetalService,
    glommio_metal_node::MetalNodeConfig {
        log_tag: "metal-wallet",
        ..glommio_metal_node::MetalNodeConfig::default()
    }
);
