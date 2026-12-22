//! Opt-in bare-metal [`actor_core`] + [`actor_store_s3`] runtime hosting exports
//! (`feature = "actor"`).
//!
//! Pure Layer 4 SDK bridge with zero dependency on any example or leaf
//! application crate. Leaf UEFI apps compose [`MetalActorSystem`],
//! [`MetalActorRuntime`], [`actor_core`], and [`actor_store_s3`] directly over
//! [`crate::MetalS3Client`].

pub use actor_core;
pub use actor_store_s3;
pub use glommio_metal_runtime::actor::{
    MetalActorRef, MetalActorRuntime, MetalActorSystem, MetalAmbient, MetalEventBus,
    MetalGroupRouter, MetalPoolRouter, MetalReceptionist, MetalRecipient, MetalShardRegion,
    MetalShardedCore, MetalSleep, MetalSystemRuntime, spawn_local_actor,
};
