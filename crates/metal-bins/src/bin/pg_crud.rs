//! Thin bare-metal UEFI PostgreSQL CRUD binary (`glommio-metal-pg-crud-node`)
//! demonstrating zero-framework composability: pure SQL CRUD over
//! `pg-client-core::portable::SqlExecutor` with zero actors, zero Raft, and
//! zero SWIM, scaling inbound HTTP across hardware RSS cores.

#![no_std]
#![no_main]

glommio_metal_node::metal_service_main!(
    glommio_metal_bins::pg_crud_service::PgCrudMetalService,
    glommio_metal_node::MetalNodeConfig {
        log_tag: "metal-pg-crud",
        ..glommio_metal_node::MetalNodeConfig::default()
    }
);
