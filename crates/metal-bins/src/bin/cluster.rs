//! Bare-metal UEFI cluster KV node binary (`glommio-metal-cluster-node`) built
//! directly on the reusable `glommio-metal-node` Layer 4 SDK (`KvApp`).

#![no_std]
#![no_main]

glommio_metal_node::metal_node_main!(glommio_metal_node::KvApp);
