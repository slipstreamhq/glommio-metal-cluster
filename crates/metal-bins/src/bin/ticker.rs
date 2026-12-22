//! Bare-metal UEFI clustered Top-10 stock ticker binary
//! (`glommio-metal-ticker-node`) built directly on `glommio-metal-node` +
//! `glommio-metal-ticker-app`.
//!
//! Runs unchanged as a single standalone node or as a 3-AZ AWS Nitro cluster
//! behind an ALB purely via configuration (`ClusterBootConfig` / IMDSv2).

#![no_std]
#![no_main]

glommio_metal_node::metal_node_main!(glommio_metal_ticker_app::TickerApp);
