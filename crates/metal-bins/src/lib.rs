//! Thin `#![no_std]`, `#![forbid(unsafe_code)]` service wrappers binding
//! leaf bare-metal application crates (`pg-crud-app`, `wallet-actor-app`) to
//! the reusable [`glommio_metal_node`] Layer 4 SDK.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod pg_crud_service;
#[cfg(feature = "actor")]
pub mod wallet_service;
