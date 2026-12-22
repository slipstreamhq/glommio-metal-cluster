//! Pure `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` portable
//! [`actor_core::DurableStateActor`] (`WalletActor`) demonstrating 100%
//! source-identical portability across:
//! - **Tokio** (`LocalSet` + `s3-tokio` + `actor-store-s3`)
//! - **Linux `io_uring` Glommio** (`glommio-actors` + `glommio-object-store` + `actor-store-s3`)
//! - **Bare-metal zero-Linux UEFI** (`glommio-metal-node` `actor` feature + `glommio-metal-net::S3Client` + `actor-store-s3`)
//!
//! All three runtimes read and write the **exact same S3 bucket and binary
//! CRC32C objects** via `actor-store-s3::S3StateStore`.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{format, string::String, vec::Vec};

use actor_core::{
    ActorRuntime, Codec, CodecError, ConflictAction, DurableStateActor, DurableStateAdapter,
    DurableStateConfig, EntityConfig, LocalShardRegion, NodeId, PollBoundary, ReplyTo, ShardId,
    StateContext, StateEffect, StateStore,
};
pub use http1_core::HttpResponse as WalletHttpResponse;
use serde::{Deserialize, Serialize};

/// Durable wallet entity state persisted in any [`StateStore`] (S3, Postgres, or memory).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WalletState {
    /// Current wallet balance in minor currency units.
    pub balance: i64,
    /// Total number of committed credit/debit transactions.
    pub tx_count: u64,
}

/// Typed reply returned by [`WalletActor`] after durable state commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WalletReply {
    /// Wallet identifier (`"alice"`, `"bob"`, ...).
    pub id: String,
    /// Committed balance.
    pub balance: i64,
    /// Committed transaction counter.
    pub tx_count: u64,
    /// Authoritative [`StateStore`] optimistic version number.
    pub version: u64,
}

/// Command protocol accepted by [`WalletActor`].
#[derive(Debug)]
pub enum WalletMsg {
    /// Reads the wallet's current balance and committed version.
    GetBalance {
        /// Reply channel receiving [`WalletReply`].
        reply: ReplyTo<WalletReply>,
    },
    /// Credits `amount` (`> 0`), persists write-through, and replies with updated state.
    Credit {
        /// Positive amount to add.
        amount: i64,
        /// Reply channel receiving `Ok(WalletReply)` or validation error.
        reply: ReplyTo<Result<WalletReply, String>>,
    },
    /// Debits `amount` (`> 0`) if `balance >= amount`, persists write-through, and replies.
    Debit {
        /// Positive amount to subtract.
        amount: i64,
        /// Reply channel receiving `Ok(WalletReply)` or insufficient-funds error.
        reply: ReplyTo<Result<WalletReply, String>>,
    },
}

/// Portable [`DurableStateActor`] managing one wallet entity.
#[derive(Clone, Debug)]
pub struct WalletActor {
    id: String,
}

impl WalletActor {
    /// Creates a new [`WalletActor`] for entity `id`.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self { id: id.into() }
    }
}

impl DurableStateActor for WalletActor {
    type Id = String;
    type State = WalletState;
    type Msg = WalletMsg;
    type Error = String;

    fn entity_id(&self) -> Self::Id {
        self.id.clone()
    }

    fn default_state(&self) -> Self::State {
        WalletState::default()
    }

    fn handle(
        &mut self,
        state: &mut Self::State,
        msg: Self::Msg,
        ctx: &mut StateContext<'_, Self>,
    ) -> StateEffect<Self> {
        let id = self.id.clone();
        match msg {
            WalletMsg::GetBalance { reply } => {
                let ver = ctx.version().unwrap_or(0);
                let _ = reply.send(WalletReply {
                    id,
                    balance: state.balance,
                    tx_count: state.tx_count,
                    version: ver,
                });
                StateEffect::none()
            }
            WalletMsg::Credit { amount, reply } => {
                if amount <= 0 {
                    let _ = reply.send(Err(String::from("credit amount must be positive")));
                    return StateEffect::none();
                }
                let Some(next_bal) = state.balance.checked_add(amount) else {
                    let _ = reply.send(Err(String::from("wallet balance overflow")));
                    return StateEffect::none();
                };
                state.balance = next_bal;
                state.tx_count = state.tx_count.saturating_add(1);
                let next_ver = ctx.version().unwrap_or(0).saturating_add(1);
                StateEffect::save().then(move |st: &WalletState| {
                    let _ = reply.send(Ok(WalletReply {
                        id,
                        balance: st.balance,
                        tx_count: st.tx_count,
                        version: next_ver,
                    }));
                })
            }
            WalletMsg::Debit { amount, reply } => {
                if amount <= 0 {
                    let _ = reply.send(Err(String::from("debit amount must be positive")));
                    return StateEffect::none();
                }
                if state.balance < amount {
                    let _ = reply.send(Err(format!(
                        "insufficient funds (balance={}, requested={amount})",
                        state.balance
                    )));
                    return StateEffect::none();
                }
                state.balance -= amount;
                state.tx_count = state.tx_count.saturating_add(1);
                let next_ver = ctx.version().unwrap_or(0).saturating_add(1);
                StateEffect::save().then(move |st: &WalletState| {
                    let _ = reply.send(Ok(WalletReply {
                        id,
                        balance: st.balance,
                        tx_count: st.tx_count,
                        version: next_ver,
                    }));
                })
            }
        }
    }

    fn on_conflict(
        &mut self,
        _state: &mut Self::State,
        _expected: Option<u64>,
        _actual: Option<u64>,
        _ctx: &mut StateContext<'_, Self>,
    ) -> ConflictAction {
        ConflictAction::Reload
    }
}

/// Deterministic UTF-8 entity ID codec for [`WalletActor`] (`String`).
#[derive(Clone, Copy, Debug, Default)]
pub struct WalletIdCodec;

impl Codec<String> for WalletIdCodec {
    fn encode(&self, value: &String, out: &mut Vec<u8>) -> Result<(), CodecError> {
        out.extend_from_slice(value.as_bytes());
        Ok(())
    }

    fn decode(&self, bytes: &[u8]) -> Result<String, CodecError> {
        core::str::from_utf8(bytes)
            .map(String::from)
            .map_err(|_| CodecError::new("wallet id is not valid UTF-8"))
    }
}

/// Portable fixed 16-byte little-endian binary codec for [`WalletState`]
/// (`balance: i64 LE || tx_count: u64 LE`), bit-identical across x86_64 and
/// aarch64 and across Tokio, Linux Glommio, and bare-metal UEFI.
#[derive(Clone, Copy, Debug, Default)]
pub struct WalletStateCodec;

impl Codec<WalletState> for WalletStateCodec {
    fn encode(&self, value: &WalletState, out: &mut Vec<u8>) -> Result<(), CodecError> {
        out.extend_from_slice(&value.balance.to_le_bytes());
        out.extend_from_slice(&value.tx_count.to_le_bytes());
        Ok(())
    }

    fn decode(&self, bytes: &[u8]) -> Result<WalletState, CodecError> {
        if bytes.len() != 16 {
            return Err(CodecError::new(format!(
                "expected 16-byte WalletState payload, got {} bytes",
                bytes.len()
            )));
        }
        let balance = i64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let tx_count = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Ok(WalletState { balance, tx_count })
    }
}

/// Factory struct creating write-through [`DurableStateAdapter<WalletActor, S>`]
/// instances for a [`LocalShardRegion`].
#[derive(Clone, Debug)]
pub struct WalletFactory<S> {
    store: S,
    config: DurableStateConfig,
}

impl<S> WalletFactory<S> {
    /// Creates a new write-through [`WalletFactory`] backed by `store`.
    #[must_use]
    pub const fn new(store: S) -> Self {
        Self {
            store,
            config: DurableStateConfig::write_through(),
        }
    }

    /// Instantiates one [`DurableStateAdapter<WalletActor, S>`] for `id`.
    pub fn build(&self, id: &str) -> DurableStateAdapter<WalletActor, S>
    where
        S: StateStore<String, WalletState> + Clone,
    {
        DurableStateAdapter::new(WalletActor::new(id), self.store.clone(), self.config)
    }
}

/// Type alias for a [`LocalShardRegion`] hosting durable [`WalletActor`] entities.
pub type WalletRegion<S, F, R, B> =
    LocalShardRegion<String, DurableStateAdapter<WalletActor, S>, F, R, B>;

/// Convenience helper constructing a [`WalletRegion`] hosting [`WalletActor`]
/// entities on any [`ActorRuntime`] (Tokio, Glommio, `MetalActorRuntime`, or `SimRuntime`).
pub fn spawn_wallet_region<S, R, B>(
    store: S,
    runtime: R,
    boundary: B,
) -> WalletRegion<S, impl Fn(&String) -> DurableStateAdapter<WalletActor, S> + 'static, R, B>
where
    S: StateStore<String, WalletState> + Clone + 'static,
    R: ActorRuntime,
    B: PollBoundary + Clone + 'static,
{
    let factory = WalletFactory::new(store);
    LocalShardRegion::new(
        NodeId(0),
        ShardId(0),
        EntityConfig::default(),
        move |id: &String| factory.build(id.as_str()),
        runtime,
        boundary,
    )
}

#[derive(Deserialize)]
struct AmountPayload {
    amount: i64,
}

fn wallet_json_ok(r: &WalletReply) -> WalletHttpResponse {
    match serde_json::to_vec(r) {
        Ok(body) => WalletHttpResponse::ok_json(body),
        Err(err) => WalletHttpResponse::internal_error(&format!("json serialize error: {err}")),
    }
}

fn parse_amount(body: &[u8]) -> Option<i64> {
    let s = core::str::from_utf8(body).ok()?.trim();
    if s.starts_with('{') {
        serde_json::from_str::<AmountPayload>(s).ok().map(|p| p.amount)
    } else {
        s.parse::<i64>().ok()
    }
}

/// Portable async HTTP dispatcher for [`WalletActor`] over any [`LocalShardRegion`].
///
/// Supported routes:
/// - `GET /health`
/// - `GET /wallets/<id>`
/// - `POST /wallets/<id>/credit` (`{"amount":25}` or `"25"`)
/// - `POST /wallets/<id>/debit` (`{"amount":10}` or `"10"`)
pub async fn handle_wallet_http<S, F, R, B>(
    region: &LocalShardRegion<String, DurableStateAdapter<WalletActor, S>, F, R, B>,
    method: &str,
    path: &str,
    body: &[u8],
) -> WalletHttpResponse
where
    S: StateStore<String, WalletState> + 'static,
    F: Fn(&String) -> DurableStateAdapter<WalletActor, S> + 'static,
    R: ActorRuntime,
    B: PollBoundary + Clone + 'static,
{
    let clean = path.split('?').next().unwrap_or(path);
    if method == "GET" && (clean == "/" || clean == "/health") {
        return WalletHttpResponse::ok_json(
            b"{\"ok\":true,\"service\":\"glommio-metal-wallet\",\"store\":\"actor-store-s3\"}".to_vec(),
        );
    }
    let Some(rest) = clean.strip_prefix("/wallets/") else {
        return WalletHttpResponse::not_found("route not found");
    };
    let mut parts = rest.split('/');
    let Some(wallet_id) = parts.next() else {
        return WalletHttpResponse::bad_request("missing wallet id");
    };
    if wallet_id.is_empty() {
        return WalletHttpResponse::bad_request("empty wallet id");
    }
    let action = parts.next();
    if parts.next().is_some() {
        return WalletHttpResponse::not_found("route not found");
    }

    let id = String::from(wallet_id);
    match (method, action) {
        ("GET", None) => match region
            .ask(id, |reply: ReplyTo<WalletReply>| WalletMsg::GetBalance { reply })
            .await
        {
            Ok(w) => wallet_json_ok(&w),
            Err(err) => WalletHttpResponse::internal_error(&format!("{err:?}")),
        },
        ("POST", Some("credit")) => {
            let Some(amount) = parse_amount(body) else {
                return WalletHttpResponse::bad_request("invalid credit amount");
            };
            match region
                .ask(id, |reply: ReplyTo<Result<WalletReply, String>>| {
                    WalletMsg::Credit { amount, reply }
                })
                .await
            {
                Ok(Ok(w)) => wallet_json_ok(&w),
                Ok(Err(msg)) => WalletHttpResponse::bad_request(&msg),
                Err(err) => WalletHttpResponse::internal_error(&format!("{err:?}")),
            }
        }
        ("POST", Some("debit")) => {
            let Some(amount) = parse_amount(body) else {
                return WalletHttpResponse::bad_request("invalid debit amount");
            };
            match region
                .ask(id, |reply: ReplyTo<Result<WalletReply, String>>| {
                    WalletMsg::Debit { amount, reply }
                })
                .await
            {
                Ok(Ok(w)) => wallet_json_ok(&w),
                Ok(Err(msg)) => WalletHttpResponse::conflict(&msg),
                Err(err) => WalletHttpResponse::internal_error(&format!("{err:?}")),
            }
        }
        _ => WalletHttpResponse::not_found("route not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actor_core::{InMemoryStateStore, NoCatchBoundary, sim::SimRuntime};
    #[cfg(feature = "std")]
    use core::time::Duration;

    #[test]
    fn wallet_actor_sim_runtime_durability_and_recovery() {
        let store = InMemoryStateStore::<String, WalletState>::new();
        let sim = SimRuntime::new();
        let region = spawn_wallet_region(store.clone(), sim.clone(), NoCatchBoundary);

        let r1 = region.clone();
        sim.spawn_local(async move {
            let c1 = handle_wallet_http(&r1, "POST", "/wallets/alice/credit", br#"{"amount":100}"#).await;
            assert_eq!(c1.status, "200 OK");
            assert_eq!(
                core::str::from_utf8(&c1.body).unwrap(),
                r#"{"id":"alice","balance":100,"tx_count":1,"version":1}"#
            );
            let d1 = handle_wallet_http(&r1, "POST", "/wallets/alice/debit", br#"{"amount":30}"#).await;
            assert_eq!(d1.status, "200 OK");
            assert_eq!(
                core::str::from_utf8(&d1.body).unwrap(),
                r#"{"id":"alice","balance":70,"tx_count":2,"version":2}"#
            );
            let bad = handle_wallet_http(&r1, "POST", "/wallets/alice/debit", br#"{"amount":999}"#).await;
            assert_eq!(bad.status, "409 Conflict");
            r1.shutdown().await;
        });
        sim.run_until_idle();

        // Boot a completely fresh region against the same store -> recovers balance=70!
        let region2 = spawn_wallet_region(store, sim.clone(), NoCatchBoundary);
        let r2 = region2.clone();
        sim.spawn_local(async move {
            let got = handle_wallet_http(&r2, "GET", "/wallets/alice", &[]).await;
            assert_eq!(got.status, "200 OK");
            assert_eq!(
                core::str::from_utf8(&got.body).unwrap(),
                r#"{"id":"alice","balance":70,"tx_count":2,"version":2}"#
            );
            r2.shutdown().await;
        });
        sim.run_until_idle();
    }

    #[cfg(feature = "std")]
    #[test]
    fn tokio_localset_wallet_actor_against_live_s3_if_configured() {
        let Ok(endpoint) = std::env::var("WALLET_S3_ENDPOINT") else {
            return;
        };
        let bucket = std::env::var("WALLET_S3_BUCKET").unwrap_or_else(|_| String::from("metal-cluster"));
        let prefix = std::env::var("WALLET_S3_PREFIX").unwrap_or_else(|_| String::from("wallets/"));
        let wallet_id = std::env::var("WALLET_ID").unwrap_or_else(|_| String::from("alice"));
        let credit_amt: i64 = std::env::var("WALLET_CREDIT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(100);
        let expect_bal: Option<i64> = std::env::var("WALLET_EXPECT_BALANCE")
            .ok()
            .and_then(|s| s.parse().ok());

        #[derive(Clone, Copy)]
        struct TokioActorRuntime;
        impl ActorRuntime for TokioActorRuntime {
            type SleepFuture = tokio::time::Sleep;
            fn spawn_local<F: core::future::Future<Output = ()> + 'static>(&self, future: F) {
                tokio::task::spawn_local(future);
            }
            fn need_preempt(&self) -> bool {
                false
            }
            async fn yield_if_needed(&self) {
                tokio::task::yield_now().await;
            }
            fn now(&self) -> actor_core::Instant {
                actor_core::Instant::from_nanos(0)
            }
            fn sleep(&self, duration: Duration) -> Self::SleepFuture {
                tokio::time::sleep(duration)
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async move {
            let s3_cfg = s3_tokio::S3CoreConfig::new(
                endpoint,
                bucket,
                "LOCALMETALACCESS0001",
                "local-metal-secret-key-000001",
            )
            .with_region("eu-north-1")
            .with_virtual_host_style(false);
            let s3_client = s3_tokio::s3_client_tokio(s3_cfg).expect("s3_client_tokio");
            let bundle = actor_store_s3::S3StoreBundle::new(
                s3_client,
                actor_store_s3::S3StoreConfig::new(prefix),
            );
            let store = bundle.state_store(WalletIdCodec, WalletStateCodec);
            let region = spawn_wallet_region(store, TokioActorRuntime, NoCatchBoundary);

            let resp = if credit_amt > 0 {
                handle_wallet_http(
                    &region,
                    "POST",
                    &format!("/wallets/{wallet_id}/credit"),
                    format!("{{\"amount\":{credit_amt}}}").as_bytes(),
                )
                .await
            } else {
                handle_wallet_http(&region, "GET", &format!("/wallets/{wallet_id}"), &[]).await
            };
            let body_str = std::str::from_utf8(&resp.body).unwrap();
            assert_eq!(resp.status, "200 OK", "body={body_str}");
            if let Some(exp) = expect_bal {
                assert!(
                    body_str.contains(&format!("\"balance\":{exp}")),
                    "expected balance {exp}, got {body_str}"
                );
            }
            region.shutdown().await;
        });
    }
}
