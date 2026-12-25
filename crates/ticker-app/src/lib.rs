//! Pure-Rust `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` clustered Top-10
//! stock ticker [`MetalApp`] example.
//!
//! Demonstrates writing a complete stateful web application with zero UEFI,
//! PCIe, `smoltcp`, or actor-framework boilerplate:
//! - Runs identically on **1 standalone node** (no `user_data` / `seeds`) or on
//!   a **3-AZ AWS Nitro cluster behind an ALB** purely via configuration.
//! - Each of the 10 stock symbols is partitioned across the cluster's virtual
//!   tablets, persisted to local NVMe WAL and S3 snapshots, and transparently
//!   forwarded across nodes when requests arrive behind a load balancer.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use cluster_core::{
    AppContext, AppOutcome, AppRequest, AppResponse, KeyRoute, MetalApp, PartitionState,
};
use serde::Serialize;

const TICKER_SNAP_MAGIC: [u8; 4] = *b"TKR1";
const TICKER_WAL_OP_SET_QUOTE: u8 = 1;

/// Default Top-10 market symbols and seed prices (in US cents).
pub const TOP_TEN_SYMBOLS: [(&str, u64); 10] = [
    ("AAPL", 22_850),
    ("NVDA", 13_420),
    ("MSFT", 42_510),
    ("AMZN", 21_240),
    ("GOOG", 18_630),
    ("META", 59_840),
    ("TSLA", 25_490),
    ("AVGO", 17_820),
    ("JPM", 24_160),
    ("LLY", 81_250),
];

/// Live market quote for a single stock symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StockQuote {
    /// Current last trade price in cents (for example `13420` = `$134.20`).
    pub price_cents: u64,
    /// Cumulative traded share volume.
    pub volume: u64,
    /// Number of executed trades.
    pub trades: u64,
    /// Last price move in basis points (signed).
    pub last_delta_bps: i32,
}

impl StockQuote {
    /// Default seed quote for a known Top-10 symbol (or `$100.00` for custom symbols).
    #[must_use]
    pub fn seed_for(symbol: &str) -> Self {
        let price = TOP_TEN_SYMBOLS
            .iter()
            .find_map(|&(s, p)| (s == symbol).then_some(p))
            .unwrap_or(10_000);
        Self {
            price_cents: price,
            volume: 1_000,
            trades: 0,
            last_delta_bps: 0,
        }
    }
}

/// Durable per-tablet partition holding quotes for the symbols hashed onto this
/// virtual tablet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TickerPartition {
    /// Quotes owned by this virtual tablet, keyed by uppercase symbol.
    pub quotes: BTreeMap<String, StockQuote>,
}

impl TickerPartition {
    /// Encodes a binary-safe length-prefixed `SetQuote` WAL record for `RPO = 0` recovery.
    #[must_use]
    pub fn encode_wal_set_quote(sym: &str, q: StockQuote) -> Vec<u8> {
        let sb = sym.as_bytes();
        let mut out = Vec::with_capacity(1 + 2 + sb.len() + 28);
        out.push(TICKER_WAL_OP_SET_QUOTE);
        out.extend_from_slice(&(sb.len().min(u16::MAX as usize) as u16).to_le_bytes());
        out.extend_from_slice(sb);
        out.extend_from_slice(&q.price_cents.to_le_bytes());
        out.extend_from_slice(&q.volume.to_le_bytes());
        out.extend_from_slice(&q.trades.to_le_bytes());
        out.extend_from_slice(&q.last_delta_bps.to_le_bytes());
        out
    }
}

impl PartitionState for TickerPartition {
    fn encode_snapshot(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&TICKER_SNAP_MAGIC);
        out.extend_from_slice(&(self.quotes.len() as u32).to_le_bytes());
        for (sym, q) in &self.quotes {
            let sb = sym.as_bytes();
            out.extend_from_slice(&(sb.len() as u16).to_le_bytes());
            out.extend_from_slice(sb);
            out.extend_from_slice(&q.price_cents.to_le_bytes());
            out.extend_from_slice(&q.volume.to_le_bytes());
            out.extend_from_slice(&q.trades.to_le_bytes());
            out.extend_from_slice(&q.last_delta_bps.to_le_bytes());
        }
    }

    fn decode_snapshot(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 8 || bytes[..4] != TICKER_SNAP_MAGIC {
            return Err("invalid ticker snapshot magic");
        }
        let count = u32::from_le_bytes(bytes[4..8].try_into().map_err(|_| "count")?) as usize;
        if count > 4096 {
            return Err("too many ticker symbols in snapshot");
        }
        let mut pos = 8usize;
        let mut quotes = BTreeMap::new();
        for _ in 0..count {
            if pos + 2 > bytes.len() {
                return Err("truncated symbol len");
            }
            let slen = usize::from(u16::from_le_bytes(
                bytes[pos..pos + 2].try_into().map_err(|_| "slen")?,
            ));
            pos += 2;
            if slen > 32 || pos + slen + 28 > bytes.len() {
                return Err("truncated quote record");
            }
            let sym =
                String::from(core::str::from_utf8(&bytes[pos..pos + slen]).map_err(|_| "utf8")?);
            pos += slen;
            let price_cents = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
            let volume = u64::from_le_bytes(bytes[pos + 8..pos + 16].try_into().unwrap());
            let trades = u64::from_le_bytes(bytes[pos + 16..pos + 24].try_into().unwrap());
            let last_delta_bps = i32::from_le_bytes(bytes[pos + 24..pos + 28].try_into().unwrap());
            pos += 28;
            quotes.insert(
                sym,
                StockQuote {
                    price_cents,
                    volume,
                    trades,
                    last_delta_bps,
                },
            );
        }
        Ok(Self { quotes })
    }

    fn apply_wal_record(&mut self, payload: &[u8]) -> Result<(), &'static str> {
        if payload.len() < 3 || payload[0] != TICKER_WAL_OP_SET_QUOTE {
            return Err("invalid ticker WAL record");
        }
        let slen = usize::from(u16::from_le_bytes([payload[1], payload[2]]));
        if slen == 0 || slen > 32 || 3 + slen + 28 != payload.len() {
            return Err("invalid ticker WAL quote slice");
        }
        let sym = core::str::from_utf8(&payload[3..3 + slen]).map_err(|_| "non-UTF-8 symbol")?;
        let pos = 3 + slen;
        let price_cents = u64::from_le_bytes(payload[pos..pos + 8].try_into().map_err(|_| "p")?);
        let volume = u64::from_le_bytes(payload[pos + 8..pos + 16].try_into().map_err(|_| "v")?);
        let trades = u64::from_le_bytes(payload[pos + 16..pos + 24].try_into().map_err(|_| "t")?);
        let last_delta_bps =
            i32::from_le_bytes(payload[pos + 24..pos + 28].try_into().map_err(|_| "d")?);
        self.quotes.insert(
            String::from(sym),
            StockQuote {
                price_cents,
                volume,
                trades,
                last_delta_bps,
            },
        );
        Ok(())
    }

    fn item_count(&self) -> u64 {
        self.quotes.len() as u64
    }
}

/// Clustered Top-10 stock ticker [`MetalApp`].
#[derive(Clone, Debug, Default)]
pub struct TickerApp {
    last_sim_tick_ms: u64,
    prng: u64,
}

impl TickerApp {
    fn next_delta_bps(&mut self, salt: u64) -> i32 {
        self.prng = self
            .prng
            .wrapping_add(0x9E37_79B9_7F4A_7C15 ^ salt)
            .wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (self.prng ^ (self.prng >> 31)) as i64;
        ((z.rem_euclid(41)) - 20) as i32
    }

    fn quote_json(
        sym: &str,
        q: StockQuote,
        node_id: u32,
        az: &str,
        tablet_id: u32,
        epoch: u64,
    ) -> Vec<u8> {
        #[derive(Serialize)]
        struct QuoteJson<'a> {
            symbol: &'a str,
            price_cents: u64,
            volume: u64,
            trades: u64,
            delta_bps: i32,
            owner_node: u32,
            az: &'a str,
            tablet: u32,
            epoch: u64,
        }
        serde_json::to_vec(&QuoteJson {
            symbol: sym,
            price_cents: q.price_cents,
            volume: q.volume,
            trades: q.trades,
            delta_bps: q.last_delta_bps,
            owner_node: node_id,
            az,
            tablet: tablet_id,
            epoch,
        })
        .unwrap_or_else(|_| b"{}".to_vec())
    }
}

impl MetalApp for TickerApp {
    type Partition = TickerPartition;

    fn service_name(&self) -> &'static str {
        "glommio-metal-ticker"
    }

    fn handle_http(
        &mut self,
        req: &AppRequest<'_>,
        ctx: &mut AppContext<'_, Self::Partition>,
    ) -> AppOutcome {
        if req.method == "GET" && req.path == "/" {
            return AppOutcome::Respond(AppResponse::ok_html(TICKER_HTML.as_bytes().to_vec()));
        }

        if req.method == "GET" && req.path == "/api/info" {
            #[derive(Serialize)]
            struct TickerInfo<'a> {
                service: &'static str,
                cluster: &'a str,
                node_id: u32,
                az: &'a str,
                raft_role: &'static str,
                topology_epoch: u64,
                num_tablets: u32,
            }
            let body = serde_json::to_vec(&TickerInfo {
                service: self.service_name(),
                cluster: ctx.cluster_name(),
                node_id: ctx.node_id(),
                az: ctx.az(),
                raft_role: ctx.raft_role_str(),
                topology_epoch: ctx.topology_epoch(),
                num_tablets: ctx.num_tablets(),
            })
            .unwrap_or_else(|_| b"{}".to_vec());
            return AppOutcome::Respond(AppResponse::ok_json(body));
        }

        if req.method == "POST" && req.path == "/checkpoint" {
            #[derive(Serialize)]
            struct CheckpointResp {
                triggered_checkpoints: usize,
            }
            let count = ctx.trigger_checkpoints();
            let body = serde_json::to_vec(&CheckpointResp {
                triggered_checkpoints: count,
            })
            .unwrap_or_else(|_| b"{}".to_vec());
            return AppOutcome::Respond(AppResponse::ok_json(body));
        }

        if let Some(sym_raw) = req.path.strip_prefix("/api/quote/") {
            let sym = sym_raw.trim();
            if sym.is_empty() || sym.len() > 16 {
                return AppOutcome::Respond(AppResponse::bad_request("invalid symbol"));
            }
            let node_id = ctx.node_id();
            let az = String::from(ctx.az());
            return match ctx.route_key(sym) {
                KeyRoute::Local(part) => {
                    let q = part
                        .state()
                        .and_then(|p| p.quotes.get(sym).copied())
                        .unwrap_or_else(|| StockQuote::seed_for(sym));
                    AppOutcome::Respond(AppResponse::ok_json(Self::quote_json(
                        sym,
                        q,
                        node_id,
                        &az,
                        part.tablet_id(),
                        part.epoch(),
                    )))
                }
                KeyRoute::Remote {
                    tablet_id,
                    epoch,
                    owner_node,
                    owner_http_addr,
                } => ctx.forward_or_conflict(req, tablet_id, epoch, owner_node, owner_http_addr),
                KeyRoute::OtherCore {
                    target_core,
                    tablet_id,
                } => AppOutcome::ForwardLocalCore {
                    target_core,
                    tablet_id,
                },
                KeyRoute::Hydrating { .. } => {
                    AppOutcome::Respond(AppResponse::service_unavailable("hydrating"))
                }
                KeyRoute::Unavailable => {
                    AppOutcome::Respond(AppResponse::service_unavailable("topology unavailable"))
                }
            };
        }

        if let Some(sym_raw) = req.path.strip_prefix("/api/trade/") {
            if req.method != "POST" && req.method != "PUT" {
                return AppOutcome::Respond(AppResponse::method_not_allowed());
            }
            let sym = sym_raw.trim();
            if sym.is_empty() || sym.len() > 16 {
                return AppOutcome::Respond(AppResponse::bad_request("invalid symbol"));
            }
            let node_id = ctx.node_id();
            let az = String::from(ctx.az());
            let delta_bps = self.next_delta_bps(ctx.now_ns() ^ (sym.len() as u64));
            return match ctx.route_key(sym) {
                KeyRoute::Local(mut part) => {
                    let durable_s3 = req
                        .raw_path
                        .split_once('?')
                        .is_some_and(|(_, qs)| qs.split('&').any(|p| p == "durable=s3"));
                    let tid = part.tablet_id();
                    let epoch = part.epoch();
                    let mut updated = part
                        .state()
                        .and_then(|p| p.quotes.get(sym).copied())
                        .unwrap_or_else(|| StockQuote::seed_for(sym));
                    let change = (updated.price_cents as i64 * i64::from(delta_bps)) / 10_000;
                    updated.price_cents = (updated.price_cents as i64 + change).max(100) as u64;
                    updated.volume = updated.volume.saturating_add(100);
                    updated.trades = updated.trades.saturating_add(1);
                    updated.last_delta_bps = delta_bps;
                    let wal = TickerPartition::encode_wal_set_quote(sym, updated);
                    let resp = AppResponse::ok_json(Self::quote_json(
                        sym, updated, node_id, &az, tid, epoch,
                    ));
                    if durable_s3 {
                        match part.stage_durable_s3_write(wal) {
                            Ok((durable_write_id, lsn)) => AppOutcome::DeferDurableS3 {
                                durable_write_id,
                                tablet_id: tid,
                                epoch,
                                lsn,
                                response: resp,
                            },
                            Err(err) => AppOutcome::Respond(AppResponse::error_json(
                                "503 Service Unavailable",
                                err,
                            )),
                        }
                    } else {
                        match part.stage_wal_write(wal) {
                            Ok(lsn) => AppOutcome::PersistThenRespond {
                                tablet_id: tid,
                                epoch,
                                lsn,
                                response: resp,
                            },
                            Err(err) => AppOutcome::Respond(AppResponse::error_json(
                                "503 Service Unavailable",
                                err,
                            )),
                        }
                    }
                }
                KeyRoute::Remote {
                    tablet_id,
                    epoch,
                    owner_node,
                    owner_http_addr,
                } => ctx.forward_or_conflict(req, tablet_id, epoch, owner_node, owner_http_addr),
                KeyRoute::OtherCore {
                    target_core,
                    tablet_id,
                } => AppOutcome::ForwardLocalCore {
                    target_core,
                    tablet_id,
                },
                KeyRoute::Hydrating { .. } => {
                    AppOutcome::Respond(AppResponse::service_unavailable("hydrating"))
                }
                KeyRoute::Unavailable => {
                    AppOutcome::Respond(AppResponse::service_unavailable("topology unavailable"))
                }
            };
        }

        AppOutcome::Respond(AppResponse::not_found("not_found"))
    }

    fn on_tick(&mut self, now_ms: u64, ctx: &mut AppContext<'_, Self::Partition>) {
        if now_ms.saturating_sub(self.last_sim_tick_ms) < 1_000 {
            return;
        }
        self.last_sim_tick_ms = now_ms;
        for &(sym, _) in &TOP_TEN_SYMBOLS {
            let tid = ctx.tablet_for_key(sym);
            let delta_bps = self.next_delta_bps(now_ms ^ u64::from(tid));
            if let Some(mut part) = ctx.local_tablet_mut(tid) {
                let _ = part.mutate(None, |p| {
                    let q = p
                        .quotes
                        .entry(String::from(sym))
                        .or_insert_with(|| StockQuote::seed_for(sym));
                    let change = (q.price_cents as i64 * i64::from(delta_bps)) / 10_000;
                    q.price_cents = (q.price_cents as i64 + change).max(100) as u64;
                    q.volume = q.volume.saturating_add(10);
                    q.last_delta_bps = delta_bps;
                });
            }
        }
    }
}

const TICKER_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Glommio Bare-Metal Clustered Top-10 Ticker</title>
<style>
  body { margin:0; font-family:ui-sans-serif,system-ui,sans-serif; background:#0b1120; color:#e2e8f0; }
  header { padding:16px 24px; background:#111827; border-bottom:1px solid #1f2937; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
  .title { font-weight:700; font-size:17px; color:#38bdf8; }
  .meta { font-family:ui-monospace,monospace; font-size:12px; color:#94a3b8; }
  main { max-width:1040px; margin:24px auto; padding:0 16px; }
  table { width:100%; border-collapse:collapse; background:#111827; border:1px solid #1f2937; border-radius:10px; overflow:hidden; }
  th, td { padding:11px 14px; text-align:left; border-bottom:1px solid #1f2937; font-size:14px; }
  th { color:#94a3b8; font-size:11px; text-transform:uppercase; letter-spacing:0.06em; background:#0f172a; }
  .mono { font-family:ui-monospace,monospace; }
  .up { color:#22c55e; } .dn { color:#ef4444; }
  .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; background:#1e293b; color:#38bdf8; }
  button { background:#0284c7; color:#fff; border:none; border-radius:6px; padding:5px 11px; font-size:12px; font-weight:600; cursor:pointer; }
  button:hover { background:#0369a1; }
  .links a { color:#38bdf8; text-decoration:none; font-size:13px; margin-left:14px; }
</style>
</head>
<body>
<header>
  <div>
    <div class="title">Glommio Bare-Metal Clustered Top-10 Ticker</div>
    <div id="info" class="meta">connecting to bare-metal UEFI cluster...</div>
  </div>
  <div class="links">
    <button onclick="checkpoint()">S3 Checkpoint</button>
    <a href="/_observer/">Open Cluster Observer</a>
  </div>
</header>
<main>
  <table>
    <thead>
      <tr><th>Symbol</th><th>Price</th><th>Delta</th><th>Volume</th><th>Trades</th><th>Owner Node / AZ</th><th>Tablet</th><th>Action</th></tr>
    </thead>
    <tbody id="rows"></tbody>
  </table>
</main>
<script>
const SYMS = ['AAPL','NVDA','MSFT','AMZN','GOOG','META','TSLA','AVGO','JPM','LLY'];
async function trade(sym) {
  await fetch('/api/trade/' + sym, { method: 'POST' });
  await refresh();
}
async function checkpoint() {
  await fetch('/checkpoint', { method: 'POST' });
}
async function refresh() {
  try {
    const info = await (await fetch('/api/info')).json();
    document.getElementById('info').textContent =
      `served by node-${info.node_id} (${info.az}, ${info.raft_role}) | cluster=${info.cluster} | epoch=${info.topology_epoch} | tablets=${info.num_tablets}`;
    const quotes = await Promise.all(SYMS.map(s => fetch('/api/quote/' + s).then(r => r.json())));
    document.getElementById('rows').innerHTML = quotes.map(q => {
      const cls = (q.delta_bps || 0) >= 0 ? 'up' : 'dn';
      const sign = (q.delta_bps || 0) >= 0 ? '+' : '';
      return `<tr>
        <td class="mono"><strong>${q.symbol}</strong></td>
        <td class="mono">$${((q.price_cents||0)/100).toFixed(2)}</td>
        <td class="mono ${cls}">${sign}${((q.delta_bps||0)/100).toFixed(2)}%</td>
        <td class="mono">${q.volume||0}</td>
        <td class="mono">${q.trades||0}</td>
        <td class="mono"><span class="pill">node-${q.owner_node} (${q.az})</span></td>
        <td class="mono">T${String(q.tablet||0).padStart(2,'0')} (ep ${q.epoch||0})</td>
        <td><button onclick="trade('${q.symbol}')">+ Trade</button></td>
      </tr>`;
    }).join('');
  } catch (e) { console.error(e); }
}
refresh();
setInterval(refresh, 1000);
</script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use cluster_core::SimAppCluster;

    use super::*;

    #[test]
    fn ticker_app_runs_unchanged_on_single_node_and_survives_three_node_failover() {
        use alloc::format;
        // 1. Standalone 1-node mode (zero seeds, zero S3 config).
        let mut solo = SimAppCluster::<TickerApp>::single_node();
        let solo_id = solo.leader_id().expect("standalone leader");
        let html = solo.http(solo_id, "GET", "/", &[]);
        assert_eq!(html.status, "200 OK");
        assert!(core::str::from_utf8(&html.body).unwrap().contains("Clustered Top-10 Ticker"));
        let t = solo.http(solo_id, "POST", "/api/trade/NVDA", &[]);
        assert_eq!(t.status, "200 OK");
        assert!(core::str::from_utf8(&t.body).unwrap().contains("\"trades\":1"));
        // Crash & restart standalone node with ZERO S3 configured -> RPO=0 WAL replay!
        solo.crash_node(solo_id);
        assert!(solo.restart_node(solo_id, true));
        for _ in 0..80 {
            solo.step(20);
            if solo.leader_id().is_some() {
                break;
            }
        }
        let after_crash = solo.http(solo_id, "GET", "/api/quote/NVDA", &[]);
        assert_eq!(after_crash.status, "200 OK");
        assert!(
            core::str::from_utf8(&after_crash.body).unwrap().contains("\"trades\":1"),
            "standalone TickerApp trade must survive crash via tablet WAL replay: {}",
            core::str::from_utf8(&after_crash.body).unwrap()
        );

        // 2. Same app unchanged on a 3-node cluster: send ALL 10 symbol trades to node-1
        // (proving transparent cross-node forwarding), checkpoint to S3, kill node-2,
        // wait for S3 hydration, and verify zero lost trades across all 10 symbols!
        let mut sim = SimAppCluster::<TickerApp>::three_node();
        for &(sym, _) in &TOP_TEN_SYMBOLS {
            let r = sim.http(1, "POST", &format!("/api/trade/{sym}"), &[]);
            assert_eq!(r.status, "200 OK", "trade forward failed for {sym}");
            assert!(core::str::from_utf8(&r.body).unwrap().contains("\"trades\":1"));
        }
        for nid in 1..=3 {
            let _ = sim.http(nid, "POST", "/checkpoint", &[]);
        }
        sim.step(100);
        assert!(sim.s3_object_count() > 0);

        sim.kill_node(2);
        for _ in 0..160 {
            sim.step(25);
        }

        for &(sym, _) in &TOP_TEN_SYMBOLS {
            let r = sim.http(1, "GET", &format!("/api/quote/{sym}"), &[]);
            assert_eq!(r.status, "200 OK", "post-failover quote failed for {sym}");
            assert!(
                core::str::from_utf8(&r.body).unwrap().contains("\"trades\":1"),
                "trade count lost after failover for {sym}: {}",
                core::str::from_utf8(&r.body).unwrap()
            );
        }
    }
}
