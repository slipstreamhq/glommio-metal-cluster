# `glommio-metal-cluster`

Multi-node pure-Rust bare-metal Glommio cluster combining SWIM gossip, Raft topology consensus, two-phase lease-fenced virtual-tablet rebalancing, local PCIe NVMe CRC32C WAL persistence, S3 tablet checkpointing and cold-node hydration, a configurable admin inspection endpoint, and a Flink-inspired live Web UI observer.

Boots identically under local rootless QEMU/KVM (`unshare -r -n`, zero `sudo`) and AWS EC2 Nitro UEFI AMIs (`x86_64` and `aarch64`) with zero Linux kernel and zero `#[cfg]` divergence between local and cloud environments.

## Workspace Layout

| Crate | Target | Role |
|---|---|---|
| `crates/cluster-inspect` (`glommio-cluster-inspect`) | `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` | Runtime-agnostic JSON inspection schema, Prometheus exposition formatter, and collision-free `AdminConfig` (`DedicatedPort`, `SharedPort`, or `Disabled` with configurable path prefix). Re-usable by non-metal Linux `glommio-actors` and `actors-tokio` clusters. |
| `crates/cluster-core` (`glommio-metal-cluster-core`) | `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` | Pure sans-IO generic `ClusterEngine<P: PartitionState = KvPartition>` and per-core `LocalShardEngine<P>` wiring `swim-gossip`, `raft-fsm`, `tablet-topology`, `journal-core`, and multi-shard S3 checkpoint/hydration orchestration. Defines the actor-agnostic `MetalApp` trait, built-in `KvApp`, and zero-dependency in-memory `SimAppCluster<A>` test harness. |
| `crates/ticker-app` (`glommio-metal-ticker-app`) | `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` | Example clustered Top-10 stock ticker `MetalApp` (`TickerPartition` + embedded live HTML UI + `/api/quote/<SYM>` + `POST /api/trade/<SYM>`) demonstrating config-only standalone-to-3-AZ clustering with zero UEFI, PCIe, or actor-framework boilerplate. |
| `crates/pg-crud-app` (`glommio-metal-pg-crud-app`) | `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` | Plain PostgreSQL CRUD REST app over `pg_client_core::portable::SqlExecutor` with zero actors, zero Raft, and zero SWIM — runs unchanged on Tokio, Linux Glommio, and bare-metal UEFI. |
| `crates/wallet-actor-app` (`glommio-metal-wallet-app`) | `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` | Portable `actor-core` `DurableStateActor` (`WalletActor`) reading and writing unified `actor-store-s3` CRC32C objects identically across Tokio (`s3-tokio`), Linux Glommio (`glommio-object-store`), and bare-metal UEFI (`glommio-metal-node` `actor` feature). |
| `crates/observer` (`glommio-cluster-observer`) | Host `std` binary (`#![forbid(unsafe_code)]`) | Flink-inspired live SSE Web UI (`GET /`, `/api/state`, `/api/stream`) polling each node's configured admin endpoint, visualizing live partition ownership and migrations, inspecting S3 bucket objects and PUT/GET transfer feeds, and optionally polling AWS EC2 instance states. |
| `crates/metal-node` (`glommio-metal-node`) | `x86_64-unknown-uefi`, `aarch64-unknown-uefi` (`#![no_std]`) | Reusable Layer 4 bare-metal UEFI node SDK providing both clustered `run_uefi_app::<A>` / `metal_node_main!` and standalone async `MetalAsyncService` / `run_uefi_service::<S>` / `metal_service_main!` (with `pg::MetalPgStream` and opt-in `actor` feature). Ships four thin UEFI binaries: `glommio-metal-cluster-node` (7 lines, `KvApp`), `glommio-metal-ticker-node` (11 lines, `TickerApp`), `glommio-metal-pg-crud-node` (14 lines, zero actors/Raft/SWIM), and `glommio-metal-wallet-node` (14 lines, opt-in `actor` feature). |

## Layer 4 App SDK (`MetalApp` + `metal_node_main!`)

Applications implement two pure safe traits (`PartitionState` + `MetalApp`) in a `#![no_std]`, `#![forbid(unsafe_code)]` crate with zero actor-framework coupling, verify standalone and multi-node failover in-memory via `SimAppCluster::<MyApp>`, and turn it into a bootable x86_64/ARM64 UEFI binary in 7 lines:

```rust
#![no_std]
#![no_main]

glommio_metal_node::metal_node_main!(my_app::MyApp);
```

- **Config-only clustering:** Booting with no `seeds` / `user_data` runs as a standalone 1-node leader automatically; providing IMDSv2 `user_data` (via local QEMU or OpenTofu on AWS) forms a 3-AZ Raft + SWIM + S3 cluster with zero code changes.
- **Multi-core hardware RSS & disjoint NVMe WAL (`IoTopologyPolicy::Auto`):** Automatically scales across `Q = min(online_cores, nic_queues)` cores (`mq-per-core`) on multi-queue ENA/VirtIO-Net hardware while falling back cleanly to `sq-shared-bsp` on single-queue VMs. Each core owns its NIC queue, MSI-X vector, `:8080` App HTTP + `:9644` cached Admin HTTP servers, `LocalShardEngine<P>` (`tablet_id % Q == core`), and disjoint NVMe WAL queue/slice, while Layer 3 `RssSteerConfig` steers DHCPv4, Core 0 outbound client replies (IMDSv2/S3/VPC proxy), and SWIM/Raft UDP losslessly to Core 0.
- **Transparent intra-node & cross-node HTTP forwarding:** Any `:8080` request landing on a sibling local core (`ForwardLocalCore`) is handed off lock-free via Dekker-IPI channels; any request landing on a non-owner node (for example behind an AWS ALB) is asynchronously proxied over the private VPC to the owning node via generation-checked `HttpDeferredToken` responses (`x-glommio-forwarded` prevents loops; send `x-glommio-no-forward: 1` for raw `409 Conflict` hints).
- **Fast graceful ACPI / PSCI shutdown:** Polls ACPI `PM1_STS.PWRBTN_STS` (with `SMI_CMD` ACPI-mode handoff + `PM1_EN.PWRBTN_EN` arming) on `x86_64` and invokes ACPI S5 / ARM64 PSCI `SYSTEM_OFF` after disarming the watchdog and draining in-flight S3/HTTP work (~250 ms in QEMU, ~15 s on AWS EC2 stop/terminate).

## Configurable Admin Endpoint (Zero Path Collisions)

To avoid colliding with user application routes on `:8080`, `AdminConfig` defaults to a dedicated listener port and namespaced prefix:

- **Dedicated port (default):** `admin_mode=dedicated`, `admin_port=9644`, `admin_prefix=/_glommio` exposes `GET :9644/_glommio/cluster`, `GET :9644/_glommio/metrics`, and `GET :9644/_glommio/health` while `:8080/_glommio/*` returns `404`.
- **Shared port:** `admin_mode=shared`, `admin_prefix=/_internal/cluster` serves inspection on the app port under any custom prefix.
- **Disabled:** `admin_mode=disabled` turns off HTTP inspection completely.

## Quick Start (Local Rootless QEMU/KVM Cluster + Live Web UI)

Requires `qemu-system-x86_64`, OVMF UEFI firmware, Rust with the `x86_64-unknown-uefi` target (`rustup target add x86_64-unknown-uefi`), and Python 3. Zero `sudo` required.

### 1. Automated End-to-End Failover, Forwarding, Scale-Out, and ACPI Shutdown Smoke Test

Boots 3 real UEFI bare-metal VMs with DHCPv4, local EC2 IMDSv2, local S3, and per-VM PCIe NVMe WAL disks, verifies transparent cross-node HTTP forwarding (all 16 KV PUTs sent to `node-1` served across owners `[1, 2, 3]`), checkpoints snapshots to S3, kills `node-2` with `SIGKILL` to prove SWIM quarantine + Raft failover + zero-loss S3 hydration, boots cold `node-4` as a learner to prove Raft `InstallSnapshot` + voter promotion + symmetric two-phase S3 drain rebalancing, and sends QMP `system_powerdown` to prove sub-second ACPI S5 graceful power-off:

```bash
# Single-queue regression mode (sq-shared-bsp):
./scripts/run-qemu-cluster.sh --smoke

# Multi-queue VirtIO-Net RSS + per-core NVMe WAL mode (mq-per-core, 2 or 4 vCPUs):
./scripts/run-qemu-cluster.sh --smoke --mq
./scripts/run-qemu-cluster.sh --smoke --mq --smp 4

# Clustered Top-10 Stock Ticker in multi-queue RSS mode:
./scripts/run-qemu-cluster.sh --smoke --mq --bin glommio-metal-ticker-node

# Standalone bare-metal PostgreSQL 18 CRUD (zero actors, zero Raft/SWIM):
./scripts/run-qemu-pg-crud.sh --smoke --mq

# Cross-runtime portable WalletActor (Tokio + Bare-Metal UEFI sharing one S3 bucket):
./scripts/run-qemu-wallet-s3.sh --smoke --mq
```

### 2. Interactive Live Flink-Style Dashboard

Launch 3 bare-metal UEFI VMs and open the live Web UI on `http://127.0.0.1:9090` (complete with **Write 16 KV Keys**, **Checkpoint All -> S3**, **Kill -9**, **Restart**, and **+ Spawn Node 4** controls):

```bash
# Default KV cluster:
./scripts/run-qemu-cluster.sh --interactive

# Or boot the clustered Top-10 stock ticker binary instead:
./scripts/run-qemu-cluster.sh --interactive --bin glommio-metal-ticker-node
```

## Deploying a 3-AZ Cluster on AWS EC2 Nitro

### Recommended: Declarative OpenTofu (`infra/tofu/`)

Provisions an isolated 3-AZ VPC (bare-metal UEFI nodes in **private subnets with zero public IPs**, free S3 VPC Gateway Endpoint, single Application Load Balancer with optional ACM HTTPS and AWS WAFv2, and a tiny `t3.nano` observer instance routed behind the same ALB at `/_observer/`):

See [`infra/tofu/README.md`](infra/tofu/README.md) for the full architecture diagram, deployment steps (`tofu init` / `tofu apply` / `tofu destroy`), and enterprise hardening guide.

### Quick CLI Scripts (Zero-LB Demo)

All scripts are secret-free and rely on standard AWS CLI v2 credentials (`aws login`).

```bash
# 1. Build release UEFI binary (without qemu-exit) and publish UEFI+ENA+IMDSv2 AMI
#    (set BIN_NAME=glommio-metal-ticker-node to publish the clustered Top-10 stock ticker instead)
./scripts/aws-publish-ami.sh

# 2. Launch 3 bare-metal UEFI instances across 3 AZs with private S3 bucket and least-privilege IAM role
./scripts/aws-cluster-up.sh

# 3. Open the local Flink-style Web UI against the live AWS cluster (auto-discovers EC2 nodes and S3 bucket)
./scripts/aws-observer.sh

# 4. Clean teardown (add --all to also delete S3 bucket, IAM role/profile, AMI, and snapshot)
./scripts/aws-cluster-down.sh --all
```

## Verification

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
(cd crates/metal-node && cargo clippy --target x86_64-unknown-uefi --lib --bins -- -D warnings)
(cd crates/metal-node && cargo clippy --target aarch64-unknown-uefi --lib --bins -- -D warnings)
```

## License

Dual-licensed under `Apache-2.0 OR MIT`.
