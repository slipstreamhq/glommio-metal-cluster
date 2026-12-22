#!/usr/bin/env bash
# Rootless QEMU/KVM cross-runtime S3 actor portability harness:
# proves the EXACT SAME `#![no_std]` `WalletActor` (`glommio-metal-wallet-app`)
# and `actor-store-s3` binary CRC32C state objects interoperate seamlessly across:
#   1. Tokio LocalSet (`s3-tokio` + `actor-store-s3`)
#   2. Optional Linux io_uring Glommio (`--glommio-bin <path>`)
#   3. Bare-metal zero-Linux UEFI (`glommio-metal-wallet-node.efi` in QEMU/KVM, SQ or --mq RSS)
#   4. Round-trip read back on Tokio LocalSet verifying bare-metal writes
#
# Usage:
#   ./scripts/run-qemu-wallet-s3.sh --smoke
#   ./scripts/run-qemu-wallet-s3.sh --smoke --mq
#   ./scripts/run-qemu-wallet-s3.sh --smoke --mq --glommio-bin /path/to/glommio-wallet-step
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SKIP_BUILD=0
MQ_NET=0
SMP_CORES="${SMP_CORES:-2}"
GLOMMIO_BIN=""
INNER_MODE=0
WORK_DIR=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --smoke) shift ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        --mq) MQ_NET=1; shift ;;
        --smp) SMP_CORES="$2"; shift 2 ;;
        --glommio-bin) GLOMMIO_BIN="$2"; shift 2 ;;
        --_inner) INNER_MODE=1; WORK_DIR="$2"; shift 2 ;;
        -h|--help)
            sed -n '2,15p' "$0"
            exit 0
            ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

TARGET="x86_64-unknown-uefi"
BIN_NAME="glommio-metal-wallet-node"
EFI_BIN="$ROOT_DIR/crates/metal-bins/target/$TARGET/release/${BIN_NAME}.efi"

OVMF_BIOS=""
for c in /usr/share/edk2/x64/OVMF.4m.fd /usr/share/edk2-ovmf/x64/OVMF.4m.fd /usr/share/OVMF/OVMF.fd; do
    [[ -f "$c" ]] && { OVMF_BIOS="$c"; break; }
done
if [[ -z "$OVMF_BIOS" ]]; then
    echo "error: OVMF UEFI firmware not found" >&2
    exit 1
fi

if [[ "$INNER_MODE" -eq 0 ]]; then
    if [[ "$SKIP_BUILD" -eq 0 ]]; then
        echo "==> Building ${BIN_NAME} (release, features=actor,qemu-exit, target=$TARGET)..."
        (cd "$ROOT_DIR/crates/metal-bins" && cargo build --release --target "$TARGET" --bin "$BIN_NAME" --features actor,qemu-exit)
    fi
    echo "==> Building Tokio LocalSet WalletActor verifier test binary..."
    (cd "$ROOT_DIR" && cargo test --offline -p glommio-metal-wallet-app --features std --no-run)

    if [[ ! -f "$EFI_BIN" ]]; then
        echo "error: missing $EFI_BIN" >&2
        exit 1
    fi

    WORK_DIR="$(mktemp -d /tmp/glommio-metal-wallet-s3.XXXXXX)"
    outer_cleanup() { rm -rf "$WORK_DIR"; }
    trap outer_cleanup EXIT

    echo "==> Packaging UEFI GPT+FAT32 disk image..."
    python3 "$ROOT_DIR/scripts/make-uefi-gpt-img.py" "$EFI_BIN" "$WORK_DIR/boot.img" 64 BOOTX64.EFI

    INNER_EXTRA=()
    [[ "$MQ_NET" -eq 1 ]] && INNER_EXTRA+=(--mq)
    [[ -n "$GLOMMIO_BIN" ]] && INNER_EXTRA+=(--glommio-bin "$GLOMMIO_BIN")
    RC=0
    unshare -r -n bash "$0" --smoke --skip-build "${INNER_EXTRA[@]}" --smp "$SMP_CORES" --_inner "$WORK_DIR" || RC=$?
    exit "$RC"
fi

# ---------------------------------------------------------------------------
# Inner rootless network namespace (`unshare -r -n`)
# ---------------------------------------------------------------------------
mkdir -p "$WORK_DIR/logs" "$WORK_DIR/pids" "$WORK_DIR/s3-data"
echo "==> Configuring rootless bridge br0 (10.0.42.1/24 + IMDSv2 169.254.169.254/32)..."
ip link set lo up
ip link add br0 address 52:54:00:42:00:fe type bridge stp_state 0
ip addr add 10.0.42.1/24 dev br0
ip addr add 169.254.169.254/32 dev br0
ip link set br0 up

if [[ "$MQ_NET" -eq 1 ]]; then
    ip tuntap add dev tap1 mode tap multi_queue vnet_hdr
else
    ip tuntap add dev tap1 mode tap
fi
ip link set tap1 master br0 up
ip neigh replace 10.0.42.11 lladdr 52:54:00:42:00:01 dev br0 nud permanent

DAEMON_PID=""
VM_PID=""
inner_cleanup() {
    for p in "$VM_PID" "$DAEMON_PID"; do
        if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
            kill -9 "$p" 2>/dev/null || true
        fi
    done
}
trap inner_cleanup EXIT

echo "==> Starting local DHCPv4 + IMDSv2 + conditional-PUT S3 daemon (10.0.42.1:9000)..."
python3 "$ROOT_DIR/scripts/local-s3-imds.py" \
    --work-dir "$WORK_DIR" \
    --bridge br0 \
    --s3-port 9000 \
    --s3-bucket metal-cluster \
    --s3-region eu-north-1 \
    --extra-user-data "actor_s3_prefix=wallets/" \
    >"$WORK_DIR/logs/infra.log" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 50); do
    grep -q "\[s3\] listening" "$WORK_DIR/logs/infra.log" 2>/dev/null && break
    sleep 0.05
done

echo "==> [Runtime 1: Tokio LocalSet] Crediting wallet 'alice' +100 via s3-tokio + actor-store-s3..."
(cd "$ROOT_DIR" && \
    WALLET_S3_ENDPOINT="http://10.0.42.1:9000" \
    WALLET_S3_BUCKET="metal-cluster" \
    WALLET_S3_PREFIX="wallets/" \
    WALLET_ID="alice" \
    WALLET_CREDIT="100" \
    WALLET_EXPECT_BALANCE="100" \
    cargo test --offline -p glommio-metal-wallet-app --features std --lib tokio_localset_wallet_actor_against_live_s3_if_configured -- --nocapture)

EXPECTED_PRE_METAL=100
EXPECTED_PRE_VER=1
if [[ -n "$GLOMMIO_BIN" && -x "$GLOMMIO_BIN" ]]; then
    echo "==> [Runtime 2: Linux io_uring Glommio] Hydrating 'alice'=100 & crediting +50 -> 150 via actor-store-s3..."
    WALLET_S3_ENDPOINT="http://10.0.42.1:9000" \
    WALLET_S3_BUCKET="metal-cluster" \
    WALLET_S3_PREFIX="wallets/" \
    WALLET_ID="alice" \
    WALLET_CREDIT="50" \
    WALLET_EXPECT_BALANCE="150" \
    "$GLOMMIO_BIN"
    EXPECTED_PRE_METAL=150
    EXPECTED_PRE_VER=2
fi

ACCEL_ARGS="-cpu max"
[[ -r /dev/kvm && -w /dev/kvm ]] && ACCEL_ARGS="-enable-kvm -cpu host"
if [[ "$MQ_NET" -eq 1 ]]; then
    MQ_VECTORS="$((2 * SMP_CORES + 2))"
    NETDEV="tap,id=net0,ifname=tap1,script=no,downscript=no,queues=${SMP_CORES}"
    NETDEV_DEV="virtio-net-pci,netdev=net0,mac=52:54:00:42:00:01,disable-legacy=on,mq=on,vectors=${MQ_VECTORS}"
else
    NETDEV="tap,id=net0,ifname=tap1,script=no,downscript=no,vnet_hdr=off"
    NETDEV_DEV="virtio-net-pci,netdev=net0,mac=52:54:00:42:00:01,disable-legacy=on"
fi

SERIAL_LOG="$WORK_DIR/logs/node-1.serial.log"
QMP_SOCK="$WORK_DIR/pids/node-1.qmp"
echo "==> [Runtime 3: Bare-Metal Zero-Linux UEFI] Booting glommio-metal-wallet-node (smp=$SMP_CORES mq=$MQ_NET)..."
qemu-system-x86_64 \
    -machine q35 \
    $ACCEL_ARGS \
    -smp "$SMP_CORES" \
    -m 256M \
    -nodefaults \
    -nographic \
    -vga none \
    -serial "file:$SERIAL_LOG" \
    -qmp "unix:$QMP_SOCK,server=on,wait=off" \
    -no-reboot \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -device i6300esb \
    -watchdog-action reset \
    -bios "$OVMF_BIOS" \
    -drive "id=boot,format=raw,if=none,file=$WORK_DIR/boot.img" \
    -device virtio-blk-pci,drive=boot,bootindex=1 \
    -object rng-random,id=rng0,filename=/dev/urandom \
    -device virtio-rng-pci,rng=rng0,disable-legacy=on \
    -netdev "$NETDEV" \
    -device "$NETDEV_DEV" \
    </dev/null >/dev/null 2>&1 &
VM_PID=$!

READY=0
for _ in $(seq 1 200); do
    if [[ -f "$SERIAL_LOG" ]] && grep -q "\[metal-wallet\] service listening" "$SERIAL_LOG"; then
        READY=1
        break
    fi
    sleep 0.1
done
if [[ "$READY" -ne 1 ]]; then
    echo "error: bare-metal wallet VM did not become ready" >&2
    cat "$SERIAL_LOG" >&2 || true
    cat "$WORK_DIR/logs/infra.log" >&2 || true
    exit 1
fi

grep -E '\[metal-wallet\] (I/O topology|actor-core LocalShardRegion|service listening)' "$SERIAL_LOG"

echo "==> Exercising bare-metal WalletActor over HTTP against shared S3 object..."
python3 - "$EXPECTED_PRE_METAL" "$EXPECTED_PRE_VER" <<'PY'
import json, sys, urllib.request, urllib.error

BASE = "http://10.0.42.11:8080"
PRE_BAL = int(sys.argv[1])
PRE_VER = int(sys.argv[2])

def req(method, path, body=None):
    data = body.encode() if isinstance(body, str) else body
    r = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())

st, h = req("GET", "/health")
assert st == 200 and h["ok"] is True, (st, h)
print("  GET  /health              ->", st, h)

# 1. Hydrate existing S3 state written by Linux Tokio (+ Glommio)!
st, g0 = req("GET", "/wallets/alice")
assert st == 200 and g0["balance"] == PRE_BAL and g0["version"] == PRE_VER, (st, g0)
print("  GET  /wallets/alice       ->", st, g0, "(hydrated from Linux-written S3 object!)")

# 2. Credit +25 on bare metal (writes via S3 If-Match conditional PUT)
st, c1 = req("POST", "/wallets/alice/credit", json.dumps({"amount": 25}))
assert st == 200 and c1["balance"] == PRE_BAL + 25 and c1["version"] == PRE_VER + 1, (st, c1)
print("  POST /wallets/alice/credit->", st, c1)

# 3. Debit -15 on bare metal (writes via S3 If-Match conditional PUT)
st, d1 = req("POST", "/wallets/alice/debit", json.dumps({"amount": 15}))
assert st == 200 and d1["balance"] == PRE_BAL + 10 and d1["version"] == PRE_VER + 2, (st, d1)
print("  POST /wallets/alice/debit ->", st, d1)

# 4. Overdraft rejection (409 Conflict, state untouched)
st, ov = req("POST", "/wallets/alice/debit", json.dumps({"amount": 99999}))
assert st == 409, (st, ov)
print("  POST overdraft            ->", st, ov)

# 5. Burst 10 truly concurrent GETs so multi-queue RSS + spawn_local run in parallel
from concurrent.futures import ThreadPoolExecutor
with ThreadPoolExecutor(max_workers=5) as pool:
    futs = [pool.submit(req, "GET", "/wallets/alice") for _ in range(10)]
    for i, f in enumerate(futs):
        st, g = f.result()
        assert st == 200 and g["balance"] == PRE_BAL + 10, (i, st, g)
print("  10x  concurrent GET /wallets/alice verified!")

# 6. Verify unified Tier 0 admin endpoints on dedicated :9644/_glommio/{cluster,metrics,health}
ADMIN = "http://10.0.42.11:9644"
with urllib.request.urlopen(ADMIN + "/_glommio/cluster", timeout=10) as resp:
    assert resp.status == 200
    snap = json.loads(resp.read().decode())
assert snap["runtime"] == "glommio-metal", snap
assert snap["service_name"] == "glommio-metal-wallet", snap
assert snap["app_requests"] >= 14, snap
assert snap["actors"] is not None and snap["actors"]["active_entities"] >= 1, snap
print("  GET  :9644/_glommio/cluster ->", snap["runtime"], snap["service_name"], "actors=", snap["actors"])

with urllib.request.urlopen(ADMIN + "/_glommio/metrics", timeout=10) as resp:
    assert resp.status == 200
    prom = resp.read().decode()
assert "glommio_actors_active_entities " in prom, prom
print("  GET  :9644/_glommio/metrics -> 200 Prometheus text OK")

with urllib.request.urlopen(ADMIN + "/_glommio/health", timeout=10) as resp:
    assert resp.status == 200
    ah = json.loads(resp.read().decode())
assert ah["ok"] is True and ah["service_name"] == "glommio-metal-wallet", ah
print("  GET  :9644/_glommio/health  ->", ah)
PY

echo "==> Sending QMP ACPI system_powerdown and verifying fast S5 exit..."
T0=$(date +%s%3N)
python3 - "$QMP_SOCK" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.recv(4096)
s.sendall(b'{"execute":"qmp_capabilities"}\n')
s.recv(4096)
s.sendall(b'{"execute":"system_powerdown"}\n')
s.recv(4096)
s.close()
PY
for _ in $(seq 1 100); do
    kill -0 "$VM_PID" 2>/dev/null || break
    sleep 0.05
done
T1=$(date +%s%3N)
if kill -0 "$VM_PID" 2>/dev/null; then
    echo "error: bare-metal wallet VM did not exit after ACPI system_powerdown" >&2
    cat "$SERIAL_LOG" >&2 || true
    exit 1
fi
echo "  ACPI S5 poweroff completed in $((T1 - T0)) ms!"
grep '\[metal-wallet\] service shutdown complete' "$SERIAL_LOG" || true

FINAL_BAL=$((EXPECTED_PRE_METAL + 10))
echo "==> [Round-trip back to Tokio LocalSet] Verifying Linux hydrates bare-metal balance=${FINAL_BAL} from S3..."
(cd "$ROOT_DIR" && \
    WALLET_S3_ENDPOINT="http://10.0.42.1:9000" \
    WALLET_S3_BUCKET="metal-cluster" \
    WALLET_S3_PREFIX="wallets/" \
    WALLET_ID="alice" \
    WALLET_CREDIT="0" \
    WALLET_EXPECT_BALANCE="${FINAL_BAL}" \
    cargo test --offline -p glommio-metal-wallet-app --features std --lib tokio_localset_wallet_actor_against_live_s3_if_configured -- --nocapture)

echo "==> PASS: Cross-runtime WalletActor + actor-store-s3 verified (Tokio -> ${GLOMMIO_BIN:+Glommio -> }Bare-Metal UEFI -> Tokio)!"
