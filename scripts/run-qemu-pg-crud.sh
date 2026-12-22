#!/usr/bin/env bash
# Rootless QEMU/KVM live verification harness for `glommio-metal-pg-crud-node`:
# boots a real zero-Linux bare-metal UEFI unikernel (`PgCrudMetalService`) with
# zero actor-core / zero Raft / zero SWIM against a real ephemeral PostgreSQL 18
# server enforcing SCRAM-SHA-256 authentication.
#
# Usage:
#   ./scripts/run-qemu-pg-crud.sh --smoke
#   ./scripts/run-qemu-pg-crud.sh --smoke --mq
#   ./scripts/run-qemu-pg-crud.sh --smoke --mq --smp 2 --skip-build
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WS_DIR="$(cd "$ROOT_DIR/.." && pwd)"
PG18_BIN="${PG18_BIN:-$WS_DIR/external/postgres/pg18/usr/bin}"
SKIP_BUILD=0
MQ_NET=0
SMP_CORES="${SMP_CORES:-2}"
INNER_MODE=0
WORK_DIR=""
PG_SOCK=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --smoke) shift ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        --mq) MQ_NET=1; shift ;;
        --smp) SMP_CORES="$2"; shift 2 ;;
        --_inner) INNER_MODE=1; WORK_DIR="$2"; PG_SOCK="$3"; shift 3 ;;
        -h|--help)
            sed -n '2,12p' "$0"
            exit 0
            ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

TARGET="x86_64-unknown-uefi"
BIN_NAME="glommio-metal-pg-crud-node"
EFI_BIN="$ROOT_DIR/crates/metal-bins/target/$TARGET/release/${BIN_NAME}.efi"

OVMF_BIOS=""
for c in /usr/share/edk2/x64/OVMF.4m.fd /usr/share/edk2-ovmf/x64/OVMF.4m.fd /usr/share/OVMF/OVMF.fd; do
    [[ -f "$c" ]] && { OVMF_BIOS="$c"; break; }
done
if [[ -z "$OVMF_BIOS" ]]; then
    echo "error: OVMF UEFI firmware not found" >&2
    exit 1
fi
if [[ ! -x "$PG18_BIN/initdb" || ! -x "$PG18_BIN/pg_ctl" ]]; then
    echo "error: PostgreSQL 18 binaries not found in $PG18_BIN" >&2
    exit 1
fi

if [[ "$INNER_MODE" -eq 0 ]]; then
    if [[ "$SKIP_BUILD" -eq 0 ]]; then
        echo "==> Building ${BIN_NAME} (release, target=$TARGET, zero actor-core)..."
        (cd "$ROOT_DIR/crates/metal-bins" && cargo build --release --target "$TARGET" --bin "$BIN_NAME" --features qemu-exit)
    fi
    if [[ ! -f "$EFI_BIN" ]]; then
        echo "error: missing $EFI_BIN" >&2
        exit 1
    fi

    WORK_DIR="$(mktemp -d /tmp/glommio-metal-pg-crud.XXXXXX)"
    PGDATA="$WORK_DIR/pgdata"
    PG_SOCK_DIR="$WORK_DIR/pgsock"
    mkdir -p "$PG_SOCK_DIR"
    PWFILE="$WORK_DIR/pgpw"
    printf "metalpass\n" > "$PWFILE"

    outer_cleanup() {
        "$PG18_BIN/pg_ctl" -D "$PGDATA" -m immediate stop >/dev/null 2>&1 || true
        rm -rf "$WORK_DIR"
    }
    trap outer_cleanup EXIT

    echo "==> Starting ephemeral PostgreSQL 18 (SCRAM-SHA-256 auth)..."
    "$PG18_BIN/initdb" -D "$PGDATA" -U postgres --auth=scram-sha-256 --pwfile="$PWFILE" -E UTF8 --locale=C >/dev/null
    "$PG18_BIN/pg_ctl" -D "$PGDATA" -l "$WORK_DIR/pg.log" -o "-h '' -p 5432 -k $PG_SOCK_DIR" start >/dev/null
    PG_SOCK="$PG_SOCK_DIR/.s.PGSQL.5432"

    echo "==> Packaging UEFI GPT+FAT32 disk image..."
    python3 "$ROOT_DIR/scripts/make-uefi-gpt-img.py" "$EFI_BIN" "$WORK_DIR/boot.img" 64 BOOTX64.EFI

    INNER_EXTRA=()
    [[ "$MQ_NET" -eq 1 ]] && INNER_EXTRA+=(--mq)
    RC=0
    unshare -r -n bash "$0" --smoke --skip-build "${INNER_EXTRA[@]}" --smp "$SMP_CORES" --_inner "$WORK_DIR" "$PG_SOCK" || RC=$?
    exit "$RC"
fi

# ---------------------------------------------------------------------------
# Inner rootless network namespace (`unshare -r -n`)
# ---------------------------------------------------------------------------
mkdir -p "$WORK_DIR/logs" "$WORK_DIR/pids"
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
PG_PROXY_PID=""
VM_PID=""

inner_cleanup() {
    for p in "$VM_PID" "$PG_PROXY_PID" "$DAEMON_PID"; do
        if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
            kill -9 "$p" 2>/dev/null || true
        fi
    done
}
trap inner_cleanup EXIT

echo "==> Starting TCP 10.0.42.1:5432 -> PostgreSQL 18 Unix socket bridge..."
python3 - "$PG_SOCK" <<'PY' >"$WORK_DIR/logs/pg-proxy.log" 2>&1 &
import socket, sys, threading

unix_path = sys.argv[1]

def pipe(src, dst):
    try:
        while True:
            data = src.recv(16384)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def handle(client):
    try:
        up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        up.connect(unix_path)
    except OSError as exc:
        print(f"[pg-proxy] connect err: {exc}", flush=True)
        client.close()
        return
    t1 = threading.Thread(target=pipe, args=(client, up), daemon=True)
    t2 = threading.Thread(target=pipe, args=(up, client), daemon=True)
    t1.start(); t2.start()
    t1.join(); t2.join()
    client.close(); up.close()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("10.0.42.1", 5432))
srv.listen(32)
print("[pg-proxy] listening on 10.0.42.1:5432", flush=True)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PY
PG_PROXY_PID=$!

echo "==> Starting local DHCPv4 + IMDSv2 daemon..."
python3 "$ROOT_DIR/scripts/local-s3-imds.py" \
    --work-dir "$WORK_DIR" \
    --bridge br0 \
    --extra-user-data "pg_url=host=10.0.42.1 port=5432 user=postgres password=metalpass dbname=postgres sslmode=disable" \
    >"$WORK_DIR/logs/infra.log" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 50); do
    grep -q "\[dhcp\] listening" "$WORK_DIR/logs/infra.log" 2>/dev/null && break
    sleep 0.05
done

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
echo "==> Booting glommio-metal-pg-crud-node (smp=$SMP_CORES mq=$MQ_NET)..."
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
    if [[ -f "$SERIAL_LOG" ]] && grep -q "\[metal-pg-crud\] service listening" "$SERIAL_LOG"; then
        READY=1
        break
    fi
    sleep 0.1
done
if [[ "$READY" -ne 1 ]]; then
    echo "error: bare-metal pg-crud VM did not become ready" >&2
    cat "$SERIAL_LOG" >&2 || true
    cat "$WORK_DIR/logs/infra.log" >&2 || true
    exit 1
fi

echo "==> VM booted & connected to PostgreSQL 18:"
grep -E '\[metal-pg-crud\] (I/O topology|connected to PostgreSQL|service listening)' "$SERIAL_LOG"

echo "==> Running end-to-end HTTP CRUD tests against http://10.0.42.11:8080..."
python3 - <<'PY'
import json, urllib.request, urllib.error

BASE = "http://10.0.42.11:8080"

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
assert st == 200 and h == {"ok": True, "db": "connected"}, (st, h)
print("  GET  /health  ->", st, h)

st, c1 = req("POST", "/items", json.dumps({"name": "baremetal-ena-nic", "qty": 4}))
assert st == 201 and c1 == {"id": 1, "name": "baremetal-ena-nic", "qty": 4}, (st, c1)
print("  POST /items   ->", st, c1)

st, c2 = req("POST", "/items", json.dumps({"name": "nvme-wal-slice", "qty": 16}))
assert st == 201 and c2 == {"id": 2, "name": "nvme-wal-slice", "qty": 16}, (st, c2)
print("  POST /items   ->", st, c2)

st, lst = req("GET", "/items")
assert st == 200 and len(lst) == 2 and lst[0]["name"] == "baremetal-ena-nic", (st, lst)
print("  GET  /items   ->", st, lst)

st, u1 = req("PUT", "/items/1", json.dumps({"name": "baremetal-ena-v2", "qty": 8}))
assert st == 200 and u1 == {"id": 1, "name": "baremetal-ena-v2", "qty": 8}, (st, u1)
print("  PUT  /items/1 ->", st, u1)

# Burst 12 truly concurrent GETs across multiple ports so multi-queue RSS + spawn_local execute in parallel
from concurrent.futures import ThreadPoolExecutor
with ThreadPoolExecutor(max_workers=6) as pool:
    futs = [pool.submit(req, "GET", "/items/1") for _ in range(12)]
    for i, f in enumerate(futs):
        st, g = f.result()
        assert st == 200 and g["name"] == "baremetal-ena-v2" and g["qty"] == 8, (i, st, g)
print("  12x  concurrent GET /items/1 verified!")

# Verify unified Tier 0 admin endpoints on dedicated :9644/_glommio/{cluster,metrics,health}
ADMIN = "http://10.0.42.11:9644"
with urllib.request.urlopen(ADMIN + "/_glommio/cluster", timeout=10) as resp:
    assert resp.status == 200
    snap = json.loads(resp.read().decode())
assert snap["runtime"] == "glommio-metal", snap
assert snap["service_name"] == "glommio-metal-pg-crud", snap
assert snap["app_requests"] >= 16, snap
assert snap.get("actors") is None, snap
print("  GET  :9644/_glommio/cluster ->", snap["runtime"], snap["service_name"], "app_requests=", snap["app_requests"])

with urllib.request.urlopen(ADMIN + "/_glommio/metrics", timeout=10) as resp:
    assert resp.status == 200
    prom = resp.read().decode()
assert "glommio_app_requests_total " in prom, prom
print("  GET  :9644/_glommio/metrics -> 200 Prometheus text OK")

with urllib.request.urlopen(ADMIN + "/_glommio/health", timeout=10) as resp:
    assert resp.status == 200
    ah = json.loads(resp.read().decode())
assert ah["ok"] is True and ah["runtime"] == "glommio-metal", ah
print("  GET  :9644/_glommio/health  ->", ah)

st, d2 = req("DELETE", "/items/2")
assert st == 200 and d2 == {"deleted": True, "id": 2}, (st, d2)
print("  DEL  /items/2 ->", st, d2)

st, miss = req("GET", "/items/2")
assert st == 404, (st, miss)
print("  GET  /items/2 ->", st, miss)
PY

echo "==> Independently verifying persisted rows directly in PostgreSQL 18 via psql..."
PSQL_BIN="$(command -v psql || echo "$PG18_BIN/psql")"
PG_ROW="$(PGPASSWORD=metalpass "$PSQL_BIN" -h 10.0.42.1 -p 5432 -U postgres -d postgres -tAc "SELECT id, name, qty FROM metal_items ORDER BY id")"
echo "  psql metal_items => $PG_ROW"
if [[ "$PG_ROW" != "1|baremetal-ena-v2|8" ]]; then
    echo "error: unexpected PG18 table contents: '$PG_ROW'" >&2
    exit 1
fi

echo "==> Sending QMP ACPI system_powerdown and verifying fast S5 exit..."
T0=$(date +%s%3N)
python3 - "$QMP_SOCK" <<'PY'
import json, socket, sys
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
    if ! kill -0 "$VM_PID" 2>/dev/null; then
        break
    fi
    sleep 0.05
done
T1=$(date +%s%3N)
if kill -0 "$VM_PID" 2>/dev/null; then
    echo "error: VM did not exit after ACPI system_powerdown" >&2
    cat "$SERIAL_LOG" >&2 || true
    exit 1
fi
echo "  ACPI S5 poweroff completed in $((T1 - T0)) ms!"
grep '\[metal-pg-crud\] service shutdown complete' "$SERIAL_LOG" || true
echo "==> PASS: bare-metal UEFI glommio-metal-pg-crud-node <-> PostgreSQL 18 SCRAM-SHA-256 verified!"
