#!/usr/bin/env bash
# Rootless multi-VM QEMU/KVM bare-metal cluster harness for glommio-metal-cluster.
#
# Runs 3 (scaling to 4) real UEFI bare-metal Glommio unikernel VMs connected over
# a rootless Linux bridge (`unshare -r -n`, zero sudo) with:
#   - Local DHCPv4 (`10.0.42.11..14/24`, gw `10.0.42.1`)
#   - Local EC2 IMDSv2 (`169.254.169.254:80` serving per-node user-data, AZ, creds, Date)
#   - Local S3 object store (`10.0.42.1:9000` for tablet snapshots & cold-node hydration)
#   - Per-VM PCIe NVMe durable WAL disk (`nvme-node-<id>.img`)
#   - Flink-style live observer Web UI (`glommio-cluster-observer`)
#
# Usage:
#   ./scripts/run-qemu-cluster.sh --smoke          # automated 3->2->3 failover + S3 hydration + forwarding + ACPI powerdown test
#   ./scripts/run-qemu-cluster.sh --chaos          # automated Jepsen chaos: L2 leader partition fencing + S3 503/corrupt + linearizability
#   ./scripts/run-qemu-cluster.sh --smoke --mq     # same automated smoke test with multi-queue VirtIO-Net RSS + per-core NVMe WAL
#   ./scripts/run-qemu-cluster.sh --interactive    # keep cluster + live UI open on http://127.0.0.1:9090
#   ./scripts/run-qemu-cluster.sh --interactive --mq --bin glommio-metal-ticker-node
#   ./scripts/run-qemu-cluster.sh --smoke --skip-build
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="smoke"
SKIP_BUILD=0
MQ_NET=0
S3_DISCOVERY=0
BIN_NAME="${BIN_NAME:-glommio-metal-cluster-node}"
UI_PORT="${UI_PORT:-9090}"
SMP_CORES="${SMP_CORES:-2}"
ADMIN_MODE="${ADMIN_MODE:-dedicated}"
ADMIN_PORT="${ADMIN_PORT:-9644}"
ADMIN_PREFIX="${ADMIN_PREFIX:-/_glommio}"
INNER_MODE=0
WORK_DIR=""
PROXY_SOCK=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --smoke) MODE="smoke"; shift ;;
        --chaos) MODE="chaos"; shift ;;
        --interactive) MODE="interactive"; shift ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        --mq) MQ_NET=1; shift ;;
        --s3-discovery) S3_DISCOVERY=1; shift ;;
        --bin) BIN_NAME="$2"; shift 2 ;;
        --ui-port) UI_PORT="$2"; shift 2 ;;
        --smp) SMP_CORES="$2"; shift 2 ;;
        --admin-mode) ADMIN_MODE="$2"; shift 2 ;;
        --admin-port) ADMIN_PORT="$2"; shift 2 ;;
        --admin-prefix) ADMIN_PREFIX="$2"; shift 2 ;;
        --_inner) INNER_MODE=1; WORK_DIR="$2"; PROXY_SOCK="$3"; shift 3 ;;
        -h|--help)
            sed -n '2,20p' "$0"
            exit 0
            ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

TARGET="x86_64-unknown-uefi"
EFI_BIN="$ROOT_DIR/crates/metal-bins/target/$TARGET/release/${BIN_NAME}.efi"
OBSERVER_BIN="$ROOT_DIR/target/release/glommio-cluster-observer"

OVMF_BIOS=""
for c in /usr/share/edk2/x64/OVMF.4m.fd /usr/share/edk2-ovmf/x64/OVMF.4m.fd /usr/share/OVMF/OVMF.fd; do
    [[ -f "$c" ]] && { OVMF_BIOS="$c"; break; }
done
if [[ -z "$OVMF_BIOS" ]]; then
    echo "error: OVMF UEFI firmware not found" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# Outer host phase: build artifacts, start host->netns UI socket proxy (if
# interactive), and re-exec inside rootless `unshare -r -n`.
# ---------------------------------------------------------------------------
if [[ "$INNER_MODE" -eq 0 ]]; then
    if [[ "$SKIP_BUILD" -eq 0 ]]; then
        echo "==> Building glommio-cluster-observer (release)..."
        (cd "$ROOT_DIR" && cargo build --release -p glommio-cluster-observer)
        echo "==> Building ${BIN_NAME} (release, features=qemu-exit, target=$TARGET)..."
        (cd "$ROOT_DIR/crates/metal-bins" && cargo build --release --target "$TARGET" --bin "$BIN_NAME" --features qemu-exit)
    fi

    if [[ ! -f "$EFI_BIN" ]]; then
        echo "error: missing $EFI_BIN (run without --skip-build)" >&2
        exit 1
    fi
    if [[ ! -f "$OBSERVER_BIN" ]]; then
        echo "error: missing $OBSERVER_BIN (run without --skip-build)" >&2
        exit 1
    fi

    WORK_DIR="$(mktemp -d /tmp/glommio-metal-cluster.XXXXXX)"
    PROXY_SOCK="$WORK_DIR/observer.sock"
    HOST_PROXY_PID=""
    outer_cleanup() {
        if [[ -n "$HOST_PROXY_PID" ]] && kill -0 "$HOST_PROXY_PID" 2>/dev/null; then
            kill "$HOST_PROXY_PID" 2>/dev/null || true
            wait "$HOST_PROXY_PID" 2>/dev/null || true
        fi
        rm -rf "$WORK_DIR"
    }
    trap outer_cleanup EXIT

    echo "==> Packaging base UEFI GPT+FAT32 disk image..."
    python3 "$ROOT_DIR/scripts/make-uefi-gpt-img.py" "$EFI_BIN" "$WORK_DIR/boot-base.img" 64 BOOTX64.EFI

    if [[ "$MODE" == "interactive" ]]; then
        # Bridge host 127.0.0.1:$UI_PORT <-> Unix socket <-> netns observer 127.0.0.1:$UI_PORT
        # so the host browser opens http://127.0.0.1:$UI_PORT with zero sudo!
        python3 - "$UI_PORT" "$PROXY_SOCK" <<'PY' &
import socket, sys, threading

port = int(sys.argv[1])
sock_path = sys.argv[2]

def pipe(a, b):
    try:
        while True:
            data = a.recv(16384)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def handle(client):
    try:
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        upstream.connect(sock_path)
    except OSError:
        client.close()
        return
    t1 = threading.Thread(target=pipe, args=(client, upstream), daemon=True)
    t2 = threading.Thread(target=pipe, args=(upstream, client), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    client.close()
    upstream.close()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(64)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PY
        HOST_PROXY_PID=$!
    fi

    RC=0
    INNER_EXTRA=()
    if [[ "$MQ_NET" -eq 1 ]]; then
        INNER_EXTRA+=(--mq)
    fi
    if [[ "$S3_DISCOVERY" -eq 1 ]]; then
        INNER_EXTRA+=(--s3-discovery)
    fi
    unshare -r -n bash "$0" \
        "--$MODE" \
        --skip-build \
        "${INNER_EXTRA[@]}" \
        --bin "$BIN_NAME" \
        --ui-port "$UI_PORT" \
        --smp "$SMP_CORES" \
        --admin-mode "$ADMIN_MODE" \
        --admin-port "$ADMIN_PORT" \
        --admin-prefix "$ADMIN_PREFIX" \
        --_inner "$WORK_DIR" "$PROXY_SOCK" || RC=$?
    exit "$RC"
fi

# ---------------------------------------------------------------------------
# Inner rootless network namespace phase (`unshare -r -n`)
# ---------------------------------------------------------------------------
mkdir -p "$WORK_DIR/pids" "$WORK_DIR/logs" "$WORK_DIR/disks" "$WORK_DIR/s3-data"

echo "==> Configuring rootless L2 bridge br0 (10.0.42.1/24 + IMDSv2 169.254.169.254/32)..."
ip link set lo up
ip link add br0 address 52:54:00:42:00:fe type bridge stp_state 0
ip addr add 10.0.42.1/24 dev br0
ip addr add 169.254.169.254/32 dev br0
ip link set br0 up

for nid in 1 2 3 4 5 6; do
    if [[ "$MQ_NET" -eq 1 ]]; then
        ip tuntap add dev "tap${nid}" mode tap multi_queue vnet_hdr
    else
        ip tuntap add dev "tap${nid}" mode tap
    fi
    ip link set "tap${nid}" master br0 up
    MAC=$(printf "52:54:00:42:00:%02x" "$nid")
    ip neigh replace "10.0.42.$((10 + nid))" lladdr "$MAC" dev br0 nud permanent
done

ACCEL_ARGS="-cpu max"
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    ACCEL_ARGS="-enable-kvm -cpu host"
fi

if [[ "$MQ_NET" -eq 1 ]]; then
    MQ_VECTORS="$((2 * SMP_CORES + 2))"
    NETDEV_TMPL="tap,id=net0,ifname=tap\${NID},script=no,downscript=no,queues=${SMP_CORES}"
    NETDEV_DEV_TMPL="virtio-net-pci,netdev=net0,mac=\${MAC},disable-legacy=on,mq=on,vectors=${MQ_VECTORS}"
else
    NETDEV_TMPL="tap,id=net0,ifname=tap\${NID},script=no,downscript=no,vnet_hdr=off"
    NETDEV_DEV_TMPL="virtio-net-pci,netdev=net0,mac=\${MAC},disable-legacy=on"
fi

# Create reusable per-VM spawn script used by both this harness and the UI chaos controller.
SPAWN_HELPER="$WORK_DIR/spawn-vm.sh"
cat > "$SPAWN_HELPER" <<EOF
#!/usr/bin/env bash
set -euo pipefail
NID="\$1"
BOOT_IMG="$WORK_DIR/disks/boot-node-\${NID}.img"
NVME_IMG="$WORK_DIR/disks/nvme-node-\${NID}.img"
LOG_FILE="$WORK_DIR/logs/node-\${NID}.serial.log"
PID_FILE="$WORK_DIR/pids/node-\${NID}.pid"
MAC=\$(printf "52:54:00:42:00:%02x" "\$NID")

if [[ ! -f "\$BOOT_IMG" ]]; then
    cp --sparse=always "$WORK_DIR/boot-base.img" "\$BOOT_IMG"
fi
if [[ ! -f "\$NVME_IMG" ]]; then
    truncate -s 8M "\$NVME_IMG"
fi

qemu-system-x86_64 \\
    -machine q35 \\
    $ACCEL_ARGS \\
    -smp "$SMP_CORES" \\
    -m 256M \\
    -nodefaults \\
    -nographic \\
    -vga none \\
    -serial "file:\$LOG_FILE" \\
    -qmp "unix:$WORK_DIR/pids/node-\${NID}.qmp,server=on,wait=off" \\
    -no-reboot \\
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \\
    -device i6300esb \\
    -watchdog-action reset \\
    -bios "$OVMF_BIOS" \\
    -drive "id=boot,format=raw,if=none,file=\$BOOT_IMG" \\
    -device virtio-blk-pci,drive=boot,bootindex=1 \\
    -drive "id=nvme0,format=raw,if=none,file=\$NVME_IMG" \\
    -device nvme,drive=nvme0,serial="GLOMMIO-WAL-\${NID}" \\
    -object rng-random,id=rng0,filename=/dev/urandom \\
    -device virtio-rng-pci,rng=rng0,disable-legacy=on \\
    -netdev "${NETDEV_TMPL}" \\
    -device "${NETDEV_DEV_TMPL}" \\
    </dev/null >/dev/null 2>&1 &
echo \$! > "\$PID_FILE"
EOF
chmod +x "$SPAWN_HELPER"

DAEMON_PID=""
OBSERVER_PID=""
UNIX_BRIDGE_PID=""

inner_cleanup() {
    for pf in "$WORK_DIR"/pids/node-*.pid; do
        [[ -f "$pf" ]] || continue
        pid="$(cat "$pf" 2>/dev/null || true)"
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            kill -9 "$pid" 2>/dev/null || true
        fi
    done
    for p in "$OBSERVER_PID" "$DAEMON_PID" "$UNIX_BRIDGE_PID"; do
        if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
            kill "$p" 2>/dev/null || true
        fi
    done
}
trap inner_cleanup EXIT

INFRA_EXTRA=()
if [[ "$S3_DISCOVERY" -eq 1 ]]; then
    INFRA_EXTRA+=(--s3-discovery --bootstrap-expect 3)
fi

echo "==> Starting local DHCPv4 + EC2 IMDSv2 + S3 + Chaos Controller daemon..."
python3 "$ROOT_DIR/scripts/local-s3-imds.py" \
    --work-dir "$WORK_DIR" \
    --bridge br0 \
    --cluster-name metal-demo \
    --num-tablets 16 \
    --initial-voters 1,2,3 \
    --admin-mode "$ADMIN_MODE" \
    --admin-port "$ADMIN_PORT" \
    --admin-prefix "$ADMIN_PREFIX" \
    --quarantine-grace-ms 2000 \
    --s3-checkpoint-interval-ms 3000 \
    --s3-port 9000 \
    --s3-bucket metal-cluster \
    --s3-region eu-north-1 \
    --control-port 19090 \
    --spawn-helper "$SPAWN_HELPER" \
    "${INFRA_EXTRA[@]}" \
    >"$WORK_DIR/logs/infra.log" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 50); do
    if grep -q "\[dhcp\] listening" "$WORK_DIR/logs/infra.log" 2>/dev/null; then
        break
    fi
    sleep 0.05
done

echo "==> Booting 3 bare-metal UEFI VMs (node-1=10.0.42.11, node-2=10.0.42.12, node-3=10.0.42.13)..."
for nid in 1 2 3; do
    "$SPAWN_HELPER" "$nid"
done

wait_for_node_ready() {
    local nid="$1"
    local log="$WORK_DIR/logs/node-${nid}.serial.log"
    for _ in $(seq 1 200); do
        if [[ -f "$log" ]] && grep -q "\[metal-cluster\] READY node=${nid} " "$log"; then
            return 0
        fi
        sleep 0.1
    done
    echo "error: node-${nid} did not reach READY state" >&2
    echo "--- infra.log ---" >&2
    cat "$WORK_DIR/logs/infra.log" >&2 || true
    echo "--- node-${nid}.serial.log ---" >&2
    cat "$log" >&2 || true
    return 1
}

for nid in 1 2 3; do
    wait_for_node_ready "$nid"
    echo "    node-${nid} READY ($(grep '\[metal-cluster\] READY' "$WORK_DIR/logs/node-${nid}.serial.log" | tail -n1))"
done

EFFECTIVE_ADMIN_PORT="$ADMIN_PORT"
if [[ "$ADMIN_MODE" == "shared" ]]; then
    EFFECTIVE_ADMIN_PORT=8080
fi
SEEDS="http://10.0.42.11:${EFFECTIVE_ADMIN_PORT},http://10.0.42.12:${EFFECTIVE_ADMIN_PORT},http://10.0.42.13:${EFFECTIVE_ADMIN_PORT}"
OBSERVER_SEED_ARGS=(--seeds "$SEEDS")
if [[ "$S3_DISCOVERY" -eq 1 ]]; then
    OBSERVER_SEED_ARGS=(--s3-discovery-prefix "clusters/metal-demo/discovery/peers/" --admin-port "$EFFECTIVE_ADMIN_PORT")
fi

echo "==> Starting Flink-style glommio-cluster-observer on http://127.0.0.1:${UI_PORT}..."
"$OBSERVER_BIN" \
    --listen "127.0.0.1:${UI_PORT}" \
    "${OBSERVER_SEED_ARGS[@]}" \
    --admin-prefix "$ADMIN_PREFIX" \
    --poll-ms 300 \
    --s3-endpoint "http://10.0.42.1:9000" \
    --s3-bucket metal-cluster \
    --s3-region eu-north-1 \
    --s3-access-key LOCALMETALACCESS0001 \
    --s3-secret-key local-metal-secret-key-000001 \
    --control-url "http://127.0.0.1:19090" \
    >"$WORK_DIR/logs/observer.log" 2>&1 &
OBSERVER_PID=$!
sleep 0.4

if [[ "$MODE" == "interactive" ]]; then
    python3 - "$UI_PORT" "$PROXY_SOCK" <<'PY' &
import os, socket, sys, threading

port = int(sys.argv[1])
sock_path = sys.argv[2]
if os.path.exists(sock_path):
    os.unlink(sock_path)

def pipe(a, b):
    try:
        while True:
            data = a.recv(16384)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def handle(client):
    try:
        upstream = socket.create_connection(("127.0.0.1", port), timeout=5)
    except OSError:
        client.close()
        return
    t1 = threading.Thread(target=pipe, args=(client, upstream), daemon=True)
    t2 = threading.Thread(target=pipe, args=(upstream, client), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    client.close()
    upstream.close()

srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(64)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PY
    UNIX_BRIDGE_PID=$!

    echo ""
    echo "=========================================================================="
    echo "  Glommio Bare-Metal Cluster LIVE (3 UEFI VMs + Local S3 + IMDSv2)"
    echo "  Flink-style Web UI : http://127.0.0.1:${UI_PORT}/"
    echo "  Admin isolation    : mode=${ADMIN_MODE} port=:${EFFECTIVE_ADMIN_PORT} prefix=${ADMIN_PREFIX}"
    echo "  Serial logs        : ${WORK_DIR}/logs/node-*.serial.log"
    echo "  Press Ctrl-C to stop all VMs cleanly."
    echo "=========================================================================="
    wait "$OBSERVER_PID"
    exit 0
fi

if [[ "$MODE" == "chaos" ]]; then
    # -----------------------------------------------------------------------
    # Automated --chaos Jepsen verification against live bare-metal UEFI VMs:
    #   Phase 1: 3-node Raft election + 16 baseline KV writes + S3 checkpoints
    #   Phase 2: Live L2 bridge partition of the running Raft leader (nftables
    #            bridge forward drop) -> assert 503 quorum_lost fencing on all
    #            16 PUTs + GET on isolated leader, surviving majority failover,
    #            S3 hydration, and overwrite to v2
    #   Phase 3: Heal L2 partition on formerly isolated leader -> assert zero
    #            stale v1 or STALE_MINORITY_WRITE reads (only 200 v2 or 503)
    #   Phase 4: Real S3 HTTP 503 on drain PUT during cold node-4 scale-out,
    #            then S3 HTTP 503 + corrupt CRC32C on GET during SIGKILL of an
    #            active voter -> assert injected_* > 0, zero 404s, 100% recovery
    #   Phase 5: Wing-Gong per-key atomic register linearizability check over
    #            the full live HTTP history + fast ACPI S5 shutdown
    # -----------------------------------------------------------------------
    python3 - "$UI_PORT" "$ADMIN_MODE" "$ADMIN_PORT" "$ADMIN_PREFIX" "$WORK_DIR" "$MQ_NET" "$SMP_CORES" <<'PY'
import concurrent.futures, json, os, socket, sys, time, urllib.error, urllib.request

ui_port = int(sys.argv[1])
admin_mode = sys.argv[2]
admin_port = int(sys.argv[3])
admin_prefix = sys.argv[4].rstrip("/")
work_dir = sys.argv[5]
mq_net = int(sys.argv[6]) == 1
smp_cores = int(sys.argv[7])
eff_admin_port = 8080 if admin_mode == "shared" else admin_port
obs_base = f"http://127.0.0.1:{ui_port}"
ctrl_base = "http://127.0.0.1:19090"
node_ips = {1: "10.0.42.11", 2: "10.0.42.12", 3: "10.0.42.13", 4: "10.0.42.14", 5: "10.0.42.15"}

t0_ns = time.monotonic_ns()
history = []      # list of (key, inv_ns, cmp_ns, kind, val_or_tuple, outcome)
set_history = []  # list of (key, inv_ns, cmp_ns, kind, val_or_list, outcome)

def now_ns() -> int:
    return time.monotonic_ns() - t0_ns

def http_req(method: str, url: str, body: bytes | None = None, timeout: float = 4.0):
    req = urllib.request.Request(url, data=body, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

def fetch_node_cluster(nid: int):
    try:
        code, body = http_req("GET", f"http://{node_ips[nid]}:{eff_admin_port}{admin_prefix}/cluster", timeout=2.0)
        if code == 200:
            return json.loads(body)
    except Exception:
        pass
    return None

def dump_diag(nids=(1, 2, 3, 4, 5)):
    for nid in nids:
        s = fetch_node_cluster(nid)
        if s:
            print(
                f"=== node-{nid} === raft={s.get('raft')} topo_ep={s.get('topology_epoch')} "
                f"members={[(m['node_id'], m['status'], m['phi']) for m in s.get('members', [])]}",
                file=sys.stderr,
            )
            for ev in s.get("events", [])[-20:]:
                print(f"  [{ev['uptime_ms']}ms] ({ev['kind']}) {ev['message']}", file=sys.stderr)
    for fn in ("infra.log", "node-1.serial.log", "node-2.serial.log", "node-3.serial.log", "node-4.serial.log", "node-5.serial.log"):
        lp = os.path.join(work_dir, "logs", fn)
        if os.path.isfile(lp):
            print(f"=== {fn} (tail) ===", file=sys.stderr)
            print(open(lp, errors="replace").read()[-1800:], file=sys.stderr)

def wait_cond(desc: str, timeout_s: float, fn):
    deadline = time.time() + timeout_s
    last = None
    while time.time() < deadline:
        try:
            res = fn()
            if res:
                return res
        except Exception as exc:
            last = str(exc)
        time.sleep(0.25)
    dump_diag()
    raise AssertionError(f"timed out waiting for {desc}; last={last}")

def check_wing_gong_linearizability(ops):
    """Exact per-key segment-decomposed Wing-Gong atomic register checker."""
    by_key = {}
    for op in ops:
        by_key.setdefault(op[0], []).append(op)
    for key, kops in by_key.items():
        # Filter out Rejected ops (they have no register effect).
        active = [o for o in kops if o[5] != "rejected"]
        active.sort(key=lambda o: (o[1], o[2]))
        n = len(active)
        # Split into independent real-time segments where max_cmp <= next_inv.
        seg_start = 0
        state_values = {None}
        while seg_start < n:
            max_cmp = active[seg_start][2]
            seg_end = seg_start + 1
            while seg_end < n and active[seg_end][1] < max_cmp:
                if active[seg_end][2] > max_cmp:
                    max_cmp = active[seg_end][2]
                seg_end += 1
            seg = active[seg_start:seg_end]
            m = len(seg)
            if m > 22:
                raise AssertionError(f"segment too large ({m}) for key {key}")
            # cannot_follow[i] bitmask of ops j that completed before i invoked (j must precede i)
            prereq = [0] * m
            for i in range(m):
                for j in range(m):
                    if i != j and seg[j][2] <= seg[i][1]:
                        prereq[i] |= (1 << j)
            reachable = {0: set(state_values)}
            for mask in range(1 << m):
                vals = reachable.get(mask)
                if not vals:
                    continue
                for i in range(m):
                    if mask & (1 << i):
                        continue
                    if (mask & prereq[i]) != prereq[i]:
                        continue
                    _, _, _, kind, val, outcome = seg[i]
                    nxt = mask | (1 << i)
                    if kind == "put" and outcome == "put_ok":
                        reachable.setdefault(nxt, set()).add(val)
                    elif kind == "get" and outcome == "get_ok":
                        if val in vals:
                            reachable.setdefault(nxt, set()).add(val)
                    elif kind == "cas" and outcome == "cas_ok":
                        exp_v, new_v = val
                        if exp_v in vals:
                            reachable.setdefault(nxt, set()).add(new_v)
                    elif kind == "cas" and outcome == "cas_failed":
                        exp_v, _ = val
                        for cur_v in vals:
                            if cur_v != exp_v:
                                reachable.setdefault(nxt, set()).add(cur_v)
            full = (1 << m) - 1
            next_vals = reachable.get(full)
            if not next_vals:
                raise AssertionError(f"LINEARIZABILITY VIOLATION on key={key} in segment={seg}")
            state_values = next_vals
            seg_start = seg_end
    return len(ops)

def check_set_monotonicity(ops):
    """Exact Jepsen Set-Append checker: zero phantom elements, zero lost acked appends, monotonic reads."""
    by_key = {}
    for op in ops:
        by_key.setdefault(op[0], []).append(op)
    for key, kops in by_key.items():
        attempted = set()
        acked = []
        reads = []
        for _, inv, cmp_t, kind, val, outcome in kops:
            if kind == "append" and outcome == "append_ok":
                attempted.add(val)
                acked.append((val, cmp_t))
            elif kind == "read" and outcome == "read_ok":
                s = set(val)
                for e in s:
                    if e not in attempted:
                        raise AssertionError(f"SET PHANTOM ELEMENT {e!r} on {key}")
                reads.append((inv, cmp_t, s))
        for elem, a_cmp in acked:
            for r_inv, _, r_set in reads:
                if a_cmp < r_inv and elem not in r_set:
                    raise AssertionError(f"SET LOST APPEND {elem!r} on {key}")
        for _, r1_cmp, s1 in reads:
            for r2_inv, _, s2 in reads:
                if r1_cmp < r2_inv:
                    missing = s1 - s2
                    if missing:
                        raise AssertionError(f"SET ROLLBACK on {key}: disappeared {missing}")
    return len(ops)

print("==> [Chaos 1/5] Waiting for 3 bare-metal UEFI VMs to elect Raft leader & apply Noop...")
def check_boot_ready():
    snaps = {}
    for nid in (1, 2, 3):
        s = fetch_node_cluster(nid)
        if not s:
            return None
        r = s.get("raft", {})
        if not r.get("leader_id") or r.get("last_applied", 0) < 1:
            return None
        if len([m for m in s.get("members", []) if m.get("status") == "Alive"]) < 3:
            return None
        if len(s.get("tablets", [])) != 16:
            return None
        snaps[nid] = s
    return snaps

boot_snaps = wait_cond("3-node Raft election + last_applied>=1", 25.0, check_boot_ready)
victim = boot_snaps[1]["raft"]["leader_id"]
survivors = [n for n in (1, 2, 3) if n != victim]
maj_a, maj_b = survivors[0], survivors[1]
print(f"    Converged: leader=node-{victim} survivors={survivors} mq={mq_net} smp={smp_cores}")

keys = [f"chaos-k{i:02d}" for i in range(16)]
for i, k in enumerate(keys):
    val = f"v1-{i:02d}"
    inv = now_ns()
    code, body = http_req("PUT", f"http://{node_ips[1]}:8080/kv/{k}", val.encode())
    cmp_t = now_ns()
    assert code == 200, f"baseline PUT {k} failed: {code} {body!r}"
    history.append((k, inv, cmp_t, "put", val, "put_ok"))

# Baseline atomic CAS registers (cas-00, cas-01) + Set-Append (chaos-set)!
for ck, init_v in (("cas-00", "cas-v1-00"), ("cas-01", "cas-v1-01")):
    inv = now_ns()
    code, body = http_req("PUT", f"http://{node_ips[1]}:8080/kv/{ck}?cas=__absent__", init_v.encode())
    cmp_t = now_ns()
    assert code == 200, f"baseline CAS {ck} failed: {code} {body!r}"
    history.append((ck, inv, cmp_t, "cas", (None, init_v), "cas_ok"))
    # Verify stale CAS returns 412 Precondition Failed even across forwarded nodes!
    inv2 = now_ns()
    code2, body2 = http_req("PUT", f"http://{node_ips[2]}:8080/kv/{ck}?cas=__absent__", b"dup")
    cmp2 = now_ns()
    assert code2 == 412, f"duplicate CAS {ck} must return 412, got {code2} {body2!r}"
    history.append((ck, inv2, cmp2, "cas", (None, "dup"), "cas_failed"))

for elem in ("e-init-0", "e-init-1"):
    inv = now_ns()
    code, body = http_req("POST", f"http://{node_ips[1]}:8080/append/chaos-set", elem.encode())
    cmp_t = now_ns()
    assert code == 200, f"baseline append {elem} failed: {code} {body!r}"
    set_history.append(("chaos-set", inv, cmp_t, "append", elem, "append_ok"))

for nid in (1, 2, 3):
    c, _ = http_req("POST", f"http://{node_ips[nid]}:8080/checkpoint", b"")
    assert c == 200, f"checkpoint node-{nid} returned {c}"
wait_cond(
    "baseline S3 checkpoints visible",
    15.0,
    lambda: len(json.loads(http_req("GET", f"{obs_base}/api/state")[1]).get("s3_objects", [])) >= 6,
)
print("    16 KV keys + 2 CAS registers + Set-Append written and flushed to S3 checkpoints")

print(f"==> [Chaos 2/5] L2 bridge-partitioning LIVE Raft leader node-{victim} (VM stays running!)...")
p_code, p_body = http_req("POST", f"{ctrl_base}/partition/{victim}", b"")
assert p_code == 200, (p_code, p_body)

# Wait > quorum_lease_ms (~666ms for quarantine_grace_ms=2000) so isolated leader must fail closed.
time.sleep(1.3)

for k in keys:
    inv = now_ns()
    code, body = http_req("PUT", f"http://{node_ips[victim]}:8080/kv/{k}", b"STALE_MINORITY_WRITE")
    cmp_t = now_ns()
    assert code == 503, (
        f"SPLIT-BRAIN VIOLATION: isolated live leader node-{victim} accepted PUT {k} "
        f"with HTTP {code} (expected 503 quorum_lost): {body!r}"
    )
    history.append((k, inv, cmp_t, "put", "STALE_MINORITY_WRITE", "rejected"))

inv_c = now_ns()
c_code, c_body = http_req("PUT", f"http://{node_ips[victim]}:8080/kv/cas-00?cas=cas-v1-00", b"STALE_CAS")
cmp_c = now_ns()
assert c_code == 503, f"isolated live leader node-{victim} accepted CAS with HTTP {c_code}: {c_body!r}"
history.append(("cas-00", inv_c, cmp_c, "cas", ("cas-v1-00", "STALE_CAS"), "rejected"))

inv_g = now_ns()
g_code, g_body = http_req("GET", f"http://{node_ips[victim]}:8080/kv/{keys[0]}")
cmp_g = now_ns()
assert g_code == 503, f"isolated live leader node-{victim} served stale GET with HTTP {g_code}: {g_body!r}"
history.append((keys[0], inv_g, cmp_g, "get", None, "rejected"))
print(f"    Fail-closed fencing VERIFIED: isolated live leader node-{victim} rejected all 16 PUTs + CAS + GET with 503 quorum_lost")

def check_majority_failover():
    first = None
    for nid in survivors:
        s = fetch_node_cluster(nid)
        if not s:
            return None
        lid = s.get("raft", {}).get("leader_id")
        tabs = s.get("tablets", [])
        if not (lid in survivors and len(tabs) == 16 and all(t["owner_node"] in survivors and t["state"] == "Active" for t in tabs)):
            return None
        if first is None:
            first = s
    return first

st_fo = wait_cond(f"majority {survivors} failover + S3 hydration", 30.0, check_majority_failover)
print(f"    Majority failover COMPLETE: new_leader=node-{st_fo['raft']['leader_id']} epoch={st_fo['topology_epoch']}")

for i, k in enumerate(keys):
    inv = now_ns()
    code, body = http_req("GET", f"http://{node_ips[maj_a]}:8080/kv/{k}")
    cmp_t = now_ns()
    assert code == 200 and body.decode() == f"v1-{i:02d}", (k, code, body)
    history.append((k, inv, cmp_t, "get", body.decode(), "get_ok"))

    v2 = f"v2-{i:02d}"
    inv2 = now_ns()
    code2, body2 = http_req("PUT", f"http://{node_ips[maj_a]}:8080/kv/{k}", v2.encode())
    cmp2 = now_ns()
    assert code2 == 200, (k, code2, body2)
    history.append((k, inv2, cmp2, "put", v2, "put_ok"))

inv_cas = now_ns()
cc, cb = http_req("PUT", f"http://{node_ips[maj_a]}:8080/kv/cas-00?cas=cas-v1-00", b"cas-v2-00")
cmp_cas = now_ns()
assert cc == 200, f"majority CAS cas-00 failed: {cc} {cb!r}"
history.append(("cas-00", inv_cas, cmp_cas, "cas", ("cas-v1-00", "cas-v2-00"), "cas_ok"))

inv_ap = now_ns()
ac, ab = http_req("POST", f"http://{node_ips[maj_b]}:8080/append/chaos-set", b"e-maj-1")
cmp_ap = now_ns()
assert ac == 200, f"majority append failed: {ac} {ab!r}"
set_history.append(("chaos-set", inv_ap, cmp_ap, "append", "e-maj-1", "append_ok"))

for nid in survivors:
    c, _ = http_req("POST", f"http://{node_ips[nid]}:8080/checkpoint", b"")
    assert c == 200
time.sleep(1.0)
print("    Majority verified all 16 v1 keys intact, overwrote to v2, updated CAS + Set, and checkpointed to S3")

print(f"==> [Chaos 3/5] Healing L2 partition on node-{victim} -> asserting zero stale reads...")
h_code, h_body = http_req("POST", f"{ctrl_base}/heal/{victim}", b"")
assert h_code == 200, (h_code, h_body)
time.sleep(1.5)

healed_200 = 0
healed_503 = 0
for i, k in enumerate(keys):
    inv = now_ns()
    code, body = http_req("GET", f"http://{node_ips[victim]}:8080/kv/{k}")
    cmp_t = now_ns()
    if code == 200:
        got = body.decode()
        assert got == f"v2-{i:02d}", (
            f"STALE READ VIOLATION on healed node-{victim} for {k}: got {got!r}, expected v2-{i:02d}"
        )
        healed_200 += 1
        history.append((k, inv, cmp_t, "get", got, "get_ok"))
    elif code == 503:
        healed_503 += 1
        history.append((k, inv, cmp_t, "get", None, "rejected"))
    else:
        raise AssertionError(f"unexpected HTTP {code} on healed node-{victim} for {k}: {body!r}")
print(f"    Healed node-{victim} VERIFIED (0 stale reads): forwarded_v2={healed_200}, fenced_503={healed_503}")

print("==> [Chaos 4/5] Injecting S3 HTTP 503 (PUT/GET) & corrupt CRC32C during live scale-out + SIGKILL...")
# 4a. Inject S3 PUT 503 during cold bare-metal node-4 join + Phase 1 drain!
assert http_req("POST", f"{ctrl_base}/s3-fault/fail-put", b"")[0] == 200
assert http_req("POST", f"{ctrl_base}/spawn/4", b"")[0] == 200

put_stats = wait_cond(
    "injected S3 PUT 503 during node-4 drain",
    30.0,
    lambda: (lambda d: d if d.get("injected_put_503s", 0) >= 1 else None)(
        json.loads(http_req("GET", f"{ctrl_base}/s3-fault/stats")[1])
    ),
)
print(f"    Empirically hit S3 PUT 503 during live drain: stats={put_stats}")

assert http_req("POST", f"{ctrl_base}/s3-fault/none", b"")[0] == 200

def check_node4_rebalanced():
    s4 = None
    for nid in (maj_a, maj_b, 4):
        s = fetch_node_cluster(nid)
        if not s:
            return None
        tabs = s.get("tablets", [])
        if not (
            len(tabs) == 16
            and all(t["owner_node"] in (maj_a, maj_b, 4) and t["state"] == "Active" for t in tabs)
            and sum(1 for t in tabs if t["owner_node"] == 4) >= 4
        ):
            return None
        if nid == 4:
            if not s.get("raft", {}).get("is_voter"):
                return None
            s4 = s
    return s4

st4 = wait_cond("node-4 voter promotion & S3 drain retry completion", 35.0, check_node4_rebalanced)
print(f"    node-4 promoted & drain retry SUCCEEDED: voters={st4['raft']['voters']} epoch={st4['topology_epoch']}")

for i, k in enumerate(keys):
    inv = now_ns()
    code, body = http_req("GET", f"http://{node_ips[4]}:8080/kv/{k}")
    cmp_t = now_ns()
    assert code == 200 and body.decode() == f"v2-{i:02d}", (k, code, body)
    history.append((k, inv, cmp_t, "get", body.decode(), "get_ok"))

for nid in (maj_a, maj_b, 4):
    assert http_req("POST", f"http://{node_ips[nid]}:8080/checkpoint", b"")[0] == 200
time.sleep(1.0)

# 4b. Live Bare-Metal KVM vCPU Freeze (`QMP stop` / `QMP cont` = SIGSTOP/SIGCONT)
#     on the active Raft leader while surviving majority fails over, runs a live
#     concurrent CAS race (strictly 1 winner / 1 412 loser) + Set-Append, then thaws!
freeze_target = st4["raft"]["leader_id"]
keep_nodes = [n for n in (maj_a, maj_b, 4) if n != freeze_target]
keep_a, keep_b = keep_nodes[0], keep_nodes[1]
print(f"==> [Chaos 4b/5] Freezing bare-metal KVM leader node-{freeze_target} via QMP stop (vCPU pause)...")
assert http_req("POST", f"{ctrl_base}/pause/{freeze_target}", b"")[0] == 200

def check_freeze_failover():
    for nid in (keep_a, keep_b):
        s = fetch_node_cluster(nid)
        if not s:
            return None
        lid = s.get("raft", {}).get("leader_id")
        tabs = s.get("tablets", [])
        if not (lid in (keep_a, keep_b) and len(tabs) == 16 and all(t["owner_node"] in (keep_a, keep_b) and t["state"] == "Active" for t in tabs)):
            return None
    return True

wait_cond(f"majority {keep_nodes} failover while node-{freeze_target} vCPU frozen", 30.0, check_freeze_failover)

# Live concurrent CAS race on cas-01 (`cas-v1-01` -> `race-A` vs `race-B`) across both live VMs!
def cas_worker(target_nid, new_val):
    inv = now_ns()
    code, body = http_req("PUT", f"http://{node_ips[target_nid]}:8080/kv/cas-01?cas=cas-v1-01", new_val.encode())
    cmp_t = now_ns()
    return (inv, cmp_t, code, new_val, body)

with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
    fa = pool.submit(cas_worker, keep_a, "race-A")
    fb = pool.submit(cas_worker, keep_b, "race-B")
    inv_a, cmp_a, st_a, val_a, body_a = fa.result()
    inv_b, cmp_b, st_b, val_b, body_b = fb.result()

assert (st_a == 200 and st_b == 412) or (st_a == 412 and st_b == 200), (
    f"SPLIT-BRAIN CAS VIOLATION: expected strictly one 200 and one 412, got ({st_a}, {st_b}) bodies=({body_a!r}, {body_b!r})"
)
cas01_winner = val_a if st_a == 200 else val_b
history.append(("cas-01", inv_a, cmp_a, "cas", ("cas-v1-01", val_a), "cas_ok" if st_a == 200 else "cas_failed"))
history.append(("cas-01", inv_b, cmp_b, "cas", ("cas-v1-01", val_b), "cas_ok" if st_b == 200 else "cas_failed"))

inv_fa = now_ns()
fac, fab = http_req("POST", f"http://{node_ips[keep_a]}:8080/append/chaos-set", b"e-during-freeze")
cmp_fa = now_ns()
assert fac == 200, (fac, fab)
set_history.append(("chaos-set", inv_fa, cmp_fa, "append", "e-during-freeze", "append_ok"))

for nid in (keep_a, keep_b):
    assert http_req("POST", f"http://{node_ips[nid]}:8080/checkpoint", b"")[0] == 200
time.sleep(0.8)

# Thaw frozen VM via QMP cont -> immediately probe with stale CAS & GET (MUST NOT accept split-brain!).
assert http_req("POST", f"{ctrl_base}/resume/{freeze_target}", b"")[0] == 200
time.sleep(0.6)
inv_zb = now_ns()
zb_code, zb_body = http_req("PUT", f"http://{node_ips[freeze_target]}:8080/kv/cas-01?cas=cas-v1-01", b"ZOMBIE_CAS")
cmp_zb = now_ns()
assert zb_code != 200, f"QMP-CONT SPLIT-BRAIN: thawed ex-leader node-{freeze_target} accepted stale CAS: {zb_body!r}"
history.append(("cas-01", inv_zb, cmp_zb, "cas", ("cas-v1-01", "ZOMBIE_CAS"), "cas_failed" if zb_code == 412 else "rejected"))
inv_zg = now_ns()
zg_code, zg_body = http_req("GET", f"http://{node_ips[freeze_target]}:8080/kv/cas-01")
cmp_zg = now_ns()
if zg_code == 200:
    assert zg_body.decode() == cas01_winner, f"STALE READ on thawed node-{freeze_target}: {zg_body!r} != {cas01_winner!r}"
    history.append(("cas-01", inv_zg, cmp_zg, "get", zg_body.decode(), "get_ok"))
else:
    assert zg_code == 503, (zg_code, zg_body)
    history.append(("cas-01", inv_zg, cmp_zg, "get", None, "rejected"))
print(f"    QMP vCPU freeze/thaw + concurrent CAS race VERIFIED (winner={cas01_winner}, thawed_cas={zb_code}, thawed_get={zg_code})")

# Scale in fresh bare-metal node-5 to restore 3 active voters {keep_a, keep_b, 5} before S3 GET 503 + SIGKILL!
assert http_req("POST", f"{ctrl_base}/spawn/5", b"")[0] == 200
def check_node5_ready():
    for nid in (keep_a, keep_b, 5):
        s = fetch_node_cluster(nid)
        if not s:
            return None
        tabs = s.get("tablets", [])
        if not (len(tabs) == 16 and all(t["owner_node"] in (keep_a, keep_b, 5) and t["state"] == "Active" for t in tabs)):
            return None
        if nid == 5 and not s.get("raft", {}).get("is_voter"):
            return None
    return True

wait_cond("node-5 voter promotion before S3 GET 503 + SIGKILL", 35.0, check_node5_ready)
for nid in (keep_a, keep_b, 5):
    assert http_req("POST", f"http://{node_ips[nid]}:8080/checkpoint", b"")[0] == 200
time.sleep(0.8)

# 4b-rpo0. Live Bare-Metal `?durable=s3` (HttpDeferredToken + multi-core RSS AP forwarding):
#          1) Must fail closed (503) on S3 PUT 503 with ZERO dirty read.
#          2) Once healed, write a key owned by `keep_a` with `?durable=s3` WITHOUT calling
#             `/checkpoint`, then IMMEDIATELY SIGKILL `keep_a` and prove RPO = 0 recovery!
assert http_req("POST", f"{ctrl_base}/s3-fault/fail-put", b"")[0] == 200
fd_code, fd_body = http_req("PUT", f"http://{node_ips[keep_a]}:8080/kv/bm-dur-fail?durable=s3", b"MUST_NOT_COMMIT")
assert fd_code == 503, f"?durable=s3 must fail closed on S3 PUT 503, got {fd_code} {fd_body!r}"
dg_code, _ = http_req("GET", f"http://{node_ips[keep_a]}:8080/kv/bm-dur-fail")
assert dg_code == 404, f"failed ?durable=s3 must not pollute RAM (got {dg_code})"
assert http_req("POST", f"{ctrl_base}/s3-fault/none", b"")[0] == 200

durable_key = None
for cand_i in range(48):
    ck = f"bm-rpo0-s3-{cand_i:02d}"
    inv_d = now_ns()
    dc, db = http_req("PUT", f"http://{node_ips[keep_a]}:8080/kv/{ck}?durable=s3", b"baremetal-rpo0-ok")
    cmp_d = now_ns()
    assert dc == 200, f"?durable=s3 PUT {ck} failed: {dc} {db!r}"
    history.append((ck, inv_d, cmp_d, "put", "baremetal-rpo0-ok", "put_ok"))
    meta = json.loads(db)
    if meta.get("node") == keep_a:
        durable_key = ck
        break
assert durable_key is not None, f"expected at least one ?durable=s3 key owned by node-{keep_a}"
print(f"    Bare-metal ?durable=s3 VERIFIED on owner node-{keep_a} (key={durable_key}, zero /checkpoint before SIGKILL)")

# 4c. Inject S3 GET 503 BEFORE SIGKILLing active voter keep_a!
assert http_req("POST", f"{ctrl_base}/s3-fault/fail-get", b"")[0] == 200
assert http_req("POST", f"{ctrl_base}/kill/{keep_a}", b"")[0] == 200

get_stats = wait_cond(
    "injected S3 GET 503 during failover hydration",
    25.0,
    lambda: (lambda d: d if d.get("injected_get_503s", 0) >= 2 else None)(
        json.loads(http_req("GET", f"{ctrl_base}/s3-fault/stats")[1])
    ),
)
print(f"    Empirically hit S3 GET 503 during hydration: stats={get_stats}")

for i, k in enumerate(keys):
    inv = now_ns()
    code, body = http_req("GET", f"http://{node_ips[5]}:8080/kv/{k}")
    cmp_t = now_ns()
    assert code != 404, f"SILENT DATA LOSS: {k} returned 404 while S3 hydration was returning 503!"
    if code == 200:
        assert body.decode() == f"v2-{i:02d}", (k, body)
        history.append((k, inv, cmp_t, "get", body.decode(), "get_ok"))
    else:
        history.append((k, inv, cmp_t, "get", None, "rejected"))

# 4d. Switch to corrupt CRC32C payload on S3 GET!
assert http_req("POST", f"{ctrl_base}/s3-fault/corrupt-get", b"")[0] == 200
corrupt_stats = wait_cond(
    "injected corrupt CRC32C S3 payload",
    20.0,
    lambda: (lambda d: d if d.get("injected_corrupts", 0) >= 1 else None)(
        json.loads(http_req("GET", f"{ctrl_base}/s3-fault/stats")[1])
    ),
)
print(f"    Empirically hit corrupt CRC32C S3 payload: stats={corrupt_stats}")

for i, k in enumerate(keys):
    inv = now_ns()
    code, body = http_req("GET", f"http://{node_ips[5]}:8080/kv/{k}")
    cmp_t = now_ns()
    assert code != 404, f"SILENT DATA LOSS: {k} returned 404 after corrupt CRC32C S3 payload!"
    if code == 200:
        assert body.decode() == f"v2-{i:02d}", (k, body)
        history.append((k, inv, cmp_t, "get", body.decode(), "get_ok"))
    else:
        history.append((k, inv, cmp_t, "get", None, "rejected"))

# 4e. Heal S3 -> all 16 tablets must retry hydration and recover 100% of v2 + CAS + Set keys!
assert http_req("POST", f"{ctrl_base}/s3-fault/none", b"")[0] == 200

def check_post_s3_heal():
    last = None
    for nid in (keep_b, 5):
        s = fetch_node_cluster(nid)
        if not s:
            return None
        tabs = s.get("tablets", [])
        if not (len(tabs) == 16 and all(t["owner_node"] in (keep_b, 5) and t["state"] == "Active" for t in tabs)):
            return None
        last = s
    return last

wait_cond("S3 hydration retry convergence onto {keep_b, 5}", 30.0, check_post_s3_heal)
for i, k in enumerate(keys):
    inv = now_ns()
    code, body = http_req("GET", f"http://{node_ips[5]}:8080/kv/{k}")
    cmp_t = now_ns()
    assert code == 200 and body.decode() == f"v2-{i:02d}", (k, code, body)
    history.append((k, inv, cmp_t, "get", body.decode(), "get_ok"))

for ck, exp in (("cas-00", "cas-v2-00"), ("cas-01", cas01_winner)):
    inv = now_ns()
    code, body = http_req("GET", f"http://{node_ips[5]}:8080/kv/{ck}")
    cmp_t = now_ns()
    assert code == 200 and body.decode() == exp, (ck, code, body, exp)
    history.append((ck, inv, cmp_t, "get", body.decode(), "get_ok"))

inv_dr = now_ns()
dr_code, dr_body = http_req("GET", f"http://{node_ips[5]}:8080/kv/{durable_key}")
cmp_dr = now_ns()
assert dr_code == 200 and dr_body == b"baremetal-rpo0-ok", (
    f"RPO=0 VIOLATION: ?durable=s3 key {durable_key} lost after SIGKILL of node-{keep_a}: {dr_code} {dr_body!r}"
)
history.append((durable_key, inv_dr, cmp_dr, "get", dr_body.decode(), "get_ok"))
print(f"    Bare-metal ?durable=s3 RPO=0 failover VERIFIED: {durable_key} survived immediate SIGKILL of node-{keep_a}!")

inv_sr = now_ns()
sr_code, sr_body = http_req("GET", f"http://{node_ips[5]}:8080/kv/chaos-set")
cmp_sr = now_ns()
assert sr_code == 200, (sr_code, sr_body)
elems = [e for e in sr_body.decode().split(",") if e]
assert set(elems) == {"e-init-0", "e-init-1", "e-maj-1", "e-during-freeze"}, elems
set_history.append(("chaos-set", inv_sr, cmp_sr, "read", elems, "read_ok"))
print("    S3 503 + corrupt CRC32C fail-closed retry VERIFIED: 0 bogus 404s, 16/16 KV + 2/2 CAS + 4/4 Set intact")

print("==> [Chaos 5/5] Verifying Wing-Gong CAS/KV linearizability + Set monotonicity + fast ACPI S5 shutdown...")
checked_ops = check_wing_gong_linearizability(history)
checked_set_ops = check_set_monotonicity(set_history)
print(f"    Wing-Gong linearizability ({checked_ops} ops) + Set monotonicity ({checked_set_ops} ops) VERIFIED!")

qmp_path = os.path.join(work_dir, "pids", "node-5.qmp")
pid5 = int(open(os.path.join(work_dir, "pids", "node-5.pid")).read().strip())
t_pwr = time.time()
qs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
qs.settimeout(3.0)
qs.connect(qmp_path)
_ = qs.recv(4096)
qs.sendall(b'{"execute":"qmp_capabilities"}\n')
_ = qs.recv(4096)
qs.sendall(b'{"execute":"system_powerdown"}\n')
_ = qs.recv(4096)
qs.close()

exited_s = None
while time.time() - t_pwr < 5.0:
    try:
        os.kill(pid5, 0)
    except ProcessLookupError:
        exited_s = time.time() - t_pwr
        break
    try:
        if ") Z " in open(f"/proc/{pid5}/stat").read():
            exited_s = time.time() - t_pwr
            break
    except FileNotFoundError:
        exited_s = time.time() - t_pwr
        break
    time.sleep(0.05)

log5 = open(os.path.join(work_dir, "logs", "node-5.serial.log"), errors="replace").read()
assert exited_s is not None, f"node-5 did not power off within 5s after ACPI powerdown:\n{log5[-800:]}"
assert "clean ACPI/PSCI shutdown complete -> power off" in log5, log5[-800:]
print(f"    Fast ACPI S5 shutdown VERIFIED: node-5 powered off cleanly in {exited_s*1000:.0f} ms!")
print("==> GLOMMIO_METAL_CLUSTER_QEMU_CHAOS_PASS")
PY
    exit 0
fi

# ---------------------------------------------------------------------------
# Automated --smoke verification:
#   Phase 1: Verify 3-node Raft leader election, admin port isolation, & UI state
#   Phase 2: Write 16 keys across all 16 tablets + checkpoint to S3
#   Phase 3: SIGKILL node-2 -> verify SWIM quarantine, Raft failover, S3 hydration,
#            and zero data loss on all 16 keys
#   Phase 4: Boot cold node-4 (learner) -> verify SWIM join, Raft InstallSnapshot,
#            voter promotion [1, 3, 4], two-phase S3 drain rebalance, & live KV reads
# ---------------------------------------------------------------------------
python3 - "$UI_PORT" "$ADMIN_MODE" "$ADMIN_PORT" "$ADMIN_PREFIX" "$WORK_DIR" "$MQ_NET" "$SMP_CORES" "$BIN_NAME" <<'PY'
import json, os, re, signal, subprocess, sys, time, urllib.error, urllib.request

ui_port = int(sys.argv[1])
admin_mode = sys.argv[2]
admin_port = int(sys.argv[3])
admin_prefix = sys.argv[4].rstrip("/")
work_dir = sys.argv[5]
mq_net = int(sys.argv[6]) == 1
smp_cores = int(sys.argv[7])
bin_name = sys.argv[8]
is_ticker = bin_name == "glommio-metal-ticker-node"
obs_base = f"http://127.0.0.1:{ui_port}"

def http_req(method: str, url: str, body: bytes | None = None, timeout: float = 4.0):
    req = urllib.request.Request(url, data=body, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

def wait_for(desc: str, timeout_s: float, pred):
    deadline = time.time() + timeout_s
    last = None
    while time.time() < deadline:
        try:
            st = json.loads(http_req("GET", f"{obs_base}/api/state")[1])
            last = st
            res = pred(st)
            if res:
                return res
        except Exception as exc:
            last = str(exc)
        time.sleep(0.35)
    for nid in (1, 3, 4):
        try:
            _, b = http_req("GET", f"http://10.0.42.{10 + nid}:{admin_port}{admin_prefix}/cluster", timeout=2.0)
            s = json.loads(b)
            print(
                f"=== node-{nid} cluster === raft={s.get('raft')} topo_ep={s.get('topology_epoch')} "
                f"net=({s.get('net_rx_packets')}/{s.get('net_tx_packets')}/{s.get('net_tx_drops')}) "
                f"members={[(m['node_id'], m['status'], m['phi']) for m in s.get('members', [])]}",
                file=sys.stderr,
            )
            for ev in s.get("events", [])[-30:]:
                print(f"  [{ev['uptime_ms']}ms] ({ev['kind']}) {ev['message']}", file=sys.stderr)
        except Exception as exc:
            print(f"=== node-{nid} cluster err: {exc} ===", file=sys.stderr)
    for logname in ("infra.log", "node-3.serial.log", "node-4.serial.log", "observer.log"):
        lp = os.path.join(work_dir, "logs", logname)
        if os.path.isfile(lp):
            print(f"=== {logname} ===", file=sys.stderr)
            print(open(lp, errors="replace").read()[-2500:], file=sys.stderr)
    raise AssertionError(f"timed out waiting for {desc}; last state={json.dumps(last)[:600]}")

print("==> [Smoke 1/5] Waiting for 3-node Raft leader election & observer discovery...")
st1 = wait_for(
    "3 online nodes with Raft leader",
    20.0,
    lambda s: s
    if s.get("leader_id") in (1, 2, 3)
    and len([n for n in s.get("nodes", []) if n.get("online")]) == 3
    and len(s.get("tablets", [])) == 16
    else None,
)
print(
    f"    Leader=node-{st1['leader_id']} term={st1['raft_term']} voters={st1['raft_voters']} "
    f"epoch={st1['topology_epoch']} tablets={len(st1['tablets'])} mq={mq_net} bin={bin_name}"
)

if mq_net and smp_cores >= 2:
    for nid in (1, 2, 3):
        log_txt = open(os.path.join(work_dir, "logs", f"node-{nid}.serial.log"), errors="replace").read()
        expected_topo = f"mode=mq-per-core net_q={smp_cores} nvme_q={smp_cores}"
        assert expected_topo in log_txt, f"node-{nid} missing '{expected_topo}' in serial log:\n{log_txt[-1200:]}"
    print(f"    Multi-queue RSS + per-core NVMe topology VERIFIED across nodes [1, 2, 3]: mode=mq-per-core net_q={smp_cores} nvme_q={smp_cores}")

# Verify dedicated admin port isolation (app port :8080 must NOT expose admin routes).
if admin_mode == "dedicated":
    code_app, _ = http_req("GET", f"http://10.0.42.11:8080{admin_prefix}/cluster")
    code_adm, _ = http_req("GET", f"http://10.0.42.11:{admin_port}{admin_prefix}/cluster")
    code_met, met_body = http_req("GET", f"http://10.0.42.11:{admin_port}{admin_prefix}/metrics")
    assert code_app == 404, f"expected 404 on app port :8080{admin_prefix}/cluster, got {code_app}"
    assert code_adm == 200, f"expected 200 on admin port :{admin_port}{admin_prefix}/cluster, got {code_adm}"
    assert code_met == 200 and b"glommio_raft_term" in met_body, (code_met, met_body[:200])
    print(f"    Admin isolation VERIFIED: :8080{admin_prefix}/cluster -> 404, :{admin_port}{admin_prefix}/cluster -> 200")

# Verify observer UI HTML is served cleanly.
ui_code, ui_body = http_req("GET", f"{obs_base}/")
assert ui_code == 200 and b"Glommio Bare-Metal Cluster" in ui_body

node_ips = {1: "10.0.42.11", 2: "10.0.42.12", 3: "10.0.42.13", 4: "10.0.42.14"}
kv_expected = {}
ticker_syms = ["AAPL", "NVDA", "MSFT", "AMZN", "GOOG", "META", "TSLA", "AVGO", "JPM", "LLY"]

def kv_put_via_node1(key: str, val: str):
    for attempt in range(8):
        try:
            code, body = http_req("PUT", f"http://{node_ips[1]}:8080/kv/{key}", val.encode())
            if code == 200:
                return json.loads(body)
            assert code != 409, f"expected transparent forwarding on node-1, got 409 for {key}: {body!r}"
        except AssertionError:
            raise
        except Exception:
            pass
        time.sleep(0.25)
    raise AssertionError(f"failed to PUT /kv/{key} via node-1")

def kv_get_via_any(key: str, active_nodes):
    for attempt in range(16):
        for nid in active_nodes:
            ip = node_ips[nid]
            try:
                code, body = http_req("GET", f"http://{ip}:8080/kv/{key}")
                if code == 200:
                    return body.decode()
            except Exception:
                continue
        time.sleep(0.3)
    raise AssertionError(f"failed to GET /kv/{key} across {active_nodes}")

def ticker_trade_via_node1(sym: str):
    for attempt in range(8):
        try:
            code, body = http_req("POST", f"http://{node_ips[1]}:8080/api/trade/{sym}", b"")
            if code == 200:
                return json.loads(body)
            assert code != 409, f"expected transparent forwarding on node-1, got 409 for {sym}: {body!r}"
        except AssertionError:
            raise
        except Exception:
            pass
        time.sleep(0.25)
    raise AssertionError(f"failed to POST /api/trade/{sym} via node-1")

def ticker_quote_via_node(sym: str, nid: int):
    for attempt in range(16):
        try:
            code, body = http_req("GET", f"http://{node_ips[nid]}:8080/api/quote/{sym}")
            if code == 200:
                return json.loads(body)
        except Exception:
            pass
        time.sleep(0.25)
    raise AssertionError(f"failed to GET /api/quote/{sym} via node-{nid}")

if is_ticker:
    print("==> [Smoke 2/5] Verifying Ticker UI + sending 10 symbol trades to node-1 (transparent forwarding) + S3 checkpoint...")
    t_code, t_html = http_req("GET", f"http://{node_ips[1]}:8080/")
    assert t_code == 200 and b"Clustered Top-10 Ticker" in t_html, (t_code, t_html[:120])
    forwarded_owners = set()
    for sym in ticker_syms:
        res = ticker_trade_via_node1(sym)
        assert res.get("trades", 0) >= 1, res
        forwarded_owners.add(res.get("owner_node"))
    assert len(forwarded_owners) >= 2, f"expected ticker trades across multiple owners, got {forwarded_owners}"
    print(f"    Transparent cross-node + intra-node ticker forwarding VERIFIED: owners={sorted(forwarded_owners)}")
else:
    print("==> [Smoke 2/5] Writing 16 KV keys directly to node-1 (testing transparent cross-node + intra-node HTTP forwarding) + checkpointing to S3...")
    forwarded_owners = set()
    for i in range(16):
        k = f"smoke-key-{i:02d}"
        v = f"baremetal-val-{i:02d}"
        res = kv_put_via_node1(k, v)
        forwarded_owners.add(res.get("node"))
        kv_expected[k] = v
    assert len(forwarded_owners) >= 2, f"expected transparent forwarding to hit multiple owners, got {forwarded_owners}"
    print(f"    Transparent cross-node HTTP forwarding VERIFIED: all 16 PUTs sent to node-1 served by owners={sorted(forwarded_owners)}")

# Trigger explicit S3 checkpoint via observer endpoint.
cp_code, cp_body = http_req("POST", f"{obs_base}/api/checkpoint", b"")
assert cp_code == 200, (cp_code, cp_body)

min_s3_objs = 5 if is_ticker else 6
st2 = wait_for(
    "S3 snapshots uploaded and visible in observer",
    15.0,
    lambda s: s if len(s.get("s3_objects", [])) >= min_s3_objs else None,
)
print(f"    S3 bucket '{st2['s3_bucket']}' now holds {len(st2['s3_objects'])} CRC32C tablet snapshots")

print("==> [Smoke 3/5] SIGKILL node-2 -> verifying SWIM quarantine, Raft failover, & S3 hydration...")
kill_code, kill_body = http_req("POST", f"{obs_base}/api/control/kill/2", b"")
assert kill_code == 200, (kill_code, kill_body)

st3 = wait_for(
    "all 16 tablets re-assigned to live nodes {1, 3} with zero Hydrating",
    25.0,
    lambda s: s
    if s.get("leader_id") in (1, 3)
    and len(s.get("tablets", [])) == 16
    and all(t["owner_node"] in (1, 3) and t["state"] == "Active" for t in s["tablets"])
    else None,
)
owners_after_kill = {}
for t in st3["tablets"]:
    owners_after_kill[t["owner_node"]] = owners_after_kill.get(t["owner_node"], 0) + 1
print(
    f"    Failover COMPLETE: leader=node-{st3['leader_id']} epoch={st3['topology_epoch']} "
    f"tablet_distribution={owners_after_kill}"
)

if is_ticker:
    for sym in ticker_syms:
        q = ticker_quote_via_node(sym, 1)
        assert q.get("trades", 0) >= 1, f"trade count lost after failover for {sym}: {q}"
    print("    Zero data loss VERIFIED on all 10 ticker symbols (hydrated from S3 onto surviving bare-metal VMs)")
else:
    for k, expected in kv_expected.items():
        got = kv_get_via_any(k, (1, 3))
        assert got == expected, f"data mismatch after failover for {k}: got {got!r}, expected {expected!r}"
    print("    Zero data loss VERIFIED on all 16 KV keys (hydrated from S3 onto surviving bare-metal VMs)")

print("==> [Smoke 4/5] Booting cold node-4 (learner) -> verifying InstallSnapshot, promotion, & S3 drain rebalance...")
sp_code, sp_body = http_req("POST", f"{obs_base}/api/control/spawn/4", b"")
assert sp_code == 200, (sp_code, sp_body)

st4 = wait_for(
    "node-4 promoted to Raft voter [1, 3, 4] and hosting balanced Active tablets",
    35.0,
    lambda s: s
    if 4 in s.get("raft_voters", [])
    and 2 not in s.get("raft_voters", [])
    and len(s.get("tablets", [])) == 16
    and all(t["owner_node"] in (1, 3, 4) and t["state"] == "Active" for t in s["tablets"])
    and sum(1 for t in s["tablets"] if t["owner_node"] == 4) >= 4
    else None,
)
owners_after_join = {}
for t in st4["tablets"]:
    owners_after_join[t["owner_node"]] = owners_after_join.get(t["owner_node"], 0) + 1
print(
    f"    Scale-out COMPLETE: leader=node-{st4['leader_id']} voters={st4['raft_voters']} "
    f"epoch={st4['topology_epoch']} tablet_distribution={owners_after_join}"
)

if is_ticker:
    for sym in ticker_syms:
        q = ticker_quote_via_node(sym, 4)
        assert q.get("trades", 0) >= 1, f"trade count lost after rebalance for {sym}: {q}"
    # Send live trades & reads directly to node-4 so multi-queue RSS + per-core NVMe WAL run on every core.
    for sym in ticker_syms:
        code, body = http_req("POST", f"http://{node_ips[4]}:8080/api/trade/{sym}", b"")
        assert code == 200, (sym, code, body)
    print("    All 10 ticker symbols VERIFIED (reads + live trades) via node-4 after two-phase S3 drain rebalance!")
else:
    for k, expected in kv_expected.items():
        got = kv_get_via_any(k, (4,))
        assert got == expected, f"data mismatch after node-4 rebalance for {k}: got {got!r}, expected {expected!r}"
    # Write 16 fresh keys via node-4 so core 0 and AP cores exercise their disjoint per-core NVMe WAL queues.
    for j in range(16):
        code, body = http_req("PUT", f"http://{node_ips[4]}:8080/kv/node4-wal-{j:02d}", f"v{j}".encode())
        assert code == 200, (j, code, body)
    print("    All 16 KV keys + 16 live node-4 writes VERIFIED via node-4 after two-phase S3 drain rebalance!")
print(f"    Observer captured {len(st4['s3_history'])} S3 ops and {len(st4['timeline'])} cluster timeline events")

print("==> [Smoke 5/5] Sending ACPI system_powerdown via QMP to node-4 -> verifying fast S5 graceful shutdown...")
import socket as _sock
qmp_path = os.path.join(work_dir, "pids", "node-4.qmp")
pid4 = int(open(os.path.join(work_dir, "pids", "node-4.pid")).read().strip())
t_pwr = time.time()
qs = _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM)
qs.settimeout(3.0)
qs.connect(qmp_path)
_ = qs.recv(4096)
qs.sendall(b'{"execute":"qmp_capabilities"}\n')
_ = qs.recv(4096)
qs.sendall(b'{"execute":"system_powerdown"}\n')
_ = qs.recv(4096)
qs.close()

exited_s = None
while time.time() - t_pwr < 5.0:
    try:
        os.kill(pid4, 0)
    except ProcessLookupError:
        exited_s = time.time() - t_pwr
        break
    # Also check zombie state (/proc/<pid>/stat state == 'Z') because spawn-vm.sh parent may not have reaped yet.
    try:
        stat = open(f"/proc/{pid4}/stat").read()
        if ") Z " in stat:
            exited_s = time.time() - t_pwr
            break
    except FileNotFoundError:
        exited_s = time.time() - t_pwr
        break
    time.sleep(0.05)

log4 = open(os.path.join(work_dir, "logs", "node-4.serial.log"), errors="replace").read()
assert exited_s is not None, f"node-4 did not power off within 5s after ACPI system_powerdown; log tail:\n{log4[-800:]}"
assert "ACPI power button pressed" in log4, f"missing ACPI power button log in node-4:\n{log4[-800:]}"
assert "clean ACPI/PSCI shutdown complete -> power off" in log4, f"missing clean S5 poweroff log in node-4:\n{log4[-800:]}"
rss_line = next((ln.strip() for ln in log4.splitlines() if "RSS summary:" in ln), "")
if mq_net and smp_cores >= 2:
    assert f"mode=mq-per-core net_q={smp_cores} nvme_q={smp_cores}" in log4, f"node-4 missing mq-per-core:\n{log4[-1000:]}"
    core_matches = re.findall(r"core(\d+)\(rx=(\d+),tx=(\d+),app=(\d+),fwd_l=(\d+),fwd_r=(\d+),wal=(\d+)\)", rss_line)
    assert len(core_matches) == smp_cores, f"expected {smp_cores} cores in RSS summary, got: {rss_line}"
    c0_rx, c0_app, c0_wal = int(core_matches[0][1]), int(core_matches[0][3]), int(core_matches[0][6])
    ap_rx = sum(int(m[1]) for m in core_matches[1:])
    ap_app = sum(int(m[3]) for m in core_matches[1:])
    ap_wal = sum(int(m[6]) for m in core_matches[1:])
    assert c0_rx > 0 and ap_rx > 0, f"expected live RX packets on core0 AND AP cores, got {rss_line}"
    assert c0_app > 0 and ap_app > 0, f"expected live HTTP requests on core0 AND AP cores, got {rss_line}"
    assert c0_wal > 0 and ap_wal > 0, f"expected disjoint per-core NVMe WAL writes on core0 AND AP cores, got {rss_line}"
    total_shards = 3 * smp_cores
    min_node_tablets = smp_cores * (16 // total_shards)
    max_node_tablets = smp_cores * ((16 + total_shards - 1) // total_shards)
    assert all(min_node_tablets <= cnt <= max_node_tablets for cnt in owners_after_join.values()), (
        f"expected balanced {smp_cores}-shard distribution {{{min_node_tablets}..{max_node_tablets}}}, got {owners_after_join}"
    )
    print(f"    Multi-core RSS + per-core NVMe WAL VERIFIED on node-4: {rss_line}")
print(f"    Fast ACPI S5 shutdown VERIFIED: node-4 flushed state and powered off cleanly in {exited_s*1000:.0f} ms!")
print("==> GLOMMIO_METAL_CLUSTER_QEMU_SMOKE_PASS")
PY
