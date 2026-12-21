#!/usr/bin/env bash
# Launches the local Flink-style glommio-cluster-observer Web UI against a live
# AWS EC2 bare-metal Glommio cluster by auto-discovering running EC2 instances
# and the cluster S3 checkpoint bucket via AWS CLI v2.
#
# Zero secrets are stored in this script. Authenticate first with `aws login`.
#
# Usage:
#   ./scripts/aws-observer.sh                   # auto-discovers cluster & binds 127.0.0.1:9090
#   ./scripts/aws-observer.sh --port 9091       # pick an explicit local port
#   ./scripts/aws-observer.sh --private         # connect via private VPC IPs (inside VPC/VPN)
#
# Environment overrides (all optional):
#   AWS_REGION     - AWS region (default: aws CLI region or eu-north-1)
#   CLUSTER_NAME   - EC2 Cluster tag value (default: metal-aws-demo)
#   PROJECT_TAG    - EC2 Project tag value (default: glommio-metal-cluster)
#   S3_BUCKET      - explicit S3 checkpoint bucket name
#   ADMIN_PORT     - node admin HTTP port (default: 9644)
#   ADMIN_PREFIX   - node admin route prefix (default: /_glommio)
#   UI_PORT        - local Web UI port (default: 9090)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_TAG="${PROJECT_TAG:-glommio-metal-cluster}"
CLUSTER_NAME="${CLUSTER_NAME:-metal-aws-demo}"
REGION="${AWS_REGION:-$(aws configure get region 2>/dev/null || echo eu-north-1)}"
ADMIN_PORT="${ADMIN_PORT:-9644}"
ADMIN_PREFIX="${ADMIN_PREFIX:-/_glommio}"
UI_PORT="${UI_PORT:-9090}"
EXPLICIT_PORT=0
USE_PRIVATE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --port)
            UI_PORT="$2"
            EXPLICIT_PORT=1
            shift 2
            ;;
        --region)
            REGION="$2"
            shift 2
            ;;
        --cluster)
            CLUSTER_NAME="$2"
            shift 2
            ;;
        --admin-port)
            ADMIN_PORT="$2"
            shift 2
            ;;
        --admin-prefix)
            ADMIN_PREFIX="$2"
            shift 2
            ;;
        --private)
            USE_PRIVATE=1
            shift
            ;;
        -h|--help)
            sed -n '2,20p' "$0"
            exit 0
            ;;
        *)
            echo "error: unknown option '$1' (try --help)" >&2
            exit 1
            ;;
    esac
done

command -v aws >/dev/null 2>&1 || { echo "error: aws CLI v2 not found" >&2; exit 1; }

ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
BUCKET_NAME="${S3_BUCKET:-${PROJECT_TAG}-${ACCOUNT_ID}-${REGION}}"

echo "==> Discovering live AWS cluster '$CLUSTER_NAME' in $REGION..."
mapfile -t NODE_LINES < <(aws ec2 describe-instances \
    --region "$REGION" \
    --filters \
        "Name=tag:Project,Values=$PROJECT_TAG" \
        "Name=tag:Cluster,Values=$CLUSTER_NAME" \
        "Name=instance-state-name,Values=pending,running" \
    --query "Reservations[].Instances[].[InstanceId,Placement.AvailabilityZone,PrivateIpAddress,PublicIpAddress]" \
    --output text)

SEEDS=()
for line in "${NODE_LINES[@]}"; do
    read -r iid az priv pub <<< "$line"
    [[ -z "$iid" || "$iid" == "None" ]] && continue
    if [[ "$USE_PRIVATE" -eq 1 || -z "${pub:-}" || "$pub" == "None" ]]; then
        ip="$priv"
    else
        ip="$pub"
    fi
    [[ -z "$ip" || "$ip" == "None" ]] && continue
    SEEDS+=("http://${ip}:${ADMIN_PORT}")
    echo "    $iid ($az): private=${priv} public=${pub:-none} -> http://${ip}:${ADMIN_PORT}"
done

if [[ "${#SEEDS[@]}" -eq 0 ]]; then
    echo "error: no running EC2 instances found for Project=$PROJECT_TAG Cluster=$CLUSTER_NAME in $REGION" >&2
    echo "       run ./scripts/aws-cluster-up.sh first" >&2
    exit 1
fi

SEED_CSV="$(IFS=,; echo "${SEEDS[*]}")"

# Auto-pick a free localhost port if default 9090 is busy and --port was not explicitly set.
if [[ "$EXPLICIT_PORT" -eq 0 ]] && command -v python3 >/dev/null 2>&1; then
    SELECTED_PORT="$(python3 - "$UI_PORT" <<'PY'
import socket, sys
start = int(sys.argv[1])
for p in range(start, start + 20):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", p))
        print(p)
        sys.exit(0)
    except OSError:
        pass
    finally:
        s.close()
print(start)
PY
)"
    if [[ "$SELECTED_PORT" != "$UI_PORT" ]]; then
        echo "==> Port $UI_PORT is in use; switching observer Web UI to port $SELECTED_PORT"
        UI_PORT="$SELECTED_PORT"
    fi
fi

OBSERVER_BIN="$ROOT_DIR/target/release/glommio-cluster-observer"
if [[ ! -x "$OBSERVER_BIN" ]]; then
    echo "==> Building glommio-cluster-observer (release)..."
    (cd "$ROOT_DIR" && cargo build --release -p glommio-cluster-observer)
fi

echo "==> Starting Flink-style Observer UI on http://127.0.0.1:${UI_PORT}"
echo "    Bucket: s3://${BUCKET_NAME} (${REGION})"
exec "$OBSERVER_BIN" \
    --listen "127.0.0.1:${UI_PORT}" \
    --seeds "$SEED_CSV" \
    --admin-prefix "$ADMIN_PREFIX" \
    --s3-endpoint "https://s3.${REGION}.amazonaws.com" \
    --s3-bucket "$BUCKET_NAME" \
    --s3-region "$REGION" \
    --aws-region "$REGION" \
    --aws-cluster-tag "$CLUSTER_NAME"
