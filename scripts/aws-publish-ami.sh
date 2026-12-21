#!/usr/bin/env bash
# Builds the release bare-metal UEFI cluster node unikernel (without qemu-exit),
# packages a 1 GiB sparse GPT+FAT32 disk image, uploads non-zero 512 KiB blocks
# via AWS EBS Direct APIs, and registers a UEFI+ENA+IMDSv2 EC2 AMI.
#
# Zero secrets are stored in this script. Authenticate first with `aws login`.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_TAG="${PROJECT_TAG:-glommio-metal-cluster}"
REGION="${AWS_REGION:-$(aws configure get region 2>/dev/null || echo eu-north-1)}"
ARCH="${ARCH:-x86_64}"
case "$ARCH" in
    x86_64|amd64)
        AWS_ARCH="x86_64"
        TARGET="x86_64-unknown-uefi"
        BOOT_NAME="BOOTX64.EFI"
        ;;
    arm64|aarch64)
        AWS_ARCH="arm64"
        TARGET="aarch64-unknown-uefi"
        BOOT_NAME="BOOTAA64.EFI"
        ;;
    *)
        echo "error: unsupported ARCH='$ARCH' (use x86_64 or arm64)" >&2
        exit 1
        ;;
esac

EFI_BIN="$ROOT_DIR/crates/metal-node/target/$TARGET/release/${BIN_NAME:-glommio-metal-cluster-node}.efi"
IMG_PATH="$ROOT_DIR/dist/${BIN_NAME:-glommio-metal-cluster-node}-${AWS_ARCH}-1g.img"

command -v aws >/dev/null 2>&1 || { echo "error: aws CLI v2 not found" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "error: python3 not found" >&2; exit 1; }

echo "==> Verifying AWS CLI session (region=$REGION)"
aws sts get-caller-identity --output table >/dev/null

echo "==> Building release UEFI cluster node (bin=${BIN_NAME:-glommio-metal-cluster-node}, without qemu-exit) for $TARGET"
(cd "$ROOT_DIR/crates/metal-node" && cargo build --release --target "$TARGET" --bin "${BIN_NAME:-glommio-metal-cluster-node}")

echo "==> Packaging 1 GiB sparse UEFI GPT + FAT32 disk image ($BOOT_NAME)"
python3 "$ROOT_DIR/scripts/make-uefi-gpt-img.py" "$EFI_BIN" "$IMG_PATH" 1024 "$BOOT_NAME"

STAMP="$(date -u +%Y%m%d-%H%M%S)"
DESC="$PROJECT_TAG UEFI bare-metal cluster node ($STAMP)"

echo "==> Starting 1 GiB EBS Direct snapshot in $REGION"
SNAP_ID="$(aws ebs start-snapshot \
    --region "$REGION" \
    --volume-size 1 \
    --description "$DESC" \
    --tags "Key=Project,Value=$PROJECT_TAG" "Key=Name,Value=$PROJECT_TAG-$STAMP" \
    --query SnapshotId --output text)"
echo "    SnapshotId: $SNAP_ID"

echo "==> Uploading non-zero 512 KiB blocks to $SNAP_ID"
CHANGED_BLOCKS="$(python3 - "$IMG_PATH" "$SNAP_ID" "$REGION" <<'PY'
import base64, hashlib, os, subprocess, sys, tempfile

img_path, snap_id, region = sys.argv[1], sys.argv[2], sys.argv[3]
BLOCK = 512 * 1024
ZERO = bytes(BLOCK)
changed = 0

with tempfile.NamedTemporaryFile(delete=False) as tmp:
    tmp_path = tmp.name

try:
    with open(img_path, "rb") as f:
        idx = 0
        while True:
            data = f.read(BLOCK)
            if not data:
                break
            if len(data) < BLOCK:
                data = data + bytes(BLOCK - len(data))
            if data != ZERO:
                checksum = base64.b64encode(hashlib.sha256(data).digest()).decode()
                with open(tmp_path, "wb") as bf:
                    bf.write(data)
                subprocess.run(
                    [
                        "aws", "ebs", "put-snapshot-block",
                        "--region", region,
                        "--snapshot-id", snap_id,
                        "--block-index", str(idx),
                        "--block-data", tmp_path,
                        "--data-length", str(BLOCK),
                        "--checksum", checksum,
                        "--checksum-algorithm", "SHA256",
                    ],
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
                changed += 1
            idx += 1
finally:
    if os.path.exists(tmp_path):
        os.unlink(tmp_path)

print(changed)
PY
)"
echo "    Uploaded $CHANGED_BLOCKS non-zero 512 KiB blocks"

echo "==> Completing snapshot $SNAP_ID"
aws ebs complete-snapshot \
    --region "$REGION" \
    --snapshot-id "$SNAP_ID" \
    --changed-blocks-count "$CHANGED_BLOCKS" >/dev/null

aws ec2 wait snapshot-completed --region "$REGION" --snapshot-ids "$SNAP_ID"

AMI_NAME="${PROJECT_TAG}-${AWS_ARCH}-${STAMP}"
echo "==> Registering $AWS_ARCH UEFI + ENA + IMDSv2 AMI: $AMI_NAME"
AMI_ID="$(aws ec2 register-image \
    --region "$REGION" \
    --name "$AMI_NAME" \
    --description "$DESC ($AWS_ARCH)" \
    --architecture "$AWS_ARCH" \
    --virtualization-type hvm \
    --boot-mode uefi \
    --ena-support \
    --imds-support v2.0 \
    --root-device-name /dev/xvda \
    --block-device-mappings "DeviceName=/dev/xvda,Ebs={SnapshotId=$SNAP_ID,VolumeSize=1,VolumeType=gp3,DeleteOnTermination=true}" \
    --tag-specifications "ResourceType=image,Tags=[{Key=Project,Value=$PROJECT_TAG},{Key=Name,Value=$AMI_NAME},{Key=Arch,Value=$AWS_ARCH}]" \
    --query ImageId --output text)"

echo "==> Published AMI: $AMI_ID (region=$REGION, snapshot=$SNAP_ID)"
echo "    Next step: ./scripts/aws-cluster-up.sh"
