#!/usr/bin/env bash
# Launches a 3-node bare-metal Glommio cluster across 3 Availability Zones on AWS EC2 Nitro
# with a private S3 snapshot bucket, least-privilege IAM instance profile (IMDSv2),
# internal SWIM/Raft/Admin Security Group rules, and deterministic seed peering.
#
# Zero secrets are stored in this script. Authenticate first with `aws login`.
#
# Environment overrides (all optional):
#   AWS_REGION     - target region (default: aws CLI region or eu-north-1)
#   INSTANCE_TYPE  - EC2 type (default: t3.small; try c7g.medium for Graviton or i4i.large for NVMe)
#   USE_SPOT       - 1 for Spot (default), 0 for On-Demand
#   PUBLIC_ACCESS  - 1 to attach Elastic IPs locked to ALLOW_CIDR (default), 0 for private-only
#   ALLOW_CIDR     - operator IP CIDR for :8080 and :9644 (default: auto-detected <your-ip>/32)
#   CLUSTER_NAME   - cluster name tag & S3 prefix (default: metal-aws-demo)
#   ADMIN_PREFIX   - configurable admin route prefix (default: /_glommio)
#   PROJECT_TAG    - resource tag for clean teardown (default: glommio-metal-cluster)
set -euo pipefail

PROJECT_TAG="${PROJECT_TAG:-glommio-metal-cluster}"
CLUSTER_NAME="${CLUSTER_NAME:-metal-aws-demo}"
REGION="${AWS_REGION:-$(aws configure get region 2>/dev/null || echo eu-north-1)}"
INSTANCE_TYPE="${INSTANCE_TYPE:-t3.small}"
USE_SPOT="${USE_SPOT:-1}"
PUBLIC_ACCESS="${PUBLIC_ACCESS:-1}"
ADMIN_PORT="${ADMIN_PORT:-9644}"
ADMIN_PREFIX="${ADMIN_PREFIX:-/_glommio}"
SG_NAME="${PROJECT_TAG}-sg"
ROLE_NAME="${PROJECT_TAG}-node-role"
PROFILE_NAME="${PROJECT_TAG}-node-profile"

if [[ -z "${ARCH:-}" ]]; then
    if [[ "$INSTANCE_TYPE" =~ ^(t4g|c6g|c6gd|c6gn|c7g|c7gd|c7gn|c8g|m6g|m7g|m8g|r6g|r7g|r8g)\. ]]; then
        AWS_ARCH="arm64"
    else
        AWS_ARCH="x86_64"
    fi
else
    AWS_ARCH="$ARCH"
fi

ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
BUCKET_NAME="${S3_BUCKET:-${PROJECT_TAG}-${ACCOUNT_ID}-${REGION}}"

echo "==> Looking up latest $AWS_ARCH AMI tagged Project=$PROJECT_TAG in $REGION"
AMI_ID="$(aws ec2 describe-images \
    --region "$REGION" \
    --owners self \
    --filters "Name=tag:Project,Values=$PROJECT_TAG" "Name=architecture,Values=$AWS_ARCH" "Name=state,Values=available" \
    --query "sort_by(Images, &CreationDate)[-1].ImageId" \
    --output text)"
if [[ -z "$AMI_ID" || "$AMI_ID" == "None" ]]; then
    echo "error: no $AWS_ARCH AMI found tagged Project=$PROJECT_TAG in $REGION (run ./scripts/aws-publish-ami.sh first)" >&2
    exit 1
fi
echo "    AMI: $AMI_ID"

# 1. Create/verify private S3 bucket (public access blocked).
echo "==> Ensuring private S3 checkpoint bucket s3://${BUCKET_NAME} in $REGION"
if ! aws s3api head-bucket --bucket "$BUCKET_NAME" --region "$REGION" >/dev/null 2>&1; then
    if [[ "$REGION" == "us-east-1" ]]; then
        aws s3api create-bucket --bucket "$BUCKET_NAME" --region "$REGION" >/dev/null
    else
        aws s3api create-bucket --bucket "$BUCKET_NAME" --region "$REGION" \
            --create-bucket-configuration "LocationConstraint=$REGION" >/dev/null
    fi
    aws s3api put-public-access-block --bucket "$BUCKET_NAME" --region "$REGION" \
        --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true" >/dev/null
    aws s3api put-bucket-tagging --bucket "$BUCKET_NAME" --region "$REGION" \
        --tagging "TagSet=[{Key=Project,Value=$PROJECT_TAG},{Key=Cluster,Value=$CLUSTER_NAME}]" >/dev/null
fi

# 2. Ensure least-privilege IAM role + instance profile scoped ONLY to BUCKET_NAME.
echo "==> Ensuring least-privilege IAM instance profile $PROFILE_NAME"
if ! aws iam get-role --role-name "$ROLE_NAME" >/dev/null 2>&1; then
    aws iam create-role --role-name "$ROLE_NAME" \
        --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}' \
        --tags "Key=Project,Value=$PROJECT_TAG" >/dev/null
fi
POLICY_DOC="$(cat <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": "arn:aws:s3:::${BUCKET_NAME}"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::${BUCKET_NAME}/*"
    }
  ]
}
JSON
)"
aws iam put-role-policy --role-name "$ROLE_NAME" \
    --policy-name "${PROJECT_TAG}-s3-rw" \
    --policy-document "$POLICY_DOC" >/dev/null

if ! aws iam get-instance-profile --instance-profile-name "$PROFILE_NAME" >/dev/null 2>&1; then
    aws iam create-instance-profile --instance-profile-name "$PROFILE_NAME" \
        --tags "Key=Project,Value=$PROJECT_TAG" >/dev/null
    aws iam add-role-to-instance-profile --instance-profile-name "$PROFILE_NAME" --role-name "$ROLE_NAME" >/dev/null
    echo "    Waiting 8s for IAM instance profile propagation..."
    sleep 8
fi

# 3. VPC, 3 AZ subnets, and Security Group.
VPC_ID="${VPC_ID:-$(aws ec2 describe-vpcs \
    --region "$REGION" \
    --filters Name=isDefault,Values=true \
    --query "Vpcs[0].VpcId" --output text)}"
if [[ -z "$VPC_ID" || "$VPC_ID" == "None" ]]; then
    echo "error: no default VPC found in $REGION (set VPC_ID explicitly)" >&2
    exit 1
fi

mapfile -t SUBNET_LINES < <(aws ec2 describe-subnets \
    --region "$REGION" \
    --filters "Name=vpc-id,Values=$VPC_ID" \
    --query "sort_by(Subnets, &AvailabilityZone)[0:3].[SubnetId,AvailabilityZone]" \
    --output text)
if [[ "${#SUBNET_LINES[@]}" -lt 3 ]]; then
    echo "error: expected at least 3 subnets across AZs in VPC $VPC_ID" >&2
    exit 1
fi

if [[ -z "${ALLOW_CIDR:-}" ]]; then
    MY_IP="$(curl -fsS --max-time 5 https://checkip.amazonaws.com | tr -d '[:space:]')"
    ALLOW_CIDR="${MY_IP}/32"
fi

SG_ID="$(aws ec2 describe-security-groups \
    --region "$REGION" \
    --filters "Name=vpc-id,Values=$VPC_ID" "Name=group-name,Values=$SG_NAME" \
    --query "SecurityGroups[0].GroupId" --output text 2>/dev/null || true)"
if [[ -z "$SG_ID" || "$SG_ID" == "None" ]]; then
    SG_ID="$(aws ec2 create-security-group \
        --region "$REGION" \
        --vpc-id "$VPC_ID" \
        --group-name "$SG_NAME" \
        --description "Bare-metal cluster SWIM/Raft internal + operator UI access" \
        --tag-specifications "ResourceType=security-group,Tags=[{Key=Project,Value=$PROJECT_TAG},{Key=Cluster,Value=$CLUSTER_NAME},{Key=Name,Value=$SG_NAME}]" \
        --query GroupId --output text)"
fi

# Intra-cluster SWIM (:7946 UDP), Raft (:7947 UDP), App (:8080 TCP), Admin (:$ADMIN_PORT TCP).
for rule in "udp:7946" "udp:7947" "tcp:8080" "tcp:${ADMIN_PORT}"; do
    proto="${rule%%:*}"
    port="${rule##*:}"
    aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$SG_ID" \
        --protocol "$proto" --port "$port" --source-group "$SG_ID" >/dev/null 2>&1 || true
done
# Operator CIDR access to App (:8080) and Dedicated Admin (:$ADMIN_PORT).
for port in 8080 "$ADMIN_PORT"; do
    aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$SG_ID" \
        --protocol tcp --port "$port" --cidr "$ALLOW_CIDR" >/dev/null 2>&1 || true
done

# 3b. Ensure a free ($0) S3 VPC Gateway Endpoint so S3 traffic stays private on the AWS backbone.
S3_SVC="com.amazonaws.${REGION}.s3"
EXISTING_VPCE="$(aws ec2 describe-vpc-endpoints \
    --region "$REGION" \
    --filters "Name=vpc-id,Values=$VPC_ID" "Name=service-name,Values=$S3_SVC" "Name=vpc-endpoint-state,Values=available,pending" \
    --query "VpcEndpoints[0].VpcEndpointId" --output text 2>/dev/null || true)"
if [[ -z "$EXISTING_VPCE" || "$EXISTING_VPCE" == "None" ]]; then
    RT_IDS="$(aws ec2 describe-route-tables \
        --region "$REGION" \
        --filters "Name=vpc-id,Values=$VPC_ID" \
        --query "RouteTables[].RouteTableId" --output text)"
    if [[ -n "$RT_IDS" && "$RT_IDS" != "None" ]]; then
        echo "==> Creating free S3 VPC Gateway Endpoint ($S3_SVC) on VPC $VPC_ID"
        # shellcheck disable=SC2086
        aws ec2 create-vpc-endpoint \
            --region "$REGION" \
            --vpc-id "$VPC_ID" \
            --vpc-endpoint-type Gateway \
            --service-name "$S3_SVC" \
            --route-table-ids $RT_IDS \
            --tag-specifications "ResourceType=vpc-endpoint,Tags=[{Key=Project,Value=$PROJECT_TAG},{Key=Cluster,Value=$CLUSTER_NAME}]" \
            >/dev/null || true
    fi
fi

# Clean up any stale unattached ENIs or unassociated EIPs from a prior interrupted launch.
STALE_ENIS="$(aws ec2 describe-network-interfaces \
    --region "$REGION" \
    --filters "Name=tag:Project,Values=$PROJECT_TAG" "Name=tag:Cluster,Values=$CLUSTER_NAME" "Name=status,Values=available" \
    --query "NetworkInterfaces[].NetworkInterfaceId" --output text 2>/dev/null || true)"
for eni in $STALE_ENIS; do
    [[ "$eni" == "None" ]] && continue
    aws ec2 delete-network-interface --region "$REGION" --network-interface-id "$eni" >/dev/null 2>&1 || true
done
STALE_EIPS="$(aws ec2 describe-addresses \
    --region "$REGION" \
    --filters "Name=tag:Project,Values=$PROJECT_TAG" "Name=tag:Cluster,Values=$CLUSTER_NAME" \
    --query "Addresses[?AssociationId==null].AllocationId" --output text 2>/dev/null || true)"
for alloc in $STALE_EIPS; do
    [[ "$alloc" == "None" ]] && continue
    aws ec2 release-address --region "$REGION" --allocation-id "$alloc" >/dev/null 2>&1 || true
done

# 4. Pre-allocate 3 ENIs across 3 AZs so every node receives deterministic seed private IPs in user-data.
ENI_IDS=()
PRIV_IPS=()
PUB_IPS=()
AZS=()
echo "==> Allocating 3 cross-AZ ENIs for deterministic SWIM/Raft seed discovery"
for idx in 0 1 2; do
    read -r SUBNET_ID AZ <<< "${SUBNET_LINES[$idx]}"
    NID=$((idx + 1))
    ENI_JSON="$(aws ec2 create-network-interface \
        --region "$REGION" \
        --subnet-id "$SUBNET_ID" \
        --groups "$SG_ID" \
        --description "${CLUSTER_NAME}-node-${NID}" \
        --tag-specifications "ResourceType=network-interface,Tags=[{Key=Project,Value=$PROJECT_TAG},{Key=Cluster,Value=$CLUSTER_NAME},{Key=NodeId,Value=$NID}]" \
        --query "NetworkInterface.[NetworkInterfaceId,PrivateIpAddress]" \
        --output text)"
    read -r ENI_ID PRIV_IP <<< "$ENI_JSON"
    PUB_IP=""
    if [[ "$PUBLIC_ACCESS" == "1" ]]; then
        EIP_JSON="$(aws ec2 allocate-address \
            --region "$REGION" \
            --domain vpc \
            --tag-specifications "ResourceType=elastic-ip,Tags=[{Key=Project,Value=$PROJECT_TAG},{Key=Cluster,Value=$CLUSTER_NAME},{Key=NodeId,Value=$NID}]" \
            --query "[AllocationId,PublicIp]" --output text)"
        read -r ALLOC_ID PUB_IP <<< "$EIP_JSON"
        aws ec2 associate-address \
            --region "$REGION" \
            --allocation-id "$ALLOC_ID" \
            --network-interface-id "$ENI_ID" >/dev/null
    fi
    ENI_IDS+=("$ENI_ID")
    PRIV_IPS+=("$PRIV_IP")
    PUB_IPS+=("$PUB_IP")
    AZS+=("$AZ")
    if [[ -n "$PUB_IP" ]]; then
        echo "    node-${NID}: az=${AZ} eni=${ENI_ID} private_ip=${PRIV_IP} public_ip=${PUB_IP}"
    else
        echo "    node-${NID}: az=${AZ} eni=${ENI_ID} private_ip=${PRIV_IP}"
    fi
done

SEEDS_STR="1@${PRIV_IPS[0]}:7946,2@${PRIV_IPS[1]}:7946,3@${PRIV_IPS[2]}:7946"

EXTRA_ARGS=()
if [[ "$USE_SPOT" == "1" ]]; then
    EXTRA_ARGS+=(--instance-market-options "MarketType=spot,SpotOptions={SpotInstanceType=one-time}")
fi
if [[ "$INSTANCE_TYPE" == t3.* || "$INSTANCE_TYPE" == t3a.* || "$INSTANCE_TYPE" == t4g.* ]]; then
    EXTRA_ARGS+=(--credit-specification "CpuCredits=standard")
fi

# 5. Launch 3 bare-metal UEFI EC2 Nitro instances attaching each ENI + an 8 GiB gp3 NVMe WAL volume.
INSTANCE_IDS=()
for idx in 0 1 2; do
    NID=$((idx + 1))
    ENI_ID="${ENI_IDS[$idx]}"
    AZ="${AZS[$idx]}"
    USER_DATA="$(cat <<UD
cluster=${CLUSTER_NAME}
node_id=${NID}
az=${AZ}
num_tablets=16
initial_voters=1,2,3
seeds=${SEEDS_STR}
admin_mode=dedicated
admin_port=${ADMIN_PORT}
admin_prefix=${ADMIN_PREFIX}
quarantine_grace_ms=3000
s3_checkpoint_interval_ms=4000
s3_endpoint=https://s3.${REGION}.amazonaws.com
s3_bucket=${BUCKET_NAME}
s3_region=${REGION}
s3_path_style=false
UD
)"
    echo "==> Launching node-${NID} ($INSTANCE_TYPE, spot=$USE_SPOT) in $AZ..."
    IID="$(aws ec2 run-instances \
        --region "$REGION" \
        --image-id "$AMI_ID" \
        --instance-type "$INSTANCE_TYPE" \
        --iam-instance-profile "Name=$PROFILE_NAME" \
        --network-interfaces "DeviceIndex=0,NetworkInterfaceId=$ENI_ID" \
        --block-device-mappings "DeviceName=/dev/xvdb,Ebs={VolumeSize=8,VolumeType=gp3,DeleteOnTermination=true}" \
        --metadata-options "HttpTokens=required,HttpEndpoint=enabled" \
        --user-data "$USER_DATA" \
        --tag-specifications \
            "ResourceType=instance,Tags=[{Key=Project,Value=$PROJECT_TAG},{Key=Cluster,Value=$CLUSTER_NAME},{Key=Name,Value=${CLUSTER_NAME}-node-${NID}},{Key=NodeId,Value=$NID}]" \
            "ResourceType=volume,Tags=[{Key=Project,Value=$PROJECT_TAG},{Key=Cluster,Value=$CLUSTER_NAME}]" \
        "${EXTRA_ARGS[@]}" \
        --query "Instances[0].InstanceId" --output text)"
    INSTANCE_IDS+=("$IID")
done

echo "==> Waiting for all 3 instances to reach running state..."
aws ec2 wait instance-running --region "$REGION" --instance-ids "${INSTANCE_IDS[@]}"

echo ""
echo "==> 3-AZ Bare-Metal Glommio Cluster is RUNNING in $REGION!"
for idx in 0 1 2; do
    NID=$((idx + 1))
    if [[ -n "${PUB_IPS[$idx]}" ]]; then
        echo "    node-${NID}: id=${INSTANCE_IDS[$idx]} az=${AZS[$idx]} private_ip=${PRIV_IPS[$idx]} public_ip=${PUB_IPS[$idx]}"
    else
        echo "    node-${NID}: id=${INSTANCE_IDS[$idx]} az=${AZS[$idx]} private_ip=${PRIV_IPS[$idx]}"
    fi
done
echo ""
if [[ "$PUBLIC_ACCESS" == "1" ]]; then
    OBSERVER_SEEDS="http://${PUB_IPS[0]}:${ADMIN_PORT},http://${PUB_IPS[1]}:${ADMIN_PORT},http://${PUB_IPS[2]}:${ADMIN_PORT}"
    echo "    Launch the Flink-style observer Web UI directly from this workstation (SG restricted to ${ALLOW_CIDR}):"
else
    OBSERVER_SEEDS="http://${PRIV_IPS[0]}:${ADMIN_PORT},http://${PRIV_IPS[1]}:${ADMIN_PORT},http://${PRIV_IPS[2]}:${ADMIN_PORT}"
    echo "    Launch the Flink-style observer Web UI from inside the VPC / VPN / bastion:"
fi
echo "      cargo run --release -p glommio-cluster-observer -- \\"
echo "        --seeds ${OBSERVER_SEEDS} \\"
echo "        --admin-prefix ${ADMIN_PREFIX} \\"
echo "        --s3-endpoint https://s3.${REGION}.amazonaws.com \\"
echo "        --s3-bucket ${BUCKET_NAME} \\"
echo "        --s3-region ${REGION} \\"
echo "        --aws-region ${REGION} \\"
echo "        --aws-cluster-tag ${CLUSTER_NAME}"
echo ""
if [[ "$PUBLIC_ACCESS" == "1" ]]; then
    echo "    Health check: curl -fsS http://${PUB_IPS[0]}:8080/health"
fi
echo "    Console log : aws ec2 get-console-output --region $REGION --instance-id ${INSTANCE_IDS[0]} --latest --output text"
echo "    Teardown    : ./scripts/aws-cluster-down.sh --all"
