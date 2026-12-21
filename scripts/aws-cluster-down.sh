#!/usr/bin/env bash
# Tears down all AWS resources tagged Project=glommio-metal-cluster so idle cost is $0.
#
# Usage:
#   ./scripts/aws-cluster-down.sh        # terminates instances, ENIs, and SG (keeps AMI & bucket)
#   ./scripts/aws-cluster-down.sh --all  # also empties & deletes S3 bucket, IAM role/profile, AMI & snapshot
set -euo pipefail

PROJECT_TAG="${PROJECT_TAG:-glommio-metal-cluster}"
REGION="${AWS_REGION:-$(aws configure get region 2>/dev/null || echo eu-north-1)}"
ROLE_NAME="${PROJECT_TAG}-node-role"
PROFILE_NAME="${PROJECT_TAG}-node-profile"
DELETE_ALL=0
if [[ "${1:-}" == "--all" ]]; then
    DELETE_ALL=1
fi

ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
BUCKET_NAME="${S3_BUCKET:-${PROJECT_TAG}-${ACCOUNT_ID}-${REGION}}"

echo "==> Scanning $REGION for resources tagged Project=$PROJECT_TAG"

INSTANCES="$(aws ec2 describe-instances \
    --region "$REGION" \
    --filters "Name=tag:Project,Values=$PROJECT_TAG" \
              "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query "Reservations[].Instances[].InstanceId" --output text)"

if [[ -n "$INSTANCES" && "$INSTANCES" != "None" ]]; then
    echo "==> Terminating instances: $INSTANCES"
    # shellcheck disable=SC2086
    aws ec2 terminate-instances --region "$REGION" --instance-ids $INSTANCES >/dev/null
    # shellcheck disable=SC2086
    aws ec2 wait instance-terminated --region "$REGION" --instance-ids $INSTANCES
else
    echo "    No active instances found."
fi

ENIS="$(aws ec2 describe-network-interfaces \
    --region "$REGION" \
    --filters "Name=tag:Project,Values=$PROJECT_TAG" "Name=status,Values=available" \
    --query "NetworkInterfaces[].NetworkInterfaceId" --output text)"
for eni in $ENIS; do
    [[ "$eni" == "None" ]] && continue
    echo "==> Deleting unattached ENI: $eni"
    aws ec2 delete-network-interface --region "$REGION" --network-interface-id "$eni" || true
done

SGS="$(aws ec2 describe-security-groups \
    --region "$REGION" \
    --filters "Name=tag:Project,Values=$PROJECT_TAG" \
    --query "SecurityGroups[].GroupId" --output text)"
for sg in $SGS; do
    [[ "$sg" == "None" ]] && continue
    echo "==> Deleting security group: $sg"
    aws ec2 delete-security-group --region "$REGION" --group-id "$sg" || true
done

if [[ "$DELETE_ALL" -eq 1 ]]; then
    if aws s3api head-bucket --bucket "$BUCKET_NAME" --region "$REGION" >/dev/null 2>&1; then
        echo "==> Emptying and deleting S3 bucket: s3://${BUCKET_NAME}"
        aws s3 rm "s3://${BUCKET_NAME}" --recursive --region "$REGION" >/dev/null || true
        aws s3api delete-bucket --bucket "$BUCKET_NAME" --region "$REGION" || true
    fi

    if aws iam get-instance-profile --instance-profile-name "$PROFILE_NAME" >/dev/null 2>&1; then
        echo "==> Removing IAM instance profile $PROFILE_NAME"
        aws iam remove-role-from-instance-profile --instance-profile-name "$PROFILE_NAME" --role-name "$ROLE_NAME" >/dev/null 2>&1 || true
        aws iam delete-instance-profile --instance-profile-name "$PROFILE_NAME" || true
    fi
    if aws iam get-role --role-name "$ROLE_NAME" >/dev/null 2>&1; then
        echo "==> Removing IAM role $ROLE_NAME"
        aws iam delete-role-policy --role-name "$ROLE_NAME" --policy-name "${PROJECT_TAG}-s3-rw" >/dev/null 2>&1 || true
        aws iam delete-role --role-name "$ROLE_NAME" || true
    fi

    AMIS="$(aws ec2 describe-images \
        --region "$REGION" \
        --owners self \
        --filters "Name=tag:Project,Values=$PROJECT_TAG" \
        --query "Images[].ImageId" --output text)"
    for ami in $AMIS; do
        [[ "$ami" == "None" ]] && continue
        echo "==> Deregistering AMI: $ami"
        aws ec2 deregister-image --region "$REGION" --image-id "$ami"
    done

    SNAPS="$(aws ec2 describe-snapshots \
        --region "$REGION" \
        --owner-ids self \
        --filters "Name=tag:Project,Values=$PROJECT_TAG" \
        --query "Snapshots[].SnapshotId" --output text)"
    for snap in $SNAPS; do
        [[ "$snap" == "None" ]] && continue
        echo "==> Deleting snapshot: $snap"
        aws ec2 delete-snapshot --region "$REGION" --snapshot-id "$snap"
    done
fi

echo "==> Teardown complete in $REGION."
