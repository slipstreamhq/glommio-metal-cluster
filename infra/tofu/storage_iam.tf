# ---------------------------------------------------------------------------
# Private S3 Bucket for CRC32C Tablet Checkpoints & Observer Artifact
# ---------------------------------------------------------------------------

resource "aws_s3_bucket" "checkpoints" {
  bucket_prefix = "gmc-${substr(replace(lower(var.cluster_name), "/[^a-z0-9-]/", "-"), 0, 24)}-"
  force_destroy = var.force_destroy_bucket

  tags = {
    Name = "${local.name_prefix}-checkpoints"
  }
}

resource "aws_s3_bucket_public_access_block" "checkpoints" {
  bucket                  = aws_s3_bucket.checkpoints.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "checkpoints" {
  bucket = aws_s3_bucket.checkpoints.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

data "aws_iam_policy_document" "s3_tls_only" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    resources = [
      aws_s3_bucket.checkpoints.arn,
      "${aws_s3_bucket.checkpoints.arn}/*",
    ]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "tls_only" {
  bucket     = aws_s3_bucket.checkpoints.id
  policy     = data.aws_iam_policy_document.s3_tls_only.json
  depends_on = [aws_s3_bucket_public_access_block.checkpoints]
}

# ---------------------------------------------------------------------------
# Least-Privilege IAM Role for Bare-Metal Cluster Nodes (IMDSv2)
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "ec2_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "cluster_node" {
  name               = "${local.name_prefix}-node-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume_role.json
}

data "aws_iam_policy_document" "cluster_node_s3" {
  statement {
    sid       = "ListClusterPrefix"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.checkpoints.arn]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["clusters/${var.cluster_name}/*"]
    }
  }

  statement {
    sid       = "ReadWriteClusterSnapshots"
    effect    = "Allow"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.checkpoints.arn}/clusters/${var.cluster_name}/*"]
  }
}

resource "aws_iam_role_policy" "cluster_node_s3" {
  name   = "${local.name_prefix}-node-s3"
  role   = aws_iam_role.cluster_node.id
  policy = data.aws_iam_policy_document.cluster_node_s3.json
}

resource "aws_iam_instance_profile" "cluster_node" {
  name = "${local.name_prefix}-node-profile"
  role = aws_iam_role.cluster_node.name
}

# ---------------------------------------------------------------------------
# Separate Least-Privilege IAM Role for Tiny Observer UI Instance (Read-Only)
# ---------------------------------------------------------------------------

resource "aws_iam_role" "observer" {
  count              = var.enable_observer_instance ? 1 : 0
  name               = "${local.name_prefix}-observer-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume_role.json
}

data "aws_iam_policy_document" "observer_ro" {
  statement {
    sid       = "ListClusterObjects"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.checkpoints.arn]
  }

  statement {
    sid     = "ReadObserverBinaryAndSnapshots"
    effect  = "Allow"
    actions = ["s3:GetObject"]
    resources = [
      "${aws_s3_bucket.checkpoints.arn}/_observer/*",
      "${aws_s3_bucket.checkpoints.arn}/clusters/${var.cluster_name}/*",
    ]
  }

  statement {
    sid       = "DescribeEc2ClusterState"
    effect    = "Allow"
    actions   = ["ec2:DescribeInstances"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "observer_ro" {
  count  = var.enable_observer_instance ? 1 : 0
  name   = "${local.name_prefix}-observer-ro"
  role   = aws_iam_role.observer[0].id
  policy = data.aws_iam_policy_document.observer_ro.json
}

resource "aws_iam_instance_profile" "observer" {
  count = var.enable_observer_instance ? 1 : 0
  name  = "${local.name_prefix}-observer-profile"
  role  = aws_iam_role.observer[0].name
}
