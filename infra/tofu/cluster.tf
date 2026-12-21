data "aws_ami" "metal_node" {
  count       = var.node_ami_id == "" ? 1 : 0
  most_recent = true
  owners      = ["self"]

  filter {
    name   = "tag:Project"
    values = [var.project_tag]
  }

  filter {
    name   = "architecture"
    values = [var.node_arch]
  }

  filter {
    name   = "state"
    values = ["available"]
  }
}

locals {
  effective_ami_id  = var.node_ami_id != "" ? var.node_ami_id : data.aws_ami.metal_node[0].id
  initial_voter_cnt = min(var.node_count, 3)
  initial_voters    = join(",", [for i in range(local.initial_voter_cnt) : tostring(i + 1)])
  seed_list = join(",", [
    for i in range(local.initial_voter_cnt) :
    "${i + 1}@${aws_network_interface.cluster_node[i].private_ip}:7946"
  ])
  node_is_burstable = can(regex("^(t3|t3a|t4g)\\.", var.node_instance_type))
}

# Pre-allocate private-subnet ENIs so every bare-metal node receives
# deterministic SWIM/Raft seed IPs via IMDSv2 user-data before first boot.
resource "aws_network_interface" "cluster_node" {
  count           = var.node_count
  subnet_id       = aws_subnet.private[count.index % 3].id
  security_groups = [aws_security_group.cluster_node.id]
  description     = "${local.name_prefix}-node-${count.index + 1}"

  tags = {
    Name   = "${local.name_prefix}-node-${count.index + 1}-eni"
    NodeId = tostring(count.index + 1)
  }
}

resource "aws_instance" "cluster_node" {
  count                = var.node_count
  ami                  = local.effective_ami_id
  instance_type        = var.node_instance_type
  iam_instance_profile = aws_iam_instance_profile.cluster_node.name

  network_interface {
    device_index         = 0
    network_interface_id = aws_network_interface.cluster_node[count.index].id
  }

  # Dedicated unpartitioned EBS gp3 NVMe volume claimed as the local CRC32C WAL
  # (separate from the 1 GiB UEFI GPT boot disk on /dev/xvda).
  ebs_block_device {
    device_name           = "/dev/xvdb"
    volume_size           = var.wal_volume_size_gb
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = true
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  dynamic "instance_market_options" {
    for_each = var.use_spot ? [1] : []
    content {
      market_type = "spot"
      spot_options {
        spot_instance_type = "one-time"
      }
    }
  }

  dynamic "credit_specification" {
    for_each = local.node_is_burstable ? [1] : []
    content {
      cpu_credits = "standard"
    }
  }

  user_data = <<-UD
    cluster=${var.cluster_name}
    node_id=${count.index + 1}
    az=${local.azs[count.index % 3]}
    num_tablets=${var.num_tablets}
    initial_voters=${local.initial_voters}
    seeds=${local.seed_list}
    admin_mode=dedicated
    admin_port=${var.admin_port}
    admin_prefix=${var.admin_prefix}
    quarantine_grace_ms=3000
    s3_checkpoint_interval_ms=4000
    s3_endpoint=https://s3.${var.aws_region}.amazonaws.com
    s3_bucket=${aws_s3_bucket.checkpoints.bucket}
    s3_region=${var.aws_region}
    s3_path_style=false
  UD

  user_data_replace_on_change = true

  depends_on = [
    aws_vpc_endpoint.s3,
    aws_iam_role_policy.cluster_node_s3,
    aws_s3_bucket_policy.tls_only,
  ]

  tags = {
    Name   = "${var.cluster_name}-node-${count.index + 1}"
    Role   = "cluster-node"
    NodeId = tostring(count.index + 1)
  }

  volume_tags = {
    Project = var.project_tag
    Cluster = var.cluster_name
    Name    = "${var.cluster_name}-node-${count.index + 1}-vol"
  }
}
