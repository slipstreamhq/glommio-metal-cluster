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
  effective_ami_id     = var.node_ami_id != "" ? var.node_ami_id : data.aws_ami.metal_node[0].id
  node_is_burstable    = can(regex("^(t3|t3a|t4g)\\.", var.node_instance_type))
  discovery_s3_prefix  = "clusters/${var.cluster_name}/discovery/peers"
  effective_spot_types = length(var.spot_instance_types) > 0 ? var.spot_instance_types : [var.node_instance_type]
  mux_port_line        = var.transport_mode == "udp" ? "" : "mux_port=7948\n"

  # Uniform zero-hardcoded-IP IMDSv2 user-data shared identically across every
  # elastic Auto Scaling Group instance. Each node auto-derives its unique
  # NodeId from its private IP, reads its AZ from IMDSv2 metadata, discovers
  # peers via S3 manifests, and races atomic `bootstrap.lock` (`If-None-Match: *`).
  cluster_node_user_data = <<-UD
    cluster=${var.cluster_name}
    num_tablets=${var.num_tablets}
    transport=${var.transport_mode}
    ${local.mux_port_line}policy_profile=${var.policy_profile}
    discovery_mode=s3-manifest
    discovery_s3_prefix=${local.discovery_s3_prefix}
    bootstrap_expect=${var.bootstrap_expect}
    discovery_ttl_ms=30000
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
}

resource "aws_launch_template" "cluster_node" {
  name_prefix   = "${local.name_prefix}-lt-"
  image_id      = local.effective_ami_id
  instance_type = var.node_instance_type

  iam_instance_profile {
    name = aws_iam_instance_profile.cluster_node.name
  }

  vpc_security_group_ids = [aws_security_group.cluster_node.id]

  # Dedicated unpartitioned EBS gp3 NVMe volume claimed as the local CRC32C WAL
  # (separate from the 1 GiB UEFI GPT boot disk on /dev/xvda).
  block_device_mappings {
    device_name = "/dev/xvdb"

    ebs {
      volume_size           = var.wal_volume_size_gb
      volume_type           = "gp3"
      encrypted             = true
      delete_on_termination = true
    }
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  dynamic "credit_specification" {
    for_each = local.node_is_burstable ? [1] : []
    content {
      cpu_credits = "standard"
    }
  }

  user_data = base64encode(local.cluster_node_user_data)

  tag_specifications {
    resource_type = "instance"
    tags = {
      Name    = "${var.cluster_name}-node"
      Project = var.project_tag
      Cluster = var.cluster_name
      Role    = "cluster-node"
    }
  }

  tag_specifications {
    resource_type = "volume"
    tags = {
      Name    = "${var.cluster_name}-node-vol"
      Project = var.project_tag
      Cluster = var.cluster_name
    }
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_autoscaling_group" "cluster_node" {
  name_prefix               = "${local.name_prefix}-asg-"
  min_size                  = var.min_nodes
  desired_capacity          = var.desired_nodes
  max_size                  = var.max_nodes
  vpc_zone_identifier       = aws_subnet.private[*].id
  target_group_arns         = [aws_lb_target_group.cluster_app.arn]
  health_check_type         = "ELB"
  health_check_grace_period = 60
  termination_policies      = ["OldestLaunchTemplate", "OldestInstance"]
  wait_for_capacity_timeout = "10m"

  dynamic "launch_template" {
    for_each = var.use_spot ? [] : [1]
    content {
      id      = aws_launch_template.cluster_node.id
      version = "$Latest"
    }
  }

  dynamic "mixed_instances_policy" {
    for_each = var.use_spot ? [1] : []
    content {
      instances_distribution {
        on_demand_base_capacity                  = var.on_demand_base_capacity
        on_demand_percentage_above_base_capacity = var.on_demand_percentage_above_base
        spot_allocation_strategy                 = "price-capacity-optimized"
      }

      launch_template {
        launch_template_specification {
          launch_template_id = aws_launch_template.cluster_node.id
          version            = "$Latest"
        }

        dynamic "override" {
          for_each = local.effective_spot_types
          content {
            instance_type = override.value
          }
        }
      }
    }
  }

  instance_refresh {
    strategy = "Rolling"
    preferences {
      min_healthy_percentage = 66
      instance_warmup        = 45
    }
  }

  tag {
    key                 = "Name"
    value               = "${var.cluster_name}-node"
    propagate_at_launch = true
  }

  tag {
    key                 = "Project"
    value               = var.project_tag
    propagate_at_launch = true
  }

  tag {
    key                 = "Cluster"
    value               = var.cluster_name
    propagate_at_launch = true
  }

  tag {
    key                 = "Role"
    value               = "cluster-node"
    propagate_at_launch = true
  }

  depends_on = [
    aws_vpc_endpoint.s3,
    aws_iam_role_policy.cluster_node_s3,
    aws_s3_bucket_policy.tls_only,
  ]

  lifecycle {
    create_before_destroy = true
  }
}
