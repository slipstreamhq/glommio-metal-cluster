locals {
  observer_arch         = can(regex("^(t4g|c6g|c6gd|c6gn|c7g|c7gd|c7gn|c8g|m6g|m7g|r6g|r7g)\\.", var.observer_instance_type)) ? "arm64" : "x86_64"
  observer_is_burstable = can(regex("^(t3|t3a|t4g)\\.", var.observer_instance_type))
  observer_seeds = join(",", [
    for ni in aws_network_interface.cluster_node :
    "http://${ni.private_ip}:${var.admin_port}"
  ])
  observer_s3_key = "_observer/glommio-cluster-observer-${local.observer_arch}"
}

data "aws_ssm_parameter" "al2023_ami" {
  count = var.enable_observer_instance ? 1 : 0
  name  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-${local.observer_arch}"
}

# Upload the statically linked Linux observer binary to the cluster's private
# S3 bucket so the tiny observer host fetches it over the S3 VPC endpoint.
resource "aws_s3_object" "observer_binary" {
  count  = var.enable_observer_instance ? 1 : 0
  bucket = aws_s3_bucket.checkpoints.id
  key    = local.observer_s3_key
  source = var.observer_binary_path
  etag   = filemd5(var.observer_binary_path)

  depends_on = [aws_s3_bucket_policy.tls_only]
}

resource "aws_instance" "observer" {
  count                       = var.enable_observer_instance ? 1 : 0
  ami                         = data.aws_ssm_parameter.al2023_ami[0].value
  instance_type               = var.observer_instance_type
  subnet_id                   = aws_subnet.public[0].id
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.observer[0].id]
  iam_instance_profile        = aws_iam_instance_profile.observer[0].name

  root_block_device {
    volume_size           = 8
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
    for_each = local.observer_is_burstable ? [1] : []
    content {
      cpu_credits = "standard"
    }
  }

  user_data = <<-SH
    #!/usr/bin/env bash
    # binary_etag=${aws_s3_object.observer_binary[0].etag}
    set -euo pipefail

    aws s3 cp \
      "s3://${aws_s3_bucket.checkpoints.bucket}/${local.observer_s3_key}" \
      /usr/local/bin/glommio-cluster-observer \
      --region "${var.aws_region}"
    chmod 0755 /usr/local/bin/glommio-cluster-observer

    cat >/etc/systemd/system/glommio-observer.service <<'UNIT'
    [Unit]
    Description=Glommio Bare-Metal Cluster Observer UI
    After=network-online.target
    Wants=network-online.target

    [Service]
    Type=simple
    User=ec2-user
    NoNewPrivileges=true
    PrivateTmp=true
    ProtectSystem=strict
    ExecStart=/usr/local/bin/glommio-cluster-observer \
      --listen 0.0.0.0:9090 \
      --base-path ${var.observer_base_path} \
      --seeds ${local.observer_seeds} \
      --admin-prefix ${var.admin_prefix} \
      --s3-endpoint https://s3.${var.aws_region}.amazonaws.com \
      --s3-bucket ${aws_s3_bucket.checkpoints.bucket} \
      --s3-region ${var.aws_region} \
      --aws-region ${var.aws_region} \
      --aws-cluster-tag ${var.cluster_name}
    Restart=always
    RestartSec=2

    [Install]
    WantedBy=multi-user.target
    UNIT

    systemctl daemon-reload
    systemctl enable --now glommio-observer.service
  SH

  user_data_replace_on_change = true

  depends_on = [
    aws_s3_object.observer_binary,
    aws_iam_role_policy.observer_ro,
    aws_vpc_endpoint.s3,
  ]

  tags = {
    Name = "${var.cluster_name}-observer"
    Role = "observer"
  }
}
