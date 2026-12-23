data "aws_availability_zones" "available" {
  state = "available"
}

data "http" "caller_ip" {
  count = length(var.allow_cidrs) == 0 ? 1 : 0
  url   = "https://checkip.amazonaws.com"

  lifecycle {
    postcondition {
      condition     = self.status_code == 200 && can(cidrhost("${trimspace(self.response_body)}/32", 0))
      error_message = "Failed to auto-detect a valid public IPv4 from https://checkip.amazonaws.com; set allow_cidrs explicitly."
    }
  }
}

locals {
  azs         = slice(data.aws_availability_zones.available.names, 0, 3)
  name_prefix = "${var.project_tag}-${var.cluster_name}"
  effective_allow_cidrs = length(var.allow_cidrs) > 0 ? var.allow_cidrs : [
    "${trimspace(data.http.caller_ip[0].response_body)}/32"
  ]
}

resource "aws_vpc" "this" {
  cidr_block                       = var.vpc_cidr
  assign_generated_ipv6_cidr_block = var.enable_ipv6
  enable_dns_support               = true
  enable_dns_hostnames             = true

  tags = {
    Name = "${local.name_prefix}-vpc"
  }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id

  tags = {
    Name = "${local.name_prefix}-igw"
  }
}

# Public subnets host the Application Load Balancer (and the outbound-only tiny
# observer host when NAT Gateway is omitted to keep idle demo costs near $0).
resource "aws_subnet" "public" {
  count                           = 3
  vpc_id                          = aws_vpc.this.id
  availability_zone               = local.azs[count.index]
  cidr_block                      = cidrsubnet(var.vpc_cidr, 8, count.index)
  ipv6_cidr_block                 = var.enable_ipv6 ? cidrsubnet(aws_vpc.this.ipv6_cidr_block, 8, count.index) : null
  assign_ipv6_address_on_creation = var.enable_ipv6
  map_public_ip_on_launch         = false

  tags = {
    Name = "${local.name_prefix}-public-${local.azs[count.index]}"
    Tier = "public"
  }
}

# Private subnets host the bare-metal Glommio UEFI cluster nodes with ZERO
# public IPs and ZERO internet routes. S3 traffic traverses the free ($0) S3
# VPC Gateway Endpoint on AWS's private backbone.
resource "aws_subnet" "private" {
  count                           = 3
  vpc_id                          = aws_vpc.this.id
  availability_zone               = local.azs[count.index]
  cidr_block                      = cidrsubnet(var.vpc_cidr, 8, count.index + 10)
  ipv6_cidr_block                 = var.enable_ipv6 ? cidrsubnet(aws_vpc.this.ipv6_cidr_block, 8, count.index + 10) : null
  assign_ipv6_address_on_creation = var.enable_ipv6
  map_public_ip_on_launch         = false

  tags = {
    Name = "${local.name_prefix}-private-${local.azs[count.index]}"
    Tier = "private"
  }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }

  dynamic "route" {
    for_each = var.enable_ipv6 ? [1] : []
    content {
      ipv6_cidr_block = "::/0"
      gateway_id      = aws_internet_gateway.this.id
    }
  }

  tags = {
    Name = "${local.name_prefix}-public-rt"
  }
}

resource "aws_route_table_association" "public" {
  count          = 3
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id

  tags = {
    Name = "${local.name_prefix}-private-rt"
  }
}

resource "aws_route_table_association" "private" {
  count          = 3
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

# Free ($0/hr) S3 VPC Gateway Endpoint so private bare-metal cluster nodes
# checkpoint and hydrate CRC32C tablet snapshots without a NAT Gateway.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id, aws_route_table.public.id]

  tags = {
    Name = "${local.name_prefix}-s3-vpce"
  }
}

# ---------------------------------------------------------------------------
# Security Groups (strict least-privilege tier isolation)
# ---------------------------------------------------------------------------

resource "aws_security_group" "alb" {
  name        = "${local.name_prefix}-alb-sg"
  description = "Public ingress to ALB restricted to allow_cidrs"
  vpc_id      = aws_vpc.this.id

  tags = {
    Name = "${local.name_prefix}-alb-sg"
  }
}

resource "aws_vpc_security_group_ingress_rule" "alb_http" {
  for_each          = toset(local.effective_allow_cidrs)
  security_group_id = aws_security_group.alb.id
  description       = "HTTP ingress from allowed operator/edge CIDR"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = each.value
}

resource "aws_vpc_security_group_ingress_rule" "alb_https" {
  for_each          = var.acm_certificate_arn != "" ? toset(local.effective_allow_cidrs) : toset([])
  security_group_id = aws_security_group.alb.id
  description       = "HTTPS ingress from allowed operator/edge CIDR"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = each.value
}

resource "aws_vpc_security_group_egress_rule" "alb_to_cluster_app" {
  security_group_id            = aws_security_group.alb.id
  description                  = "ALB app traffic to bare-metal cluster nodes (:8080)"
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
  referenced_security_group_id = aws_security_group.cluster_node.id
}

resource "aws_vpc_security_group_egress_rule" "alb_to_cluster_health" {
  security_group_id            = aws_security_group.alb.id
  description                  = "ALB health checks to bare-metal cluster dedicated admin port"
  ip_protocol                  = "tcp"
  from_port                    = var.admin_port
  to_port                      = var.admin_port
  referenced_security_group_id = aws_security_group.cluster_node.id
}

resource "aws_vpc_security_group_egress_rule" "alb_to_observer" {
  count                        = var.enable_observer_instance ? 1 : 0
  security_group_id            = aws_security_group.alb.id
  description                  = "ALB observer UI traffic to tiny observer instance (:9090)"
  ip_protocol                  = "tcp"
  from_port                    = 9090
  to_port                      = 9090
  referenced_security_group_id = aws_security_group.observer[0].id
}

resource "aws_security_group" "cluster_node" {
  name        = "${local.name_prefix}-node-sg"
  description = "Private bare-metal Glommio nodes: intra-cluster SWIM/Raft + ALB + Observer only"
  vpc_id      = aws_vpc.this.id

  tags = {
    Name = "${local.name_prefix}-node-sg"
  }
}

resource "aws_vpc_security_group_ingress_rule" "cluster_swim" {
  security_group_id            = aws_security_group.cluster_node.id
  description                  = "Intra-cluster SWIM gossip UDP"
  ip_protocol                  = "udp"
  from_port                    = 7946
  to_port                      = 7946
  referenced_security_group_id = aws_security_group.cluster_node.id
}

resource "aws_vpc_security_group_ingress_rule" "cluster_raft" {
  security_group_id            = aws_security_group.cluster_node.id
  description                  = "Intra-cluster Raft RPC UDP"
  ip_protocol                  = "udp"
  from_port                    = 7947
  to_port                      = 7947
  referenced_security_group_id = aws_security_group.cluster_node.id
}

resource "aws_vpc_security_group_ingress_rule" "cluster_mux_tcp" {
  security_group_id            = aws_security_group.cluster_node.id
  description                  = "Intra-cluster 1-port TcpMux / MtlsMux TCP"
  ip_protocol                  = "tcp"
  from_port                    = 7948
  to_port                      = 7948
  referenced_security_group_id = aws_security_group.cluster_node.id
}

resource "aws_vpc_security_group_ingress_rule" "cluster_mux_quic" {
  security_group_id            = aws_security_group.cluster_node.id
  description                  = "Intra-cluster 1-port QuicMux UDP"
  ip_protocol                  = "udp"
  from_port                    = 7948
  to_port                      = 7948
  referenced_security_group_id = aws_security_group.cluster_node.id
}

resource "aws_vpc_security_group_ingress_rule" "cluster_peer_app_tls" {
  security_group_id            = aws_security_group.cluster_node.id
  description                  = "Intra-cluster encrypted HTTPS/mTLS VPC forwarding"
  ip_protocol                  = "tcp"
  from_port                    = 8443
  to_port                      = 8443
  referenced_security_group_id = aws_security_group.cluster_node.id
}

resource "aws_vpc_security_group_ingress_rule" "cluster_peer_app" {
  security_group_id            = aws_security_group.cluster_node.id
  description                  = "Intra-cluster app HTTP"
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
  referenced_security_group_id = aws_security_group.cluster_node.id
}

resource "aws_vpc_security_group_ingress_rule" "cluster_peer_admin" {
  security_group_id            = aws_security_group.cluster_node.id
  description                  = "Intra-cluster admin HTTP"
  ip_protocol                  = "tcp"
  from_port                    = var.admin_port
  to_port                      = var.admin_port
  referenced_security_group_id = aws_security_group.cluster_node.id
}

resource "aws_vpc_security_group_ingress_rule" "cluster_from_alb_app" {
  security_group_id            = aws_security_group.cluster_node.id
  description                  = "ALB app traffic"
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
  referenced_security_group_id = aws_security_group.alb.id
}

resource "aws_vpc_security_group_ingress_rule" "cluster_from_alb_health" {
  security_group_id            = aws_security_group.cluster_node.id
  description                  = "ALB health checks on dedicated admin port"
  ip_protocol                  = "tcp"
  from_port                    = var.admin_port
  to_port                      = var.admin_port
  referenced_security_group_id = aws_security_group.alb.id
}

resource "aws_vpc_security_group_ingress_rule" "cluster_from_observer_app" {
  count                        = var.enable_observer_instance ? 1 : 0
  security_group_id            = aws_security_group.cluster_node.id
  description                  = "Observer UI write-batch and checkpoint triggers"
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
  referenced_security_group_id = aws_security_group.observer[0].id
}

resource "aws_vpc_security_group_ingress_rule" "cluster_from_observer_admin" {
  count                        = var.enable_observer_instance ? 1 : 0
  security_group_id            = aws_security_group.cluster_node.id
  description                  = "Observer UI cluster telemetry polling"
  ip_protocol                  = "tcp"
  from_port                    = var.admin_port
  to_port                      = var.admin_port
  referenced_security_group_id = aws_security_group.observer[0].id
}

resource "aws_vpc_security_group_egress_rule" "cluster_egress" {
  security_group_id = aws_security_group.cluster_node.id
  description       = "Private subnet IPv4 egress (VPC peers, VPC DNS, IMDSv2, and S3 Gateway Endpoint)"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_egress_rule" "cluster_egress_ipv6" {
  count             = var.enable_ipv6 ? 1 : 0
  security_group_id = aws_security_group.cluster_node.id
  description       = "Private subnet IPv6 egress (VPC peers and dual-stack endpoints)"
  ip_protocol       = "-1"
  cidr_ipv6         = "::/0"
}

resource "aws_security_group" "observer" {
  count       = var.enable_observer_instance ? 1 : 0
  name        = "${local.name_prefix}-observer-sg"
  description = "Tiny Flink-style observer host: inbound ONLY from ALB (:9090), zero SSH"
  vpc_id      = aws_vpc.this.id

  tags = {
    Name = "${local.name_prefix}-observer-sg"
  }
}

resource "aws_vpc_security_group_ingress_rule" "observer_from_alb" {
  count                        = var.enable_observer_instance ? 1 : 0
  security_group_id            = aws_security_group.observer[0].id
  description                  = "ALB path-routed observer UI traffic"
  ip_protocol                  = "tcp"
  from_port                    = 9090
  to_port                      = 9090
  referenced_security_group_id = aws_security_group.alb.id
}

resource "aws_vpc_security_group_egress_rule" "observer_egress" {
  count             = var.enable_observer_instance ? 1 : 0
  security_group_id = aws_security_group.observer[0].id
  description       = "Outbound to private cluster nodes, S3 Gateway Endpoint, and AWS EC2 DescribeInstances API"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}
