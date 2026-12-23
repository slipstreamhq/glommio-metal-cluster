variable "aws_region" {
  description = "AWS region for the 3-AZ bare-metal Glommio cluster."
  type        = string
  default     = "eu-north-1"
}

variable "project_tag" {
  description = "Shared Project tag used for AMI lookup and resource grouping."
  type        = string
  default     = "glommio-metal-cluster"
}

variable "cluster_name" {
  description = "Logical cluster name embedded in node user-data, S3 key prefix, and tags."
  type        = string
  default     = "metal-aws-demo"
}

variable "vpc_cidr" {
  description = "CIDR block for the dedicated cluster VPC (3 public + 3 private subnets)."
  type        = string
  default     = "10.42.0.0/16"
}

variable "allow_cidrs" {
  description = "Ingress CIDRs permitted to reach the Application Load Balancer. When empty (default), OpenTofu auto-detects the caller's current public IP via https://checkip.amazonaws.com and restricts access to <ip>/32. Set explicitly for CI/CD, teams, or production."
  type        = list(string)
  default     = []
}

variable "min_nodes" {
  description = "Minimum number of bare-metal UEFI Glommio cluster nodes in the 3-AZ Auto Scaling Group."
  type        = number
  default     = 3

  validation {
    condition     = var.min_nodes >= 1 && var.min_nodes <= 15
    error_message = "min_nodes must be between 1 and 15."
  }
}

variable "desired_nodes" {
  description = "Desired number of bare-metal UEFI Glommio cluster nodes across 3 AZs (elastic scale-out nodes join automatically via S3 discovery manifests)."
  type        = number
  default     = 3

  validation {
    condition     = var.desired_nodes >= 1 && var.desired_nodes <= 15
    error_message = "desired_nodes must be between 1 and 15."
  }
}

variable "max_nodes" {
  description = "Maximum number of bare-metal UEFI Glommio cluster nodes permitted in the Auto Scaling Group."
  type        = number
  default     = 9

  validation {
    condition     = var.max_nodes >= 1 && var.max_nodes <= 30
    error_message = "max_nodes must be between 1 and 30."
  }
}

variable "bootstrap_expect" {
  description = "Number of live peers expected before claiming the atomic S3 bootstrap.lock (If-None-Match: *) on cold boot."
  type        = number
  default     = 3

  validation {
    condition     = var.bootstrap_expect >= 1 && var.bootstrap_expect <= 9
    error_message = "bootstrap_expect must be between 1 and 9."
  }
}

variable "transport_mode" {
  description = "Cluster control-plane transport mode passed via IMDSv2 user-data (udp, tcp-mux, mtls-mux, or quic-mux)."
  type        = string
  default     = "udp"

  validation {
    condition     = contains(["udp", "tcp-mux", "mtls-mux", "quic-mux"], var.transport_mode)
    error_message = "transport_mode must be one of udp, tcp-mux, mtls-mux, or quic-mux."
  }
}

variable "policy_profile" {
  description = "Declarative Ops ClusterPolicy profile (private-vpc, zero-trust-mtls, quic-mesh, air-gapped, or ap-stateless)."
  type        = string
  default     = "private-vpc"

  validation {
    condition     = contains(["private-vpc", "zero-trust-mtls", "quic-mesh", "air-gapped", "ap-stateless"], var.policy_profile)
    error_message = "policy_profile must be a recognized ClusterProfile name."
  }
}

variable "enable_ipv6" {
  description = "Assign an Amazon-provided /56 IPv6 CIDR to the VPC, /64 CIDRs to subnets, and dual-stack mode to the ALB."
  type        = bool
  default     = false
}

variable "node_instance_type" {
  description = "EC2 Nitro instance type for bare-metal UEFI nodes (for example t3.small, t4g.small, c5d.large, or i4i.large)."
  type        = string
  default     = "t3.small"
}

variable "node_arch" {
  description = "CPU architecture for the bare-metal UEFI AMI (x86_64 or arm64)."
  type        = string
  default     = "x86_64"

  validation {
    condition     = contains(["x86_64", "arm64"], var.node_arch)
    error_message = "node_arch must be either \"x86_64\" or \"arm64\"."
  }
}

variable "node_ami_id" {
  description = "Optional explicit UEFI AMI ID. When empty, the latest self-owned AMI tagged Project=<project_tag> matching node_arch is selected."
  type        = string
  default     = ""
}

variable "use_spot" {
  description = "Use an ASG mixed_instances_policy with Spot capacity (price-capacity-optimized) to minimize cost. Set false for 100% On-Demand production workloads."
  type        = bool
  default     = true
}

variable "on_demand_base_capacity" {
  description = "Minimum On-Demand instances maintained in the ASG mixed_instances_policy when use_spot is true (for example 1 to anchor Raft quorum during Spot interruptions)."
  type        = number
  default     = 0
}

variable "on_demand_percentage_above_base" {
  description = "Percentage (0-100) of On-Demand instances above on_demand_base_capacity when use_spot is true."
  type        = number
  default     = 0
}

variable "spot_instance_types" {
  description = "Optional diversified EC2 instance types for ASG Spot pools (defaults to [node_instance_type] when empty)."
  type        = list(string)
  default     = []
}

variable "wal_volume_size_gb" {
  description = "Size in GiB of the dedicated unpartitioned EBS gp3 NVMe WAL volume attached at /dev/xvdb on each cluster node."
  type        = number
  default     = 8
}

variable "num_tablets" {
  description = "Number of virtual tablets managed by Raft topology consensus."
  type        = number
  default     = 16
}

variable "admin_port" {
  description = "Dedicated internal admin HTTP port on each cluster node (isolated from app port 8080)."
  type        = number
  default     = 9644
}

variable "admin_prefix" {
  description = "Admin HTTP route prefix on each cluster node."
  type        = string
  default     = "/_glommio"
}

variable "enable_observer_instance" {
  description = "Launch a tiny Amazon Linux 2023 instance behind the same ALB running glommio-cluster-observer at observer_base_path."
  type        = bool
  default     = true
}

variable "observer_instance_type" {
  description = "EC2 instance type for the tiny Flink-style observer UI host (t3.nano for x86_64 static musl binary, or t4g.nano for arm64)."
  type        = string
  default     = "t3.nano"
}

variable "observer_base_path" {
  description = "ALB path prefix routed to the observer Web UI (for example /_observer)."
  type        = string
  default     = "/_observer"

  validation {
    condition     = startswith(var.observer_base_path, "/") && !endswith(var.observer_base_path, "/") && var.observer_base_path != "/"
    error_message = "observer_base_path must start with '/' and not end with '/' (for example \"/_observer\")."
  }
}

variable "observer_binary_path" {
  description = "Local path to the compiled static Linux glommio-cluster-observer binary uploaded to the cluster S3 bucket for the observer instance."
  type        = string
  default     = "../../target/x86_64-unknown-linux-musl/release/glommio-cluster-observer"
}

variable "acm_certificate_arn" {
  description = "Optional ACM certificate ARN for HTTPS :443 on the ALB (automatically enables HTTP :80 -> HTTPS :443 redirect)."
  type        = string
  default     = ""
}

variable "enable_waf" {
  description = "Attach a regional AWS WAFv2 WebACL (Common + KnownBadInputs + rate limiting) to the ALB."
  type        = bool
  default     = false
}

variable "waf_rate_limit" {
  description = "Maximum requests per 5-minute window per client IP when enable_waf is true."
  type        = number
  default     = 2000
}

variable "force_destroy_bucket" {
  description = "Allow tofu destroy to delete non-empty S3 checkpoint buckets. Set false for production data retention."
  type        = bool
  default     = true
}
