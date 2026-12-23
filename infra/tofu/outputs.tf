locals {
  alb_scheme = var.acm_certificate_arn != "" ? "https" : "http"
}

output "alb_dns_name" {
  description = "Application Load Balancer DNS name."
  value       = aws_lb.this.dns_name
}

output "alb_allowed_cidrs" {
  description = "Effective inbound firewall CIDRs permitted to reach the ALB."
  value       = local.effective_allow_cidrs
}

output "app_url" {
  description = "Cluster application URL behind the ALB (/, /kv/<key>, /checkpoint)."
  value       = "${local.alb_scheme}://${aws_lb.this.dns_name}/"
}

output "observer_ui_url" {
  description = "Flink-style cluster observer Web UI URL routed behind the same ALB."
  value       = var.enable_observer_instance ? "${local.alb_scheme}://${aws_lb.this.dns_name}${var.observer_base_path}/" : null
}

output "cluster_ami_id" {
  description = "Bare-metal UEFI AMI ID deployed to the private Auto Scaling Group."
  value       = local.effective_ami_id
}

output "s3_checkpoint_bucket" {
  description = "Private S3 bucket storing CRC32C tablet snapshots and dynamic discovery manifests."
  value       = aws_s3_bucket.checkpoints.bucket
}

output "s3_discovery_prefix" {
  description = "S3 prefix holding elastic membership manifests and atomic bootstrap.lock."
  value       = "${local.discovery_s3_prefix}/"
}

output "autoscaling_group_name" {
  description = "Name of the 3-AZ elastic Auto Scaling Group managing private bare-metal Glommio nodes."
  value       = aws_autoscaling_group.cluster_node.name
}

output "launch_template_id" {
  description = "EC2 Launch Template ID for rolling bare-metal UEFI AMI upgrades."
  value       = aws_launch_template.cluster_node.id
}

output "observer_instance_id" {
  description = "EC2 instance ID of the tiny observer Web UI host (if enabled)."
  value       = var.enable_observer_instance ? aws_instance.observer[0].id : null
}

output "describe_nodes_command" {
  description = "AWS CLI command to list live elastic ASG cluster instances and their private IPs."
  value       = "aws ec2 describe-instances --region ${var.aws_region} --filters Name=tag:Cluster,Values=${var.cluster_name} Name=tag:Role,Values=cluster-node Name=instance-state-name,Values=running --query 'Reservations[].Instances[].[InstanceId,Placement.AvailabilityZone,PrivateIpAddress,Ipv6Address]' --output table"
}
