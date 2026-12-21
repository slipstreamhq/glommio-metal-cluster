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
  description = "Bare-metal UEFI AMI ID deployed to the private cluster nodes."
  value       = local.effective_ami_id
}

output "s3_checkpoint_bucket" {
  description = "Private S3 bucket storing CRC32C tablet snapshots."
  value       = aws_s3_bucket.checkpoints.bucket
}

output "cluster_nodes" {
  description = "Private bare-metal Glommio cluster nodes (zero public IPs)."
  value = [
    for idx, inst in aws_instance.cluster_node : {
      node_id     = idx + 1
      instance_id = inst.id
      az          = local.azs[idx % 3]
      private_ip  = aws_network_interface.cluster_node[idx].private_ip
    }
  ]
}

output "observer_instance_id" {
  description = "EC2 instance ID of the tiny observer Web UI host (if enabled)."
  value       = var.enable_observer_instance ? aws_instance.observer[0].id : null
}

output "console_log_command" {
  description = "AWS CLI command to inspect node-1 serial boot logs."
  value       = "aws ec2 get-console-output --region ${var.aws_region} --instance-id ${aws_instance.cluster_node[0].id} --latest --output text"
}
