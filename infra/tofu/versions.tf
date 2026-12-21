terraform {
  required_version = ">= 1.8.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
    http = {
      source  = "hashicorp/http"
      version = "~> 3.4"
    }
  }

  # For shared team deployments, uncomment and configure an encrypted S3 state
  # bucket (OpenTofu 1.10+ supports native S3 lockfiles without DynamoDB):
  #
  # backend "s3" {
  #   bucket       = "my-org-tofu-state"
  #   key          = "glommio-metal-cluster/prod/terraform.tfstate"
  #   region       = "eu-north-1"
  #   encrypt      = true
  #   use_lockfile = true
  # }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project   = var.project_tag
      Cluster   = var.cluster_name
      ManagedBy = "opentofu"
    }
  }
}
