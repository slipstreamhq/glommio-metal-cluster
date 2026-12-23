# OpenTofu AWS Deployment (`infra/tofu/`)

Declarative OpenTofu / Terraform (`>= 1.8`, `hashicorp/aws ~> 5.80`) deployment for a realistic 3-AZ AWS Nitro bare-metal Glommio cluster with a single Application Load Balancer routing both the cluster API and the Flink-style observer Web UI.

## Architecture

```text
Operator / Edge (allow_cidrs, optional AWS WAFv2 + ACM HTTPS :443)
   |
   v
Application Load Balancer (Public Subnets across 3 AZs)
   |-- default (/, /kv/*, /checkpoint) --> Bare-Metal Cluster TG (:8080)
   |     health check: GET :9644/_glommio/health (dedicated admin port)
   |
   `-- /_observer & /_observer/* --------> Tiny Observer TG (:9090)
         health check: GET /_observer/healthz
                 |                                      |
                 v                                      v
  Private Subnets (3 AZs, ZERO public IPs)     Tiny Observer Host (t3.nano Spot)
  - Elastic Auto Scaling Group (Launch Tmplt)  - Amazon Linux 2023, zero SSH
  - Mixed Spot/On-Demand + Rolling Refresh     - Inbound ONLY from ALB SG (:9090)
  - Dedicated 8 GiB encrypted gp3 NVMe WAL     - Discovers nodes via S3 manifests + EC2 tags
  - SWIM/Raft/1-port Mux (:7946-7948, :8443)   - Polls private :9644, S3, EC2 API
  - Uniform zero-seed IMDSv2 user-data (hop=1) - Zero static ENIs or hardcoded IPs
                 |                                      |
                 `------------+-------------------------'
                              v
                S3 VPC Gateway Endpoint ($0/mo)
                              |
                              v
          Private S3 Checkpoint Bucket (AES256, TLS-only)
```

### Why This Layout Avoids Local Confusion and Keeps Cost Low

- **One URL for both app and observer:** `http://<alb_dns>/` hits the bare-metal UEFI cluster directly (with transparent cross-node VPC HTTP forwarding on `:8080` so round-robin ALB requests to any node serve any tablet), while `http://<alb_dns>/_observer/` opens the live Flink-style Web UI running inside the VPC with zero port conflicts on your laptop.
- **Zero public IPs on cluster nodes:** All bare-metal UEFI cluster nodes sit in private subnets with no internet route and no NAT Gateway (`$0/mo`). S3 checkpointing and cold-node hydration run over AWS's private backbone through the free S3 VPC Gateway Endpoint.
- **Strict SG isolation:** The cluster Security Group only accepts `:8080` and `:9644` from the ALB, the observer instance, and peer cluster nodes. The observer Security Group only accepts `:9090` from the ALB (no SSH port open anywhere).
- **Fast, clean teardown:** Bare-metal nodes handle AWS Nitro's virtual ACPI power button (`PM1_STS.PWRBTN_STS` -> ACPI S5 / PSCI `SYSTEM_OFF`) so `tofu destroy` powers off nodes cleanly in seconds instead of waiting ~4 minutes for AWS's ACPI timeout, removing the ALB, WAF, observer, cluster nodes, ENIs, VPC endpoint, IAM roles, and VPC without orphaned resources.

## Prerequisites

1. Authenticate with AWS CLI v2 (`aws login`).
2. Install [OpenTofu](https://opentofu.org/docs/intro/install/) (`tofu`) or Terraform (`terraform`).
3. Build the static musl observer binary (avoids host glibc vs Amazon Linux 2023 glibc mismatches) and publish the bare-metal UEFI AMI:

```bash
# From the repository root:
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p glommio-cluster-observer

# Publish default KV AMI:
./scripts/aws-publish-ami.sh

# Or publish the Clustered Top-10 Stock Ticker AMI instead:
BIN_NAME=glommio-metal-ticker-node ./scripts/aws-publish-ami.sh
```

## Deploy

```bash
cd infra/tofu
cp terraform.tfvars.example terraform.tfvars   # allow_cidrs = [] auto-detects your IP/32

# Export short-lived credentials from `aws login` for hashicorp/aws v5
# (unset any expired env vars first before refreshing after token expiry)
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_CREDENTIAL_EXPIRATION
eval "$(aws configure export-credentials --format env)"

tofu init
tofu plan
tofu apply
```

When `tofu apply` completes, open the printed `observer_ui_url` (`http://<alb_dns>/_observer/`) in your browser.

### Scale Out Elastically to 4+ Nodes

Change `desired_nodes = 4` in `terraform.tfvars` (or scale the Auto Scaling Group directly via AWS CLI/Console) and run `tofu apply`. Every node boots from the exact same `aws_launch_template` with zero hardcoded IPs, seeds, or voter lists: cold-boot nodes coordinate initial Raft voters via an atomic S3 `If-None-Match: *` `bootstrap.lock`, while scale-out nodes read `bootstrap.lock`, discover live peers from `clusters/<cluster>/discovery/peers/`, join as Raft learners, promote automatically, and trigger two-phase S3 tablet drain rebalancing live in `/_observer/`. Setting `enable_ipv6 = true` enables VPC `/56` IPv6, subnet `/64` SLAAC, and dual-stack ALB mode.

### Tear Down to `$0`

```bash
tofu destroy
```

Remember to also deregister the AMI and EBS snapshot if you want `$0` storage cost (`./scripts/aws-cluster-down.sh --all` cleans up any remaining tagged AMI/snapshots).

## Scaling This Blueprint to Full Enterprise Production

The OpenTofu module already implements private-subnet isolation, IMDSv2 hop-limit 1, TLS-only S3 bucket policy, least-privilege IAM roles, optional ACM TLS 1.3 (`acm_certificate_arn`), and optional regional AWS WAFv2 (`enable_waf = true`). For an internet-facing production deployment, add these layers on top:

1. **Edge Defense (CloudFront + WAF + Shield):** Put Amazon CloudFront with a custom Route 53 domain and AWS WAF (Bot Control + rate limiting) in front of the ALB, and restrict `allow_cidrs` to the AWS-managed CloudFront origin prefix list plus a secret origin-verify header checked on the ALB listener.
2. **Separate Internal vs Public Access for `/_observer/`:** In production, do not expose `/_observer/` on the public customer ALB at all. Put the observer behind a second **internal ALB** accessible only over AWS Verified Access, Tailscale/WireGuard VPN, or Cognito/OIDC ALB authentication (`authenticate-oidc`).
3. **Move the Observer Into Private Subnets Too:** Add a VPC Interface Endpoint for `ec2` (or drop EC2 API polling in favor of CloudWatch/Prometheus metrics) so the observer also has zero public IP, and run it as an ECS Fargate task or small ASG (`min=1, max=2`) instead of a single EC2 instance.
4. **Compute & Storage Resilience:** Set `use_spot = false` (or mixed On-Demand base + Spot capacity), move cluster nodes to local NVMe Instance Store families (`i4i.large` / `c5d.large` / `c7gd.medium`) for sub-50 us FUA WAL latency, set `force_destroy_bucket = false` with S3 versioning + lifecycle retention, and move OpenTofu state to an encrypted S3 backend (`versions.tf`).
5. **Observability & Alerting:** Scrape `:9644/_glommio/metrics` with Amazon Managed Prometheus (or Grafana Agent inside the private VPC), alert on Raft leaderless windows, SWIM quarantine events, S3 PUT failures, and NVMe FUA p99 latency, and export ALB access logs and WAF logs to a dedicated audit S3 bucket.
