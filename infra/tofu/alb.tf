locals {
  use_https = var.acm_certificate_arn != ""
}

resource "aws_lb" "this" {
  name_prefix                = "gmc-"
  internal                   = false
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.alb.id]
  subnets                    = aws_subnet.public[*].id
  drop_invalid_header_fields = true
  idle_timeout               = 120

  tags = {
    Name = "${local.name_prefix}-alb"
  }
}

# Target Group 1: Bare-metal Glommio UEFI cluster app (:8080) with health
# checks routed to the isolated dedicated admin port (:9644/_glommio/health).
resource "aws_lb_target_group" "cluster_app" {
  name_prefix          = "gmca-"
  port                 = 8080
  protocol             = "HTTP"
  vpc_id               = aws_vpc.this.id
  target_type          = "instance"
  deregistration_delay = 15

  health_check {
    enabled             = true
    protocol            = "HTTP"
    port                = tostring(var.admin_port)
    path                = "${var.admin_prefix}/health"
    matcher             = "200"
    interval            = 15
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  lifecycle {
    create_before_destroy = true
  }

  tags = {
    Name = "${local.name_prefix}-app-tg"
  }
}

resource "aws_lb_target_group_attachment" "cluster_app" {
  count            = var.node_count
  target_group_arn = aws_lb_target_group.cluster_app.arn
  target_id        = aws_instance.cluster_node[count.index].id
  port             = 8080
}

# Target Group 2: Tiny Flink-style observer UI instance (:9090) mounted behind
# the same ALB under var.observer_base_path (default /_observer).
resource "aws_lb_target_group" "observer_ui" {
  count                = var.enable_observer_instance ? 1 : 0
  name_prefix          = "gmco-"
  port                 = 9090
  protocol             = "HTTP"
  vpc_id               = aws_vpc.this.id
  target_type          = "instance"
  deregistration_delay = 10

  health_check {
    enabled             = true
    protocol            = "HTTP"
    port                = "traffic-port"
    path                = "${var.observer_base_path}/healthz"
    matcher             = "200"
    interval            = 15
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }

  lifecycle {
    create_before_destroy = true
  }

  tags = {
    Name = "${local.name_prefix}-observer-tg"
  }
}

resource "aws_lb_target_group_attachment" "observer_ui" {
  count            = var.enable_observer_instance ? 1 : 0
  target_group_arn = aws_lb_target_group.observer_ui[0].arn
  target_id        = aws_instance.observer[0].id
  port             = 9090
}

# HTTP :80 listener (forwards directly when no ACM cert is configured, or
# redirects 301 -> HTTPS :443 when acm_certificate_arn is set).
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.this.arn
  port              = 80
  protocol          = "HTTP"

  dynamic "default_action" {
    for_each = local.use_https ? [1] : []
    content {
      type = "redirect"
      redirect {
        port        = "443"
        protocol    = "HTTPS"
        status_code = "HTTP_301"
      }
    }
  }

  dynamic "default_action" {
    for_each = local.use_https ? [] : [1]
    content {
      type             = "forward"
      target_group_arn = aws_lb_target_group.cluster_app.arn
    }
  }
}

resource "aws_lb_listener" "https" {
  count             = local.use_https ? 1 : 0
  load_balancer_arn = aws_lb.this.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.acm_certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.cluster_app.arn
  }
}

# Route /_observer and /_observer/* on the active listener to the tiny observer
# target group while leaving /, /kv/*, and /checkpoint routed to the bare-metal
# Glommio cluster nodes.
resource "aws_lb_listener_rule" "observer_path" {
  count        = var.enable_observer_instance ? 1 : 0
  listener_arn = local.use_https ? aws_lb_listener.https[0].arn : aws_lb_listener.http.arn
  priority     = 100

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.observer_ui[0].arn
  }

  condition {
    path_pattern {
      values = [
        var.observer_base_path,
        "${var.observer_base_path}/*",
      ]
    }
  }
}

# ---------------------------------------------------------------------------
# Optional Regional AWS WAFv2 WebACL (Common + KnownBadInputs + Rate Limit)
# ---------------------------------------------------------------------------

resource "aws_wafv2_web_acl" "this" {
  count       = var.enable_waf ? 1 : 0
  name        = "${local.name_prefix}-waf"
  description = "Managed rules and IP rate limiting in front of Glommio bare-metal ALB"
  scope       = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 10

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-waf-common"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 20

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-waf-bad-inputs"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "PerIpRateLimit"
    priority = 30

    action {
      block {}
    }

    statement {
      rate_based_statement {
        limit              = var.waf_rate_limit
        aggregate_key_type = "IP"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-waf-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${local.name_prefix}-waf"
    sampled_requests_enabled   = true
  }
}

resource "aws_wafv2_web_acl_association" "alb" {
  count        = var.enable_waf ? 1 : 0
  resource_arn = aws_lb.this.arn
  web_acl_arn  = aws_wafv2_web_acl.this[0].arn
}
