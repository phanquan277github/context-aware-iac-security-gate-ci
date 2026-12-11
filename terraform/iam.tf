###############################################################################
# EC2 application role
###############################################################################

data "aws_iam_policy_document" "ec2_assume_role" {
  statement {
    sid     = "EC2AssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "app" {
  name                 = "${local.name_prefix}-app-role"
  description          = "Role assumed by application EC2 instances"
  assume_role_policy   = data.aws_iam_policy_document.ec2_assume_role.json
  max_session_duration = 3600

  tags = {
    Name = "${local.name_prefix}-app-role"
  }
}

data "aws_iam_policy_document" "app_s3_access" {
  statement {
    sid       = "ListAppDataBucket"
    effect    = "Allow"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = [aws_s3_bucket.app_data.arn]
  }

  statement {
    sid    = "ReadWriteAppDataObjects"
    effect = "Allow"

    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:DeleteObject",
      "s3:AbortMultipartUpload",
      "s3:ListMultipartUploadParts",
    ]

    resources = ["${aws_s3_bucket.app_data.arn}/*"]
  }

  statement {
    sid    = "WriteDatabaseBackups"
    effect = "Allow"

    actions = [
      "s3:PutObject",
      "s3:AbortMultipartUpload",
      "s3:ListMultipartUploadParts",
    ]

    resources = ["${aws_s3_bucket.backups.arn}/*"]
  }
}

resource "aws_iam_policy" "app_s3_access" {
  name        = "${local.name_prefix}-app-s3-access"
  description = "S3 access for the application tier"
  policy      = data.aws_iam_policy_document.app_s3_access.json

  tags = {
    Name = "${local.name_prefix}-app-s3-access"
  }
}

resource "aws_iam_role_policy_attachment" "app_s3_access" {
  role       = aws_iam_role.app.name
  policy_arn = aws_iam_policy.app_s3_access.arn
}

data "aws_iam_policy_document" "app_observability" {
  statement {
    sid    = "WriteApplicationLogs"
    effect = "Allow"

    actions = [
      "logs:CreateLogStream",
      "logs:DescribeLogStreams",
      "logs:PutLogEvents",
    ]

    resources = ["${aws_cloudwatch_log_group.app.arn}:*"]
  }

  statement {
    sid       = "PublishCustomMetrics"
    effect    = "Allow"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["CWAgent", "WebApp/${var.environment}"]
    }
  }
}

resource "aws_iam_policy" "app_observability" {
  name        = "${local.name_prefix}-app-observability"
  description = "CloudWatch Logs and metrics access for the application tier"
  policy      = data.aws_iam_policy_document.app_observability.json

  tags = {
    Name = "${local.name_prefix}-app-observability"
  }
}

resource "aws_iam_role_policy_attachment" "app_observability" {
  role       = aws_iam_role.app.name
  policy_arn = aws_iam_policy.app_observability.arn
}

# SSM Session Manager for shell access without opening SSH or using a key pair.
resource "aws_iam_role_policy_attachment" "app_ssm" {
  role       = aws_iam_role.app.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "app" {
  name = "${local.name_prefix}-app-instance-profile"
  role = aws_iam_role.app.name

  tags = {
    Name = "${local.name_prefix}-app-instance-profile"
  }
}

###############################################################################
# RDS enhanced monitoring role
###############################################################################

data "aws_iam_policy_document" "rds_assume_role" {
  statement {
    sid     = "RDSAssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["monitoring.rds.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "rds_monitoring" {
  name                 = "${local.name_prefix}-rds-monitoring-role"
  description          = "Allows RDS to publish enhanced monitoring metrics"
  assume_role_policy   = data.aws_iam_policy_document.rds_assume_role.json
  max_session_duration = 3600

  tags = {
    Name = "${local.name_prefix}-rds-monitoring-role"
  }
}

resource "aws_iam_role_policy_attachment" "rds_monitoring" {
  role       = aws_iam_role.rds_monitoring.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
}