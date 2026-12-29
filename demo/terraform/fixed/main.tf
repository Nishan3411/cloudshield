# The same fictional environment after following the remediation advice.

variable "office_cidr" {
  type    = string
  default = "198.51.100.0/24"
}

resource "aws_kms_key" "data" {
  description         = "Customer documents and orders"
  enable_key_rotation = true
}

resource "aws_s3_bucket" "logs" {
  # cloudshield:ignore CS-AWS-S3-006 until=2099-12-31 reason=the log bucket cannot log to itself
  bucket = "halden-access-logs"
}

resource "aws_s3_bucket" "customer_documents" {
  bucket = "halden-customer-documents"
}

locals {
  buckets = {
    logs      = aws_s3_bucket.logs
    documents = aws_s3_bucket.customer_documents
  }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_public_access_block" "customer_documents" {
  bucket                  = aws_s3_bucket.customer_documents.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "tls_only" {
  for_each = local.buckets

  statement {
    sid       = "TlsOnly"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [each.value.arn, "${each.value.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = data.aws_iam_policy_document.tls_only["logs"].json
}

resource "aws_s3_bucket_policy" "customer_documents" {
  bucket = aws_s3_bucket.customer_documents.id
  policy = data.aws_iam_policy_document.tls_only["documents"].json
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_versioning" "customer_documents" {
  bucket = aws_s3_bucket.customer_documents.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.data.arn
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "customer_documents" {
  bucket = aws_s3_bucket.customer_documents.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.data.arn
    }
  }
}

resource "aws_s3_bucket_logging" "customer_documents" {
  bucket        = aws_s3_bucket.customer_documents.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "documents/"
}

resource "aws_security_group" "tracking" {
  name = "tracking-web"

  dynamic "ingress" {
    for_each = { 443 = "0.0.0.0/0", 22 = var.office_cidr }
    content {
      from_port   = ingress.key
      to_port     = ingress.key
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }
}

resource "aws_instance" "tracking" {
  ami                    = "ami-0123456789abcdef0"
  instance_type          = "t4g.small"
  vpc_security_group_ids = [aws_security_group.tracking.id]

  metadata_options {
    http_tokens = "required"
  }
}

resource "aws_db_instance" "orders" {
  identifier              = "halden-orders"
  engine                  = "postgres"
  instance_class          = "db.t4g.small"
  allocated_storage       = 50
  username                = "orders"
  publicly_accessible     = false
  storage_encrypted       = true
  kms_key_id              = aws_kms_key.data.arn
  backup_retention_period = 14
}

resource "aws_iam_policy" "deploy" {
  name = "halden-deploy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ecs:UpdateService", "ecs:DescribeServices"]
      Resource = "arn:aws:ecs:eu-north-1:111122223333:service/tracking/*"
    }]
  })
}
