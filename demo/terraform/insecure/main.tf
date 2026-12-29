# Halden Freight is a fictional company. This configuration is wrong on purpose.

variable "office_cidr" {
  type    = string
  default = "198.51.100.0/24"
}

resource "aws_s3_bucket" "customer_documents" {
  bucket = "halden-customer-documents"
}

resource "aws_s3_bucket_public_access_block" "customer_documents" {
  bucket                  = aws_s3_bucket.customer_documents.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = false
}

data "aws_iam_policy_document" "portal" {
  statement {
    sid       = "PortalDownloads"
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = [aws_s3_bucket.customer_documents.arn, "${aws_s3_bucket.customer_documents.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }
}

resource "aws_s3_bucket_policy" "customer_documents" {
  bucket = aws_s3_bucket.customer_documents.id
  policy = data.aws_iam_policy_document.portal.json
}

resource "aws_security_group" "tracking" {
  name = "tracking-web"

  ingress {
    description = "HTTPS"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "SSH, opened during an incident and never closed"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "tracking" {
  ami                    = "ami-0123456789abcdef0"
  instance_type          = "t4g.small"
  vpc_security_group_ids = [aws_security_group.tracking.id]
}

resource "aws_db_instance" "orders" {
  identifier          = "halden-orders"
  engine              = "postgres"
  instance_class      = "db.t4g.small"
  allocated_storage   = 50
  username            = "orders"
  publicly_accessible = true
}

resource "aws_iam_policy" "deploy" {
  name = "halden-deploy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
