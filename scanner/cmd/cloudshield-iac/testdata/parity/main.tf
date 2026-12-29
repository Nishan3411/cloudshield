variable "open" {
  default = "0.0.0.0/0"
}

resource "aws_s3_bucket" "docs" {
  bucket = "halden-docs"
}

resource "aws_s3_bucket_acl" "docs" {
  bucket = aws_s3_bucket.docs.id
  acl    = "public-read-write"
}

resource "aws_security_group" "web" {
  name = "web"

  ingress {
    from_port   = 0
    to_port     = 1024
    protocol    = "tcp"
    cidr_blocks = [var.open]
  }
}

resource "aws_ebs_volume" "data" {
  count             = 2
  availability_zone = "eu-north-1a"
  size              = 20
  encrypted         = count.index == 0
}
