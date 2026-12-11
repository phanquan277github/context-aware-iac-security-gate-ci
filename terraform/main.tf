resource "aws_vpc" "v" {
 cidr_block = "10.60.0.0/16"
}
resource "aws_security_group" "g" {
 name = "p8-mixed"
 vpc_id = aws_vpc.v.id
}
resource "aws_security_group_rule" "http" {
 type = "ingress"
 from_port = 80
 to_port = 80
 protocol = "tcp"
 cidr_blocks = ["0.0.0.0/0"]
 security_group_id = aws_security_group.g.id
}
resource "aws_security_group_rule" "egress" {
 type = "egress"
 from_port = 0
 to_port = 0
 protocol = "-1"
 cidr_blocks = ["0.0.0.0/0"]
 security_group_id = aws_security_group.g.id
}
resource "aws_iam_policy" "p" {
 name = "p8-fixture-policy"
 policy = jsonencode({
  Version = "2012-10-17"
  Statement = [{
   Effect = "Allow"
   Action = "*"
   Resource = "*"
  }]
 })
}
resource "aws_s3_bucket" "b" {
 bucket = "p8-independent-fixture-bucket"
}
resource "aws_lambda_function" "f" {
 function_name = "p8-fixture-function"
 role = "arn:aws:iam::123456789012:role/p8-lambda"
 filename = "not-deployed.zip"
 handler = "index.handler"
 runtime = "python3.12"
}
resource "aws_s3_bucket" "twin" {
 bucket = "p8-independent-fixture-twin"
}
