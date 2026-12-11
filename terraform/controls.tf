resource "aws_sqs_queue" "access_token_example" {
  name                    = "synthetic-privacy-boundary"
  sqs_managed_sse_enabled = false
}

resource "aws_vpc" "demo_network" {
  cidr_block = "10.84.0.0/16"
}
