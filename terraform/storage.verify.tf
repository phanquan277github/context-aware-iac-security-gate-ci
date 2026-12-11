# Synthetic reporting fixture, used only for a static check.
resource "aws_ebs_volume" "ordinal" {
  count             = 2
  availability_zone = "us-east-1a"
  size              = 1
  encrypted         = false
}

resource "aws_sqs_queue" "named" {
  for_each                = toset(["sample_north", "sample_south"])
  name                    = "static-reporting-${each.key}"
  sqs_managed_sse_enabled = false
}
