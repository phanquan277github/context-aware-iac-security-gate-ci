"""Official Checkov names and independently checked references for the report."""

import json
from pathlib import Path

CHECKOV_INDEX = "https://www.checkov.io/5.Policy%20Index/terraform.html"
CHECKOV_METADATA = json.loads(Path(__file__).with_name("checkov-aws-rules.json").read_bytes())
CHECKOV_RULE_NAMES = CHECKOV_METADATA["rules"]

# The Checkov 3.3.17 PyPI attestation identifies this source revision.
CHECKOV_SOURCE = ("https://github.com/bridgecrewio/checkov/blob/"
                  "ba421a3a8425f623a8ae512c5edc2c1e0cce7f6d/checkov/terraform/checks/")
AWS_VPC = "https://docs.aws.amazon.com/vpc/latest/userguide/"
AWS_S3 = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/"
AWS_EC2 = "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/"

# A condition is included only when checked against the pinned rule and its base class.
RULE_CONDITIONS = {
    "CKV_AWS_3": ("resource/aws/EBSEncryption.py",
                  "Checkov so sánh thuộc tính encrypted của aws_ebs_volume với true. Thiếu thuộc tính cho kết quả FAIL."),
    "CKV_AWS_18": ("graph_checks/aws/S3BucketLogging.yaml",
                   "Checkov kiểm tra sự hiện diện của thuộc tính logging trên aws_s3_bucket hoặc kết nối đến aws_s3_bucket_logging."),
    "CKV_AWS_27": ("resource/aws/SQSQueueEncryption.py",
                   "Checkov trả PASS nếu giá trị đầu tiên của sqs_managed_sse_enabled hoặc kms_master_key_id "
                   "trong cấu hình đã chuẩn hóa được Python đánh giá là truthy."),
    "CKV_AWS_126": ("resource/aws/EC2DetailedMonitoringEnabled.py",
                    "Checkov so sánh thuộc tính monitoring của aws_instance với true. Thiếu thuộc tính cho kết quả FAIL."),
    "CKV_AWS_130": ("resource/aws/SubnetPublicIP.py",
                    "Checkov kiểm tra map_public_ip_on_launch trên aws_subnet. Giá trị true cho kết quả FAIL. "
                    "Thiếu thuộc tính cho kết quả PASS theo rule."),
    "CKV_AWS_145": ("graph_checks/aws/S3KMSEncryptedByDefault.yaml",
                    "Checkov tìm sse_algorithm bằng aws:kms trong cấu hình mã hóa mặc định nội tuyến trên "
                    "aws_s3_bucket hoặc trong cấu hình aws_s3_bucket_server_side_encryption_configuration được liên kết."),
    "CKV_AWS_189": ("resource/aws/EBSVolumeEncryptedWithCMK.py",
                    "Checkov kiểm tra sự hiện diện của kms_key_id trên aws_ebs_volume bằng điều kiện ANY_VALUE."),
    "CKV2_AWS_11": ("graph_checks/aws/VPCHasFlowLog.yaml",
                    "Checkov kiểm tra có kết nối giữa aws_vpc và aws_flow_log trong đồ thị Terraform."),
}
AWS_REFERENCES = {
    "CKV_AWS_3": "https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html",
    "CKV_AWS_18": AWS_S3 + "ServerLogs.html",
    "CKV_AWS_27": "https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-server-side-encryption.html",
    "CKV_AWS_88": AWS_EC2 + "using-instance-addressing.html",
    "CKV_AWS_126": AWS_EC2 + "manage-detailed-monitoring.html",
    "CKV_AWS_130": AWS_VPC + "subnet-public-ip.html",
    "CKV_AWS_135": AWS_EC2 + "ebs-optimized.html",
    "CKV_AWS_144": AWS_S3 + "replication.html",
    "CKV_AWS_145": AWS_S3 + "UsingKMSEncryption.html",
    "CKV_AWS_189": "https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html",
    "CKV_AWS_260": AWS_VPC + "security-group-rules.html",
    "CKV2_AWS_11": AWS_VPC + "flow-logs.html",
    "CKV2_AWS_12": AWS_VPC + "default-security-group.html",
    "CKV2_AWS_61": AWS_S3 + "object-lifecycle-mgmt.html",
    "CKV2_AWS_62": AWS_S3 + "EventNotifications.html",
}
