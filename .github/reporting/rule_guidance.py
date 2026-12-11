"""Authored report guidance by Checkov ID, independent of scanner and workload text.

Control meanings are checked against Checkov's Terraform Policy Index.
The AWS links explain the relevant configuration and trade-offs.
"""

import json
from pathlib import Path

CHECKOV_INDEX = "https://www.checkov.io/5.Policy%20Index/terraform.html"
CHECKOV_METADATA = json.loads(Path(__file__).with_name("checkov-aws-rules.json").read_bytes())
CHECKOV_RULE_NAMES = CHECKOV_METADATA["rules"]
AWS_VPC = "https://docs.aws.amazon.com/vpc/latest/userguide/"
AWS_S3 = "https://docs.aws.amazon.com/AmazonS3/latest/userguide/"
AWS_EC2 = "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/"

# title, issue, guidance, AWS documentation
RULE_GUIDANCE = {
    "CKV_AWS_130": (
        "Subnet tự động cấp IPv4 công khai",
        "Cấu hình subnet yêu cầu tự cấp IPv4 công khai khi khởi chạy. Khả năng kết nối còn phụ thuộc vào đường định tuyến và các kiểm soát mạng.",
        "Nếu workload không cần IPv4 công khai mặc định, đặt map_public_ip_on_launch = false. Rà soát các dịch vụ đang phụ thuộc vào thuộc tính này trước khi đổi.",
        AWS_VPC + "subnet-public-ip.html",
    ),
    "CKV_AWS_260": (
        "Security group mở ingress cổng 80 từ mọi địa chỉ IPv4",
        "Nguồn 0.0.0.0/0 cho phép kết nối từ bất kỳ địa chỉ IPv4 nào nếu tồn tại đường mạng đến tài nguyên.",
        "Giới hạn nguồn ingress vào CIDR cần thiết hoặc security group của tầng chuyển tiếp phù hợp. Rà soát yêu cầu đối với endpoint công khai trước khi đổi.",
        AWS_VPC + "security-group-rules.html",
    ),
    "CKV_AWS_145": (
        "S3 chưa đáp ứng mã hóa mặc định bằng KMS",
        "Rule yêu cầu SSE-KMS mặc định. Bucket dùng SSE-S3 có mã hóa nhưng chưa đáp ứng yêu cầu KMS của rule.",
        "Khai báo SSE-KMS mặc định cho bucket và xác minh quyền sử dụng khóa của các dịch vụ đọc, ghi.",
        AWS_S3 + "UsingKMSEncryption.html",
    ),
    "CKV2_AWS_11": (
        "VPC thiếu cấu hình Flow Logs theo rule",
        "Thiếu Flow Logs làm giảm dữ liệu để điều tra lưu lượng mạng.",
        "Khai báo VPC Flow Log cho VPC liên quan, chọn đích log và kiểm quyền ghi cùng chính sách lưu trữ.",
        AWS_VPC + "flow-logs.html",
    ),
    "CKV2_AWS_12": (
        "Default security group chưa chặn toàn bộ lưu lượng",
        "Rule yêu cầu default security group của VPC không có rule cho phép ingress hoặc egress.",
        "Rà soát tài nguyên đang dùng default security group. Chuyển chúng sang security group riêng trước khi loại các rule mặc định để đáp ứng control.",
        AWS_VPC + "default-security-group.html",
    ),
    "CKV_AWS_88": (
        "Cấu hình EC2 cho phép địa chỉ IP công khai",
        "Địa chỉ IP công khai có thể cho phép truy cập trực tiếp nếu đường mạng và kiểm soát truy cập cho phép.",
        "Tắt cấp IP công khai cho workload chỉ cần truy cập nội bộ và kiểm tra cả cấu hình subnet lẫn EC2 hoặc launch template.",
        AWS_EC2 + "using-instance-addressing.html",
    ),
    "CKV_AWS_126": (
        "EC2 chưa bật detailed monitoring",
        "Basic monitoring cung cấp nhiều metric mặc định theo chu kỳ năm phút. Detailed monitoring tăng độ phân giải cho các metric đó.",
        "Đánh giá yêu cầu giám sát, rồi bật detailed monitoring cho instance cần dữ liệu CloudWatch ở chu kỳ một phút.",
        AWS_EC2 + "manage-detailed-monitoring.html",
    ),
    "CKV2_AWS_61": (
        "S3 bucket thiếu cấu hình lifecycle",
        "Thiếu quy tắc lifecycle được khai báo khiến việc chuyển lớp lưu trữ hoặc xử lý dữ liệu hết hạn không tự động theo policy của workload.",
        "Khai báo lifecycle theo yêu cầu lưu giữ dữ liệu. Xác minh điều kiện expiration trước khi áp dụng cho dữ liệu thật.",
        AWS_S3 + "object-lifecycle-mgmt.html",
    ),
    "CKV2_AWS_62": (
        "S3 bucket thiếu thông báo sự kiện",
        "Thiếu cấu hình thông báo cho các sự kiện cần theo dõi làm giảm khả năng kích hoạt quy trình downstream.",
        "Chọn sự kiện cần theo dõi và cấu hình đích được hỗ trợ. Kiểm tra quyền gửi thông báo đến đích.",
        AWS_S3 + "EventNotifications.html",
    ),
    "CKV_AWS_18": (
        "S3 bucket thiếu server access logging",
        "Thiếu server access logs làm giảm dữ liệu về các request gửi đến bucket.",
        "Bật server access logging vào bucket đích phù hợp và kiểm tra quyền ghi log.",
        AWS_S3 + "ServerLogs.html",
    ),
    "CKV_AWS_144": (
        "S3 bucket thiếu cấu hình sao chép liên vùng",
        "Rule kiểm tra Cross-Region Replication, một kiểm soát phục hồi và phân bố dữ liệu.",
        "Nếu policy yêu cầu sao chép liên vùng, cấu hình versioning và replication giữa các bucket ở hai vùng. Kiểm quyền IAM, KMS và yêu cầu lưu trú dữ liệu.",
        AWS_S3 + "replication.html",
    ),
    "CKV_AWS_135": (
        "EC2 chưa đáp ứng cấu hình EBS-optimized theo rule",
        "Đây là kiểm soát về hiệu năng I/O cho EBS. Một số loại instance đã bật tối ưu hóa mặc định.",
        "Kiểm tra instance type và trạng thái EBS-optimized mặc định trước khi cập nhật khai báo Terraform.",
        AWS_EC2 + "ebs-optimized.html",
    ),
}
