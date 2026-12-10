"""Offline, dependency-free presentation of CI-4 disclosure-approved records."""
from html import escape
import re

from publication_policy import public_resource_type
from rule_guidance import CHECKOV_INDEX, RULE_GUIDANCE

REDACTED = "Đã ẩn theo chính sách công bố (redacted)"
NOT_EXPORTED = "Không có trong bản xuất đã lọc"
TECHNICAL_KEYS = (
    "internet_exposure", "public_access", "reachability", "resource_role", "privilege_impact",
    "wildcard_action", "wildcard_resource", "encryption_missing", "logging_missing",
)
CLASSIFICATION = {
    "scored": "Đã chấm điểm",
    "unsupported_rule": "Ngoài phạm vi mô hình (unsupported)",
    "unscorable_feature_extraction": "Trong phạm vi nhưng chưa chấm được (unscorable)",
}
FEATURE_STATES = {
    "unknown": "unknown — thiếu bằng chứng tĩnh để kết luận",
    "not_applicable": "not_applicable — đặc trưng không áp dụng cho rule này",
}
SOURCE_REPOSITORY = "https://github.com/phanquan277github/context-aware-iac-security-gate-ci"


def display(value):
    return "N/A" if value is None else str(value)


def h(value):
    return escape(display(value), quote=True)


def facts(items):
    return "<dl>" + "".join(f"<dt>{h(key)}</dt><dd>{h(value)}</dd>" for key, value in items) + "</dl>"


def source_href(record, item):
    """Link only to locations already disclosed by the verified CI-4 artifact."""
    sha = record.get("scanned_commit_sha")
    start, end = item["line_start"], item["line_end"]
    if (record.get("scan_complete") is not True or not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{40}", sha)
            or sha != record.get("input_commit_sha") or item["source_path"] != "main.tf"
            or type(start) is not int or type(end) is not int or not 1 <= start <= end <= 2**20):
        return None
    kind = (record.get("context_provenance") or {}).get("assessment_type")
    fixture = record.get("publication_fixture")
    if kind == "fixture" and fixture in {"pass", "review", "error", "ci5"}:
        path = f".github/ci_gate_fixtures/{fixture}/main.tf"
    elif kind in {"automatic_pr", "automatic_push", "on_demand_pr"}:
        path = "terraform/main.tf"
    else:
        return None
    return f"{SOURCE_REPOSITORY}/blob/{sha}/{path}#L{start}-L{end}"


def finding(item, record, *, public_projection, authorized_links=None):
    guidance = RULE_GUIDANCE.get(item["check_id"])
    rule = item["check_id"] or "Không có mã rule trong bản xuất"
    title = guidance[0] if guidance else item["check_name"] if not public_projection else None
    location = item["source_path"]
    if location and item["line_start"] is not None and item["line_end"] is not None:
        location = f"{location} · dòng {item['line_start']}–{item['line_end']}"
    metadata = [
        ("Loại tài nguyên", item["resource_type"]), ("Địa chỉ tài nguyên", item["resource"]),
        ("Vị trí nguồn", location),
    ]
    details = [("Finding ID", item["finding_id"]), ("Phân loại", CLASSIFICATION[item["classification"]])]
    for label, value in metadata:
        if public_projection:
            value = (public_resource_type(value) if label == "Loại tài nguyên" else None) or REDACTED
        details.append((label, value if value is not None else NOT_EXPORTED))
    summary = ""
    context = ""
    if item["classification"] == "scored":
        details.extend([("Mức nghiêm trọng D-022", item["severity_numeric"]),
                        ("Điểm ưu tiên ML", item["priority_score"]),
                        ("Hạng kỳ vọng", item["priority_rank_expected"]),
                        ("Số finding đồng hạng", item["priority_tie_group_size"])])
        if item["priority_tie_group_size"] > 1:
            summary = ("<p>Các finding có cùng điểm dùng chung hạng kỳ vọng, là trung bình các vị trí "
                       "mà nhóm chiếm. Mỗi Finding ID vẫn được hiển thị riêng.</p>")
        features = item["context_features"]
        context = "<h4>Ngữ cảnh kỹ thuật dùng khi chấm điểm</h4>" + facts(
            (key, FEATURE_STATES.get(features[key], features[key])) for key in TECHNICAL_KEYS if key in features)
    else:
        details.append(("Lý do", item["unsupported_reason"]))
        context = "<p>Bản xuất không có điểm, hạng và vector context cho finding này.</p>"
    remediation = ""
    if guidance:
        _, issue, steps, source = guidance
        remediation = (f"<p><strong>Vấn đề kiểm tra</strong> {h(issue)}</p>"
                       f"<p><strong>Gợi ý khắc phục</strong> {h(steps)}</p>"
                       f'<p><a href="{h(source)}">Tài liệu AWS</a> · '
                       f'<a href="{CHECKOV_INDEX}">Danh mục rule Checkov</a></p>')
    elif item["check_id"]:
        remediation = (f'<p>Chưa có hướng dẫn theo rule trong danh mục báo cáo. '
                       f'<a href="{CHECKOV_INDEX}">Tra cứu trong danh mục Checkov</a>.</p>')
    href = None
    if not public_projection:
        href = source_href(record, item) if authorized_links is None else authorized_links.get(item["finding_id"])
    link = f'<p><a href="{h(href)}">Mở vị trí tại commit đã quét</a></p>' if href else ""
    heading = f"<h3>{h(rule)} · {h(title)}</h3>" if title else f"<h3>{h(rule)}</h3>"
    return "<article>" + heading + facts(details) + link + remediation + summary + context + "</article>"


STYLE = """
:root{font-family:system-ui,sans-serif;color:#172f3b;background:#f2f5f5}
*{box-sizing:border-box}body{margin:0}main{max-width:64rem;margin:auto;padding:1.5rem}
header{background:#153745;color:white;border-radius:.8rem;padding:2rem}
header p{margin:0;color:#c7e5ed}h1{font-size:clamp(1.6rem,4vw,2.8rem);margin:.35em 0}
h2{font-size:1.25rem;margin:0 0 .8rem}h3{font-size:1rem}section{background:white;
border:1px solid #ccd8dc;border-radius:.6rem;margin:1rem 0;padding:1.25rem}
dl{display:grid;grid-template-columns:minmax(10rem,36%) 1fr;gap:.5rem 1rem;margin:0}
dt{color:#405d69}dd{margin:0;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
article+article{border-top:1px solid #c8d4d8;margin-top:1rem}
meter{vertical-align:middle;width:min(50%,16rem)}.coverage{display:flex;align-items:center;gap:.8rem}
@media(max-width:34rem){main{padding:.6rem}dl{grid-template-columns:1fr;gap:.2rem}dd{margin-bottom:.6rem}}
@media print{main{max-width:100%}section,article{break-inside:avoid}}
"""


def conclusion(record):
    if record.get("gate_status") == "PASS" and record.get("scan_complete") is True:
        return "Lượt quét đã hoàn tất và không ghi nhận failed finding trong phạm vi đầu vào."
    if record.get("gate_status") == "REVIEW":
        return "Có finding cần rà soát. Điểm ưu tiên giúp xác định thứ tự xem xét trong lượt quét."
    if record.get("gate_status") == "ERROR":
        return "Gate gặp lỗi. Các số đếm hiện có không chứng minh đầu vào an toàn."
    return "Chưa xác minh được kết quả Gate. Xem bước lỗi của wrapper."


def html_report(record, result, execution_digest, export_digest, *, public_projection=False, authorized_links=None):
    sections = []
    def section(title, content):
        sections.append(f"<section><h2>{h(title)}</h2>{content}</section>")

    section("Tóm tắt", f"<p>{h(conclusion(record))}</p>" + facts([
        ("Gate / exit", f"{display(record.get('gate_status'))} / {display(record.get('gate_exit_code'))}"),
        ("Wrapper / exit", f"{record['wrapper_status']} / {record['wrapper_exit_code']}"),
        ("Checkov quét hoàn tất", record.get("scan_complete"))]))
    section("Thông tin thực thi", facts((key, record.get(key)) for key in (
        "execution_origin", "github_run_id", "github_run_number", "github_run_attempt", "started_utc", "finished_utc",
        "duration_seconds", "trigger_event", "workflow_ref", "pr_number", "scanned_commit_sha",
        "artifact_name", "terraform_artifact_sha256")))
    section("Bối cảnh triển khai", facts((key, (record.get("business_context") or {}).get(key))
                                        for key in ("environment", "asset_criticality", "data_sensitivity"))
            + facts([("context_profile_id", record.get("context_profile_id"))]))
    if record.get("context_provenance"):
        section("Nguồn gốc bối cảnh", facts(record["context_provenance"].items()))
    counts = record.get("counts")
    coverage = "<p>N/A</p>"
    if counts:
        total = counts["failed_findings_total"]
        coverage = f"<p>Tổng số failed finding: <strong>{h(total)}</strong></p>"
        for key, label in (("supported_findings", "Đã chấm điểm"), ("unsupported_findings", "Ngoài phạm vi"),
                           ("unscorable_findings", "Trong phạm vi, chưa chấm được")):
            n = counts[key]
            coverage += (f'<p class="coverage">{label} <meter aria-label="{label}" min="0" '
                         f'max="{h(max(1,total))}" value="{h(n)}"></meter> {h(n)}</p>')
    section("Phạm vi chấm điểm", coverage)
    empty = "<p>Không có finding trong nhóm này.</p>" if result else "<p>Không có chi tiết đã xác minh.</p>"
    scored = result["ranked_supported_findings"] if result else []
    others = result["unsupported_findings"] if result else []
    def render_findings(items):
        return "".join(finding(item, record, public_projection=public_projection,
                               authorized_links=authorized_links) for item in items) or empty

    section("Finding đã xếp hạng", render_findings(scored))
    section("Finding chưa có điểm ML", "<p>Unsupported là rule ngoài phạm vi mô hình. "
            "Unscorable là finding thuộc phạm vi nhưng chưa trích xuất được đầu vào đủ điều kiện để chấm. "
            "Cả hai vẫn nằm trong danh sách cần xem xét.</p>" +
            render_findings(others))
    section("Chẩn đoán", facts([("Bước lỗi wrapper", record.get("failure_stage")),
                                ("Exit của tiến trình", record.get("process_exit_code")),
                                ("Fixture expectation", record.get("fixture_expectation"))] +
                               list(result["execution_status"].items() if result else [])))
    section("Nguồn gốc runtime và model", facts((key, record.get(key)) for key in (
        "release_id", "trusted_runtime_commit_sha", "runtime_archive_sha256", "manifest_sha256",
        "deployment_model_id", "model_sha256", "model_trust_status")))
    section("Tính toàn vẹn", facts([("Gate JSON nguồn", record.get("gate_json_sha256")),
                                    ("gate-result.json đã lọc", export_digest),
                                    ("execution.json", execution_digest)]))
    section("Giới hạn", "<p>Điểm ML biểu thị mức ưu tiên tương đối. Việc đánh giá hiệu năng khoa học "
            "dùng kết quả OOF riêng. Mức severity hiển thị lấy từ bảng D-022. N/A ở thông tin thực thi biểu thị giá trị không có trong bản ghi. Trạng thái wrapper ở thời điểm tạo artifact; "
            "xem bước cuối của job để xác nhận upload.</p>")
    title = ("Public Report" if public_projection else
             "Authorized Report · Chỉ sử dụng cục bộ" if authorized_links is not None else "Báo cáo kiểm tra Terraform")
    return ('<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" '
            'content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" '
            'content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            '<title>Báo cáo Security Gate</title><style>' + STYLE + '</style><main><header>'
            '<p>Security Gate · ADVISORY_ONLY</p>'
            f'<h1>{h(title)}</h1><strong>{h(record.get("gate_status"))}</strong></header>' + "".join(sections) + '</main></html>\n')


def markdown(record, result):
    # Only constrained IDs, enums, numbers and the generated artifact name enter the summary.
    counts = record.get("counts") or {}
    ctx = record.get("business_context") or {}
    lines = ["## Security Gate · ADVISORY_ONLY", conclusion(record), "",
             f"- Gate: {display(record.get('gate_status'))} / {display(record.get('gate_exit_code'))}",
             f"- Wrapper (trước upload): {record['wrapper_status']} / {record['wrapper_exit_code']}",
             f"- Bước lỗi: {display(record.get('failure_stage'))}",
             "- Finding (tổng / đã chấm / ngoài phạm vi / chưa chấm được): " + " / ".join(
                 display(counts.get(k)) for k in ("failed_findings_total", "supported_findings",
                                                  "unsupported_findings", "unscorable_findings")),
             "- Bối cảnh: " + " / ".join(display(ctx.get(k)) for k in ("environment", "asset_criticality", "data_sensitivity")),
             f"- Run / attempt: {record['github_run_id']} / {record['github_run_attempt']}",
             f"- Artifact: `{record['artifact_name']}`"]
    if record.get("context_profile_id"):
        lines.append(f"- Hồ sơ ngữ cảnh: {record['context_profile_id']}")
    provenance = record.get("context_provenance")
    if provenance:
        lines.extend(f"- {key}: `{display(value)}`" for key, value in provenance.items())
        lines.append(f"- PR / commit đầu vào: {display(record.get('pr_number'))} / `{display(record.get('input_commit_sha'))}`")
    if record.get("fixture_expectation"):
        lines.append(f"- Fixture expectation: {record['fixture_expectation']}")
    if result and result["ranked_supported_findings"]:
        lines.extend(["", "| Quy tắc | Hạng | Điểm ưu tiên |", "|---|---:|---:|"])
        for item in result["ranked_supported_findings"][:5]:
            guidance = RULE_GUIDANCE.get(item["check_id"])
            label = f"{item['check_id']} · {guidance[0]}" if guidance else item["check_id"] or "N/A"
            lines.append(f"| {label} | {item['priority_rank_expected']} | {item['priority_score']} |")
    return "\n".join(lines) + "\n"
