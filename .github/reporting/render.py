"""Offline, dependency-free presentation of CI-4 disclosure-approved records."""
from datetime import datetime
from html import escape
import re
from zoneinfo import ZoneInfo

from publication_policy import public_resource_type
from rule_guidance import AWS_REFERENCES, CHECKOV_INDEX, CHECKOV_RULE_NAMES, CHECKOV_SOURCE, RULE_CONDITIONS
from source_provenance import SOURCE_REPOSITORY, source_link

DISPLAY_TIME_ZONE = ZoneInfo("Asia/Ho_Chi_Minh")
TIME_LABEL = "Thời gian (UTC+7)"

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


def display(value):
    return "N/A" if value is None else str(value)


def display_time(value):
    if not isinstance(value, str):
        return "N/A"
    try:
        timestamp = datetime.fromisoformat(value)
        if timestamp.tzinfo is not None:
            return timestamp.astimezone(DISPLAY_TIME_ZONE).strftime("%d/%m/%Y %H:%M:%S")
    except (ValueError, OverflowError):
        pass
    return "N/A"


def execution_times(record):
    return [
        (f"{TIME_LABEL} · Bắt đầu", display_time(record.get("started_utc"))),
        (f"{TIME_LABEL} · Kết thúc", display_time(record.get("finished_utc"))),
    ]


def h(value):
    return escape(display(value), quote=True)


def facts(items):
    return '<dl class="facts">' + "".join(f"<dt>{h(key)}</dt><dd>{h(value)}</dd>" for key, value in items) + "</dl>"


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


def finding_title(item):
    return CHECKOV_RULE_NAMES.get(item["check_id"])


def rule_reference(check_id):
    condition = RULE_CONDITIONS.get(check_id)
    details = ""
    links = [f'<a href="{CHECKOV_INDEX}">Danh mục Checkov</a>']
    if condition:
        path, text = condition
        details = f"<h5>Điều kiện kiểm tra</h5><p>{h(text)}</p>"
        links.insert(0, f'<a href="{h(CHECKOV_SOURCE + path)}">Mã rule Checkov 3.3.17</a>')
    if aws := AWS_REFERENCES.get(check_id):
        links.append(f'<a href="{h(aws)}">Tài liệu AWS</a>')
    return details + '<p class="rule-references">' + " · ".join(links) + "</p>"


def technical_context(features):
    if not features:
        return "<p>Không có dữ liệu đặc trưng trong bản xuất.</p>"
    applicable, excluded = [], []
    for key in TECHNICAL_KEYS:
        if key not in features:
            continue
        value = features[key]
        (excluded if value == "not_applicable" else applicable).append((key, FEATURE_STATES.get(value, value)))
    summary = facts(applicable) if applicable else "<p>Không có đặc trưng áp dụng trong bản xuất.</p>"
    if excluded:
        summary += (f'<details class="excluded-features"><summary>Không áp dụng ({len(excluded)})</summary>'
                    + facts(excluded) + "</details>")
    return summary


def finding(item, record, *, public_projection, authorized_links=None, public_location=None):
    rule = item["check_id"] or "Không có mã rule trong bản xuất"
    title = finding_title(item)
    source = (public_location or {}) if public_projection else item
    location = source.get("source_path")
    if location and source.get("line_start") is not None and source.get("line_end") is not None:
        location = f"{location} · dòng {source['line_start']}–{source['line_end']}"
    resource_type = item["resource_type"]
    if public_projection:
        # New verified source metadata supersedes the legacy base projection.
        resource_type = source.get("resource_type") or public_resource_type(resource_type)
    address = source.get("resource")
    if source.get("instance_key_redacted"):
        address += "[khóa for_each đã ẩn]"
    metadata = [("Loại tài nguyên", resource_type), ("Địa chỉ tài nguyên", address), ("Vị trí nguồn", location)]
    missing = REDACTED if public_projection else NOT_EXPORTED
    observed = facts([("Finding ID", item["finding_id"])] +
                     [(label, missing if value is None else value) for label, value in metadata])

    href = None
    if public_projection and public_location:
        href = source_link(record["scanned_commit_sha"], public_location)
    elif not public_projection:
        href = source_href(record, item) if authorized_links is None else authorized_links.get(item["finding_id"])
    link = f'<p><a href="{h(href)}">Mở vị trí tại commit đã quét</a></p>' if href else ""

    priority = [
        ("Trạng thái chấm điểm", CLASSIFICATION[item["classification"]]),
        ("Severity (D-022)", item.get("severity_numeric")),
        ("Điểm ưu tiên ML", item.get("priority_score")),
        ("Hạng kỳ vọng", item.get("priority_rank_expected")),
    ]
    if item.get("priority_tie_group_size") is not None:
        priority.append(("Số finding đồng hạng", item["priority_tie_group_size"]))
    if reason := item.get("unsupported_reason"):
        priority.append(("Lý do chưa có điểm", reason))
    heading = f"<h3>{h(rule)} · {h(title)}</h3>" if title else f"<h3>{h(rule)}</h3>"
    return (f'<article id="finding-{h(item["finding_id"])}">{heading}'
            '<div class="finding-group"><h4>Dữ liệu scanner</h4>'
            + observed + link + rule_reference(item["check_id"]) + "</div>"
            '<div class="finding-group"><h4>Đặc trưng ngữ cảnh kỹ thuật</h4>'
            + technical_context(item.get("context_features")) + "</div>"
            '<div class="finding-group"><h4>Đánh giá ưu tiên</h4>' + facts(priority) + "</div></article>")


STYLE = """
:root{color-scheme:light;font:1rem/1.55 Inter,system-ui,sans-serif;color:#192f35;background:#f4f6f4;
--ink:#192f35;--quiet:#405a59;--line:#cbd8d0;--green:#126355;--surface:#fff;--tint:#f3f8f5}
*{box-sizing:border-box}
body{margin:0}
main{max-width:73rem;margin:auto;padding:1.5rem clamp(.75rem,3vw,2rem) 2.75rem}
header{background:#123734;color:white;border-radius:.85rem;padding:1.1rem clamp(1rem,3vw,1.9rem)}
header p{margin:0;color:#b9e8ce;font-size:.85rem;font-weight:650}
h1{font-size:clamp(1.65rem,4.5vw,2.45rem);letter-spacing:-.045em;line-height:1.14;margin:.25rem 0}
h2{font-size:1.23rem;line-height:1.3;margin:0}
h3{font-size:1rem;margin:0 0 .55rem}
h4{font-size:.92rem;margin:0 0 .4rem}
h5{font-size:.84rem;margin:.75rem 0 .25rem}
.finding-group{margin:.8rem 0}
.rule-references{font-size:.86rem}
.excluded-features{margin:.35rem 0}
.excluded-features>summary{padding:.2rem 0;font-size:.84rem}
.excluded-features[open]>summary{border:0;background:transparent}
p{margin:.45rem 0}
small,.quiet{color:var(--quiet);font-size:.84rem}
a{color:var(--green);text-underline-offset:.16em}
a:focus-visible,summary:focus-visible{outline:2px solid var(--green);outline-offset:3px}
code,.numeric{font-variant-numeric:tabular-nums}
code{font-size:.86em;overflow-wrap:anywhere}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:.75rem;margin-top:1rem;min-width:0}
section.panel,.detail-body{padding:clamp(.8rem,2vw,1.35rem)}
.summary-heading{display:flex;align-items:center;justify-content:space-between;gap:.5rem 1rem;flex-wrap:wrap}
.status{padding:.22rem .65rem;border-radius:999px;font-size:.88rem;font-weight:700;background:#e9efec;color:#394f4b}
.status.pass{background:#e5f3ea;color:#14623e}
.status.review{background:#fff0d7;color:#74480f}
.status.error{background:#f9e8e8;color:#932e2e}
.summary-copy{color:var(--quiet);margin:.45rem 0 .9rem}
.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.6rem;margin:.9rem 0}
.metric{padding:.62rem .8rem;border:1px solid var(--line);border-radius:.55rem;background:var(--tint)}
.metric dd{font-size:1.65rem;line-height:1.1;font-weight:730;margin:.15rem 0 .24rem}
.metric dt{color:var(--quiet);font-size:.83rem}
.overview{display:grid;grid-template-columns:1fr .95fr;gap:.9rem 1.5rem;border-top:1px solid var(--line);padding-top:.9rem}
.overview h3{margin:0 0 .4rem}
.meta{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.6rem .8rem;margin:0}
.meta dt{font-size:.79rem;color:var(--quiet)}
.meta dd{margin:.05rem 0 0;overflow-wrap:anywhere;font-size:.9rem;font-weight:620}
.context-values{display:flex;flex-wrap:wrap;gap:.4rem .8rem;margin:.12rem 0 .7rem}
.context-values dt{font-size:.76rem;color:var(--quiet)}
.context-values dd{margin:0;font-size:.9rem;font-weight:650}
.coverage{display:flex;align-items:baseline;justify-content:space-between;flex-wrap:wrap;gap:.1rem .5rem}
meter{display:block;width:100%;height:.66rem;margin:.15rem 0;accent-color:var(--green);border:none;background:#e6eee9;border-radius:999px}
meter::-webkit-meter-bar{background:#e6eee9;border:0;border-radius:999px}
meter::-webkit-meter-optimum-value{background:var(--green);border-radius:999px}
meter::-moz-meter-bar{background:var(--green);border-radius:999px}
.notice{margin:.9rem 0 0;background:#fff7e8;color:#65411b;border-inline-start:3px solid #ad701e;
border-radius:.25rem;padding:.55rem .7rem;font-size:.88rem}
.ranking{width:100%;table-layout:fixed;border-collapse:collapse;font-size:.9rem;margin-top:.5rem}
.ranking th,.ranking td{text-align:left;padding:.57rem .42rem;vertical-align:top;border-bottom:1px solid #dbe3dc;
overflow-wrap:anywhere}
.ranking th{font-size:.77rem;color:var(--quiet);font-weight:650}
.ranking tr:last-child td{border-bottom:0}
.ranking .rank{width:11%}.ranking .rule{width:22%}.ranking .score{width:27%;text-align:right}
.ranking a{font-weight:650}
.ranking small{display:block;font-size:.74rem}
summary{cursor:pointer;padding:.85rem 1.15rem;color:#173f3b;border-radius:.75rem}
summary h2{display:inline;font-size:1.05rem}
summary span{display:inline-block;margin-inline-start:.5rem;font-size:.8rem;color:var(--quiet);font-weight:500}
details[open]>summary{border-bottom:1px solid var(--line);border-radius:.75rem .75rem 0 0;background:var(--tint)}
.facts{display:grid;grid-template-columns:minmax(8rem,32%) minmax(0,1fr);gap:.32rem .8rem;margin:.5rem 0;
font-size:.9rem}
.facts dt{color:var(--quiet);overflow-wrap:anywhere}
.facts dd{margin:0;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
.detail-body section+section{margin-top:1rem}
article{scroll-margin-block:1rem;overflow-wrap:anywhere}
article+article{border-top:1px solid var(--line);margin-top:1rem;padding-top:1rem}
article:target{outline:2px solid var(--green);outline-offset:4px;border-radius:.15rem}
footer{margin:1rem .2rem;color:var(--quiet);font-size:.84rem}
@media(max-width:42rem){
main{padding-top:.75rem}.overview{grid-template-columns:1fr}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}
.ranking{font-size:.79rem}.ranking th,.ranking td{padding:.48rem .23rem}
.ranking .rank{width:12%}.ranking .rule{width:22%}.ranking .score{width:28%}
.ranking th{font-size:.69rem}.ranking small{font-size:.69rem}
.facts{grid-template-columns:minmax(6.4rem,38%) minmax(0,1fr)}
summary{padding:.72rem .85rem}
}
@media(max-width:32rem){
.ranking,.ranking tbody{display:block}
.ranking thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.ranking tbody tr{display:grid;grid-template-columns:minmax(0,1fr) auto;
grid-template-areas:"rule rank" "title title" "score score";gap:.16rem .6rem;
padding:.7rem 0;border-bottom:1px solid #dbe3dc}
.ranking tbody tr:last-child{border:0}
.ranking tbody td{border:0;padding:0}
.ranking .rank,.ranking .rule,.ranking .score{width:auto}
.ranking .rule{grid-area:rule}
.ranking .rank{grid-area:rank;text-align:right;color:var(--quiet)}
.ranking .rank::before{content:"Hạng "}
.ranking .finding-name{grid-area:title}
.ranking .score{grid-area:score;display:flex;justify-content:space-between;gap:.5rem}
.ranking .score::before{content:"Điểm ưu tiên ML";color:var(--quiet)}
}
@media print{body{background:white}main{max-width:100%;padding:0}header{background:white;color:var(--ink);padding:0}
header p{color:var(--quiet)}article{break-inside:avoid}}
"""


def conclusion(record):
    if record.get("gate_status") == "PASS" and record.get("scan_complete") is True:
        return "Lượt quét đã hoàn tất và không ghi nhận failed finding trong phạm vi đầu vào."
    if record.get("gate_status") == "REVIEW":
        return "Có finding cần rà soát. Điểm ưu tiên giúp xác định thứ tự xem xét trong lượt quét."
    if record.get("gate_status") == "ERROR":
        return "Gate gặp lỗi. Các số đếm hiện có không chứng minh đầu vào an toàn."
    return "Chưa xác minh được kết quả Gate. Xem bước lỗi của wrapper."


def executive_summary(record):
    state = record.get("gate_status")
    status_style = {"PASS": "pass", "REVIEW": "review", "ERROR": "error"}.get(state, "")
    gate_exit = f"{state}/{display(record.get('gate_exit_code'))}" if state else "Gate chưa xác minh"
    complete = record.get("scan_complete")
    scan_status = ("Quét đã hoàn tất" if complete is True else
                   "Quét chưa hoàn tất" if complete is False else "Chưa xác minh")
    source = record.get("context_provenance") or {}
    commit = record.get("scanned_commit_sha")
    duration = record.get("duration_seconds")
    metadata = (
        ("Trạng thái thực thi", scan_status),
        ("Thời lượng thực thi", f"{duration:g} giây" if duration is not None else None),
        (f"{TIME_LABEL} · Bắt đầu", display_time(record.get("started_utc"))),
        ("Nhánh nguồn", source.get("source_branch")),
        ("Commit đã quét", commit[:12] if commit else None),
    )
    meta = "".join(f"<div><dt>{h(label)}</dt><dd>{h(value)}</dd></div>" for label, value in metadata)

    counts = record.get("counts") or {}
    total = counts.get("failed_findings_total")
    scored = counts.get("supported_findings")
    metrics = "".join(
        f'<div class="metric"><dt>{h(label)}</dt><dd class="numeric">{h(counts.get(key))}</dd></div>'
        for key, label in (
            ("failed_findings_total", "Failed"), ("supported_findings", "Scored"),
            ("unsupported_findings", "Unsupported"), ("unscorable_findings", "Unscorable"),
        )
    )
    if complete is True and total and scored is not None:
        percent = f"{100 * scored / total:.1f}".replace(".", ",")
        coverage = (f'<div class="coverage"><span>Tỷ lệ ML chấm điểm</span>'
                    f'<strong class="numeric">{h(percent)}%</strong></div>'
                    f'<meter min="0" max="{h(total)}" value="{h(scored)}" '
                    f'aria-label="Tỷ lệ ML chấm điểm">{h(scored)}/{h(total)}</meter>'
                    f'<small>{h(scored)} / {h(total)} failed findings</small>')
    else:
        reason = ("Không có failed finding để tính tỷ lệ." if complete is True and total == 0
                  else "Chưa đủ kết quả quét để tính tỷ lệ.")
        coverage = f'<p class="quiet">Tỷ lệ ML chấm điểm · {h(reason)}</p>'
    context = record.get("business_context") or {}
    context_values = "".join(
        f"<div><dt>{h(label)}</dt><dd>{h(value)}</dd></div>"
        for label, value in (
            ("Môi trường", context.get("environment")),
            ("Mức trọng yếu", context.get("asset_criticality")),
            ("Độ nhạy dữ liệu", context.get("data_sensitivity")),
            ("Hồ sơ", record.get("context_profile_id")),
        )
    )
    context_notice = ('<p class="quiet">Bối cảnh thử nghiệm từ workload branch.</p>'
                      if source.get("context_source") == "workload_branch_experiment" else "")
    notice = ""
    if counts.get("unsupported_findings") or counts.get("unscorable_findings"):
        notice = ('<p class="notice"><strong>Cần rà soát riêng.</strong> Finding unsupported nằm ngoài phạm vi ML. '
                  'Finding unscorable thiếu đầu vào hợp lệ để chấm.</p>')
    return ('<section class="panel" aria-labelledby="executive-summary">'
            '<div class="summary-heading"><h2 id="executive-summary">Tóm tắt điều hành</h2>'
            f'<span class="status {status_style}">{h(gate_exit)}</span></div>'
            f'<p class="summary-copy">{h(conclusion(record))}</p><dl class="metrics">{metrics}</dl>'
            '<div class="overview"><div><h3>Thực thi</h3>'
            f'<dl class="meta">{meta}</dl></div><div><h3>Bối cảnh nghiệp vụ</h3>'
            f'<dl class="context-values">{context_values}</dl>{context_notice}{coverage}</div></div>{notice}</section>')


def ranking_table(scored):
    if not scored:
        return ""
    entries = []
    for item in scored:
        title = finding_title(item) or "Tên Checkov chưa xác minh"
        entries.append(
            f'<tr role="row"><td class="rank numeric">{h(item["priority_rank_expected"])}</td>'
            f'<td class="rule"><code>{h(item["check_id"])}</code></td>'
            f'<td class="finding-name"><a href="#finding-{h(item["finding_id"])}">{h(title)}</a>'
            f'<small>ID <code>{h(item["finding_id"][:12])}</code></small></td>'
            f'<td class="score numeric">{h(item["priority_score"])}</td></tr>'
        )
    tie_note = ""
    if any(item["priority_tie_group_size"] > 1 for item in scored):
        tie_note = ('<p class="quiet">Các finding đồng điểm có cùng hạng kỳ vọng, tính bằng trung bình '
                    'các vị trí trong nhóm. Mỗi Finding ID có một dòng riêng.</p>')
    return ('<section class="panel" aria-labelledby="ranking"><h2 id="ranking">Xếp hạng ưu tiên</h2>'
            '<table class="ranking" role="table" aria-labelledby="ranking"><thead><tr role="row">'
            '<th class="rank" scope="col">Hạng kỳ vọng</th><th class="rule" scope="col">Check ID</th>'
            '<th scope="col">Tên rule Checkov</th><th class="score" scope="col">Điểm ưu tiên ML</th>'
            f'</tr></thead><tbody role="rowgroup">{"".join(entries)}</tbody></table>{tie_note}</section>')


def disclosure(title, content, count=None):
    size = f"<span>{h(count)} finding</span>" if count is not None else ""
    return ('<details class="panel"><summary>'
            f'<h2>{h(title)}{size}</h2></summary><div class="detail-body">{content}</div></details>')


def html_report(record, result, execution_digest, export_digest, *, public_projection=False,
                authorized_links=None, public_locations=None):
    empty = "<p>Không có finding trong nhóm này.</p>" if result else "<p>Không có chi tiết đã xác minh.</p>"
    scored = result["ranked_supported_findings"] if result else []
    others = result["unsupported_findings"] if result else []

    def render_findings(items):
        return "".join(finding(item, record, public_projection=public_projection, authorized_links=authorized_links,
                               public_location=(public_locations or {}).get(item["finding_id"]))
                       for item in items) or empty

    execution = facts(execution_times(record) + [(key, record.get(key)) for key in (
        "execution_origin", "github_run_id", "github_run_number", "github_run_attempt",
        "trigger_event", "workflow_ref", "pr_number", "scanned_commit_sha", "artifact_name",
    )])
    execution += "<h3>Chẩn đoán</h3>" + facts([
        ("Wrapper / exit", f"{record['wrapper_status']}/{record['wrapper_exit_code']}"),
        ("Bước lỗi wrapper", record.get("failure_stage")),
        ("Exit của tiến trình", record.get("process_exit_code")),
        ("Fixture expectation", record.get("fixture_expectation")),
    ] + list(result["execution_status"].items() if result else []))

    provenance = ""
    if record.get("context_provenance"):
        provenance = ("<section><h3>Nguồn gốc bối cảnh</h3>"
                      + facts(record["context_provenance"].items()) + "</section>")
    provenance += "<section><h3>Runtime và model</h3>" + facts((key, record.get(key)) for key in (
        "release_id", "trusted_runtime_commit_sha", "runtime_archive_sha256", "manifest_sha256",
        "deployment_model_id", "model_sha256", "model_trust_status",
    )) + "</section>"
    provenance += "<section><h3>Checksum SHA-256</h3>" + facts([
        ("terraform_artifact_sha256", record.get("terraform_artifact_sha256")),
        ("Gate JSON nguồn", record.get("gate_json_sha256")),
        ("gate-result.json đã lọc", export_digest),
        ("execution.json", execution_digest),
    ]) + "</section>"

    sections = (
        executive_summary(record),
        ranking_table(scored),
        disclosure("Findings đã xếp hạng", render_findings(scored), len(scored) if result else None),
        disclosure("Findings chưa xếp hạng", render_findings(others), len(others) if result else None),
        disclosure("Chi tiết thực thi", execution),
        disclosure("Nguồn gốc và tính toàn vẹn", provenance),
    )
    title = ("Public Report" if public_projection else
             "Authorized Report" if authorized_links is not None else "Báo cáo kiểm tra Terraform")
    subtitle = "Security Gate · ADVISORY_ONLY"
    if authorized_links is not None and not public_projection:
        subtitle += " · Chỉ sử dụng cục bộ"
    footer = ("<footer>Điểm ML biểu thị mức ưu tiên tương đối. Đánh giá khoa học dùng kết quả OOF riêng. "
              "Mức severity lấy từ bảng D-022. N/A biểu thị dữ liệu chưa có trong bản ghi. "
              "Trạng thái wrapper được ghi trước khi upload artifact.</footer>")
    return ('<!doctype html><html lang="vi"><meta charset="utf-8"><meta name="viewport" '
            'content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" '
            'content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            f'<title>{h(title)} · Security Gate</title><style>{STYLE}</style><main>'
            f'<header><p>{h(subtitle)}</p><h1>{h(title)}</h1></header>'
            + "".join(sections) + footer + "</main></html>\n")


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
    lines.extend(f"- {label}: {value}" for label, value in execution_times(record))
    if record.get("context_profile_id"):
        lines.append(f"- Hồ sơ ngữ cảnh: {record['context_profile_id']}")
    provenance = record.get("context_provenance")
    if provenance:
        lines.extend(f"- {key}: `{display(value)}`" for key, value in provenance.items())
        lines.append(f"- PR / commit đầu vào: {display(record.get('pr_number'))} / `{display(record.get('input_commit_sha'))}`")
    if record.get("fixture_expectation"):
        lines.append(f"- Fixture expectation: {record['fixture_expectation']}")
    if result and result["ranked_supported_findings"]:
        lines.extend(["", "| Rule Checkov | Hạng kỳ vọng | Điểm ưu tiên ML |", "|---|---:|---:|"])
        for item in result["ranked_supported_findings"][:5]:
            title = finding_title(item)
            label = f"{item['check_id']} · {title}" if title else item["check_id"] or "N/A"
            lines.append(f"| {label} | {display(item['priority_rank_expected'])} | {display(item['priority_score'])} |")
    return "\n".join(lines) + "\n"
