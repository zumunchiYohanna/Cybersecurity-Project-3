"""Escaped HTML reports generated only from stored Online records."""

from __future__ import annotations

import html
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
from typing import Any
from urllib.parse import urlsplit


_REPORT_FILE = re.compile(r"^[a-f0-9]{64}\.html$")
_SECRET_ASSIGNMENT = re.compile(
    r"""(?ix)
    \b(password|passphrase|token|secret|authorization|cookie|session(?:_id)?|api[_-]?key)
    \b(\s*(?:[:=]\s*|\s+is\s+))
    (?:"[^"]*"|'[^']*'|[^\s,;]+)
    """
)
_BEARER_TOKEN = re.compile(r"(?i)\bBearer\s+\S+")
_SENSITIVE_KEYS = (
    "password",
    "passphrase",
    "token",
    "secret",
    "authorization",
    "cookie",
    "session",
    "credential",
    "api_key",
    "apikey",
)


def _redact_text(value: str) -> str:
    value = _BEARER_TOKEN.sub("Bearer [REDACTED]", value)
    return _SECRET_ASSIGNMENT.sub(r"\1\2[REDACTED]", value)


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            label = str(key)
            if any(sensitive in label.casefold() for sensitive in _SENSITIVE_KEYS):
                redacted[label] = "[REDACTED]"
            else:
                redacted[label] = _redact(item)
        return redacted
    if isinstance(value, (list, tuple)):
        return [_redact(item) for item in value]
    if isinstance(value, str):
        return _redact_text(value)
    return value


def _escape(value: object) -> str:
    if value is None:
        return ""
    return html.escape(_redact_text(str(value)), quote=True)


def _evidence(value: object) -> str:
    if value is None:
        return ""
    serialized = json.dumps(_redact(value), ensure_ascii=True, indent=2)
    return f"<pre>{html.escape(serialized, quote=True)}</pre>"


def _date(value: object) -> str:
    if value is None:
        return "Not recorded"
    formatter = getattr(value, "strftime", None)
    if callable(formatter):
        return _escape(formatter("%Y-%m-%d %H:%M UTC"))
    return _escape(value)


def _safe_target(value: object) -> str:
    if not isinstance(value, str) or not value:
        return "[not recorded]"
    if any(character in value for character in "/\\@?#%") or any(
        character.isspace() for character in value
    ):
        return "[omitted: invalid stored target]"
    try:
        return _escape(ipaddress.ip_address(value))
    except ValueError:
        labels = value.rstrip(".").split(".")
        if (
            len(value) > 253
            or any(
                not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                for label in labels
            )
        ):
            return "[omitted: invalid stored target]"
        return _escape(value)


def _safe_url(value: object) -> str:
    if not isinstance(value, str):
        return "Not recorded"
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError:
        return "[omitted: invalid stored URL]"
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        return "[omitted: invalid stored URL]"
    return _escape(value)


def _table_row(cells: list[str]) -> str:
    return "<tr>" + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>"


def render_assessment_html(data: dict[str, object]) -> str:
    assessment = data["assessment"]
    tcp_results = data["tcp_results"]
    web_results = data["web_results"]
    findings = data["findings"]
    reports = data["reports"]
    if not isinstance(assessment, dict):
        raise ValueError("Stored assessment details are invalid.")
    if not all(isinstance(items, list) for items in (tcp_results, web_results, findings, reports)):
        raise ValueError("Stored assessment results are invalid.")

    severities = ("informational", "low", "medium", "high", "critical")
    severity_counts = {
        severity: sum(
            isinstance(item, dict) and item.get("severity") == severity
            for item in findings
        )
        for severity in severities
    }

    tcp_rows = []
    for item in tcp_results:
        if not isinstance(item, dict):
            continue
        tcp_rows.append(
            _table_row(
                [
                    _escape(item.get("port")),
                    _escape(str(item.get("port_state", "")).replace("_", " ")),
                    _escape(item.get("service_name") or "Not recorded"),
                    "Manually entered",
                    _date(item.get("observed_at")),
                    _evidence(item.get("evidence")),
                ]
            )
        )

    web_rows = []
    for item in web_results:
        if not isinstance(item, dict):
            continue
        headers = item.get("observed_headers")
        web_rows.append(
            _table_row(
                [
                    _safe_url(item.get("target_url")),
                    _escape(item.get("check_name")),
                    _escape(item.get("result_status")),
                    _escape(item.get("severity")),
                    _escape(item.get("http_status") or "Not recorded"),
                    _escape(item.get("tls_observation") or "Not recorded"),
                    _evidence(headers),
                    _evidence(item.get("evidence")),
                    _escape(item.get("recommendation")),
                    "Manually entered",
                    _date(item.get("observed_at")),
                ]
            )
        )

    finding_rows = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        finding_rows.append(
            _table_row(
                [
                    _escape(item.get("title")),
                    _escape(item.get("description")),
                    _escape(item.get("severity")),
                    _escape(item.get("affected_component")),
                    _evidence(item.get("evidence")),
                    _escape(item.get("recommendation")),
                    _escape(item.get("status")),
                    _date(item.get("created_at")),
                ]
            )
        )

    report_rows = "".join(
        _table_row(
            [
                _escape(item.get("report_format")),
                _escape(item.get("status")),
                _date(item.get("created_at")),
            ]
        )
        for item in reports
        if isinstance(item, dict)
    )
    tcp_body = "".join(tcp_rows) or '<tr><td colspan="6">No TCP observations recorded.</td></tr>'
    web_body = "".join(web_rows) or '<tr><td colspan="11">No web observations recorded.</td></tr>'
    findings_body = "".join(finding_rows) or '<tr><td colspan="8">No findings recorded.</td></tr>'
    reports_body = report_rows or '<tr><td colspan="3">No report metadata recorded.</td></tr>'
    severity_rows = "".join(
        _table_row([_escape(severity.title()), str(severity_counts[severity])])
        for severity in severities
    )
    assessment_rows = [
        _table_row(["Assessment ID", _escape(assessment.get("id"))]),
        _table_row(["Title", _escape(assessment.get("title"))]),
        _table_row(["Target", _safe_target(assessment.get("target"))]),
        _table_row(["Type", _escape(assessment.get("assessment_type"))]),
        _table_row(["Created", _date(assessment.get("created_at"))]),
        _table_row(["Status", _escape(assessment.get("status"))]),
    ]
    if assessment.get("summary"):
        assessment_rows.append(
            _table_row(["Summary", _escape(assessment.get("summary"))])
        )
    return "\n".join(
        [
            "<!doctype html>",
            '<html lang="en"><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f"<title>ThreatLens Assessment Report — {_escape(assessment.get('title'))}</title>",
            "<style>body{font-family:Arial,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#172033}"
            "table{width:100%;border-collapse:collapse;margin:1rem 0 2rem}th,td{border:1px solid #9aa5b5;padding:.5rem;text-align:left;vertical-align:top}"
            "th{background:#e8eef5}pre{white-space:pre-wrap;overflow-wrap:anywhere;max-width:35rem}"
            ".notice{padding:1rem;border:2px solid #8a5a00;background:#fff5d9;font-weight:bold}"
            "h1,h2{color:#102a43}</style></head><body>",
            "<header><h1>ThreatLens Security Assessment Report</h1></header>",
            '<p class="notice">Observations in this report were manually recorded. '
            "This report does not imply that an automated network scan or vulnerability assessment was performed.</p>",
            "<h2>Assessment</h2><table><tbody>",
            *assessment_rows,
            "</tbody></table>",
            "<h2>TCP observations</h2><table><thead><tr>"
            "<th>Port</th><th>State</th><th>Service</th><th>Source</th><th>Observed</th><th>Evidence</th>"
            f"</tr></thead><tbody>{tcp_body}</tbody></table>",
            "<h2>Web observations</h2><table><thead><tr>"
            "<th>Target URL</th><th>Check</th><th>Result</th><th>Severity</th><th>HTTP status</th>"
            "<th>TLS observation</th><th>Security headers</th><th>Evidence</th><th>Recommendation</th>"
            "<th>Source</th><th>Observed</th>"
            f"</tr></thead><tbody>{web_body}</tbody></table>",
            "<h2>Security findings</h2><table><thead><tr>"
            "<th>Title</th><th>Description</th><th>Severity</th><th>Affected component</th>"
            "<th>Evidence</th><th>Recommendation</th><th>Status</th><th>Created</th>"
            f"</tr></thead><tbody>{findings_body}</tbody></table>",
            "<h2>Severity breakdown</h2><table><thead><tr><th>Severity</th><th>Findings</th>"
            f"</tr></thead><tbody>{severity_rows}</tbody></table>",
            "<h2>Report metadata</h2><table><thead><tr><th>Format</th><th>Status</th><th>Created</th>"
            f"</tr></thead><tbody>{reports_body}</tbody></table>",
            "<h2>Methodology and limitations</h2><p>This document was generated only from records saved in ThreatLens Online. "
            "The application did not resolve, connect to, or test the target. Manual observations have not been independently verified. "
            "Severity and recommendations reflect the recorded information and are not proof of vulnerability or overall security.</p>",
            "</body></html>",
        ]
    )


def write_private_html_report(directory: Path, content: str) -> str:
    root = Path(directory).resolve()
    root.mkdir(parents=True, exist_ok=True)
    filename = f"{secrets.token_hex(32)}.html"
    final_path = root / filename
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=root,
            prefix=".threatlens-report-",
            suffix=".tmp",
            delete=False,
        ) as report_file:
            temporary_path = Path(report_file.name)
            report_file.write(content)
            report_file.flush()
            os.fsync(report_file.fileno())
        os.replace(temporary_path, final_path)
    except OSError:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise
    return filename


def private_report_path(directory: Path, file_reference: str) -> Path:
    if not _REPORT_FILE.fullmatch(file_reference):
        raise ValueError("Stored report reference is invalid.")
    root = Path(directory).resolve()
    path = (root / file_reference).resolve()
    if path.parent != root or not path.is_file():
        raise FileNotFoundError("Stored report is unavailable.")
    return path
