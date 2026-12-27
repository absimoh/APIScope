"""Text, JSON, and HTML report renderers."""

from datetime import datetime, timezone
from html import escape
import json

from .models import Finding


def summary(findings: list[Finding]) -> dict[str, int]:
    return {
        severity: sum(item.severity == severity for item in findings)
        for severity in ("HIGH", "MEDIUM", "LOW", "INFO")
    }


def to_json(source: str, findings: list[Finding]) -> str:
    payload = {
        "tool": "APIScope",
        "version": "0.1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "summary": summary(findings),
        "findings": [item.as_dict() for item in findings],
        "scope": "local static analysis of an OpenAPI 3.x JSON document; no network requests",
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def to_text(source: str, findings: list[Finding]) -> str:
    counts = summary(findings)
    lines = [
        "APIScope - OpenAPI Security Review",
        "=" * 40,
        f"Source: {source}",
        "",
        "Summary: " + " | ".join(f"{key}: {value}" for key, value in counts.items()),
        "",
        "Findings",
        "-" * 40,
    ]
    for item in findings:
        lines.extend(
            [
                f"[{item.severity:6}] {item.rule_id} - {item.title}",
                f"         Location: {item.location}",
                f"         Detail: {item.detail}",
                f"         Recommendation: {item.recommendation}",
            ]
        )
    lines += [
        "",
        "Scope: static specification review only. No network requests or runtime testing.",
    ]
    return "\n".join(lines)


def to_html(source: str, findings: list[Finding]) -> str:
    counts = summary(findings)
    rows = []
    for item in findings:
        rows.append(
            "<tr>"
            f"<td>{escape(item.rule_id)}</td>"
            f"<td>{escape(item.title)}</td>"
            f"<td>{escape(item.severity)}</td>"
            f"<td><code>{escape(item.location)}</code></td>"
            f"<td>{escape(item.detail)}</td>"
            f"<td>{escape(item.recommendation)}</td>"
            "</tr>"
        )

    cards = "".join(
        f"<div class='card'><span>{escape(key)}</span><strong>{value}</strong></div>"
        for key, value in counts.items()
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>APIScope Report</title><style>"
        ":root{color-scheme:dark;--bg:#08111d;--panel:#101d2b;--text:#e8f0f7;--muted:#9aabba;--accent:#27d7a1;--line:#243647}"
        "*{box-sizing:border-box}body{margin:0;padding:32px 16px;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,Segoe UI,sans-serif}"
        "main{max-width:1100px;margin:auto}.hero,.card,.wrap{background:var(--panel);border:1px solid var(--line);border-radius:14px}"
        ".hero{padding:24px}.hero h1{margin:0;color:var(--accent)}.muted,footer{color:var(--muted)}"
        ".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin:18px 0}"
        ".card{padding:16px;display:flex;justify-content:space-between}.card strong{color:var(--accent)}"
        ".wrap{overflow:auto}table{border-collapse:collapse;width:100%;min-width:850px}th,td{text-align:left;padding:12px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--accent)}"
        "code{overflow-wrap:anywhere}footer{padding:20px 4px}"
        "</style></head><body><main><section class='hero'><h1>APIScope</h1>"
        "<p>OpenAPI Security Review</p>"
        f"<p>Source: {escape(source)}</p></section><section class='cards'>{cards}</section>"
        "<h2>Findings</h2><div class='wrap'><table><thead><tr><th>Rule</th><th>Title</th><th>Severity</th><th>Location</th><th>Detail</th><th>Recommendation</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
        "<footer>Local static analysis only. No network requests. Findings require manual validation.</footer>"
        "</main></body></html>"
    )
