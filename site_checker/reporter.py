"""Structured JSON and Markdown summary report writers for audit runs."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from site_checker.runner import RunSummary


def _md_cell(text: str) -> str:
    """Escape Markdown table separators and newlines cleanly."""
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def write_audit_reports(summary: "RunSummary", target_url: str, report_dir: Path, stem: str) -> tuple[Path, Path]:
    """Persist machine-readable JSON and readable Markdown reports alongside log files."""
    report_dir.mkdir(parents=True, exist_ok=True)
    json_path = report_dir / f"{stem}.json"
    md_path = report_dir / f"{stem}.md"

    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "target_url": target_url,
        "counts": {
            "total": summary.total,
            "passed": summary.passed,
            "failed": summary.failed,
            "errors": summary.errors,
            "not_implemented": summary.not_implemented,
            "skipped": summary.skipped,
        },
        "results": [
            {
                **asdict(r),
                "status": r.status.value,
            }
            for r in summary.results
        ],
    }
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    md_lines = [
        f"# Site Audit Report ({target_url})",
        "",
        f"- **Generated:** `{payload['generated_at']}`",
        f"- **Counts:** total=`{summary.total}`, passed=`{summary.passed}`, failed=`{summary.failed}`, errors=`{summary.errors}`, skipped=`{summary.skipped}`, not_implemented=`{summary.not_implemented}`",
        "",
        "| Check | Topic | Status | Endpoint | Missing Config / Location | Summary |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in summary.results:
        loc_or_cfg = r.error_location or (", ".join(r.missing_config) if r.missing_config else r.code_location)
        md_lines.append(
            f"| `{r.check_id}` | `{r.topic_slug}` | `{r.status.value}` | "
            f"`{_md_cell(r.target_endpoint or '-')}` | `{_md_cell(loc_or_cfg or '-')}` | "
            f"{_md_cell(r.summary[:140])} |"
        )

    errors_only = [r for r in summary.results if r.traceback_text]
    if errors_only:
        md_lines.extend(["", "## Detailed Error Tracebacks", ""])
        for r in errors_only:
            md_lines.extend([
                f"### Check `{r.check_id}` (`{r.topic_slug}`)",
                f"- **Error site:** `{r.error_location}`",
                "",
                "```text",
                r.traceback_text,
                "```",
                "",
            ])

    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return json_path, md_path
