"""Report rendering and local file output helpers."""

from datetime import datetime, timezone
from pathlib import Path

from auditor.models import ScanResult
from auditor.reports.html_report import render_html_report
from auditor.reports.json_report import render_json_report


def build_report_stem(result: ScanResult) -> str:
    """Build a filesystem-safe report filename stem using the scan timestamp."""
    try:
        parsed = datetime.fromisoformat(result.scanned_at.replace("Z", "+00:00"))
        stamp = parsed.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    except ValueError:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    prefix = "demo-audit-report" if result.demo_mode else "audit-report"
    return f"{prefix}-{stamp}"


def save_reports_locally(
    result: ScanResult,
    output_dir: str | Path,
) -> tuple[Path, Path]:
    """Write both JSON and HTML reports into `output_dir` and return their paths."""
    target_dir = Path(output_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    stem = build_report_stem(result)
    json_path = target_dir / f"{stem}.json"
    html_path = target_dir / f"{stem}.html"

    json_path.write_text(render_json_report(result), encoding="utf-8")
    html_path.write_text(render_html_report(result), encoding="utf-8")
    return json_path, html_path
