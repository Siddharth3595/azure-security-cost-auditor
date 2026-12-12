"""JSON report generator for Azure Security and Cost Auditor."""

import json

from auditor.models import ScanResult


def render_json_report(result: ScanResult) -> str:
    """Serialize a ScanResult into a formatted JSON string."""
    return json.dumps(result.to_dict(), indent=2)
