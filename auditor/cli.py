"""Local command-line entrypoint for running the Azure Security and Cost Auditor."""

import argparse
import logging
import os
import sys

from auditor.models import ScanResult
from auditor.reports import save_reports_locally
from auditor.runner import run_scan


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="auditor",
        description="Scan an Azure subscription for security risks and wasted resources.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run with fake sample data (requires no Azure account or login).",
    )
    parser.add_argument(
        "--subscription-id",
        default=os.getenv("AZURE_SUBSCRIPTION_ID", ""),
        help="Azure subscription ID to scan (defaults to AZURE_SUBSCRIPTION_ID env var).",
    )
    parser.add_argument(
        "--output-dir",
        default="reports",
        help="Local directory where reports will be saved (default: ./reports).",
    )
    return parser


def print_summary(result: ScanResult) -> None:
    """Print a human-readable summary of the scan result to stdout."""
    counts = result.counts_by_severity()
    mode_label = "DEMO MODE" if result.demo_mode else "LIVE SCAN"

    print("=" * 64)
    print(f"Azure Security and Cost Auditor ({mode_label})")
    print(f"Subscription : {result.subscription_id}")
    print(f"Scanned at   : {result.scanned_at}")
    print(
        f"Findings     : {len(result.findings)} total "
        f"(High: {counts['High']}, Medium: {counts['Medium']}, Low: {counts['Low']})"
    )
    print(f"Check Errors : {len(result.errors)}")
    print("=" * 64)

    if not result.findings:
        print("\nNo findings detected.")
    else:
        print("\nFindings:")
        for idx, finding in enumerate(result.sorted_findings(), start=1):
            region = finding.region or "global"
            print(f"\n[{idx}] [{finding.severity.value}] {finding.check_name}")
            print(f"    Resource : {finding.resource_id}")
            print(f"    Region   : {region}")
            print(f"    Issue    : {finding.explanation}")
            print(f"    Fix      : {finding.suggested_fix}")

    if result.errors:
        print("\nFailed Checks:")
        for err in result.errors:
            print(f"  - {err.check_name}: {err.error_message}")


def main(argv: list[str] | None = None) -> int:
    """CLI main function returning an exit code (0 on success, 1 on bad input)."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s | %(name)s | %(message)s",
    )

    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.demo and not args.subscription_id:
        parser.error(
            "Please provide --subscription-id, set AZURE_SUBSCRIPTION_ID, or pass --demo."
        )

    result = run_scan(subscription_id=args.subscription_id, demo=args.demo)
    json_path, html_path = save_reports_locally(result, args.output_dir)
    print_summary(result)
    print("\nSaved Reports:")
    print(f"  JSON : {json_path}")
    print(f"  HTML : {html_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
