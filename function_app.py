"""Azure Functions (Python v2) entrypoint for the daily security & cost audit."""

import logging
import os

import azure.functions as func
from azure.identity import DefaultAzureCredential

from auditor.runner import run_scan
from auditor.services.blob_uploader import upload_reports_to_blob
from auditor.services.email_sender import send_summary_email

logger = logging.getLogger(__name__)

app = func.FunctionApp()


def _require_env(name: str) -> str:
    """Read a required environment variable or raise a clear configuration error."""
    value = os.getenv(name, "").strip()
    if not value:
        raise ValueError(f"Missing required environment variable: {name}")
    return value


def execute_audit_pipeline(credential=None) -> dict:
    """Run the scan, upload JSON/HTML reports to Blob Storage, and email summary."""
    subscription_id = _require_env("AZURE_SUBSCRIPTION_ID")
    storage_account_url = _require_env("REPORT_STORAGE_ACCOUNT_URL")
    container_name = os.getenv("REPORT_CONTAINER_NAME", "audit-reports").strip()
    acs_endpoint = _require_env("ACS_ENDPOINT")
    sender_address = _require_env("ACS_SENDER_ADDRESS")
    recipient_email = _require_env("RECIPIENT_EMAIL")

    active_credential = credential or DefaultAzureCredential()

    logger.info("Starting daily Azure audit for subscription %s.", subscription_id)
    result = run_scan(subscription_id=subscription_id, credential=active_credential)

    blobs = upload_reports_to_blob(
        result=result,
        account_url=storage_account_url,
        container_name=container_name,
        credential=active_credential,
    )
    logger.info("Uploaded audit reports to container '%s': %s", container_name, blobs)

    send_summary_email(
        result=result,
        endpoint=acs_endpoint,
        sender_address=sender_address,
        recipient_email=recipient_email,
        credential=active_credential,
        report_blobs=blobs,
    )
    logger.info("Sent summary email to %s.", recipient_email)

    return {
        "total_findings": len(result.findings),
        "counts_by_severity": result.counts_by_severity(),
        "errors": len(result.errors),
        "blobs": blobs,
    }


# Runs once every day at 08:00 UTC (NCRONTAB: sec min hour day month weekday).
@app.timer_trigger(
    schedule="0 0 8 * * *",
    arg_name="timer",
    run_on_startup=False,
    use_monitor=True,
)
def daily_audit_timer(timer: func.TimerRequest) -> None:
    """Daily Azure Functions timer trigger that executes the audit pipeline."""
    if timer.past_due:
        logger.warning("Timer trigger is running past due.")

    summary = execute_audit_pipeline()
    logger.info("Daily audit completed: %s", summary)
