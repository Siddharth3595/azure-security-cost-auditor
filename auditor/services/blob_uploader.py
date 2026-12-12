"""Uploads JSON and HTML audit reports to a private Azure Blob container."""

from azure.storage.blob import BlobServiceClient, ContentSettings

from auditor.models import ScanResult
from auditor.reports import build_report_stem
from auditor.reports.html_report import render_html_report
from auditor.reports.json_report import render_json_report


def upload_reports_to_blob(
    result: ScanResult,
    account_url: str,
    container_name: str,
    credential,
    blob_service_client: BlobServiceClient | None = None,
) -> tuple[str, str]:
    """Upload JSON and HTML reports to Blob Storage using Managed Identity.

    Returns the uploaded blob names `(json_blob_name, html_blob_name)`.
    """
    client = blob_service_client or BlobServiceClient(
        account_url=account_url,
        credential=credential,
    )
    container_client = client.get_container_client(container_name)

    stem = build_report_stem(result)
    json_blob_name = f"{stem}.json"
    html_blob_name = f"{stem}.html"

    container_client.upload_blob(
        name=json_blob_name,
        data=render_json_report(result),
        overwrite=True,
        content_settings=ContentSettings(content_type="application/json"),
    )
    container_client.upload_blob(
        name=html_blob_name,
        data=render_html_report(result),
        overwrite=True,
        content_settings=ContentSettings(content_type="text/html; charset=utf-8"),
    )

    return json_blob_name, html_blob_name
