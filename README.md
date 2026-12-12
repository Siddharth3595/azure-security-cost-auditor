# Azure Security and Cost Auditor

A read-only Python 3.12 security and cost auditing tool for Microsoft Azure. It scans a subscription for common misconfigurations and wasted cloud spend, generates JSON and HTML reports, uploads them to a private Blob Storage container, and emails a daily summary via Azure Communication Services.

Built with **least-privilege Managed Identity**, **Flex Consumption Azure Functions**, **Terraform**, **mocked pytest tests**, and **GitHub Actions CI**.

---

## Architecture

```mermaid
flowchart LR
    Timer["Daily TimerTrigger (08:00 UTC)"] --> Func["Azure Function App (Python 3.12, Flex Consumption)"]
    UAMI["User-Assigned Managed Identity"] -.-> Func

    Func -->|"Reader (Subscription)"| Checks["4 Read-Only Audit Checks"]
    Checks -->|"1. Storage Public Access"| AzureStorage["Azure Storage API"]
    Checks -->|"2. Risky NSG Rules"| AzureNet["Azure Network API"]
    Checks -->|"3. Subscription RBAC"| AzureAuth["Azure Authorization API"]
    Checks -->|"4. Unattached Disks"| AzureCompute["Azure Compute API"]

    Func -->|"Storage Blob Data Contributor"| Container["Private Blob Container (audit-reports)"]
    Func -->|"Custom ACS Email Sender Role"| ACS["Azure Communication Services Email"]
    ACS --> Inbox["Recipient Email Inbox"]
    Func -->|"Telemetry & Errors"| AppInsights["Application Insights + Log Analytics"]
```

---

## Security & Cost Checks

| Check | Module | Severity | What It Detects |
| :--- | :--- | :--- | :--- |
| Public Storage Access | `auditor/checks/storage_check.py` | **High** | Storage accounts with `allow_blob_public_access = true` and containers with `public_access` set to `Blob` or `Container` |
| Risky NSG Inbound Rule | `auditor/checks/nsg_check.py` | **High** | Inbound `Allow` rules from `*`, `Internet`, or `0.0.0.0/0` targeting ports `22`, `3389`, `3306`, or all ports (`*`, `0-65535`), including port ranges and rule priority |
| Subscription-Scope Privileged Role | `auditor/checks/role_check.py` | **Medium** | `Owner`, `Contributor`, or `User Access Administrator` assigned directly at `/subscriptions/<id>` scope |
| Unattached Managed Disk | `auditor/checks/disk_check.py` | **Low** | Managed disks in `Unattached` state with no `managed_by` or `managed_by_extended` VM link |

### Built-In Safety Guarantees
- **Strictly Read-Only:** Never modifies or deletes scanned Azure resources.
- **Fault Isolation:** Every check runs inside its own `try/except`. If one check fails, the error is logged and included in the JSON/HTML reports and summary email while the remaining checks continue.
- **No Hardcoded Secrets:** Uses `DefaultAzureCredential` (`az login` locally, Managed Identity in Azure).
- **XSS-Safe HTML Reports:** All dynamic resource IDs, names, and error messages are escaped with `html.escape()`.

---

## Project Structure

```text
├── .github/workflows/ci.yml        # GitHub Actions: pytest + demo smoke test + terraform fmt/validate
├── auditor/
│   ├── checks/                     # One module per check (disk, storage, nsg, role)
│   ├── reports/                    # JSON and self-contained HTML report renderers
│   ├── services/                   # Blob Storage uploader and ACS Email sender
│   ├── cli.py                      # Local CLI (--demo and live subscription scan)
│   ├── demo_data.py                # Fake Azure findings for --demo mode
│   ├── models.py                   # Severity, Finding, CheckError, ScanResult
│   └── runner.py                   # Check orchestrator with error isolation
├── infra/                          # Terraform (azurerm ~> 4.0)
│   ├── main.tf
│   ├── variables.tf
│   ├── outputs.tf
│   └── terraform.tfvars.example
├── tests/                          # Mocked pytest unit tests (no Azure account needed)
├── function_app.py                 # Azure Functions Python v2 TimerTrigger entrypoint
├── host.json                       # Azure Functions host config
├── local.settings.json.example     # Local Functions settings template
├── pyproject.toml                  # pytest configuration
├── requirements.txt                # Runtime dependencies
└── requirements-dev.txt            # Runtime + pytest dependencies
```

---

## Local Setup & Usage

### 1. Create a Python 3.12 Virtual Environment

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

### 2. Run Unit Tests (No Azure Account Required)

```bash
pytest
```

### 3. Run Demo Mode (Fake Data, No Azure Account Required)

```bash
python -m auditor.cli --demo --output-dir reports
```

### 4. Run a Real Read-Only Scan Locally

Sign in with Azure CLI and pass your subscription ID (or set `AZURE_SUBSCRIPTION_ID`):

```bash
az login
python -m auditor.cli --subscription-id "<YOUR_SUBSCRIPTION_ID>" --output-dir reports
```

Both `reports/audit-report-<timestamp>.json` and `reports/audit-report-<timestamp>.html` will be created locally.

---

## Cloud Deployment (Terraform + Azure Functions)

### Prerequisites
- Azure CLI (`az`), Terraform (`>= 1.6`), and Azure Functions Core Tools (`func` v4).
- An active Azure subscription (`az login`).
- **Azure for Students note:** Your subscription enforces an `Allowed resource deployment regions` policy permitting `southeastasia`, `eastasia`, `koreacentral`, `uaenorth`, and `austriaeast` (plus `global` for Azure Communication Services). `infra/variables.tf` validates `region` against those allowed values and defaults to `southeastasia`.

### 1. Configure Variables

```bash
cp infra/terraform.tfvars.example infra/terraform.tfvars
```

Edit `infra/terraform.tfvars` (gitignored) with your `region`, `recipient_email`, and optionally `subscription_id`.

### 2. Provision Infrastructure

```bash
terraform -chdir=infra init
terraform -chdir=infra plan
terraform -chdir=infra apply
```

### 3. Deploy the Python Function Code

Read the deployed Function App name from Terraform output and publish from the project root:

```bash
FUNC_NAME=$(terraform -chdir=infra output -raw function_app_name)
func azure functionapp publish "$FUNC_NAME" --python
```

> **Note on RBAC propagation:** Newly assigned Managed Identity roles can take up to 5–10 minutes to propagate in Microsoft Entra ID.

---

## Least-Privilege RBAC Roles

All cloud access uses a single **User-Assigned Managed Identity** (`id-auditor-<suffix>`):

| Scope | Role | Purpose |
| :--- | :--- | :--- |
| Subscription (`/subscriptions/<id>`) | `Reader` | Read-only scanning across Storage, Network, Authorization, and Compute APIs |
| `audit-reports` Blob Container | `Storage Blob Data Contributor` | Upload JSON and HTML reports only to the private report container |
| Azure Communication Services Resource | Custom Role: `ACS Email Sender` | Narrowest permissions to send email (`CommunicationServices/Read`, `CommunicationServices/Write`, `EmailServices/write`) |
| Function Host Storage Account *(extra host roles)* | `Storage Blob Data Owner`, `Storage Account Contributor`, `Storage Queue Data Contributor`, `Storage Table Data Contributor` | Required by the Flex Consumption Functions host runtime for identity-based `AzureWebJobsStorage`, deployment package blobs, host locks, and timer schedule coordination |

---

## Sample Report Output

### Terminal Summary (`--demo`)

```text
================================================================
Azure Security and Cost Auditor (DEMO MODE)
Subscription : 00000000-0000-0000-0000-00000000demo
Scanned at   : 2026-12-12T06:06:51.684852+00:00
Findings     : 6 total (High: 4, Medium: 1, Low: 1)
Check Errors : 0
================================================================
```

### Sample JSON Report (`reports/demo-audit-report-*.json`)

```json
{
  "subscription_id": "00000000-0000-0000-0000-00000000demo",
  "scanned_at": "2026-12-12T06:06:51.684852+00:00",
  "demo_mode": true,
  "total_findings": 6,
  "counts_by_severity": {
    "High": 4,
    "Medium": 1,
    "Low": 1
  },
  "findings": [
    {
      "severity": "High",
      "check_name": "Public Storage Access",
      "resource_id": "/subscriptions/00000000-0000-0000-0000-00000000demo/resourceGroups/demo-rg/providers/Microsoft.Storage/storageAccounts/demostorageacct01",
      "region": "centralindia",
      "explanation": "Storage account 'demostorageacct01' has 'allow_blob_public_access' enabled, allowing containers to expose data anonymously.",
      "suggested_fix": "Set 'allow_blob_public_access' to false on the storage account unless anonymous public read access is intentionally required."
    }
  ],
  "errors": []
}
```

---

## Estimated Monthly Cost

Designed to stay well within **Azure for Students** free credits with **zero VMs**:

| Resource | Tier / Usage | Estimated Cost / Month |
| :--- | :--- | :--- |
| Azure Functions (Flex Consumption `FC1`) | 0 Always Ready instances, 1 run/day (~30/mo; free grant covers 250k executions & 100k GB-s) | **\$0.00** |
| Azure Storage Account (`Standard_LRS`) | Code package + small daily JSON/HTML reports | **~\$0.01 – \$0.05** |
| Log Analytics + Application Insights | `PerGB2018` (first 5 GB/mo free) | **\$0.00** |
| Azure Communication Services Email | Pay-as-you-go (~30 emails/mo at ~\$0.00025/email) | **~\$0.01** |
| Managed Identity & RBAC | Built-in Azure IAM | **\$0.00** |
| **Total** | | **< \$0.10 / month** |

---

## Cleanup (`terraform destroy`)

To remove all provisioned Azure resources and stop all billing:

```bash
terraform -chdir=infra destroy
```

Type `yes` when prompted. Because Terraform manages the resource group (`rg-azure-security-auditor`), all child resources (Function App, Storage Account, App Insights, ACS, Managed Identity, and RBAC assignments) are deleted cleanly.

---

## Likely Interview Questions & Answers

1. **How does authentication work both locally and in the cloud without changing code?**
   - The code uses `DefaultAzureCredential()` from `azure-identity`. Locally, it falls back to your active `az login` CLI session; inside Azure Functions, it reads `AZURE_CLIENT_ID` and requests a short-lived OAuth token from the Azure Managed Identity endpoint. Zero keys or connection strings are stored in code or environment variables.

2. **Why did you use a User-Assigned Managed Identity instead of a System-Assigned one for the Flex Consumption Function App?**
   - Flex Consumption pulls its deployment package and host runtime state from Blob Storage using identity-based `AzureWebJobsStorage`. With a User-Assigned Managed Identity, Terraform creates the identity and assigns its Storage RBAC roles *before* creating the Function App (`depends_on`), preventing chicken-and-egg startup failures during provisioning.

3. **Why does the Function App need `Storage Blob Data Owner` on the storage account if the report uploader only needs `Storage Blob Data Contributor`?**
   - Those serve two different purposes. The *auditor logic* only writes reports to the `audit-reports` container, so we scope `Storage Blob Data Contributor` strictly to that container. Meanwhile, the *Azure Functions host runtime* itself needs `Storage Blob Data Owner` (plus queue/table contributor and account contributor) on the host storage account to manage deployment blobs, lease locks, and timer trigger state without an account key.

4. **How did you apply least privilege to Azure Communication Services Email?**
   - Built-in roles like `Contributor` or `Communication and Email Service Owner` grant full control to create or delete communication resources. Instead, we defined a custom RBAC role (`ACS Email Sender`) scoped only to the ACS resource with only `CommunicationServices/Read`, `CommunicationServices/Write`, and `EmailServices/write`.

5. **What happens if one Azure API call fails during a scan (for example, `403 Forbidden` on `Microsoft.Authorization`)?**
   - `auditor/runner.py` wraps each check in a `try/except` block. A failure is logged to Application Insights, recorded as a `CheckError` inside `ScanResult.errors`, and rendered in a warning banner in both the HTML/JSON reports and the summary email—while all other checks still execute normally.

6. **How does your NSG check avoid false negatives on port ranges and multi-prefix rules?**
   - Azure NSG rules can store sources in either `source_address_prefix` or `source_address_prefixes` and ports in `destination_port_range` or `destination_port_ranges`. `nsg_check.py` normalizes both single values and lists, parses ranges like `3380-3395` or `0-65535` numerically to see if ports `22`, `3389`, or `3306` fall inside them, and captures the rule `priority` so operators know which rule takes precedence.

7. **How does the Storage check avoid false positives on locked-down storage accounts?**
   - When a storage account has `allow_blob_public_access = False`, Azure blocks anonymous public access across all containers in that account regardless of container-level metadata. `storage_check.py` checks the account flag first and skips container scanning when `allow_blob_public_access is False` (and skips `FileStorage` accounts since they have no blob containers).

8. **How do you test Azure SDK integrations in CI without an Azure account or secrets?**
   - Each check function accepts an optional pre-built SDK client (`client=...`) via dependency injection, and the services (`upload_reports_to_blob`, `send_summary_email`) accept mocked clients as well. Our `pytest` suite passes `MagicMock` clients and `SimpleNamespace` resource models so all 24 unit tests run fast and offline in GitHub Actions.
