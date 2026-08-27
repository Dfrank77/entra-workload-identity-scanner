# entra-workload-identity-scanner

Audits Microsoft Entra ID app registrations and service principals for the risk patterns that actually get exploited: overprivileged permissions, expired credentials, ownerless apps, and stale workload identities.

## Why this exists

Most Entra tenants accumulate app registrations faster than they audit them. Each one is a workload identity that can hold permissions, own credentials, and act on the tenant's behalf. When someone leaves, when a project ends, when a POC gets forgotten, the app registration stays. Its permissions stay. Its secrets stay. Nobody owns it.

Existing tools either require a paid CSPM suite or are fragmented PowerShell scripts that each solve one piece. This scans all of it in one pass and emits a report you can read at a glance.

## What it catches

| Rule | Severity | What it means |
|---|---|---|
| `tier0-application-permission` | critical | App holds a permission that can escalate to full tenant control (`Application.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, etc.) |
| `broad-data-permission` | high | App holds tenant-wide access to mail, files, or user data |
| `no-owner` (with credentials) | high | Ownerless app that has active credentials — nobody accountable for rotation |
| `no-owner` (no credentials) | medium | Ownerless app registration with no defined accountable party |
| `never-signed-in` | high | Active credentials but no sign-in ever recorded |
| `stale-workload-identity` | high | Active credentials, no sign-in in the last 90 days |
| `expired-credential` | medium | Credential expired and still attached |
| `long-lived-credential` | medium | Credential minted with a lifetime over one year |
| `expiring-credential` | low | Credential expires within 30 days |
| `multi-tenant-app` | low | `signInAudience` allows external tenants to consent |

## Sample output

Run against a 72-app tenant seeded with intentional risk patterns via [entra-lab-seed](https://github.com/Dfrank77/entra-lab-seed):

![Sample report](docs/Entra_Workload_Identity_Scan.jpeg)

69 findings across 4 severity levels. Every finding on the page is a real, intentional risk pattern surfaced by the scanner.

## How it works

Async collection via Microsoft Graph:

- `/applications` for app registrations, credentials, requested permissions
- `/servicePrincipals` for service principals, tags, and permissions actually held
- `/servicePrincipals/{id}/appRoleAssignments` for granted application permissions (the one unavoidable fan-out)
- `/oauth2PermissionGrants` for delegated grants
- `/reports/servicePrincipalSignInActivities` (beta) for sign-in history
- Server-side ownership filtering via `$filter=owners/$count eq 0` with `ConsistencyLevel: eventual`

Azure Resource Manager (ARM) collection:

- `/subscriptions` to enumerate all subscriptions the app can see
- `/subscriptions/{id}/providers/Microsoft.Authorization/roleAssignments` for RBAC role assignments per subscription, filtered locally to matching service principal object IDs

Rules run over the collected snapshot and produce explainable findings — every finding carries the fact that produced it, not an opaque score. Ownership confidence is scored by combining Graph ownership data with ARM RBAC role assignments: `has-rbac` (owner confirmed by RBAC), `graph-only` (ownership from Graph only — may be stale), or `none` (no owner).

## Setup

Requires Python 3.10+ and an Entra ID tenant.

```bash
git clone https://github.com/Dfrank77/entra-workload-identity-scanner.git
cd entra-workload-identity-scanner
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Register an app in your Entra tenant with these Microsoft Graph **application** permissions:

- `Application.Read.All`
- `Directory.Read.All`
- `AuditLog.Read.All`

Grant admin consent. Create a client secret. Copy `.env.example` to `.env` and fill in the values.

For RBAC enrichment (ownership confidence scoring), assign the app the **Reader** role on each Azure subscription you want to scan. This is an Azure RBAC role assignment, not a Graph API permission — assign it under the subscription's **Access control (IAM)** blade in the Azure portal. Without it the scanner still works but all ownership confidence will show as `graph-only`.

```bash
cp .env.example .env
# edit .env with your TENANT_ID, CLIENT_ID, CLIENT_SECRET
```

## Usage

```bash
python scan.py
```

Prints a CLI summary and writes `scan-report.html` next to the script. The HTML is self-contained: no CDN, no external CSS, no JS.

## Scope and limitations

- The beta sign-in activity endpoint has documented lag on multi-tenant apps. The `stale-workload-identity` rule degrades gracefully if the endpoint is unavailable.
- The `no-owner` rule flags Microsoft first-party service principals as ownerless in some tenants. Filter them from your review, or extend the rule with an `appOwnerOrganizationId` exclusion for Microsoft's tenant ID.
- Recently created delegated grants may not appear in `/oauth2PermissionGrants` until Graph replication catches up.

## Acknowledgments

Ownership confidence scoring was inspired by feedback from [Konrad Zawadka](https://www.linkedin.com/in/konrad-zawadka/) and his [OwnerLensLite](https://github.com/kodevza) approach to evidence-based ownership — treating Graph ownership as one signal among many rather than the single source of truth.

Built with [Claude Code](https://claude.ai/code) (Anthropic).

## Author

**Darius Frank** — IAM & Cloud Security

- Portfolio: [dfrank-iam.com](https://dfrank-iam.com)
- GitHub: [@Dfrank77](https://github.com/Dfrank77)
- LinkedIn: [Darius Frank](https://www.linkedin.com/in/darius-frank-24a895192/)

## License

MIT