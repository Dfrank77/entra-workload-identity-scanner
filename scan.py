"""Entry point: collect the tenant, run the rules, persist findings, render HTML."""

import asyncio
import os
import sys

from dotenv import load_dotenv

from entra_security_report import Scan, Storage, Query, render
from scanner.collect import collect_all
from scanner.rules import run

SEVERITY_COLORS = {
    "critical": "\033[91m",
    "high": "\033[93m",
    "medium": "\033[96m",
    "low": "\033[90m",
}
RESET = "\033[0m"


async def main():
    load_dotenv()

    try:
        tenant_id = os.environ["TENANT_ID"]
        client_id = os.environ["CLIENT_ID"]
        client_secret = os.environ["CLIENT_SECRET"]
    except KeyError as k:
        sys.exit(f"missing env var: {k}")

    print("Collecting tenant data...")
    t = await collect_all(tenant_id, client_id, client_secret)

    print(f"  applications:       {len(t.applications)}")
    print(f"  service principals: {len(t.service_principals)}")
    print(f"  ownerless apps:     {len(t.ownerless_app_ids)}")
    print(f"  delegated grants:   {len(t.oauth2_grants)}")
    print(f"  sign-in records:    {len(t.sign_in_activity)}")
    print()

    print("Running rules...")
    findings = run(t)

    # Persist to shared storage so the orchestrator can correlate later
    storage = Storage(".findings")
    scan = Scan(tool="workload-identity", tenant_id=tenant_id)
    storage.record_scan(scan, findings)

    # Diff against the previous scan if there was one
    query = Query(storage)
    new_findings = query.new_since_last_run(tool="workload-identity")
    fixed_findings = query.fixed_since_last_run(tool="workload-identity")

    if not findings:
        print("No findings. Tenant is clean.")
        return

    by_sev = {}
    for f in findings:
        by_sev.setdefault(f.severity, 0)
        by_sev[f.severity] += 1

    summary = "  ".join(
        f"{SEVERITY_COLORS.get(s, '')}{by_sev[s]} {s}{RESET}"
        for s in ("critical", "high", "medium", "low")
        if s in by_sev
    )
    print(f"\n{len(findings)} findings:  {summary}")

    if new_findings:
        print(f"  {len(new_findings)} new since last run")
    if fixed_findings:
        print(f"  {len(fixed_findings)} fixed since last run")

    for f in findings:
        color = SEVERITY_COLORS.get(f.severity, "")
        print(f"{color}[{f.severity.upper():8}]{RESET} {f.subject.display_name}")
        print(f"           rule:   {f.rule}")
        print(f"           id:     {f.subject.id}")
        print(f"           detail: {f.detail}")
        print()

    # Render HTML report through the shared library
    html = render(
        findings,
        title="Entra Workload Identity Scan",
        subtitle=f"Tenant ...{tenant_id.split('-')[-1]}",
        tenant_id=tenant_id,
        group_by="subject",
        metadata={
            "applications": len(t.applications),
            "service principals": len(t.service_principals),
            "ownerless apps": len(t.ownerless_app_ids),
            "sign-in records": len(t.sign_in_activity),
        },
    )

    with open("scan-report.html", "w") as fp:
        fp.write(html)
    print("Report written to scan-report.html")


if __name__ == "__main__":
    asyncio.run(main())