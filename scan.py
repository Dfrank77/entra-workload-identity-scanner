"""Entry point: collect the tenant, run the rules, print findings."""

import asyncio
import os
import sys

from dotenv import load_dotenv

from scanner.collect import collect_all
from scanner.rules import run
from scanner.report import render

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

    if not findings:
        print("No findings. Tenant is clean.")
        return

    print(f"\n{len(findings)} findings:\n")

    by_sev = {}
    for f in findings:
        by_sev.setdefault(f.severity, 0)
        by_sev[f.severity] += 1
    summary = "  ".join(
        f"{SEVERITY_COLORS[s]}{by_sev[s]} {s}{RESET}"
        for s in ("critical", "high", "medium", "low") if s in by_sev
    )
    print(f" {summary}\n")

    for f in findings:
        color = SEVERITY_COLORS[f.severity]
        print(f"{color}[{f.severity.upper():8}]{RESET} {f.display_name}")
        print(f"           rule:   {f.rule}")
        print(f"           app_id: {f.app_id}")
        print(f"           detail: {f.detail}")
        print()

    output = "scan-report.html"
    render(t, findings, output)
    print(f"\nReport written to {output}")

    
if __name__ == "__main__":
    asyncio.run(main())
