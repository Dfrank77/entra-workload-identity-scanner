from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from scanner.collect import Tenant

NOW = datetime.now(timezone.utc)

TIER0 = {
    "Application.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.All",
    "RoleManagement.ReadWrite.Directory",
    "Directory.ReadWrite.All",
    "PrivilegedAccess.ReadWrite.AzureADGroup",
}

TIER1 = {
    "Mail.Read", "Mail.ReadWrite", "Mail.Send",
    "Files.Read.All", "Files.ReadWrite.All",
    "Sites.Read.All", "Sites.ReadWrite.All",
    "User.ReadWrite.All",
    "Group.ReadWrite.All",
    "Chat.Read.All", "ChannelMessage.Read.All",
}

SECRET_EXPIRY_WARN = timedelta(days=30)
STALE_AFTER = timedelta(days=90)
LONG_LIVED_SECRET = timedelta(days=365)


@dataclass
class Finding:
    rule: str
    severity: str
    app_id: str
    display_name: str
    detail: str


def _parse(dt):
    if not dt:
        return None
    return datetime.fromisoformat(dt.replace("Z", "+00:00"))


def _permission_names(t):
    index = {}
    for sp in t.service_principals:
        for role in sp.get("appRoles") or []:
            index[(sp["id"], role["id"])] = role.get("value", role["id"])
    return index


def rule_privileged_permissions(t):
    names = _permission_names(t)
    by_oid = {sp["id"]: sp for sp in t.service_principals}
    for sp_id, assignments in t.app_role_assignments.items():
        sp = by_oid.get(sp_id, {})
        held = {
            names.get((a.get("resourceId"), a.get("appRoleId")), a.get("appRoleId"))
            for a in assignments
        }
        for perm in sorted(held & TIER0):
            yield Finding(
                "tier0-application-permission", "critical",
                sp.get("appId", sp_id), sp.get("displayName", "?"),
                f"holds {perm}: can escalate to full tenant control",
            )
        for perm in sorted(held & TIER1):
            yield Finding(
                "broad-data-permission", "high",
                sp.get("appId", sp_id), sp.get("displayName", "?"),
                f"holds {perm} tenant-wide",
            )


def rule_credential_hygiene(t):
    for app in t.applications:
        creds = (app.get("passwordCredentials") or []) + (app.get("keyCredentials") or [])
        for c in creds:
            end = _parse(c.get("endDateTime"))
            start = _parse(c.get("startDateTime"))
            label = c.get("displayName") or c.get("keyId", "unnamed")
            if end and end < NOW:
                yield Finding(
                    "expired-credential", "medium",
                    app["appId"], app["displayName"],
                    f"credential '{label}' expired {(NOW - end).days}d ago",
                )
            elif end and end - NOW < SECRET_EXPIRY_WARN:
                yield Finding(
                    "expiring-credential", "low",
                    app["appId"], app["displayName"],
                    f"credential '{label}' expires in {(end - NOW).days}d",
                )
            if start and end and (end - start) > LONG_LIVED_SECRET:
                yield Finding(
                    "long-lived-credential", "medium",
                    app["appId"], app["displayName"],
                    f"credential '{label}' has a {(end - start).days}d lifetime",
                )


def rule_orphaned(t):
    for app in t.applications:
        if app["id"] in t.ownerless_app_ids:
            has_creds = bool(app.get("passwordCredentials") or app.get("keyCredentials"))
            yield Finding(
                "no-owner", "high" if has_creds else "medium",
                app["appId"], app["displayName"],
                "no owner assigned"
                + (" and holds active credentials" if has_creds else ""),
            )


def rule_stale(t):
    if not t.sign_in_activity:
        return
    for app in t.applications:
        if "seeded-lab" in (app.get("tags") or []):
            continue
        activity = t.sign_in_activity.get(app["appId"])
        last = _parse((activity or {}).get("lastSignInActivity", {}).get("lastSignInDateTime"))
        has_creds = bool(app.get("passwordCredentials") or app.get("keyCredentials"))
        if not has_creds:
            continue
        if last is None:
            yield Finding(
                "never-signed-in", "high",
                app["appId"], app["displayName"],
                "active credentials, no sign-in ever recorded",
            )
        elif NOW - last > STALE_AFTER:
            yield Finding(
                "stale-workload-identity", "high",
                app["appId"], app["displayName"],
                f"active credentials, last sign-in {(NOW - last).days}d ago",
            )


def rule_multi_tenant_exposure(t):
    for app in t.applications:
        if app.get("signInAudience") in ("AzureADMultipleOrgs", "AzureADandPersonalMicrosoftAccount"):
            yield Finding(
                "multi-tenant-app", "low",
                app["appId"], app["displayName"],
                f"signInAudience={app['signInAudience']}",
            )


RULES = [
    rule_privileged_permissions,
    rule_credential_hygiene,
    rule_orphaned,
    rule_stale,
    rule_multi_tenant_exposure,
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def run(t):
    findings = [f for rule in RULES for f in rule(t)]
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.display_name))
