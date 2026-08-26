from datetime import datetime, timedelta, timezone
from typing import Iterator

from entra_security_report import Finding, Subject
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

TOOL = "workload-identity"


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


def _sp_subject(sp, sp_id):
    return Subject(
        type="service_principal",
        id=sp.get("appId", sp_id),
        display_name=sp.get("displayName", "?"),
    )


def _app_subject(app):
    return Subject(
        type="app",
        id=app["appId"],
        display_name=app["displayName"],
    )


def rule_privileged_permissions(t: Tenant) -> Iterator[Finding]:
    names = _permission_names(t)
    by_oid = {sp["id"]: sp for sp in t.service_principals}
    # Bridge SP -> application object id (shared appId), then to owners.
    app_id_by_appid = {a["appId"]: a["id"] for a in t.applications if a.get("appId")}
    def _owners_for(sp):
        app_oid = app_id_by_appid.get(sp.get("appId"))
        return t.app_owners.get(app_oid, []) if app_oid else []
    def _ownership_confidence(sp_id, owners):
        if not owners:
            return "none"
        sp_rbac = t.rbac_assignments.get(sp_id, [])
        if not sp_rbac:
            return "graph-only"
        return "has-rbac"
    for sp_id, assignments in t.app_role_assignments.items():
        sp = by_oid.get(sp_id, {})
        held = {
            names.get((a.get("resourceId"), a.get("appRoleId")), a.get("appRoleId"))
            for a in assignments
        }
        subject = _sp_subject(sp, sp_id)
        owners = _owners_for(sp)
        for perm in sorted(held & TIER0):
            yield Finding(
                tool=TOOL,
                rule="tier0-application-permission",
                severity="critical",
                subject=subject,
                title=f"Holds {perm}",
                detail=f"Holds {perm}: can escalate to full tenant control",
                evidence={"permission": perm, "tier": 0, "owner_ids": owners, "ownership_confidence": _ownership_confidence(sp_id, owners)},
            )
        for perm in sorted(held & TIER1):
            yield Finding(
                tool=TOOL,
                rule="broad-data-permission",
                severity="high",
                subject=subject,
                title=f"Holds {perm} tenant-wide",
                detail=f"Holds {perm} tenant-wide",
                evidence={"permission": perm, "tier": 1, "owner_ids": owners, "ownership_confidence": _ownership_confidence(sp_id, owners)},
            )


def rule_credential_hygiene(t: Tenant) -> Iterator[Finding]:
    for app in t.applications:
        creds = (app.get("passwordCredentials") or []) + (app.get("keyCredentials") or [])
        for c in creds:
            end = _parse(c.get("endDateTime"))
            start = _parse(c.get("startDateTime"))
            label = c.get("displayName") or c.get("keyId", "unnamed")
            subject = _app_subject(app)
            if end and end < NOW:
                yield Finding(
                    tool=TOOL,
                    rule="expired-credential",
                    severity="medium",
                    subject=subject,
                    title=f"Expired credential '{label}'",
                    detail=f"Credential '{label}' expired {(NOW - end).days}d ago",
                    evidence={
                        "credential_name": label,
                        "end_date": c.get("endDateTime"),
                        "days_expired": (NOW - end).days,
                    },
                )
            elif end and end - NOW < SECRET_EXPIRY_WARN:
                yield Finding(
                    tool=TOOL,
                    rule="expiring-credential",
                    severity="low",
                    subject=subject,
                    title=f"Credential '{label}' expires soon",
                    detail=f"Credential '{label}' expires in {(end - NOW).days}d",
                    evidence={
                        "credential_name": label,
                        "end_date": c.get("endDateTime"),
                        "days_remaining": (end - NOW).days,
                    },
                )
            if start and end and (end - start) > LONG_LIVED_SECRET:
                yield Finding(
                    tool=TOOL,
                    rule="long-lived-credential",
                    severity="medium",
                    subject=subject,
                    title=f"Credential '{label}' has {(end - start).days}d lifetime",
                    detail=f"Credential '{label}' has a {(end - start).days}d lifetime",
                    evidence={
                        "credential_name": label,
                        "lifetime_days": (end - start).days,
                    },
                )


def rule_orphaned(t: Tenant) -> Iterator[Finding]:
    for app in t.applications:
        if app["id"] in t.ownerless_app_ids:
            has_creds = bool(app.get("passwordCredentials") or app.get("keyCredentials"))
            yield Finding(
                tool=TOOL,
                rule="no-owner",
                severity="high" if has_creds else "medium",
                subject=_app_subject(app),
                title="No owner assigned",
                detail="No owner assigned" + (" and holds active credentials" if has_creds else ""),
                evidence={"has_credentials": has_creds},
            )


def rule_stale(t: Tenant) -> Iterator[Finding]:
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
        subject = _app_subject(app)
        if last is None:
            yield Finding(
                tool=TOOL,
                rule="never-signed-in",
                severity="high",
                subject=subject,
                title="Never signed in",
                detail="Active credentials, no sign-in ever recorded",
                evidence={"has_credentials": True, "last_sign_in": None},
            )
        elif NOW - last > STALE_AFTER:
            yield Finding(
                tool=TOOL,
                rule="stale-workload-identity",
                severity="high",
                subject=subject,
                title=f"Not signed in for {(NOW - last).days}d",
                detail=f"Active credentials, last sign-in {(NOW - last).days}d ago",
                evidence={
                    "last_sign_in": last.isoformat(),
                    "days_since": (NOW - last).days,
                },
            )


def rule_multi_tenant_exposure(t: Tenant) -> Iterator[Finding]:
    for app in t.applications:
        audience = app.get("signInAudience")
        if audience in ("AzureADMultipleOrgs", "AzureADandPersonalMicrosoftAccount"):
            yield Finding(
                tool=TOOL,
                rule="multi-tenant-app",
                severity="low",
                subject=_app_subject(app),
                title=f"Multi-tenant app ({audience})",
                detail=f"signInAudience={audience}: external identities can consent",
                evidence={"sign_in_audience": audience},
            )


RULES = [
    rule_privileged_permissions,
    rule_credential_hygiene,
    rule_orphaned,
    rule_stale,
    rule_multi_tenant_exposure,
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def run(t: Tenant) -> list[Finding]:
    findings = [f for rule in RULES for f in rule(t)]
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.subject.display_name))
