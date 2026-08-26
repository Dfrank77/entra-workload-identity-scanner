import asyncio
import os
from dataclasses import dataclass, field

import aiohttp
import msal

GRAPH_V1 = "https://graph.microsoft.com/v1.0"
GRAPH_BETA = "https://graph.microsoft.com/beta"
SCOPE = ["https://graph.microsoft.com/.default"]
ARM_SCOPE = ["https://management.azure.com/.default"]

APP_SELECT = ",".join([
    "id", "appId", "displayName", "createdDateTime", "signInAudience",
    "passwordCredentials", "keyCredentials", "requiredResourceAccess", "tags"
])

SP_SELECT = ",".join([
    "id", "appId", "displayName", "accountEnabled", "servicePrincipalType",
    "appOwnerOrganizationId", "passwordCredentials", "keyCredentials",
    "appRoles", "tags",
])


@dataclass
class Tenant:
    applications: list = field(default_factory=list)
    service_principals: list = field(default_factory=list)
    app_role_assignments: dict = field(default_factory=dict)
    oauth2_grants: list = field(default_factory=list)
    sign_in_activity: dict = field(default_factory=dict)
    ownerless_app_ids: set = field(default_factory=set)
    ownerless_sp_ids: set = field(default_factory=set)
    app_owners: dict = field(default_factory=dict)
    rbac_assignments: dict = field(default_factory=dict)


class GraphClient:
    def __init__(self, tenant_id, client_id, client_secret, concurrency=8):
        self._app = msal.ConfidentialClientApplication(
            client_id,
            authority=f"https://login.microsoftonline.com/{tenant_id}",
            client_credential=client_secret,
        )
        self._sem = asyncio.Semaphore(concurrency)
        self._session = None
        self._token = None

    def _acquire_token(self, scopes=SCOPE):
        result = self._app.acquire_token_silent(scopes, account=None)
        if not result:
            result = self._app.acquire_token_for_client(scopes=scopes)
        if "access_token" not in result:
            raise RuntimeError(f"token failed: {result.get('error_description')}")
        return result["access_token"]
        

    async def __aenter__(self):
        self._token = self._acquire_token()
        self._session = aiohttp.ClientSession(
            headers={"Authorization": f"Bearer {self._token}"},
            timeout=aiohttp.ClientTimeout(total=120),
        )
        self._arm_token = self._acquire_token(ARM_SCOPE)
        self._arm_session = aiohttp.ClientSession(
            headers={"Authorization": f"Bearer {self._arm_token}"},
            timeout=aiohttp.ClientTimeout(total=120),
    )
        return self

    async def __aexit__(self, *exc):
        if self._session:
            await self._session.close()
        if self._arm_session:
            await self._arm_session.close()    

    async def get(self, url, headers=None):
        async with self._sem:
            for attempt in range(5):
                async with self._session.get(url, headers=headers) as resp:
                    if resp.status == 429:
                        wait = int(resp.headers.get("Retry-After", 2 ** attempt))
                        await asyncio.sleep(wait)
                        continue
                    if resp.status == 401:
                        self._token = self._acquire_token()
                        self._session.headers["Authorization"] = f"Bearer {self._token}"
                        continue
                    resp.raise_for_status()
                    return await resp.json()
            raise RuntimeError(f"exhausted retries: {url}")

    async def arm_get(self, url):
        async with self._sem:
            for attempt in range(5):
                async with self._arm_session.get(url) as resp:
                    if resp.status == 429:
                        wait = int(resp.headers.get("Retry-After", 2 ** attempt))
                        await asyncio.sleep(wait)
                        continue
                    if resp.status == 401:
                        self._arm_token = self._acquire_token(ARM_SCOPE)
                        self._arm_session.headers["Authorization"] = f"Bearer {self._arm_token}"
                        continue
                    resp.raise_for_status()
                    return await resp.json()
            raise RuntimeError(f"exhausted retries: {url}")

    async def page(self, url, headers=None):
        out = []
        next_url = url
        while next_url:
            body = await self.get(next_url, headers=headers)
            out.extend(body.get("value", []))
            next_url = body.get("@odata.nextLink")
        return out


EVENTUAL = {"ConsistencyLevel": "eventual"}


async def collect_applications(g):
    return await g.page(f"{GRAPH_V1}/applications?$select={APP_SELECT}&$top=999")


async def collect_service_principals(g):
    return await g.page(f"{GRAPH_V1}/servicePrincipals?$select={SP_SELECT}&$top=999")


async def collect_ownerless(g, resource):
    url = (f"{GRAPH_V1}/{resource}"
           "?$filter=owners/$count eq 0&$count=true&$select=id&$top=999")
    rows = await g.page(url, headers=EVENTUAL)
    return {r["id"] for r in rows}


async def collect_oauth2_grants(g):
    return await g.page(f"{GRAPH_V1}/oauth2PermissionGrants")


async def collect_app_role_assignments(g, sp_ids):
    async def one(sp_id):
        rows = await g.page(f"{GRAPH_V1}/servicePrincipals/{sp_id}/appRoleAssignments")
        return sp_id, rows
    results = await asyncio.gather(*(one(i) for i in sp_ids))
    return {k: v for k, v in results if v}


async def collect_sign_in_activity(g):
    try:
        rows = await g.page(f"{GRAPH_BETA}/reports/servicePrincipalSignInActivities")
    except Exception as e:
        print(f"[warn] sign-in activity unavailable: {e}")
        return {}
    return {r["appId"]: r for r in rows if r.get("appId")}


async def collect_app_owners(g, app_ids):
    async def one(app_id):
        rows = await g.page(f"{GRAPH_V1}/applications/{app_id}/owners?$select=id&$top=999")
        return app_id, [r["id"] for r in rows]
    results = await asyncio.gather(*(one(i) for i in app_ids))
    return {k: v for k, v in results if v}

async def collect_rbac_assignments(g, sp_object_ids):
    """Pull Azure RBAC role assignments for service principals."""
    ARM_BASE = "https://management.azure.com"
    sp_set = set(sp_object_ids)
    results = {}
    try:
        subs = await g.arm_get(f"{ARM_BASE}/subscriptions?api-version=2022-01-01")
    except Exception as e:
        print(f"[warn] ARM subscriptions unavailable: {e}")
        return results
    for sub in subs.get("value", []):
        sub_id = sub["subscriptionId"]
        url = (f"{ARM_BASE}/subscriptions/{sub_id}"
               f"/providers/Microsoft.Authorization/roleAssignments"
               f"?api-version=2022-04-01")
        try:
            data = await g.arm_get(url)
            for a in data.get("value", []):
                principal = a.get("properties", {}).get("principalId")
                if principal in sp_set:
                    results.setdefault(principal, []).append(a)
        except Exception as e:
            print(f"[warn] RBAC for sub {sub_id}: {e}")
            continue
    return results


async def collect_all(tenant_id, client_id, client_secret):
    async with GraphClient(tenant_id, client_id, client_secret) as g:
        apps, sps, ownerless_apps, ownerless_sps, grants, activity = await asyncio.gather(
            collect_applications(g),
            collect_service_principals(g),
            collect_ownerless(g, "applications"),
            collect_ownerless(g, "servicePrincipals"),
            collect_oauth2_grants(g),
            collect_sign_in_activity(g),
        )
        candidate_ids = [
            sp["id"] for sp in sps
            if sp.get("servicePrincipalType") in ("Application", "ManagedIdentity")
        ]
        assignments = await collect_app_role_assignments(g, candidate_ids)

        app_ids = [a["id"] for a in apps]
        app_owners = await collect_app_owners(g, app_ids)
        rbac = await collect_rbac_assignments(g, candidate_ids)
        print(f"  RBAC assignments: {sum(len(v) for v in rbac.values())} across {len(rbac)} principals")        

        
    return Tenant(
        applications=apps,
        service_principals=sps,
        app_role_assignments=assignments,
        oauth2_grants=grants,
        sign_in_activity=activity,
        ownerless_app_ids=ownerless_apps,
        ownerless_sp_ids=ownerless_sps,
        app_owners=app_owners,
        rbac_assignments=rbac,
    )
