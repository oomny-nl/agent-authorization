"""Collect a tenant snapshot from a real environment, with `az` and `gh` (read-only).

Required: `az login` with Reader on the scopes (Resource Graph) and `gh auth login` with read
access to the organization. With `--apps` also Microsoft Graph `Application.Read.All`, and
`AgentIdentity.Read.All` for agent identities. Nothing is changed: Microsoft Graph gets only GET
requests, Resource Graph only queries, and of a secret or certificate only the name and the dates
are kept. Run once against a real tenant, on 25 December 2026. That tenant had no managed identity
with a GitHub federation, so that path is covered by synthetic responses only.

Unknown and off are different: what cannot be queried is left out (`None` in the model) and never
counts as safe in the scan.

ponytail: organization variables, GitHub Apps with write access (which do not show up as a
collaborator), attachments through the data plane (AKS workload identity), Azure DevOps service
connections and rights through a group are not collected. Add them to tenant.yaml by hand where
needed; the upgrade path is one extra collection step per source.
"""

import json
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from authorization import roles
from authorization.model import PROTECTED_BRANCHES

Executor = Callable[[list[str]], str]
GRAPH = "https://graph.microsoft.com/v1.0"
RESOURCE_GRAPH = (
    "https://management.azure.com/providers/Microsoft.ResourceGraph/resources"
    "?api-version=2024-04-01"
)
# Without this filter Resource Graph leaves out assignments inherited from a management group
# or the tenant root, and every role definition. `az graph query` cannot set it.
ALL_SCOPES = "AtScopeAboveAndBelow"
_APP_FIELDS = "id,appId,displayName,passwordCredentials,keyCredentials"
_BLUEPRINT = "#microsoft.graph.agentIdentityBlueprint"
_AGENT = "microsoft.graph.agentIdentity"
# Repos created after this date get the immutable subject (GitHub changelog).
IMMUTABLE_FROM = "2026-07-15"

KQL_IDENTITIES = (
    "resources | where type =~ 'microsoft.managedidentity/userassignedidentities' "
    "| project id, name, resourceGroup, subscriptionId, "
    "principalId=tostring(properties.principalId), clientId=tostring(properties.clientId), "
    "team=tostring(tags.team), environment=tostring(tags.environment)"
)
KQL_ASSIGNMENTS = (
    "authorizationresources | where type =~ 'microsoft.authorization/roleassignments' "
    "| project principalId=tostring(properties.principalId), "
    "principalType=tostring(properties.principalType), "
    "roleDefinitionId=tostring(properties.roleDefinitionId), scope=tostring(properties.scope), "
    "condition=tostring(properties.condition)"
)
KQL_ROLES = (
    "authorizationresources | where type =~ 'microsoft.authorization/roledefinitions' "
    "| project id=tolower(name), roleName=tostring(properties.roleName), "
    "roleKind=tostring(properties.type), permissions=properties.permissions"
)
KQL_ATTACHMENTS = (
    "resources | where isnotnull(identity) "
    "| extend sa=tostring(identity.principalId) "
    "| mv-expand uai=identity.userAssignedIdentities "
    "| extend ua=tostring(uai[tostring(bag_keys(uai)[0])].principalId) "
    "| project id, sa, ua"
)


def _execute(command: list[str]) -> str:
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout  # noqa: S603


class Collector:
    """Fetches the data through an executor (default: real `az` and `gh` calls)."""

    def __init__(self, executor: Executor = _execute) -> None:
        self._run = executor

    def _json(self, command: list[str]) -> Any:
        return json.loads(self._run(command) or "null")

    def _lines(self, command: list[str]) -> list[Any]:
        return [json.loads(r) for r in self._run(command).splitlines() if r.strip()]

    def required(self, command: list[str]) -> Any:
        """A call that must succeed; an error surfaces as CalledProcessError."""
        return self._json(command)

    def maybe(self, command: list[str]) -> Any:
        """A call that may fail (no access, not configured); then None."""
        try:
            return self._json(command)
        except subprocess.CalledProcessError:
            return None

    def text(self, command: list[str]) -> str:
        """Raw output, such as the content of a workflow file."""
        return self._run(command)

    def graph(self, kql: str) -> list[dict[str, Any]]:
        """Resource Graph query with pagination."""
        rows: list[dict[str, Any]] = []
        options = {"authorizationScopeFilter": ALL_SCOPES, "$top": 1000}
        while True:
            body = json.dumps({"query": kql, "options": options})
            response = self._json(
                ["az", "rest", "--method", "post", "--url", RESOURCE_GRAPH, "--body", body]
            )
            rows.extend(response["data"])
            if not response.get("$skipToken"):
                return rows
            options["$skipToken"] = response["$skipToken"]

    def msgraph(self, url: str) -> list[dict[str, Any]]:
        """Microsoft Graph through `az rest`, with `@odata.nextLink` pagination."""
        rows: list[dict[str, Any]] = []
        next_url: str | None = url
        while next_url:
            response = self._json(["az", "rest", "--method", "get", "--url", next_url])
            rows.extend(response.get("value", []))
            next_url = response.get("@odata.nextLink")
        return rows

    def msgraph_maybe(self, url: str) -> list[dict[str, Any]] | None:
        """Microsoft Graph for data that may be unreadable (missing permission); then None."""
        try:
            return self.msgraph(url)
        except subprocess.CalledProcessError:
            return None

    def federations(self, name: str, group: str, subscription: str) -> list[dict[str, Any]]:
        """Federated identity credentials of one identity."""
        listing = self._json(
            [
                "az",
                "identity",
                "federated-credential",
                "list",
                "--identity-name",
                name,
                "--resource-group",
                group,
                "--subscription",
                subscription,
                "-o",
                "json",
            ]
        )
        return [_federation(f) for f in listing or []]

    def gh(self, path: str, jq: str | None = None, *, paginate: bool = False) -> list[Any]:
        """A GitHub API call; with `jq` as JSON lines."""
        command = ["gh", "api", path] + (["--paginate"] if paginate else [])
        if jq is None:
            return [self._json(command)]
        # Without @json, `gh` prints a string result without quotes, which is not JSON.
        return self._lines([*command, "--jq", f"({jq}) | @json"])


def _federation(f: dict[str, Any]) -> dict[str, Any]:
    item: dict[str, Any] = {"name": f["name"], "issuer": f["issuer"]}
    expression = (f.get("claimsMatchingExpression") or {}).get("value")
    if expression:
        item["expression"] = expression
    else:
        item["subject"] = f["subject"]
    if f.get("audiences"):
        item["audiences"] = list(f["audiences"])
    return item


def _reviews(v: Collector, repo: str, branch: str) -> int:
    rules = v.maybe(["gh", "api", f"repos/{repo}/rules/branches/{branch}"]) or []
    counts = [
        int((r.get("parameters") or {}).get("required_approving_review_count", 0))
        for r in rules
        if r.get("type") == "pull_request"
    ]
    classic = v.maybe(["gh", "api", f"repos/{repo}/branches/{branch}/protection"]) or {}
    reviews = classic.get("required_pull_request_reviews") or {}
    counts.append(int(reviews.get("required_approving_review_count", 0)))
    return max(counts)


def _reviewers(v: Collector, org: str, rule: dict[str, Any]) -> list[str]:
    """Logins of the reviewers, with teams expanded to their members."""
    logins: list[str] = []
    for r in rule.get("reviewers") or []:
        who = r.get("reviewer") or {}
        if r.get("type") == "Team":
            logins += v.gh(f"orgs/{org}/teams/{who['slug']}/members", ".[].login", paginate=True)
        elif who.get("login"):
            logins.append(who["login"])
    return sorted(set(logins))


def _branches(v: Collector, repo: str, name: str, policy: Any) -> list[str]:
    if policy is None:
        return []
    if policy.get("protected_branches"):
        # Every branch that matches a protection rule may deploy (model.PROTECTED_BRANCHES).
        return [PROTECTED_BRANCHES]
    return v.gh(
        f"repos/{repo}/environments/{name}/deployment-branch-policies",
        '.branch_policies[] | if .type == "tag" then "tag:" + .name else .name end',
    )


def _environments(v: Collector, repo: str, default: str) -> list[dict[str, Any]]:
    org = repo.split("/", 1)[0]
    result = []
    for o in v.gh(f"repos/{repo}/environments", ".environments[]"):
        rule = next(
            (r for r in o.get("protection_rules") or [] if r.get("type") == "required_reviewers"),
            {},
        )
        result.append(
            {
                "name": o["name"],
                "reviewers": _reviewers(v, org, rule),
                "branches": _branches(v, repo, o["name"], o.get("deployment_branch_policy")),
                "prevent_self_review": bool(rule.get("prevent_self_review", False)),
                "admins_bypass": bool(o.get("can_admins_bypass", True)),
            }
        )
    return result


def _template(v: Collector, repo: str) -> list[str] | None:
    """The subject template of a repo; None for the default subject."""
    setting = v.maybe(["gh", "api", f"repos/{repo}/actions/oidc/customization/sub"])
    if not setting or setting.get("use_default", True):
        return None
    return list(setting.get("include_claim_keys") or [])


def _workflows(v: Collector, repo: str) -> tuple[dict[str, str], bool]:
    """The workflow files, and whether that list is complete.

    A 404 only means "no workflows" if the content of the repo is readable: GitHub also returns 404
    on a private repo without read access. Every other error (no access, outage) makes the usage
    check incomplete, and then the identity goes to remediation group V.
    """
    try:
        paths = v.required(["gh", "api", f"repos/{repo}/contents/.github/workflows"]) or []
    except subprocess.CalledProcessError as error:
        if "404" not in str(error.stderr or ""):
            return {}, False
        try:
            v.required(["gh", "api", f"repos/{repo}/contents/"])
        except subprocess.CalledProcessError:
            return {}, False
        return {}, True
    raw = ["gh", "api", "-H", "Accept: application/vnd.github.raw+json"]
    try:
        files = {
            Path(p["path"]).name: v.text([*raw, f"repos/{repo}/contents/{p['path']}"])
            for p in paths
            if p["name"].endswith((".yml", ".yaml"))
        }
    except subprocess.CalledProcessError:
        return {}, False
    return files, True


def _repo(
    v: Collector, info: dict[str, Any], org: str, org_immutable: bool
) -> tuple[dict[str, Any], dict]:
    repo = f"{org}/{info['name']}"
    default = info["default_branch"]
    teams = v.gh(
        f"repos/{repo}/teams",
        '.[] | select(.permission=="admin" or .permission=="maintain") | .slug',
    )
    variables = v.gh(f"repos/{repo}/actions/variables", ".variables[] | {name, value}")
    data = {
        "name": repo,
        "id": info["id"],
        "team": teams[0] if teams else "unknown",
        "default_branch": default,
        "reviews_on_default": _reviews(v, repo, default),
        "environments": _environments(v, repo, default),
        "writers": v.gh(f"repos/{repo}/collaborators?permission=push", ".[].login", paginate=True),
        "admins": v.gh(f"repos/{repo}/collaborators?permission=admin", ".[].login", paginate=True),
        "variables": {x["name"]: x["value"] for x in variables},
        "immutable": org_immutable or str(info.get("created_at", "")) >= IMMUTABLE_FROM,
        "template": _template(v, repo),
    }
    files, complete = _workflows(v, repo)
    if not complete:
        data["workflows_complete"] = False
    return data, files


def _roles(v: Collector) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """Role names per GUID, and the custom roles with their effective actions."""
    names, custom = {}, []
    for r in v.graph(KQL_ROLES):
        names[r["id"]] = r["roleName"]
        if r.get("roleKind") == "CustomRole":
            perms = r.get("permissions") or [{}]
            custom.append(
                {
                    "name": r["roleName"],
                    "id": r["id"],
                    "actions": [a for p in perms for a in p.get("actions") or []],
                    "not_actions": [a for p in perms for a in p.get("notActions") or []],
                    "data_actions": [a for p in perms for a in p.get("dataActions") or []],
                }
            )
    return names, custom


def _assignments(
    v: Collector, role_names: dict[str, str]
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
    """Role assignments per principal ID, and the type of each principal."""
    result: dict[str, list[dict[str, Any]]] = {}
    kinds: dict[str, str] = {}
    for t in v.graph(KQL_ASSIGNMENTS):
        guid = t["roleDefinitionId"].rsplit("/", 1)[-1].lower()
        item = {"role": role_names.get(guid, guid), "scope": t["scope"]}
        if t.get("condition"):
            item["condition"] = t["condition"]
        principal = t["principalId"].lower()
        result.setdefault(principal, []).append(item)
        kinds[principal] = t["principalType"]
    return result, kinds


def _unmatched(
    assignments: dict[str, list[dict[str, Any]]], kinds: dict[str, str], seen: set[str]
) -> list[str]:
    """Coverage notes on principals with an Azure role that the scan cannot judge.

    Resource Graph does not show a managed identity whose subscription is gone or not readable,
    while its role assignments on a management group or the root live on.
    """
    notes = []
    for principal, granted in sorted(assignments.items()):
        if kinds[principal] == "ServicePrincipal" and principal not in seen:
            held = ", ".join(sorted({f"{a['role']} on {a['scope']}" for a in granted}))
            notes.append(
                f"Service principal {principal} matches nothing in this snapshot, so its "
                f"federations are unknown. It holds {held}."
            )
    if groups := sum(kind == "Group" for kind in kinds.values()):
        notes.append(
            f"{groups} group(s) hold Azure roles. Rights that an identity gets through a group "
            "were not collected."
        )
    return notes


def _identities(v: Collector, assignments: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    return [
        {
            "name": i["name"],
            "id": i["id"],
            "client_id": i["clientId"],
            "principal_id": i["principalId"],
            "team": i.get("team") or "unknown",
            "environment": i.get("environment") or "unknown",
            "federations": v.federations(i["name"], i["resourceGroup"], i["subscriptionId"]),
            "assignments": assignments.get(i["principalId"].lower(), []),
        }
        for i in v.graph(KQL_IDENTITIES)
    ]


def _credentials(item: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Kind, name and dates of the secrets and certificates; None if Graph left them out.

    This is a closed list of fields: `hint`, `secretText` and `key` never end up in the snapshot.
    A SAML certificate is listed twice (Sign and Verify) and counts once.
    """
    result: list[dict[str, Any]] = []
    for kind, field in (("secret", "passwordCredentials"), ("certificate", "keyCredentials")):
        if item.get(field) is None:
            return None
        for c in item[field]:
            entry = {
                "kind": kind,
                "name": c.get("displayName") or c.get("keyId") or "unnamed",
                "start": c.get("startDateTime"),
                "end": c.get("endDateTime"),
            }
            if entry not in result:
                result.append(entry)
    return result


def _number(v: Collector, url: str) -> int | None:
    """How many owners or sponsors; None if they could not be read."""
    rows = v.msgraph_maybe(f"{url}?$select=id")
    return None if rows is None else len(rows)


def _apps(
    v: Collector, assignments: dict[str, list[dict[str, Any]]], principals: dict[str, str]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """App registrations: the ones with a federation as identity, and all of them as object.

    `principals` gives the object ID of the service principal per client ID.
    """
    identities, objects = [], []
    for app in v.msgraph(f"{GRAPH}/applications?$select={_APP_FIELDS}"):
        url = f"{GRAPH}/applications/{app['id']}"
        fics = v.msgraph(f"{url}/federatedIdentityCredentials")
        principal = principals.get(app["appId"], "")
        base = {
            "name": app["displayName"],
            "kind": "app",
            "client_id": app["appId"],
            "principal_id": principal,
            "assignments": assignments.get(principal.lower(), []),
        }
        if fics:
            unknown = {"team": "unknown", "environment": "unknown"}
            identities.append(base | unknown | {"federations": [_federation(f) for f in fics]})
        item = base | {"credentials": _credentials(app), "federations": len(fics)}
        if app.get("@odata.type") == _BLUEPRINT:
            sponsors = _number(v, f"{url}/microsoft.graph.agentIdentityBlueprint/sponsors")
            objects.append(item | {"kind": "blueprint", "sponsors": sponsors})
        else:
            objects.append(item | {"owners": _number(v, f"{url}/owners")})
    return identities, objects


def _service_principals(
    v: Collector, rows: list[dict[str, Any]], assignments: dict, own: set[str]
) -> tuple[list[dict[str, Any]], int]:
    """Service principals with credentials of their own, or from elsewhere with an Azure role.

    The rest adds nothing (its app registration is in the snapshot) or is only counted: an
    application of another tenant without a credential or Azure role here.
    """
    objects, left_out = [], 0
    for sp in rows:
        if sp.get("servicePrincipalType") in ("ManagedIdentity", "ServiceIdentity"):
            continue
        credentials = _credentials(sp)
        granted = assignments.get(sp["id"].lower(), [])
        elsewhere = sp["appId"] not in own
        if credentials == [] and not (elsewhere and granted):
            left_out += elsewhere
            continue
        objects.append(
            {
                "name": sp["displayName"],
                "kind": "spn",
                "client_id": sp["appId"],
                "principal_id": sp["id"],
                "assignments": granted,
                "credentials": credentials,
                "owners": _number(v, f"{GRAPH}/servicePrincipals/{sp['id']}/owners"),
            }
        )
    return objects, left_out


def _agents(v: Collector) -> list[dict[str, Any]] | None:
    """Agent identities with their number of sponsors; None if the list could not be read.

    Microsoft Learn documents only a write permission for reading the sponsors of an agent
    identity. This command does not ask for write rights: a 403 leaves `sponsors` at None.
    """
    rows = v.msgraph_maybe(f"{GRAPH}/servicePrincipals/{_AGENT}?$select=id,displayName")
    if rows is None:
        return None
    return [
        {
            "name": a["displayName"],
            "kind": "agent",
            "principal_id": a["id"],
            "sponsors": _number(v, f"{GRAPH}/servicePrincipals/{a['id']}/{_AGENT}/sponsors"),
        }
        for a in rows
    ]


def _directory(
    v: Collector, assignments: dict[str, list[dict[str, Any]]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Everything from Microsoft Graph: identities with a federation, objects and coverage."""
    rows = v.msgraph(f"{GRAPH}/servicePrincipals?$select={_APP_FIELDS},servicePrincipalType")
    identities, apps = _apps(v, assignments, {sp["appId"]: sp["id"] for sp in rows})
    principals, left_out = _service_principals(v, rows, assignments, {a["client_id"] for a in apps})
    agents = _agents(v)
    coverage: dict[str, Any] = {"apps": True, "agents": agents is not None}
    if left_out:
        coverage["notes"] = [
            f"{left_out} service principal(s) of applications from other tenants, without "
            "credentials or Azure roles here, were left out."
        ]
    return identities, apps + principals + (agents or []), coverage


def _attachments(
    v: Collector, assignments: dict[str, list[dict[str, Any]]], known: set[str]
) -> list[dict[str, Any]]:
    """Compute with its principal; an unknown (system-assigned) one brings its roles along."""
    result = []
    for r in v.graph(KQL_ATTACHMENTS):
        for p in sorted({r.get("sa") or "", r.get("ua") or ""} - {""}):
            item: dict[str, Any] = {"resource": r["id"], "principal_id": p}
            if p.lower() not in known:
                item["assignments"] = assignments.get(p.lower(), [])
            result.append(item)
    return result


def _github(v: Collector, organization: str) -> tuple[dict[str, Any], dict[str, dict]]:
    (org,) = v.gh(f"orgs/{organization}")
    opt_in = v.maybe(["gh", "api", f"orgs/{organization}/actions/oidc/customization/sub"])
    immutable = bool((opt_in or {}).get("use_immutable_subject", False))
    repos, workflows = [], {}
    for info in v.gh(
        f"orgs/{organization}/repos",
        ".[] | {name, id, default_branch, archived, created_at}",
        paginate=True,
    ):
        if not info.get("archived"):
            data, w = _repo(v, info, organization, immutable)
            repos.append(data)
            workflows[info["name"]] = w
    github = {
        "organization": organization,
        "owner_id": org["id"],
        "settings": {
            "members_create_repos": org.get("members_can_create_repositories"),
            "default_repo_permission": org.get("default_repository_permission"),
            "immutable": immutable if opt_in is not None else None,
        },
        "repos": repos,
    }
    return github, workflows


def collect(
    organization: str,
    production: list[str],
    test: list[str],
    executor: Executor = _execute,
    *,
    apps: bool = False,
) -> dict[str, Any]:
    """Collect the tenant snapshot: the content of tenant.yaml plus the workflows per repo."""
    v = Collector(executor)
    role_names, custom = _roles(v)
    assignments, kinds = _assignments(v, role_names)
    identities = _identities(v, assignments)
    directory: list[dict[str, Any]] = []
    coverage: dict[str, Any] = {"apps": False}
    if apps:
        federated, directory, coverage = _directory(v, assignments)
        identities += federated
    attachments = _attachments(v, assignments, {i["principal_id"].lower() for i in identities})
    seen = {x["principal_id"].lower() for x in [*identities, *attachments, *directory]}
    notes = [*coverage.get("notes", []), *_unmatched(assignments, kinds, seen)]
    github, workflows = _github(v, organization)
    scopes = [
        {"path": p, "name": p.rsplit("/", 1)[-1], "environment": "production"} for p in production
    ]
    scopes += [{"path": p, "name": p.rsplit("/", 1)[-1], "environment": "test"} for p in test]
    known = {d.id for d in roles.BUILT_IN}
    return {
        "tenant": {
            "name": organization,
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            "github": github,
            "scopes": scopes,
            "roles": [r for r in custom if r["id"] not in known],
            "identities": identities,
            "attachments": attachments,
            "directory": directory,
            "coverage": coverage | {"repos_complete": True, "notes": notes},
        },
        "workflows": workflows,
    }


def write(snapshot: dict[str, Any], directory: Path) -> None:
    """Write tenant.yaml and workflows/<repo>/ to a directory (which `authorization scan` reads)."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "tenant.yaml").write_text(
        yaml.safe_dump(snapshot["tenant"], allow_unicode=True, sort_keys=False), encoding="utf-8"
    )
    for repo, files in snapshot["workflows"].items():
        target = directory / "workflows" / repo
        target.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            (target / name).write_text(content, encoding="utf-8")
