"""Collecting with a fake executor, and the command line."""

import json
import re
import subprocess
from pathlib import Path

import pytest

from authorization import cli, collect, federation, model, rules
from tests.conftest import EXAMPLES, LINDEVOORT

ORG = "lindevoort"
PLATFORM = f"repos/{ORG}/platform"
PROD = "/subscriptions/0a1b2c3d-0000-4000-8000-000000000001"
OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
WORKFLOW = (
    "on: pull_request\njobs:\n  plan:\n    steps:\n      - uses: azure/login@v2\n"
    "        with:\n          client-id: ${{ vars.AZURE_CLIENT_ID }}\n"
)


def _graph(command: list[str]) -> object:
    """Resource Graph, with the behavior of the real service that went wrong before."""
    assert command[command.index("--url") + 1] == collect.RESOURCE_GRAPH
    body = json.loads(command[command.index("--body") + 1])
    kql, options = body["query"], body["options"]
    if re.search(r"\bkind=", kql):  # A reserved word in KQL.
        raise subprocess.CalledProcessError(1, command, stderr="ParserFailure")
    inherited = options.get("authorizationScopeFilter") == "AtScopeAboveAndBelow"
    if "isnotnull(identity)" in kql:
        return {
            "data": [
                {"id": f"{PROD}/rg/app", "sa": "", "ua": "p1"},
                {"id": f"{PROD}/rg/vm", "sa": "p1", "ua": ""},
                {"id": f"{PROD}/rg/func", "sa": "s1", "ua": ""},
            ]
        }
    if "userassignedidentities" in kql:
        row = {"resourceGroup": "rg", "subscriptionId": PROD.rsplit("/", 1)[-1]}
        if "$skipToken" not in options:
            a = row | {"id": f"{PROD}/id-a", "name": "id-a", "principalId": "p1", "clientId": "c1"}
            return {"data": [a | {"team": "a", "environment": "production"}], "$skipToken": "t"}
        b = row | {"id": f"{PROD}/id-b", "name": "id-b", "principalId": "p2", "clientId": "c2"}
        return {"data": [b | {"team": "", "environment": ""}]}
    if "roleassignments" in kql:
        owner = {"roleDefinitionId": f"/x/roleDefinitions/{OWNER}", "condition": ""}
        app = owner | {"principalType": "ServicePrincipal", "scope": PROD}
        here = [app | {"principalId": "p1"}, app | {"principalId": "S1"}]
        above = [
            app | {"principalId": "gone", "scope": "/"},
            owner | {"principalType": "Group", "principalId": "g1", "scope": "/"},
        ]
        return {"data": here + above if inherited else here}
    if not inherited:
        return {"data": []}
    own = {"actions": ["Microsoft.Authorization/*"], "notActions": []}
    return {
        "data": [
            {
                "id": OWNER,
                "roleName": "Owner",
                "roleKind": "BuiltInRole",
                "permissions": [{"actions": ["*"]}],
            },
            {
                "id": "c0ffee00-0000-4000-8000-000000000001",
                "roleName": "Own administration",
                "roleKind": "CustomRole",
                "permissions": [own],
            },
        ]
    }


def _gh(path: str, jq: str | None) -> object:
    repo = f"repos/{ORG}/app"
    responses: dict[str, object] = {
        f"orgs/{ORG}": {"id": 4242001, "members_can_create_repositories": True},
        f"orgs/{ORG}/repos": [
            {
                "name": "app",
                "id": 9,
                "default_branch": "main",
                "archived": False,
                "created_at": "2025-03-01T00:00:00Z",
            },
            {
                "name": "platform",
                "id": 7,
                "default_branch": "main",
                "archived": False,
                "created_at": "2026-08-01T00:00:00Z",
            },
            {"name": "old", "id": 8, "default_branch": "main", "archived": True},
        ],
        f"orgs/{ORG}/teams/approvers/members": ["bea", "carl"],
        f"{repo}/collaborators?permission=admin": ["anouk"],
        f"{PLATFORM}/teams": [],
        f"{PLATFORM}/actions/variables": [],
        f"{PLATFORM}/environments": [],
        f"{PLATFORM}/collaborators?permission=push": [],
        f"{PLATFORM}/collaborators?permission=admin": [],
        f"{PLATFORM}/actions/oidc/customization/sub": {
            "use_default": False,
            "include_claim_keys": ["repo", "context", "job_workflow_ref"],
        },
        f"{repo}/teams": ["team-a"],
        f"{repo}/actions/variables": [{"name": "AZURE_CLIENT_ID", "value": "c1"}],
        f"{repo}/environments": [
            {"name": "production", "protection_rules": [], "deployment_branch_policy": None},
            {
                "name": "test",
                "protection_rules": [
                    {
                        "type": "required_reviewers",
                        "prevent_self_review": True,
                        "reviewers": [
                            {"type": "User", "reviewer": {"login": "dirk"}},
                            {"type": "Team", "reviewer": {"slug": "approvers"}},
                        ],
                    }
                ],
                "deployment_branch_policy": {"protected_branches": True},
                "can_admins_bypass": False,
            },
        ],
        f"{repo}/collaborators?permission=push": ["anouk", "coding-agent[bot]"],
        f"{repo}/contents/.github/workflows": [
            {"path": ".github/workflows/ci.yml", "name": "ci.yml"}
        ],
        f"{repo}/contents/.github/workflows/ci.yml": WORKFLOW,
        f"{repo}/rules/branches/main": [],
    }
    if path not in responses:
        raise subprocess.CalledProcessError(1, ["gh", "api", path])
    value = responses[path]
    if path.endswith("ci.yml"):
        return value
    if jq:
        # Like `gh`: a string comes out without quotes, unless the filter asks for JSON.
        raw = not jq.endswith("| @json")
        return "\n".join(
            x if raw and isinstance(x, str) else json.dumps(x)
            for x in value  # ty: ignore[not-iterable]
        )
    return json.dumps(value)


def fake(command: list[str]) -> str:
    """Plays `az` and `gh` with synthetic responses."""
    if command[:4] == ["az", "rest", "--method", "post"]:
        return json.dumps(_graph(command))
    if command[:3] == ["az", "identity", "federated-credential"]:
        name = command[command.index("--identity-name") + 1]
        fics = {
            "id-a": [
                {
                    "name": "pr",
                    "issuer": "https://token.actions.githubusercontent.com",
                    "subject": f"repo:{ORG}/app:pull_request",
                }
            ],
            "id-b": [
                {
                    "name": "flex",
                    "issuer": "https://token.actions.githubusercontent.com",
                    "subject": None,
                    "claimsMatchingExpression": {"value": "claims['sub'] eq 'x'"},
                }
            ],
        }
        return json.dumps(fics[name])
    path = next(d for d in command[2:] if d.startswith(("orgs/", "repos/")))
    jq = command[command.index("--jq") + 1] if "--jq" in command else None
    return str(_gh(path, jq))


def test_collect_and_scan(tmp_path: Path) -> None:
    snapshot = collect.collect(ORG, [PROD], [], fake)
    collect.write(snapshot, tmp_path)
    tenant = model.load(tmp_path)
    assert [i.name for i in tenant.identities] == ["id-a", "id-b"]
    assert tenant.identity("id-b").environment == "unknown"
    assert tenant.identity("id-b").federations[0].expression == "claims['sub'] eq 'x'"
    assert tenant.identity("id-a").assignments[0].role == "Owner"
    repo, platform = tenant.repos
    assert repo.team == "team-a"
    assert repo.reviews_on_default == 0
    assert [(o.name, o.reviewers, o.branches) for o in repo.environments] == [
        ("production", (), ()),
        ("test", ("bea", "carl", "dirk"), (model.PROTECTED_BRANCHES,)),
    ]
    test = repo.environment("test")
    assert test is not None
    assert test.prevent_self_review
    assert not test.admins_bypass
    assert repo.admins == ("anouk",)
    assert (repo.template, repo.immutable) == (None, False)
    assert platform.template == ("repo", "context", "job_workflow_ref")
    # The workflow list of platform fails in the fake without a 404: incomplete, not "no workflows".
    assert repo.workflows_complete
    assert not platform.workflows_complete
    assert platform.immutable
    assert tenant.org.members_create_repos is True
    app, vm, func = tenant.attachments
    assert (app.principal_id, app.assignments, vm.assignments) == ("p1", (), ())
    # A system-assigned principal is not a known identity: its roles travel along.
    assert (func.principal_id, func.assignments) == ("s1", (model.Assignment("Owner", PROD),))
    assert tenant.identity("id-a").id.endswith("/id-a")
    assert tenant.definition("Own administration").actions == ("Microsoft.Authorization/*",)
    assert tenant.timestamp
    # Owner on the root, but no resource, identity or app to go with it: reported, not dropped.
    lost, groups = tenant.coverage.notes
    assert lost.startswith("Service principal gone matches nothing")
    assert lost.endswith("It holds Owner on /.")
    assert groups.startswith("1 group(s) hold Azure roles.")
    u = federation.urgency(tenant)
    assert u.people == {"anouk"}
    assert u.agents == {"coding-agent[bot]"}


_G = "https://graph.microsoft.com/v1.0"
_AGENT_SP = "microsoft.graph.agentIdentity"
SENSITIVE = ("abc-hint", "the-value", "MIIC-key", "thumbprint")


def _app(object_id: str, name: str, **fields: object) -> dict[str, object]:
    """An application or service principal the way Graph returns it, with what may not leak."""
    base = {"id": object_id, "appId": f"c-{name}", "displayName": name}
    return base | {"passwordCredentials": [], "keyCredentials": []} | fields


def _graph_directory() -> dict[str, list[dict[str, object]]]:
    """Per URL (without the query) the rows; a URL that is missing here gives a 403."""
    secret = {
        "displayName": "letters",
        "keyId": "k1",
        "startDateTime": "2025-03-01T08:00:00Z",
        "endDateTime": "2027-03-01T08:00:00.1234567Z",
        "hint": SENSITIVE[0],
        "secretText": SENSITIVE[1],
    }
    certificate = {
        "displayName": None,
        "keyId": "k2",
        "startDateTime": "2026-01-01T00:00:00Z",
        "endDateTime": "2026-12-31T00:00:00Z",
        "key": SENSITIVE[2],
        "customKeyIdentifier": SENSITIVE[3],
    }
    fic = {
        "name": "main",
        "issuer": "https://token.actions.githubusercontent.com",
        "subject": f"repo:{ORG}/app:environment:production",
    }
    blueprint = {"@odata.type": "#microsoft.graph.agentIdentityBlueprint"}
    return {
        f"{_G}/applications": [
            _app("a1", "letters", passwordCredentials=[secret]),
            _app("a2", "federated"),
            _app("a3", "agents", **blueprint),
        ],
        f"{_G}/applications/a1/federatedIdentityCredentials": [],
        f"{_G}/applications/a2/federatedIdentityCredentials": [fic],
        f"{_G}/applications/a3/federatedIdentityCredentials": [],
        f"{_G}/applications/a1/owners": [],
        f"{_G}/applications/a3/microsoft.graph.agentIdentityBlueprint/sponsors": [{"id": "u1"}],
        f"{_G}/servicePrincipals": [
            _app("s1", "federated", servicePrincipalType="Application"),
            _app("s2", "sso", keyCredentials=[certificate, certificate]),
            _app("s3", "elsewhere", servicePrincipalType="Application"),
            _app(
                "s4", "id-a", servicePrincipalType="ManagedIdentity", keyCredentials=[certificate]
            ),
            _app("s5", "agent", servicePrincipalType="ServiceIdentity"),
        ],
        f"{_G}/servicePrincipals/s2/owners": [{"id": "u1"}, {"id": "u2"}],
        f"{_G}/servicePrincipals/{_AGENT_SP}": [{"id": "s5", "displayName": "agent"}],
    }


def _with_graph(responses: dict[str, list[dict[str, object]]], seen: list[list[str]]):
    def run(command: list[str]) -> str:
        if command[:4] != ["az", "rest", "--method", "get"]:
            return fake(command)
        seen.append(command)
        url = command[command.index("--url") + 1]
        path, _, query = url.partition("?")
        if path not in responses:
            raise subprocess.CalledProcessError(1, command, stderr="Forbidden (403)")
        rows = responses[path]
        if path == f"{_G}/applications" and "page2" not in query:
            return json.dumps({"value": rows[:2], "@odata.nextLink": f"{path}?page2"})
        return json.dumps({"value": rows[2:] if "page2" in query else rows})

    return run


def test_collect_apps_reads_metadata_only(tmp_path: Path) -> None:
    seen: list[list[str]] = []
    snapshot = collect.collect(ORG, [PROD], [], _with_graph(_graph_directory(), seen), apps=True)
    collect.write(snapshot, tmp_path)
    assert seen  # Only GET: a POST anywhere but Resource Graph fails in `_graph`.
    text = (tmp_path / "tenant.yaml").read_text(encoding="utf-8")
    assert not [s for s in SENSITIVE if s in text]
    tenant = model.load(tmp_path)
    directory = {(o.kind, o.name): o for o in tenant.directory}
    assert set(directory) == {
        ("app", "letters"),
        ("app", "federated"),
        ("blueprint", "agents"),
        ("spn", "sso"),
        ("agent", "agent"),
    }
    letters = directory["app", "letters"]
    assert (letters.owners, letters.federations) == (0, 0)
    assert letters.credentials is not None
    assert [(c.kind, c.name) for c in letters.credentials] == [("secret", "letters")]
    # Without read access the number stays unknown; the scan reports it.
    assert directory["app", "federated"].owners is None
    assert directory["agent", "agent"].sponsors is None
    assert directory["blueprint", "agents"].sponsors == 1
    sso = directory["spn", "sso"]
    assert sso.credentials is not None
    assert [(c.kind, c.name) for c in sso.credentials] == [("certificate", "k2")]
    # An app with a federation is also an identity, with the object ID of its service principal.
    assert tenant.identity("federated").principal_id == "s1"
    assert tenant.coverage.apps
    assert tenant.coverage.agents
    assert tenant.coverage.notes[0].startswith("1 service principal(s) of applications from other")
    found = {(b.rule, b.entity) for b in rules.check(tenant) if b.rule in ("M17", "M18", "M19")}
    assert found == {
        ("M17", "letters"),
        ("M18", "letters"),
        ("M18", "1 object(s)"),
        ("M19", "1 object(s)"),
    }


def test_collect_without_access_to_agent_identities() -> None:
    responses = _graph_directory()
    del responses[f"{_G}/servicePrincipals/{_AGENT_SP}"]
    snapshot = collect.collect(ORG, [PROD], [], _with_graph(responses, []), apps=True)
    assert snapshot["tenant"]["coverage"]["agents"] is False
    # Credentials that Graph leaves out are unknown, not empty.
    assert collect._credentials({"passwordCredentials": []}) is None
    assert collect._credentials({"passwordCredentials": [], "keyCredentials": []}) == []


def test_resource_graph_detection_has_no_let() -> None:
    """Resource Graph refuses `let`; Log Analytics, where the other detections run, accepts it."""
    query = (EXAMPLES.parent / "docs/detection/expired-leases.kql").read_text(encoding="utf-8")
    assert not re.search(r"^\s*let\b", query, re.MULTILINE)


def test_only_a_404_means_no_workflows() -> None:
    def removed(command: list[str]) -> str:
        raise subprocess.CalledProcessError(1, command, stderr="gh: Not Found (HTTP 404)")

    def outage(command: list[str]) -> str:
        raise subprocess.CalledProcessError(1, command, stderr="gh: Forbidden (HTTP 403)")

    def without_directory(command: list[str]) -> str:
        if command[-1].endswith("/contents/"):
            return "[]"
        return removed(command)

    repo = f"{ORG}/app"
    assert collect._workflows(collect.Collector(without_directory), repo) == ({}, True)
    # GitHub also returns 404 on a private repo without read access.
    assert collect._workflows(collect.Collector(removed), repo) == ({}, False)
    assert collect._workflows(collect.Collector(outage), repo) == ({}, False)


def test_cli_scan_with_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    report = tmp_path / "report.md"
    with pytest.raises(SystemExit) as end:
        cli.main(["scan", str(LINDEVOORT), "--report", str(report), "--strict"])
    assert end.value.code == 2
    shown = capsys.readouterr().out
    assert "12 people and 1 coding agent" in shown
    # What was not collected is on screen too, not only in the report.
    assert "Coverage behind that figure:" in shown
    assert "- Snapshot of" in shown
    assert report.read_text(encoding="utf-8").startswith("# Urgency report")


def test_cli_remediate_gate_conditions(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as end:
        cli.main(["remediate", str(LINDEVOORT)])
    assert end.value.code == 0
    assert "Group C" in capsys.readouterr().out
    policy = str(LINDEVOORT / "policy.yaml")
    for plan, code in (("rejected", 1), ("approved", 0)):
        with pytest.raises(SystemExit) as end:
            cli.main(["gate", policy, str(EXAMPLES / "plans" / f"{plan}.json")])
        assert end.value.code == code
    capsys.readouterr()
    with pytest.raises(SystemExit):
        cli.main(["policy", "conditions", policy])
    conditions = json.loads(capsys.readouterr().out)
    assert len(conditions) == 4
    assert all(c.count("ActionMatches") == 2 for c in conditions.values())
