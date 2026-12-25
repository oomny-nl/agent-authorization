"""The broker in the chain: real HTTP clients against the github- and azure-emulator, in process."""

import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

from authorization import demo, model
from authorization.broker import cleaner
from authorization.broker.decision import RequestDeniedError
from authorization.broker.oidc import TokenError, TokenVerifier
from authorization.broker.rbac import (
    AzureArm,
    AzureDeniedError,
    Lease,
    RoleAssignment,
    build_assignment,
)
from authorization.broker.register import Register, RegisterError
from authorization.broker.service import Broker, RevokeError
from authorization.broker.source import GitHubSource
from authorization.emulator import github
from tests.chain import ISSUER, Chain, build
from tests.conftest import LINDEVOORT, SigningKey, deploy

PERMITS_DEPLOY = "9e7f0b3c-2222-4c8d-8e22-000000000103"


def _stage(chain: Chain) -> demo.Stage:
    return demo.Stage(model.load(LINDEVOORT), chain.policy, chain.github, chain.broker, chain.azure)


def _leases(chain: Chain) -> list[RoleAssignment]:
    arm = AzureArm(lambda: "administration", chain.policy.broker_principal, chain.azure)
    return [t for a in chain.policy.subscriptions() for t in arm.listing(a)]


@pytest.fixture
def chain(tmp_path: Path) -> Chain:
    return build(LINDEVOORT, tmp_path / "register.sqlite")


def test_granted_and_the_same_job_resumes_the_same_grant(chain: Chain) -> None:
    stage = _stage(chain)
    token = stage.run()["token"]
    first = stage.grant(token)
    assert first.status_code == 200, first.text
    second = stage.grant(token)
    assert second.status_code == 200, second.text
    assert first.json()["grant"] == second.json()["grant"]
    assert len(_leases(chain)) == 2
    assert {t.principal_id for t in _leases(chain)} == {PERMITS_DEPLOY}


def test_revoke_cleans_up_only_its_own_job(chain: Chain) -> None:
    stage = _stage(chain)
    token = stage.run()["token"]
    assert stage.grant(token).status_code == 200
    other = stage.run(repo="lindevoort/case-portal", reusable=chain.policy.deploy_workflow)
    header = {"Authorization": f"Bearer {other['token']}"}
    assert chain.broker.post("/revoke", headers=header).json() == {"revoked": 0}
    header = {"Authorization": f"Bearer {token}"}
    assert chain.broker.post("/revoke", headers=header).json() == {"revoked": 2}
    assert _leases(chain) == []
    assert stage.grant(stage.run()["token"]).status_code == 200


class _Outage:
    """Wraps the ARM client: after `after` successful writes, `error` happens."""

    def __init__(
        self, arm: AzureArm, after: int, error: Callable[[AzureArm, RoleAssignment], None]
    ):
        self._arm = arm
        self._after = after
        self._error = error

    def assign(self, t: RoleAssignment) -> None:
        if self._after == 0:
            self._error(self._arm, t)
            return
        self._after -= 1
        self._arm.assign(t)

    def get(self, t: RoleAssignment) -> RoleAssignment | None:
        return self._arm.get(t)

    def delete(self, t: RoleAssignment) -> None:
        self._arm.delete(t)

    def listing(self, subscription: str) -> list[RoleAssignment]:
        return self._arm.listing(subscription)


def _arm(chain: Chain) -> AzureArm:
    return AzureArm(
        lambda: chain.policy.broker_principal, chain.policy.broker_principal, chain.azure
    )


def _claims(chain: Chain, **fields: object) -> dict[str, object]:
    return chain.verifier.verify(str(_stage(chain).run(**fields)["token"]))


def _deny_write(_: AzureArm, t: RoleAssignment) -> None:
    raise httpx.HTTPStatusError(
        "500", request=httpx.Request("PUT", t.id), response=httpx.Response(500)
    )


def test_error_after_the_first_write_rolls_back(tmp_path: Path) -> None:
    chain = build(LINDEVOORT, tmp_path / "r.sqlite", lambda arm: _Outage(arm, 1, _deny_write))
    with pytest.raises(httpx.HTTPStatusError):
        chain.service.grant(_claims(chain), "deploy-production")
    assert _leases(chain) == []
    assert chain.register.active(PERMITS_DEPLOY, datetime.now(UTC)) == []


def _write_then_lost(arm: AzureArm, t: RoleAssignment) -> None:
    arm.assign(t)
    raise httpx.ReadTimeout("response lost")


def test_lost_response_after_successful_write(tmp_path: Path) -> None:
    chain = build(LINDEVOORT, tmp_path / "r.sqlite", lambda arm: _Outage(arm, 1, _write_then_lost))
    grant = chain.service.grant(_claims(chain), "deploy-production")
    assert len(grant.assignments) == 2
    assert len(_leases(chain)) == 2


class _CrashError(BaseException):
    """The process stops: no except block in the broker catches this."""


def _crash(_: AzureArm, __: RoleAssignment) -> None:
    raise _CrashError


def test_crash_after_the_first_write_keeps_the_reservation(tmp_path: Path) -> None:
    chain = build(LINDEVOORT, tmp_path / "r.sqlite", lambda arm: _Outage(arm, 1, _crash))
    with pytest.raises(_CrashError):
        chain.service.grant(_claims(chain), "deploy-production")
    (lease,) = _leases(chain)
    assert lease.expires is not None
    # A restarted broker: new objects on the same register, without memory of the crash.
    restarted = Broker(chain.policy, GitHubSource(chain.github), _arm(chain), Register(chain.path))
    with pytest.raises(RequestDeniedError, match="active grant"):
        restarted.grant(_claims(chain), "deploy-production")
    # Azure still gives the rights after `expires`, until the cleaner removes the lease: only the
    # lease in ARM is still there (expired), the register no longer counts the grant.
    arm = _arm(chain)
    arm.delete(lease)
    past_time = datetime.now(UTC) - timedelta(minutes=1)
    old = build_assignment(
        Lease(str(uuid.uuid4()), str(lease.run), int(lease.job or 0), "a" * 40, past_time),
        lease.scope,
        lease.role_id,
        lease.principal_id,
    )
    arm.assign(old)
    chain.register.mark(str(lease.grant_id), "rolled_back")
    with pytest.raises(RequestDeniedError, match="active grant"):
        restarted.grant(_claims(chain), "deploy-production")
    assert old.expires is not None
    later = (old.expires + timedelta(seconds=1)).isoformat()
    argv = ["--policy", str(LINDEVOORT / "policy.yaml"), "--now", later]
    assert cleaner.main(argv, arm) == 0
    assert _leases(chain) == []


class _NoDeleteRights(_Outage):
    """Azure denies every delete (403)."""

    def delete(self, t: RoleAssignment) -> None:
        raise AzureDeniedError(f"403 on {t.name}")


def test_azure_denies_rollback_the_original_error_remains(tmp_path: Path) -> None:
    chain = build(
        LINDEVOORT, tmp_path / "r.sqlite", lambda arm: _NoDeleteRights(arm, 1, _deny_write)
    )
    with pytest.raises(httpx.HTTPStatusError):
        chain.service.grant(_claims(chain), "deploy-production")
    # The lease stays and the reservation stays active: no new grant until the cleaner has run.
    assert len(_leases(chain)) == 1
    assert len(chain.register.active(PERMITS_DEPLOY, datetime.now(UTC))) == 1


def test_revoke_reports_leftovers(tmp_path: Path) -> None:
    chain = build(LINDEVOORT, tmp_path / "r.sqlite", lambda arm: _NoDeleteRights(arm, 9, _crash))
    claims = _claims(chain)
    chain.service.grant(claims, "deploy-production")
    with pytest.raises(RevokeError, match="cleaner"):
        chain.service.revoke(claims)
    assert len(_leases(chain)) == 2


def test_after_revoke_the_same_job_gets_nothing(chain: Chain) -> None:
    claims = _claims(chain)
    chain.service.grant(claims, "deploy-production")
    assert chain.service.revoke(claims) == 2
    with pytest.raises(RequestDeniedError, match="revoked"):
        chain.service.grant(claims, "deploy-production")
    assert _leases(chain) == []


def test_revoke_before_the_reservation_makes_the_grant_do_nothing(chain: Chain) -> None:
    """Revoke sees no reservation yet, the grant comes after it."""
    claims = _claims(chain)
    assert chain.service.revoke(claims) == 0
    with pytest.raises(RequestDeniedError, match="already been revoked"):
        chain.service.grant(claims, "deploy-production")
    assert _leases(chain) == []


def test_register_error_on_revoke_is_503_with_reason(
    chain: Chain, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unusable register is an outage with a reason, not a bare 500."""
    token = _stage(chain).run()["token"]

    def broken(*_: object) -> None:
        raise RegisterError("Register unusable: disk full")

    monkeypatch.setattr(chain.register, "revoke", broken)
    response = chain.broker.post("/revoke", headers={"Authorization": f"Bearer {token}"})
    assert (response.status_code, response.json()) == (
        503,
        {"detail": "Register unusable: disk full"},
    )


def test_revoke_waits_for_a_running_grant(chain: Chain) -> None:
    """A revocation during the writes of the same job leaves nothing behind."""
    claims = _claims(chain)
    principal = PERMITS_DEPLOY
    done = threading.Event()
    with chain.service._lock(principal):
        grant = threading.Thread(
            target=lambda: (chain.service.grant(claims, "deploy-production"), done.set())
        )
        grant.start()
        time.sleep(0.2)
        assert not done.is_set()
    grant.join()
    revoking = threading.Thread(target=chain.service.revoke, args=(claims,))
    with chain.service._lock(principal):
        revoking.start()
        time.sleep(0.2)
        assert len(_leases(chain)) == 2
    revoking.join()
    assert _leases(chain) == []


def test_concurrent_runs_for_one_identity(chain: Chain) -> None:
    tokens = [_claims(chain) for _ in range(4)]
    results: list[str] = []

    def attempt(token: dict[str, object]) -> None:
        try:
            chain.service.grant(token, "deploy-production")
            results.append("granted")
        except RequestDeniedError:
            results.append("denied")

    threads = [threading.Thread(target=attempt, args=(t,)) for t in tokens]
    for d in threads:
        d.start()
    for d in threads:
        d.join()
    assert sorted(results) == ["denied"] * 3 + ["granted"]
    assert len(_leases(chain)) == 2


def test_broker_cannot_assign_another_pair(chain: Chain) -> None:
    """The ABAC condition allows AcrPush only for the registration itself."""
    stage = _stage(chain)
    own = stage.grant(stage.run()["token"]).json()
    assert own["identity"] == "id-permits-deploy"
    (acr,) = [t for t in _leases(chain) if "registries" in t.scope]
    arm = stage.arm(chain.policy.broker_principal)
    other = RoleAssignment(
        "00000000-0000-4000-8000-000000000001",
        acr.scope,
        acr.role_id,
        "9e7f0b3c-2222-4c8d-8e22-000000000203",
        acr.description,
    )
    with pytest.raises(AzureDeniedError):
        arm.assign(other)
    with pytest.raises(AzureDeniedError):
        stage.arm(PERMITS_DEPLOY).delete(acr)


def test_http_entry_denies_tokens(chain: Chain) -> None:
    stage = _stage(chain)
    assert chain.broker.post("/grant", json={"request": "x"}).status_code == 401
    foreign = stage.run(audience="api://AzureADTokenExchange")["token"]
    assert stage.grant(foreign).status_code == 401
    forged = SigningKey().sign(deploy())
    response = stage.grant(forged)
    assert response.status_code == 401
    assert "Token denied" in response.json()["detail"]


def _sign(key: SigningKey, content: dict[str, object]) -> str:
    return jwt.encode(content, key.private, algorithm="RS256")


def test_verifier_requires_issuer_audience_lifetime_and_claims() -> None:
    key = SigningKey()
    verifier = TokenVerifier(ISSUER, "api://m", lambda _: key.private.public_key())
    now = int(time.time())
    base: dict[str, object] = {
        "iss": ISSUER,
        "aud": "api://m",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "sub": "s",
        "repository": "o/r",
        "repository_id": "1",
        "repository_owner_id": "2",
        "event_name": "push",
        "ref": "refs/heads/main",
        "sha": "a" * 40,
        "actor_id": "3",
        "run_id": "4",
        "run_attempt": "1",
        "check_run_id": "5",
        "job_workflow_ref": "o/p/.github/workflows/deploy.yml@refs/heads/main",
        "runner_environment": "github-hosted",
    }
    assert verifier.verify(_sign(key, base))["run_id"] == "4"
    variants = [
        base | {"iss": "https://other"},
        base | {"aud": "api://other"},
        base | {"exp": now - 60},
        *(
            {k: v for k, v in base.items() if k != removed}
            for removed in ("check_run_id", "sha", "actor_id")
        ),
    ]
    for content in variants:
        with pytest.raises(TokenError):
            verifier.verify(_sign(key, content))


def _fic(chain: Chain, subject: str, who: str = "administration") -> httpx.Response:
    rule = chain.policy.federations()[0]
    payload = {
        "properties": {"issuer": rule.issuer, "subject": subject, "audiences": [rule.audience]}
    }
    path = f"{rule.identity}/federatedIdentityCredentials/deploy"
    header = {"Authorization": f"Bearer {who}"}
    return chain.azure.put(path, params={"api-version": "2023-01-31"}, json=payload, headers=header)


def test_azure_policy_allows_only_the_registered_federation(chain: Chain) -> None:
    subject = chain.policy.federations()[0].subject
    assert _fic(chain, subject).status_code == 201
    denied = _fic(chain, subject.replace("lindevoort@", "Lindevoort@", 1))
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "RequestDisallowedByPolicy"
    assert _fic(chain, subject, who="someone").status_code == 403


def test_azure_policy_keeps_the_identity_rg_clean(chain: Chain) -> None:
    path = f"{chain.policy.identities_rg}/providers/Microsoft.Storage/storageAccounts/stleak"
    response = chain.azure.put(
        path,
        params={"api-version": "2023-01-01"},
        json={"properties": {}},
        headers={"Authorization": "Bearer administration"},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "RequestDisallowedByPolicy"


def test_github_emulator_shows_the_state_before_or_after_remediation() -> None:
    path = "/repos/lindevoort/permits-api/environments/production"
    after = TestClient(github.create_app(ISSUER, LINDEVOORT)).get(path).json()
    before = TestClient(github.create_app(ISSUER, LINDEVOORT, remediated=False)).get(path).json()
    assert after != before
    rules = {r["type"] for r in after["protection_rules"]}
    assert "required_reviewers" in rules
