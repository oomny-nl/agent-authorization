"""The broker: decide, reserve, assign, roll back and revoke, with an audit log.

Order per request, under one lock per work identity:
1. Fetch facts from GitHub and decide (pure, see `decide`).
2. Reserve the grant in the register, committed before the first write to Azure.
3. Check that the work identity has no other active grant, in the register and in ARM.
4. Assign; on an error read back, and only roll back what this call created.
5. Record the status in the register; the binding run → job always stays.

The audit log never contains the token. Production requirement: logs go to storage that the broker
cannot change, with retention.
"""

import hashlib
import json
import logging
import threading
import uuid
from collections import defaultdict
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx

from authorization.broker import access
from authorization.broker.decision import Decision, Facts, RequestDeniedError, decide
from authorization.broker.rbac import (
    AzureDeniedError,
    Lease,
    Rbac,
    RoleAssignment,
    build_assignment,
)
from authorization.broker.register import Register, RegisterError, Reservation
from authorization.broker.source import Source, SourceError
from authorization.central_policy import CentralPolicy

log = logging.getLogger("authorization.broker")


@dataclass(frozen=True)
class Grant:
    """What a workflow gets back after a granted request."""

    grant_id: str
    client_id: str
    identity: str
    expires: datetime
    assignments: tuple[RoleAssignment, ...]


def run_key(token: dict[str, object]) -> str:
    """A run, unique across attempts: `<repo>#<run_id>.<run_attempt>`."""
    return f"{token['repository']}#{token['run_id']}.{token.get('run_attempt', 1)}"


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _audit(event: str, token: dict[str, object] | None = None, **fields: object) -> None:
    """One JSON line per decision; from the token only the identifying claims."""
    claims = {
        k: (token or {}).get(k)
        for k in (
            "repository",
            "repository_id",
            "repository_owner_id",
            "run_id",
            "run_attempt",
            "check_run_id",
            "actor_id",
            "job_workflow_ref",
            "job_workflow_sha",
        )
        if token
    }
    entry = {"event": event, "decision": str(uuid.uuid4()), **claims, **fields}
    log.info(json.dumps(entry, default=str))


class RevokeError(RuntimeError):
    """Revoking left assignments behind."""


class Broker:
    """Gives temporary roles per approved job to the work identity of a repo."""

    def __init__(
        self,
        policy: CentralPolicy,
        source: Source,
        rbac: Rbac,
        register: Register,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.policy = policy
        self._source = source
        self._rbac = rbac
        self._register = register
        self._clock = clock
        self._digest = policy.digest
        self._locks: defaultdict[str, threading.Lock] = defaultdict(threading.Lock)
        self._locks_guard = threading.Lock()

    def _lock(self, principal: str) -> threading.Lock:
        with self._locks_guard:
            return self._locks[principal.lower()]

    def _facts(self, token: dict[str, object]) -> tuple[Facts, str]:
        repo = str(token.get("repository", ""))
        job = self._source.job(repo, int(str(token.get("check_run_id", 0))))
        text = self._source.access(repo, job.head_sha)
        facts = Facts(
            job=job,
            approvals=tuple(self._source.approvals(repo, job.run_id)),
            protection=self._source.protection(repo, str(token.get("environment", ""))),
            default_branch=self._source.default_branch(repo),
            requests=access.parse(text),
        )
        return facts, _digest(text)

    def grant(self, token: dict[str, object], name: str) -> Grant:
        """Decide and assign.

        Raises:
            RequestDeniedError: with the reason; this call has then left nothing behind.
        """
        try:
            if not token.get("environment"):
                raise RequestDeniedError("The job has no environment.")
            facts, request_digest = self._facts(token)
            decision = decide(self.policy, token, name, facts, self._clock())
        except (RequestDeniedError, access.AccessFileError, SourceError) as error:
            _audit("denied", token, request=name, reason=str(error), policy=self._digest)
            raise RequestDeniedError(str(error)) from error
        principal = decision.registration.identity.principal_id
        with self._lock(principal):
            created = self._issue(token, decision, facts.job.head_sha)
        _audit(
            "granted",
            token,
            request=name,
            request_digest=request_digest,
            policy=self._digest,
            grant=decision.grant_id,
            principal=principal,
            assignments=[t.name for t in created],
            expires=decision.expires.isoformat(),
            arm_request=getattr(self._rbac, "last_request", None),
        )
        identity = decision.registration.identity
        return Grant(
            decision.grant_id, identity.client_id, identity.name, decision.expires, created
        )

    def _of(self, principal: str) -> list[RoleAssignment]:
        return [
            t
            for subscription in self.policy.subscriptions()
            for t in self._rbac.listing(subscription)
            if t.principal_id.lower() == principal.lower()
        ]

    def _reserve(self, token: dict[str, object], decision: Decision) -> None:
        r = decision.registration
        now = self._clock()
        try:
            self._register.reserve(
                Reservation(
                    r.repo,
                    int(str(token["run_id"])),
                    r.environment,
                    int(str(token["check_run_id"])),
                    decision.grant_id,
                    r.identity.principal_id,
                    decision.expires,
                    "reserved",
                )
            )
            other = [
                x.grant_id
                for x in self._register.active(r.identity.principal_id, now)
                if x.grant_id != decision.grant_id
            ]
        except RegisterError as error:
            _audit("denied", token, reason=str(error), grant=decision.grant_id)
            raise RequestDeniedError(str(error)) from error
        # In ARM every other assignment counts, also an expired one: until the cleaner has
        # removed it, Azure still gives the rights.
        other += [
            t.grant_id or "?"
            for t in self._of(r.identity.principal_id)
            if t.grant_id != decision.grant_id
        ]
        if other:
            reason = f"{r.identity.name} already has an active grant ({other[0]})."
            # A denied reservation does not count as active; otherwise it blocks the identity.
            self._register.mark(decision.grant_id, "denied")
            _audit("denied", token, reason=reason, grant=decision.grant_id)
            raise RequestDeniedError(reason)

    def _issue(
        self, token: dict[str, object], decision: Decision, sha: str
    ) -> tuple[RoleAssignment, ...]:
        self._reserve(token, decision)
        lease = Lease(
            decision.grant_id,
            run_key(token),
            int(str(token["check_run_id"])),
            sha,
            decision.expires,
        )
        principal = decision.registration.identity.principal_id
        wanted = [build_assignment(lease, scope, role, principal) for role, scope in decision.roles]
        existing = {t.name: t for t in self._of(principal) if t.grant_id == decision.grant_id}
        created: list[RoleAssignment] = []
        try:
            for t in wanted:
                if t.name in existing:
                    if existing[t.name].description != t.description:
                        raise RequestDeniedError(
                            f"Assignment {t.name} exists with a different description."
                        )
                    continue
                self._write(t)
                created.append(t)
        except Exception as error:
            self._roll_back(token, decision, created, bool(existing), error)
            raise
        self._register.mark(decision.grant_id, "issued")
        return tuple(wanted)

    def _write(self, t: RoleAssignment) -> None:
        """Assign; after a connection error we read back whether the write succeeded after all."""
        try:
            self._rbac.assign(t)
        except httpx.TransportError:
            back = self._rbac.get(t)
            if back is None or back.description != t.description:
                raise

    def _roll_back(
        self,
        token: dict[str, object],
        decision: Decision,
        created: list[RoleAssignment],
        resumed: bool,
        error: Exception,
    ) -> None:
        failed = []
        for t in created:
            try:
                self._rbac.delete(t)
            except (httpx.HTTPError, AzureDeniedError):
                failed.append(t.name)
        if not resumed and not failed:
            self._register.mark(decision.grant_id, "rolled_back")
        _audit(
            "rolled_back",
            token,
            grant=decision.grant_id,
            reason=str(error),
            removed=[t.name for t in created if t.name not in failed],
            left_behind=failed,
        )

    def revoke(self, token: dict[str, object]) -> int:
        """Revoke the assignments of this job (at the end of the workflow, also on failure).

        First in the register (`revoke`): a request of the same job that reserves after that gets
        nothing; one that reserved earlier is in the result. Then under the lock of every work
        identity from that result, so that a running grant finishes first.

        Raises:
            RevokeError: an assignment could not be removed; the cleaner removes it after
                `expires`.
        """
        repo = str(token.get("repository", ""))
        job = int(str(token.get("check_run_id", 0)))
        run = run_key(token)
        rows = self._register.revoke(repo, int(str(token.get("run_id", 0))), job)
        with ExitStack() as locks:
            for principal in sorted({r.principal.lower() for r in rows}):
                locks.enter_context(self._lock(principal))
            for r in rows:
                self._register.mark(r.grant_id, "revoked")
            removed = [
                t
                for subscription in self.policy.subscriptions()
                for t in self._rbac.listing(subscription)
                if t.run == run and t.job == job
            ]
            failed = []
            for t in removed:
                try:
                    self._rbac.delete(t)
                except (httpx.HTTPError, AzureDeniedError) as error:
                    failed.append(f"{t.name}: {error}")
        _audit(
            "revoked",
            token,
            total=len(removed) - len(failed),
            assignments=[t.name for t in removed],
            left_behind=failed,
        )
        if failed:
            raise RevokeError(
                f"{len(failed)} assignment(s) not removed ({failed[0]}); the cleaner "
                "removes them after they expire. Check the rights of the broker."
            )
        return len(removed)
