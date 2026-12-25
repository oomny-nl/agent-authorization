"""The cleaner: its own process that removes expired leases, also when the broker is down.

It only reads Azure: all assignments the broker created under the subscriptions from the policy,
and removes those whose `expires` has passed. In production a scheduled job with an alert on
leftovers; `docs/detection/expired-leases.kql` sees them as well, without this code.
`--check <scope>` counts the leases within a scope; a retired registration may only leave the
policy once that is zero.
"""

import argparse
import json
import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx

from authorization import central_policy
from authorization.broker.rbac import AzureDeniedError, Rbac
from authorization.model import within

log = logging.getLogger("authorization.cleaner")


@dataclass(frozen=True)
class Result:
    """What one cleanup round did."""

    removed: int
    left_behind: tuple[str, ...]


def clean_up(policy: central_policy.CentralPolicy, rbac: Rbac, now: datetime) -> Result:
    """Remove all expired leases of the broker under the subscriptions from the policy.

    A subscription that cannot be read appears in `left_behind`; the round continues.
    """
    removed, left_behind = 0, []
    for subscription in policy.subscriptions():
        try:
            assignments = rbac.listing(subscription)
        except (httpx.HTTPError, AzureDeniedError) as error:
            # Not read counts as left behind: the next round and the alert will see it.
            left_behind.append(subscription)
            entry = {"event": "not_read", "subscription": subscription, "error": str(error)}
            log.error(json.dumps(entry))
            continue
        for t in assignments:
            if t.expires is None or t.expires > now:
                continue
            try:
                rbac.delete(t)
                removed += 1
                log.info(json.dumps({"event": "expired", "assignment": t.id}))
            except (httpx.HTTPError, AzureDeniedError) as error:
                left_behind.append(t.id)
                log.error(json.dumps({"event": "left_behind", "error": str(error)}))
    return Result(removed, tuple(left_behind))


def count(policy: central_policy.CentralPolicy, rbac: Rbac, scope: str) -> int:
    """The number of leases of the broker within this scope (expired or not)."""
    return sum(within(t.scope, scope) for a in policy.subscriptions() for t in rbac.listing(a))


def parser() -> argparse.ArgumentParser:
    """Arguments of `authorization cleanup`."""
    p = argparse.ArgumentParser(prog="authorization cleanup", description=__doc__)
    p.add_argument("--policy", required=True)
    p.add_argument("--check", metavar="SCOPE", help="count the leases within this scope")
    p.add_argument("--interval", type=int, default=0, help="seconds between rounds; 0 = once")
    p.add_argument("--now", help="ISO time instead of the clock (tests and demo only)")
    return p


def main(argv: Sequence[str] | None, rbac: Rbac) -> int:
    """One round, one check, or a loop with `--interval`."""
    args = parser().parse_args(argv)
    policy = central_policy.load(Path(args.policy))
    if args.check:
        total = count(policy, rbac, args.check)
        print(json.dumps({"scope": args.check, "leases": total}))
        return 1 if total else 0
    while True:
        now = datetime.fromisoformat(args.now) if args.now else datetime.now(UTC)
        r = clean_up(policy, rbac, now)
        print(json.dumps({"removed": r.removed, "left_behind": list(r.left_behind)}))
        if not args.interval:
            return 1 if r.left_behind else 0
        time.sleep(args.interval)
