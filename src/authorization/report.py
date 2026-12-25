"""The urgency report: one page for decision makers, in Markdown, from the same scan as the table.

What the scan could not see is listed next to the headline figure and never counts as zero.
"""

from collections import Counter

from authorization.federation import Urgency
from authorization.model import Tenant
from authorization.remediation import GROUPS, RemediationItem, Setting
from authorization.rules import RULES, Finding, unverifiable

TARGET_PATTERN = (
    "Every deployment runs through one central, reusable workflow in the platform repo. The "
    "immutable subject contains the repo ID, the environment and that workflow; another workflow, "
    "branch or pull request gets no token for the deploy identity.",
    "The environment requires a reviewer other than whoever started the run, without admin bypass, "
    "and only from the default branch.",
    "The deploy identity has no standing rights. Per approved job the broker gives a role "
    "assignment with an expiry and revokes it again; an ABAC condition in Azure limits which "
    "roles it may give to which identity.",
    "Azure Policy denies every federation that is not in the policy with exactly this identity, "
    "issuer, subject and audience, and every flexible federation. Only the PIM path changes that "
    "policy.",
    "What a team requests is in its repo (`.github/access.yaml`, after review). What a team may "
    "request is in the central policy. The gate checks every Terraform plan against it.",
)


def headline(u: Urgency) -> str:
    """The sentence for the first line of every meeting."""
    agents = (
        f" and {len(u.agents)} coding agent{'s' if len(u.agents) != 1 else ''}" if u.agents else ""
    )
    return (
        f"{len(u.people)} people{agents} can become Owner on production today without a second "
        f"pair of eyes, through {len(u.identities)} managed identities."
    )


def coverage(tenant: Tenant, findings: list[Finding]) -> list[str]:
    """What the scan has not seen; every item can raise the headline figure."""
    d = tenant.coverage
    items = list(d.notes)
    unknown = unverifiable(tenant)
    if not d.apps:
        items.append(
            "App registrations, service principals and agent identities: not checked "
            "(`collect --apps`)."
        )
    elif not d.agents:
        items.append("Microsoft Entra Agent ID identities: could not be read (M19).")
    items += [f"{len(names)} object(s) not verified ({r})." for r, names in unknown.items()]
    if not d.attachments:
        items.append("Attachments of identities to compute: not checked (M13).")
    if not d.repos_complete:
        items.append("Not all repos of the organization are in the snapshot.")
    unverified = sum("unverifiable" in b.explanation for b in findings if b.rule == "M11")
    if unverified:
        items.append(f"{unverified} federation(s) could not be verified (M11).")
    if tenant.timestamp:
        items.append(f"Snapshot of {tenant.timestamp}.")
    return items


def markdown(
    tenant: Tenant,
    u: Urgency,
    findings: list[Finding],
    items: list[RemediationItem],
    settings: list[Setting],
) -> str:
    """Compose the report."""
    per_rule = Counter((b.rule, b.severity) for b in findings)
    groups = Counter(p.group for p in items)
    lines = [
        f"# Urgency report federation and managed identities: {tenant.name}",
        "",
        f"**{headline(u)}**",
        "",
        *(f"- {p}" for p in coverage(tenant, findings)),
        "",
        "No break-in is needed. A pull request or one's own branch is enough: GitHub gives the run "
        "a token, Azure exchanges it for an identity with Owner-equivalent rights, and nobody has "
        "to approve anything. A coding agent with write access can do it too, for example after a "
        "prompt injection in an issue or a dependency.",
        "",
        "Identities: " + ", ".join(f"`{n}`" for n in sorted(u.identities)) + ".",
        "",
        "## Findings",
        "",
        "| Rule | Severity | Number | What |",
        "|---|---|---:|---|",
        *(f"| {r} | {e} | {n} | {RULES[r]} |" for (r, e), n in sorted(per_rule.items())),
        "",
        "## Remediation",
        "",
        *(f"- Group {g}: {groups[g]}x. {GROUPS[g]}." for g in GROUPS if groups[g]),
        f"- Repo settings: {len(settings)} (environments and subject template).",
        "",
        "## The target pattern",
        "",
        *(f"{i}. {line}" for i, line in enumerate(TARGET_PATTERN, start=1)),
        "",
    ]
    return "\n".join(lines)
