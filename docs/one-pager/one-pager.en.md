---
pagetitle: "Managed identities and GitHub federation without standing Owner"
lang: en
---

# Managed identities and GitHub federation without standing Owner

**How a pull request becomes Owner on production today, and the pattern that prevents it.**

Michael Owen Meijer, Oomny B.V. · senior identity architect and AI engineer for government and cloud

## The problem

Teams deploy to Azure with a managed identity federated with GitHub through a federated identity
credential. No more secrets: that is good. But often that identity holds Owner, and the federation
also accepts a pull request or an environment without reviewers. Then anyone with write access to
the repo can become Owner on production by adding one line to a workflow. So can a coding agent that
picks up a hidden instruction from an issue. No break-in is needed and nobody has to approve
anything. In the logs it looks like an ordinary pipeline run.

## The approach

- **Measure.** A scan works out every route without review to an identity, the way Entra ID does,
  and produces one number: this many people and agents can become Owner on production today. It also
  lists expired and long-lived secrets, apps without an owner and AI agents without a sponsor. Read
  access only.
- **Remediate without breaking things.** A remediation plan checks per identity whether a workflow
  uses it (anything it cannot fully trace goes to verification first), and migrates to an immutable
  subject without downtime.
- **One deployment path.** All Azure access goes through a central workflow owned by the platform
  team, on an exact subject with the repo ID and that workflow. A pull request or a workflow of the
  team's own gets no token for the deployment identity.
- **No standing rights.** The deployment identity has no role. A broker grants a lease with an
  expiry per approved job, only when someone other than the person who started the run approved
  it; a cleaner removes leftovers.
- **Azure refuses the rest.** ABAC conditions limit what the broker may grant. Azure Policy refuses
  any federation outside the policy, also through the portal. A gate checks every Terraform plan,
  and four detections show whatever still goes around them.

## The evidence

A repo with a working demo in one command (`make demo`), no Azure account needed. In the fictional
municipality of Lindevoort, twelve people and one coding agent can become Owner. A hijacked coding
agent opens a pull request and gets two identities with Owner; after remediation the same token
gets nothing. Then the broker, ABAC and Policy refuse seven attempts to get around the pattern, and
an approved deployment gets exactly the roles it needs for 30 minutes.

More than 190 unit tests, and 6 integration tests against the chain in Docker. A threat model with
33 threats, mapped to the OWASP Non-Human Identities Top 10. Choices traced to Microsoft, AWS,
Google, Anthropic and GitHub, and an honest section on what this does not solve.

## Why me

Identity and security since 2011, almost eight years for the four largest Dutch municipalities:
federation, SCIM provisioning, PIM with access reviews in Entra ID, and Keycloak as the successor to
Azure AD B2C (API access in production since October 2026). Since 2026 I have been building AI
agents with tool calling and MCP. This repo measures how big the
problem is and shows a different way.

**Repo:** github.com/oomny-nl/agent-authorization · **Site:** www.oomny.nl · **Mail:**
michael@oomny.nl
