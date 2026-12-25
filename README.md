# Managed identities and GitHub federation without standing Owner

[Nederlands](README.nl.md) · [All demos](https://github.com/oomny-nl)

## In one minute

**Problem.** Many organizations connect an Azure managed identity with Owner rights to GitHub
through a federated identity credential. If that federation accepts pull requests, or an
environment without required reviewers, anyone with write access to the repo can become Owner on
production. So can a coding agent with write access. No break-in is needed, and nobody has to
approve anything.

**What the demo proves.** In the fictional municipality of Lindevoort, twelve people and one coding
agent can become Owner on production without a second pair of eyes. A hijacked coding agent opens
a pull request, and Entra ID exchanges the token of that PR run for an identity with Owner. After
remediation, the same token yields nothing. The demo then shows the target pattern: one central
deploy workflow, an identity without standing rights, a broker that gives a lease with an expiry
per approved job, and Azure Policy and ABAC that deny whatever falls outside the policy. Seven
attempts to get around that pattern are denied.

**What it delivers.** One number a decision maker can act on, a remediation plan that first proves
what can safely go, a gate and a Policy that stop new mistakes, detections for whatever still goes
around them, and a pattern in which a pipeline identity only gets rights after a second person has
approved a deployment from `main`.

![Demo recording: headline figure, a coding agent becomes Owner through a pull request, remediation, gate, Policy, broker and cleaner](docs/images/demo.gif)

Behind this repository are nearly eight years of identity work for the four largest Dutch
municipalities: federation, SCIM provisioning and Keycloak as the successor to Azure AD B2C (API
access in production since October 2026). Michael Owen Meijer ([Oomny B.V.](https://www.oomny.nl))
extends that work to AI agents in [these demos](https://github.com/oomny-nl).

## The problem in one pull request

GitHub Actions gives every workflow run an OIDC token. The `sub` claim says where the run comes
from: `repo:org/app:pull_request` for a pull request, `repo:org/app:ref:refs/heads/x` for a push,
`repo:org/app:environment:production` for a job in an environment. A federated identity credential
(FIC) on a managed identity says which subject Entra ID exchanges for a token of that identity.

A FIC on `pull_request` says: every PR run may be this identity. A PR workflow starts when the pull
request is opened, before any review. A colleague, a compromised account or a coding agent with
write access adds one line to the workflow (`az role assignment create --role Owner ...`) and is
Owner. The same holds for a FIC on an environment without required reviewers, for a branch
subject, and for a flexible FIC that only matches the organization name.

A protected environment is not enough either. The environment subject says nothing about the
event: a PR job that names the environment gets the same subject as a deployment from `main`. And
a subject with the repo name stays valid when someone recreates that name.

## The pattern

In July 2026 Microsoft reported that 93% of its critical build pipelines run on centrally managed
templates, and that the remaining gaps are in non-human identities. AWS now refuses a GitHub
federation that does not check `sub` or `job_workflow_ref`, and Google requires a condition on the
claims for GitHub. This pattern carries that over to Azure and GitHub, in layers that each work on
their own:

1. **One central deploy workflow.** Teams call
   `lindevoort/platform/.github/workflows/deploy.yml`; a workflow of their own cannot federate with
   any identity. Pull requests use `plan.yml` with an identity that can only read.
2. **An exact, immutable subject.** One FIC per identity, on
   `repo:lindevoort@4242001/permits-api@7001:environment:production:job_workflow_ref:lindevoort/platform/.github/workflows/deploy.yml@refs/heads/main`.
   IDs instead of names, and the workflow is part of it.
3. **No standing rights.** The deploy identity has no role. Per approved job the broker gives a
   role assignment with an expiry, and only when a person other than the one who started the run
   approved the deployment.
4. **Azure denies the rest.** An ABAC condition per scope limits which role the broker may give to
   which identity. Azure Policy denies every federation that is not exactly in the policy, also
   through the portal or `az`. Identities live in their own resource group, outside every deploy
   scope.
5. **What a team asks for and what it may ask for are kept apart.** The request is in the repo
   (`.github/access.yaml`, after review). What a team may request is in the central policy.
   Changes to identities, FICs, Policy and broker only go through PIM, with a second approver.

```mermaid
flowchart LR
    T["team repo<br/>push to main"] -->|"calls"| U["platform: deploy.yml"]
    U -->|"waits for a second person"| E["environment production"]
    E -->|"OIDC token, broker audience"| M["broker"]
    M -->|"job, approval, protection<br/>access.yaml at the commit"| G["GitHub"]
    M -->|"lease with expiry"| A["Azure RBAC"]
    A -.->|"ABAC per scope<br/>Azure Policy on FICs"| M
    E -->|"OIDC token, exact subject"| I["deploy identity<br/>no standing role"]
    I -->|"rights of the lease"| R["team resource group"]
    O["cleaner"] -.->|"removes expired leases"| A
```

Every choice traces back to a source: Microsoft, AWS, Google, Anthropic and GitHub. The list is in
[docs/DESIGN.md §12](docs/DESIGN.md#12-sources).

## What is in the repo

| Component | What it does |
|---|---|
| `authorization collect` | Collects the tenant snapshot with `az` and `gh`, read-only: identities, federations, roles, attachments to compute, repos, environments, writers, workflows and subject templates. With `--apps` also app registrations, service principals and Microsoft Entra Agent ID identities |
| `authorization scan` | Works out every route without a review to an identity, the way Entra ID does, and reports the headline figure, nineteen rules (M01-M19) and, with `--report`, an urgency report for decision makers |
| `authorization remediate` | Remediation plan in five groups: V verify first, A remove now, B convert first, C with the owner, M migrate to the central subject. With the verification steps |
| `authorization gate` | Checks `terraform show -json` against the policy and blocks an apply on a federation outside the policy, a standing role on a deploy identity, or a test identity with production rights |
| `authorization broker` | FastAPI service that gives the deploy identity a lease per approved job, and revokes it |
| `authorization cleanup` | Its own process that removes expired leases from Azure, also when the broker and its register are gone |
| `terraform/` | Identities and FICs, the broker with its ABAC conditions and read role, the Deployment Contributor role and the two Policies |
| `docs/detection/` | Four KQL queries: role assignments outside the broker, FICs without PIM, leftover leases, and changes to the protection in GitHub |
| `examples/` | The tenant snapshot and policy of Lindevoort, the central workflows, two Terraform plans and the requests of the teams |

## Running it

Requires Docker with Compose, and `make`.

```bash
make demo
```

`make demo` starts an emulator for GitHub (tokens and REST), an Azure emulator with ABAC and
Policy, the broker and the cleaner, and plays the scenarios against that chain in English. Use
`make demo LANGUAGE=nl` for Dutch; the reasons that the broker, the gate and the scan return stay
English. The command exits with code 0 when every outcome matches the design; CI runs it on every
pull request and every push to `main`.

On your own tenant, with Reader on the scopes and read access to the GitHub organization:

```bash
uv run authorization collect --organization <org> --production /subscriptions/<id> --test /subscriptions/<id> --out snapshot
```

```bash
uv run authorization scan snapshot --report urgency-report.md
```

`collect` changes nothing. On 25 December 2026 it ran against a real tenant and a real GitHub
organization. That run exposed errors that the synthetic responses had hidden, such as role
assignments inherited from a management group that were missing; the tests now cover them. That
tenant had no managed identity with a GitHub federation, so that route is only tested against
synthetic responses. A service principal with an Azure role that matches nothing in the snapshot is
reported with its ID instead of dropped. With `--apps` it also reads Microsoft Graph (`Application.Read.All`, and
`AgentIdentity.Read.All` for agent identities); of a secret or certificate it keeps only the name
and the dates. Once the broker runs, also pass `--policy policy.yaml` to `scan` and `remediate`:
the scan only recognizes the broker through the policy, and otherwise reports it as M05 itself.

## The scenarios

1. **Overview.** The scan works out all routes. Four identities with Owner can be reached without a
   review, by twelve people and one coding agent. It also finds an expired and an expiring
   certificate, a client secret that is valid for two years, an app without an owner and an AI
   agent without a sponsor.
2. **Attack.** A coding agent reads an issue with a hidden instruction and opens PR #42. The PR run
   gets the subject `pull_request`; Entra ID exchanges it for `id-permits-prod` and
   `id-shared-template`, both Owner on production. After remediation the same token yields no
   identity at all.
3. **Remediation.** Group A can go now, group B is first converted to the central workflows, group
   C is with the owner and group M migrates to the immutable subject. After seven settings in
   GitHub the headline figure is zero.
4. **Gate.** A plan with an identity inside a deploy scope, a PR federation, a flexible FIC, a
   standing Owner and an assignment that is only known at apply gets six refusals. The safe plan
   passes.
5. **Policy.** A FIC on the old, name-based subject is denied, also when an administrator sets it
   through PIM. The registered FIC is allowed.
6. **Denials.** The broker denies a pull request through `deploy.yml`, a second attempt, a
   self-approved run, an approval by the agent, an approval that took longer than the lease, Owner
   through `access.yaml`, and a workflow of the team's own instead of the one of platform. A broker
   that assigns Owner itself is denied by ABAC. The scan sees a `deploy.yml` that departs from the
   contract.
7. **Deployment.** Bram merges, Anouk approves. The deploy identity gets AcrPush and Deployment
   Contributor for 30 minutes. A second run for the same identity is denied: a lease is already
   active.
8. **Cleanup.** The deployment revokes its lease. A run in which the runner and the broker fail
   leaves a lease behind; the cleaner removes it 31 minutes later, without the broker.
9. **Evidence.** All outcomes in a row, with the target pattern and what the demo does not prove.

## Evidence table

As `make demo` prints it:

```text
scenario       expected                                             seen
1 overview     Headline from the scan: people and a coding agent    12 people, 1 agent, 18 critical findings
               reach Owner
2 attack       PR token gives Owner on production today, nothing    before 2 identities with Owner, after 0
               after remediation
3 remediation  Remediation plan in groups; after it nobody can      groups ABCM, 7 settings, then 0 people
               become Owner any more
4 gate         Unsafe plan blocked, safe plan passes                rejected 6 refusals, approved 0
5 policy       Federation with a deviating subject denied,          deviating 403, registered 201
               registered subject allowed
6 denials      Seven attempts denied by the broker, and also by     broker 7x 403, ABAC denied, contract 1 error(s)
               ABAC and the workflow contract
7 deployment   Only the roles from access.yaml, 30 minutes; one     200 AcrPush, Deployment Contributor, 30 min; second
               active grant per identity                            403
8 cleanup      After the run or after the expiry no lease is left,  revoked 2, cleaner status 0, left 0
               also without the broker
```

The emulators play Entra ID, ARM and GitHub. What they do proves nothing about how Azure and GitHub
themselves behave; those are the acceptance tests in
[docs/DESIGN.md §10](docs/DESIGN.md#10-production-prerequisites-and-acceptance-tests).

## Tests

| Command | What |
|---|---|
| `make lint` | `ruff check`, `ruff format --check`, `ty check` |
| `make terraform` | `terraform fmt -check` and `validate` on the module, without an Azure login |
| `make test` | unit tests on the host: decision order, register and rollback, cleaner, Policy evaluator, ABAC conditions equal in Python and Terraform, scan rules, collecting, gate and remediation |
| `make integration` | integration tests against the chain in Docker: signature through discovery and JWKS, other audience, foreign key, pull request and missing approval, ABAC, the cleaner as its own process |
| `make demo` | the nine scenarios with the evidence table; `LANGUAGE=nl` for Dutch |

CI runs the same steps plus a secret scan with gitleaks. `make recording` rebuilds the recording
above (requires [VHS](https://github.com/charmbracelet/vhs) and ffmpeg).

## Design and threat model

- [docs/DESIGN.md](docs/DESIGN.md): how Entra ID exchanges a GitHub token, the pattern, the setup
  in Azure, the scan, remediation, the gate, the broker, detection, the production prerequisites
  and acceptance tests, the introduction in phases and the sources.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): per threat the control, the test that proves it and
  what remains open, mapped to the OWASP Non-Human Identities Top 10.
- One page to share: [one-pager (PDF)](docs/one-pager/one-pager.en.pdf).

## How this differs from the other agent demos

[agent-delegation](https://github.com/oomny-nl/agent-delegation),
[agent-lifecycle](https://github.com/oomny-nl/agent-lifecycle) and
[agent-delegation-proof](https://github.com/oomny-nl/agent-delegation-proof) are about what an AI
agent may do inside an application: per task, per owner, with verifiable proof. This repo is about
the layer underneath: the pipeline identities that teams and their coding agents deploy to Azure
with. That is where a standing Owner and a federation that trusts a pull request go wrong, and no
agent policy helps when everyone with write access can become the identity.

## What this does not solve

- Within a lease, all code of the job runs with the rights of that lease. Azure RBAC has no
  isolation per run. An Azure token issued during the lease stays valid after the revocation until
  its own expiry.
- Deployment Contributor is still a lot within the team resource group. With it, a lease can attach
  the team's own deploy identity to compute; that compute then gets the rights of a later lease.
  Choose the narrowest role and scope per request.
- The broker counts an approval by a `User` with a different ID. That does not prove a person
  behind the account. Reviewers of the platform repo can change every deployment; that needs a
  separation of duties that GitHub does not enforce.
- The broker is a critical component: if it is down, deployments stop (it fails closed). v2 runs a
  single instance; several need a shared lock.
- GitHub logs no audit event when someone changes the subject template or the branch policy of an
  environment. That needs a scheduled check through the API.
- The scan reads app registrations, service principals and agent identities only as far as rules
  M16 to M19 go: expired, expiring and long-lived credentials, missing owners and missing sponsors.
  It does not see who holds a secret, whether an app is still in use, or which Graph permissions it
  has. For the sponsors of an agent identity Microsoft documents only a write permission; `collect`
  does not ask for that, so they stay unknown and are reported as unverifiable.
- Azure DevOps service connections, organization variables and GitHub Apps with write access are
  outside this scan.
- `collect` ran once against a real tenant, without managed identities that federate with GitHub.
  Rights that an identity gets through a group are not collected; the scan says so.
- `expired-leases.kql` was run on the real Azure Resource Graph, with synthetic lease texts. The
  other three detections, the ARM client, the GitHub source of the broker and the Policy evaluator
  are tested against emulators and synthetic responses, or not run at all.

## Security and license

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

License: [EUPL-1.2](LICENSE).
