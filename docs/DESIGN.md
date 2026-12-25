# Design

[Nederlands](DESIGN.nl.md)

This repo enforces one pattern: a pipeline identity in Azure can only be reached from the central
deploy workflow, on the default branch, after approval by a second person. That identity has no
rights of its own. Per approved job it gets a lease with an expiry. Every layer works
independently of the others, so that a mistake in one layer does not lead to Owner yet.

| Layer | Where | What it stops |
|---|---|---|
| Central workflows | `lindevoort/platform`: `deploy.yml`, `plan.yml` | a workflow of one's own, another branch or a pull request with a deploy identity |
| Exact subject | one FIC per identity, immutable subject with `job_workflow_ref` | a renamed repo, another repo, another environment |
| Azure Policy | `terraform/policies/*.json`, Deny on the subscription | every other federation, also through `az` or the portal; compute next to the identities |
| Broker | `authorization broker` | a run without approval by another person, a repeated attempt, rights outside the policy |
| ABAC condition | on the broker's assignment, per scope | a broker that assigns Owner or another pair (principal, role) |
| Cleaner | `authorization cleanup`, its own process | leases that stay behind after an outage of the runner or the broker |
| Gate | `authorization gate` on `terraform show -json` | a plan that undermines one of the layers above |
| Scan and remediation | `authorization collect`, `scan`, `remediate` | the existing open routes in a tenant |
| Detection | `docs/detection/*.kql` | changes around the layers, visible afterwards |

Where the choices come from is in [§12](#12-sources).

## 1. How Entra ID exchanges a GitHub token

A workflow with `permissions: id-token: write` gets an OIDC token from GitHub. `azure/login` sends
it to Entra ID with the client ID of a managed identity. On that identity, Entra ID looks for a
federated identity credential (FIC) whose issuer, audience and subject match exactly, and returns a
token of the identity. Everything that identity may do, the workflow may then do as well.

Without customization the subject depends on the event and the job:

| Run | `sub` |
|---|---|
| job with `environment: X`, every event | `repo:org/app:environment:X` |
| pull request, without an environment | `repo:org/app:pull_request` |
| push or dispatch on branch B, without an environment | `repo:org/app:ref:refs/heads/B` |
| tag T, without an environment | `repo:org/app:ref:refs/tags/T` |

The environment subject contains no event and no branch. A PR job that names an environment gets
the same subject as a deployment from `main`. So the FIC proves nothing about approval; that is in
GitHub (environment protection) and, in this pattern, with the broker.

Two settings make the subject stronger. The organization sets `use_immutable_subject: true`, which
puts the IDs in the repo segment (`repo:org@42/app@7001:...`); a repo created after 15 July 2026
gets that by default (measured on 21-10-2026). Per repo a template sets which claims are in the
subject:

```http
PUT /orgs/lindevoort/actions/oidc/customization/sub
{"use_immutable_subject": true, "include_claim_keys": ["repo", "context", "job_workflow_ref"]}

PUT /repos/lindevoort/permits-api/actions/oidc/customization/sub
{"use_default": false, "include_claim_keys": ["repo", "context", "job_workflow_ref"]}
```

`job_workflow_ref` is the path and ref of the workflow in which the job runs. For a job in a
reusable workflow that is the reusable workflow with the ref under which it was called, not the
workflow of the caller (measured on 21-10-2026, and described that way by GitHub).

## 2. The pattern

### 2.1 All Azure access goes through central workflows

`lindevoort/platform` has two reusable workflows. Team repos call them; a workflow in a team repo
cannot federate with any identity.

| Workflow | When | Identity | Subject |
|---|---|---|---|
| `deploy.yml@main` | push or dispatch on `main`, per environment | work identity of repo and environment, without a standing role | `repo:lindevoort@4242001/permits-api@7001:environment:production:job_workflow_ref:lindevoort/platform/.github/workflows/deploy.yml@refs/heads/main` |
| `plan.yml@main` | pull request | read identity of the repo, read roles only | `repo:lindevoort@4242001/permits-api@7001:pull_request:job_workflow_ref:lindevoort/platform/.github/workflows/plan.yml@refs/heads/main` |

Every identity has exactly one FIC, on exactly that subject. Nowhere a flexible FIC
(`claimsMatchingExpression`): the gate refuses them (P01) and the Policy denies them. The scan does
evaluate existing expressions (M04).

The workflows are in [examples/lindevoort/workflows/platform/](../examples/lindevoort/workflows/platform/).
Changing them takes two independent approvals on `platform/main`, at least one of them by a code
owner. CODEOWNERS with several teams does not guarantee a review per team; separation of duties
between platform and security is an organizational requirement that GitHub does not enforce.

### 2.2 What stops a pull request

A PR that calls `deploy.yml@main` gets the same environment subject as a deployment. Three things
stop it, each independent of the others:

1. `deploy.yml` has on the job `if: github.ref == 'refs/heads/main' &&` event `push` or
   `workflow_dispatch`. The caller cannot change that: the workflow comes from `platform@main`.
2. The environment admits only the default branch and requires a reviewer with
   `prevent_self_review`, without admin bypass.
3. The work identity has no standing rights. Rights only come from the broker, and it denies every
   event other than `push` and `workflow_dispatch`, also when 1 and 2 have been switched off.

### 2.3 The contract of `deploy.yml` (M15)

The scan checks the platform file against this contract:

- exactly one job, with `environment: ${{ inputs.environment }}` on that job (a calling job cannot
  carry the keyword);
- the only input is `environment`, and the `if` limits it to a fixed, non-empty list of
  environments (whether that list equals the policy is checked by the broker on every request, not
  by the scan);
- `concurrency: deploy-${{ github.repository }}-${{ inputs.environment }}` without cancelling;
- the first step requests the lease, before any checkout; then `azure/login` with the client ID
  from the broker's response; then `actions/checkout` on `github.sha`;
- all actions pinned to a commit SHA, no `continue-on-error`;
- revoking with `if: always()`.

Remaining risk: within a lease all code of that job runs, so the team's deploy code at that SHA,
with the rights of the lease. Azure RBAC has no isolation per run. An Azure token that has already
been issued stays valid after the revocation until its own expiry.

## 3. Setup in Azure

### 3.1 Where the identities live

All work and read identities are in `rg-identities`, the broker is in `rg-broker`. Neither falls
within a deploy scope:

- `central_policy.load` refuses a registration (deploy or read) with a scope inside or above one of
  those resource groups;
- gate rule P06 refuses a plan that puts a registered identity elsewhere;
- the Policy `identity-types-policy` allows only `Microsoft.ManagedIdentity/userAssignedIdentities`
  and their FICs in those two resource groups. Whoever creates compute there to attach an identity
  to it gets a Deny.

There is no lease on these resource groups, not for the platform team either. They are only changed
through the PIM path (§3.5).

### 3.2 Roles

`Deployment Contributor` is Contributor with two extra NotActions:
`federatedIdentityCredentials/write` and `/delete`. That way a lease cannot add a federation to an
identity and take that identity over. The NotActions of Contributor itself
(`Microsoft.Authorization/*/Write` and `*/Delete`, `elevateAccess/Action` and seven others) stay;
they were taken from `az role definition list` on 21-10-2026. `assign/action` stays allowed, because
an app has to be able to get its own runtime identity; M13 watches the risk of that.

`roles.py` works out effective rights as Actions minus NotActions, with the wildcard semantics of
Azure (case-insensitive, `*` across segments). Owner-equivalent is a role that gives
`roleAssignments/write`, `roleDefinitions/write` or Policy management (`policyAssignments/write` and
`/delete`, `policyExemptions/write`, `policyDefinitions/write`): whoever has that can switch off the
Policy safety net on that scope. Names and GUIDs are normalized to a GUID before every check.

### 3.3 Azure Policy

Two custom definitions in `terraform/policies/`, with effect Deny:

- `fic-policy` on every subscription with a registered identity, also that of a runtime identity. A
  FIC is only allowed if the key `toLower(<identity resource ID>)|<issuer>|<subject>` is in the
  parameter `allowedFederations`, if `audiences` is exactly `["api://AzureADTokenExchange"]`, and if
  there is no `claimsMatchingExpression`. The key contains the parent identity (`field('fullName')`
  is `<identity>/<fic>`), so the subject of repo A on the identity of repo B is denied. The broker
  has no key: every FIC on `id-broker` is denied.
- `identity-types-policy` on `rg-identities` and `rg-broker` (§3.1).

We deliberately do not use the built-in preview definitions for FICs (`2571b7c3`, allowed issuer
types, and `fd1a8e20`, GitHub repo owners): they check issuer or owner, not the complete subject per
identity, and let another repo of the same owner or an extra audience through. The custom rule
covers both and more; whoever wants them anyway can put them next to it on Audit.

`in` and `notIn` compare case-insensitively in Azure Policy; that is why the rule uses `contains()`
from the ARM template functions, which is case-sensitive. Only the resource ID is normalized,
because ARM IDs are case-insensitive. Entra compares issuer and subject exactly; a FIC with
`refs/heads/Main` is a different federation and is therefore denied. The character `|` may not
appear in a registered issuer or subject (`central_policy.load`), so that a key cannot coincide
with another one by shifting.

The parameter comes from `authorization policy federations policy.yaml`. Runtime federations (AKS
workload identity) are listed as `runtime` in the policy, with their own issuer and subject, on a
runtime identity of their own; without a registration the Policy denies them. Map them first and put
the Policy on Audit first, then on Deny.

`src/authorization/azure_policy.py` evaluates exactly this JSON, including parameters and the
assignment semantics (scope, `notScopes`, effect). An unknown construct is an error, not a `false`.
That checks the meaning the way this evaluator reads it; whether Azure evaluates it the same way is
acceptance test A1 (§10). FICs on app registrations are not an ARM resource and fall outside the
Policy.

### 3.4 The broker and its ABAC conditions

The broker has no write access to resources. Role Based Access Control Administrator does, however,
also give `*/read` and `Microsoft.Resources/deployments/*` on every deploy scope: the broker can
read everything there and start an ARM deployment, which can only do what the broker itself may do
(the role assignments from the condition). That remaining right is listed under D16. Per scope from
the policy it has one assignment of Role Based Access Control Administrator with an ABAC condition
(version 2.0). Azure allows only one assignment per principal, role and scope; that is why all
registrations on a scope are in the same condition. Writing checks the new assignment (`@Request`),
deleting the existing one (`@Resource`):

```text
((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR
 ((@Request[...:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {<roles of this scope>}
   AND @Request[...:PrincipalId] ForAnyOfAnyValues:GuidEquals {<work identities of this scope>}
   AND @Request[...:PrincipalType] ForAnyOfAnyValues:StringEqualsIgnoreCase {'ServicePrincipal'})))
AND
((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})) OR
 ((@Resource[...:RoleDefinitionId] ... AND @Resource[...:PrincipalId] ... AND ...)))
```

Registrations with different sets of roles on the same scope become separate groups, with `OR`
between them. A test works out all pairs (principal, role, scope) that the conditions allow
together, including inheritance to child scopes, and requires them to equal the registered pairs.
It also guards the length: a condition at most 8 KB, a description at most 512 characters (Azure
allows 2,048; 512 is our own limit).

`abac.condition` builds the condition in Python, `local.conditions` in `terraform/broker.tf` in
Terraform; `tests/test_terraform.py` compares them literally per scope through `terraform console`.
`abac.recognize` reads an existing condition back. The scan only accepts a condition as an exemption
if the holder is the broker (`--policy`), the role has no Owner-equivalent action besides role
assignments (`roles.only_manages_assignments`), it recognizes the condition exactly and the roles in
it are not Owner-equivalent; every other condition is M05, with the explanation that it has to be
checked by hand.

A registration that goes away while it may still have leases goes into `retired` with
`{scope, principal_id, roles}`. Those tuples are only in the delete part of the condition. A tuple
may leave the policy once `authorization cleanup --check <scope>` counts zero leases.

In addition the broker has the custom role `Role Assignment Reader` on every subscription from the
policy, with only `Microsoft.Authorization/roleAssignments/read`, so that the cleaner also sees
leases on scopes where the broker no longer has an assignment. Reader would let it read all
resources.

### 3.5 The PIM path

Identities, FICs, the Policy parameter, the broker conditions and the broker itself require writing
at Owner level. That never happens through a pipeline with a standing Owner, and never through a
lease:

1. a PR on the policy or the platform Terraform, with two approvals;
2. `terraform plan` through `plan.yml` with the read identity;
3. the apply by a platform administrator after PIM activation of Owner on `rg-identities`,
   `rg-broker` or the subscription, approved by a second administrator, at most 1 hour;
4. a check afterwards with the detections from §9.

So onboarding a new repo is: identity and FIC (PIM), Policy parameter (PIM), registration in the
policy, broker condition (PIM). The same path is the break-glass path when the broker is down; no
standing Owner stays behind "for emergencies".

PIM assignments with an end time were considered as a replacement for the leases and rejected:
delegation with conditions does not work through PIM for custom roles (Microsoft Learn, "Delegate
Azure access management", Known issues), and the broker hands out exactly the custom role Deployment
Contributor.

## 4. The scan

`authorization collect` fetches the tenant snapshot, read-only: with `az` (Resource Graph:
identities, FICs, role assignments, role definitions, attachments of identities to compute) and with
`gh` (repos, IDs, default branches, environments with reviewers and branch policy, rulesets, writers
including team members and admins, workflows, subject templates). With `--apps` also app
registrations, service principals and agent identities through Microsoft Graph (§4.1).

Resource Graph is queried with `authorizationScopeFilter` set to `AtScopeAboveAndBelow`. By default
it returns no role definitions and leaves out assignments on a management group or the root, so an
inherited Owner would go unseen (measured on 25 December 2026). Those assignments also outlive the
subscription of a managed identity. A service principal that has a role but matches no identity,
resource or app is therefore listed with its ID in the coverage of the scan.

Per repo, `federation.routes` builds all runs that a writer can start without a review: a pull
request from every existing workflow and from a new one, a push to a branch or tag of one's own, a
push to the default branch if it has no review, a dispatch, and each of those runs with every
environment it gets into without a second person. `dynamic` (among others Dependabot) is separate,
because a writer does not choose that event. For every run it works out the claims the way GitHub
issues them, also with a template and an immutable subject; `federation.accepts` checks them against
every FIC the way Entra does, including flexible expressions.

The headline figure counts per actor the people and agents with write access who reach an identity
with an Owner-equivalent role on production that way. A login ending in `[bot]` counts as an agent.
An admin bypass only counts for admins. What cannot be verified (a workflow that cannot be parsed, a
repo without read access, app registrations without `--apps`) is listed next to the headline figure
and never counts as zero.

| Rule | Finding | Severity |
|---|---|---|
| M01 | Pull request gets a token for this identity | critical with an Owner-equivalent role on production, high with another role on production, otherwise medium |
| M02 | Environment that one person can pass alone gives a token | same |
| M03 | Branch, tag or dispatch without a required review gives a token | same |
| M04 | Flexible federation without `repository_id` or `repository_owner_id` | high |
| M05 | Standing Owner-equivalent role | critical on production, otherwise high |
| M06 | Test identity with a role on production | high |
| M07 | Role that can read keys outside Entra ID | high on production, otherwise medium |
| M08 | Debug logging in a workflow | high |
| M09 | One identity for several repos | follows the identity |
| M10 | Federation on a name-based subject (a repo name can be reused) | high with a privileged role, otherwise medium |
| M11 | Federation that does not belong to a repo of the own organization: `detached`, `id-mismatch`, `external-owner` or `unverifiable` | critical with an Owner-equivalent role on production, otherwise high |
| M12 | Pipeline identity in a scope where another identity can write | high |
| M13 | Identity on compute in a deploy scope, with rights outside that scope (a lease on that scope is code execution as that identity) | critical when Owner-equivalent, otherwise high |
| M14 | Federation writer (`federatedIdentityCredentials/write`) or attacher (`assign/action`) on a scope with a privileged identity | critical for writers, high for attachers |
| M15 | Reusable deploy workflow departs from the contract (§2.3) | critical if a trusting identity is Owner-equivalent on production, otherwise high (the broker still checks event and ref itself) |
| M16 | Client secret or certificate that has expired or expires within 30 days | medium |
| M17 | Client secret with a lifetime of 12 months or more on an app registration, which can use a federation | follows the roles of the app: critical, high or medium |
| M18 | App registration without an owner, or a service principal of an application from another tenant without an owner | medium |
| M19 | Microsoft Entra Agent ID identity or blueprint without a sponsor | high |

An invalid expression in a FIC stops the scan with the position of the error; a silent assumption
could miss a route there. M13 sees attachments through ARM (`identity.userAssignedIdentities`,
system-assigned `principalId`), not through the data plane (AKS workload identity).

### 4.1 App registrations, service principals and agent identities

M16 to M19 do not look at a route from GitHub, but at what stays behind in Entra ID: a secret that
nobody replaces, an app that nobody answers for, an agent without a sponsor. `collect --apps` reads
that with `GET` requests on Microsoft Graph v1.0 (documentation read on 25-12-2026):

| Request | Properties used | Documented least privilege |
|---|---|---|
| [`/applications`](https://learn.microsoft.com/en-us/graph/api/application-list) | `id`, `appId`, `displayName`, `passwordCredentials`, `keyCredentials`, and `@odata.type` to recognize a blueprint | `Application.Read.All` |
| [`/applications/{id}/federatedIdentityCredentials`](https://learn.microsoft.com/en-us/graph/api/application-list-federatedidentitycredentials) | the federations, as before | `Application.Read.All` |
| [`/applications/{id}/owners`](https://learn.microsoft.com/en-us/graph/api/application-list-owners) | the number | `Application.Read.All` |
| [`/servicePrincipals`](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list) | the same as for applications, plus `servicePrincipalType` | `Application.Read.All` |
| [`/servicePrincipals/{id}/owners`](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-owners) | the number | `Application.Read.All` |
| [`/applications/{id}/microsoft.graph.agentIdentityBlueprint/sponsors`](https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list-sponsors) | the number | `Application.Read.All` |
| [`/servicePrincipals/microsoft.graph.agentIdentity`](https://learn.microsoft.com/en-us/graph/api/agentidentity-list) | `id`, `displayName` | `AgentIdentity.Read.All` |
| [`/servicePrincipals/{id}/microsoft.graph.agentIdentity/sponsors`](https://learn.microsoft.com/en-us/graph/api/agentidentity-list-sponsors) | the number | `AgentIdentity.ReadWrite.All` (a write permission; not requested) |

- **Metadata only.** Of a secret or certificate the snapshot keeps the kind, the name (or the
  `keyId`) and the start and end date, from a closed list of fields. `hint` (the first three
  characters of a secret), `secretText` and `key` never get into the snapshot; a test guards that.
  Of owners and sponsors only the number is kept, not the names.
- **Unknown is not safe.** A list that cannot be read stays `None`. The scan then gives one finding
  per rule with the names of the objects it could not judge, and the report puts the number next to
  the headline figure. The same goes for a credential without a start or end date. For the sponsors
  of agent identities that will be the normal outcome with read permissions only, as long as the
  documentation lists no read permission for them.
- **Thresholds.** Microsoft recommends a lifetime of less than 12 months for a client secret and
  does not recommend client secrets for production
  ([source](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials)); that
  is the threshold of M17. The 30 days of M16 are our own choice. Both are compared with the
  `timestamp` of the snapshot, not with the clock.
- **Where a federation is possible.** A federation goes on an app registration of the own tenant. So
  M17 looks at app registrations and blueprints, not at a service principal of an application from
  another tenant. The scan cannot see whether the workload has an OIDC issuer; the advice therefore
  also names a certificate or a shorter secret.
- **Owners.** For its own service principal the app registration is leading. Microsoft recommends
  two owners per [app registration](https://learn.microsoft.com/en-us/graph/api/resources/application)
  and [service principal](https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal);
  the scan only reports none at all. For agent identities and blueprints an owner is optional and
  [a sponsor is required](https://learn.microsoft.com/en-us/entra/agent-id/agent-owners-sponsors-managers).
- **Selection.** A service principal is in the snapshot if it has a credential of its own, or if it
  belongs to an application from another tenant and has an Azure role here. The coverage note gives
  the number of other applications from outside.

These rules only give advice; the remediation plan (§5) does not change app registrations. App
registrations with a FIC also take part in the routes above, as before.

## 5. The remediation plan

`authorization remediate` puts every identity with a finding in one group, and gives structured
operations per group (`RemoveFederation`, `RemoveAssignment`, `ProtectEnvironment`,
`SetSubjectTemplate`, `AddFederation`). What the plan names is exactly what is carried out.

| Group | When | What |
|---|---|---|
| V | the usage has not been checked completely: a workflow with `id-token: write` without a recognized login, or a call to a reusable workflow in another repo | verify first; remove nothing |
| A | within the checked coverage nothing uses the identity | open federations and standing Owner go now |
| B | a workflow relies on it | convert first: a PR workflow to `plan.yml` with a read identity, a deployment to `deploy.yml` with the broker; then the old federation and the standing role go |
| C | the identity belongs to another team, or the federation is detached | by hand, by the owner |
| M | the federation has to move to the immutable, central subject | migrate without interruption |

Migration (group M), per FIC:

1. the Policy parameter gets the new subject (PIM path);
2. the new FIC next to the old one (an identity has at most 20 FICs);
3. switch the subject template of the repo;
4. one green run, and compare the `sub` from that token with the new FIC;
5. remove the old FIC, then clean up the parameter.

The template applies to the whole repo. Before switching it, the plan therefore looks for every
federation on the old subject of that repo that the plan does not replace or remove itself, also
outside the policy, and for every job with `id-token: write` without a traceable login
(`remediation._after_template`). If it finds one, the template is not switched and it becomes group
V. Then come the repo settings: reviewers with `prevent_self_review` and without admin bypass on
every environment, only the default branch. The verification steps are in
`remediation.VERIFICATION`, including a look back in the sign-in logs of the identity: if someone
signed in with a PR subject in the past 90 days, it is an incident and not a cleanup job.

## 6. The gate

The gate runs after `terraform plan` and before the apply, on `terraform show -json`. The planned
end state (`planned_values`) is leading; `prior_state` and data sources only add to it.

| Rule | Refusal |
|---|---|
| P01 | A flexible federation (`claimsMatchingExpression`), in whatever form |
| P03 | A standing role from `standing_roles.forbidden` (Owner, User Access Administrator), a broker condition that differs from what the policy produces for that scope, or a broker condition on a holder other than the broker or on a role that can do more than manage role assignments |
| P04 | A role from `standing_roles.only_with_condition` (RBAC Administrator) without a condition |
| P05 | An identity with an `environment` other than production gets a role on production |
| P06 | A registered identity outside `rg-identities` |
| P07 | A federation that is not exactly (identity, issuer, subject) from the policy, or another audience |
| P08 | A standing role for a work identity, or a read identity with a role outside its registration |
| E2 | Known only at apply (`after_unknown`): subject, issuer, audiences, parent identity, principal, role definition, scope or condition |
| E3 | A principal with a write role that cannot be classified |
| W01 | Warning: `principal_type` is missing |
| W02 | Warning: the tenant snapshot has a time; a snapshot does not prove the current protection |

An assignment is linked to its identity through the known `principal_id`, a federation through the
known resource ID of its parent. A reference in `configuration` does not prove that value (a `try()`
or `replace()` can end up at something else), so a principal or parent that is only known at apply
always gives E2. A new identity with a federation or role therefore takes two applies: first the
identity, then the FIC and the assignment. That also holds for the first rollout of the broker
itself: without a known principal the gate cannot tell it from a lookalike, and its broker condition
gives E2 (P03 once the principal is known but is not the broker). A federation with an unknown
parent whose issuer and subject appear nowhere in the policy gets P07 at once: it fits no identity
at all. The gate only works in Terraform; the Policy also works outside it. An approved plan gives
no exemption from the Policy.

## 7. The broker

### 7.1 Request

The team describes in `.github/access.yaml` what a deployment needs. The broker reads that file at
the commit of the job (`head_sha`), so that a request belongs to exactly that code and a change
first has to pass the review on `main`:

```yaml
requests:
  deploy-production:
    environment: production
    roles:
      - role: Deployment Contributor
        scope: /subscriptions/.../resourceGroups/rg-permits
      - role: AcrPush
        scope: /subscriptions/.../registries/acrlindevoort
    duration_minutes: 30
```

What a team may request is in the central policy
([examples/lindevoort/policy.yaml](../examples/lindevoort/policy.yaml)): per repo and environment a
registration with `repository_id`, the work identity, the scopes and optionally a narrower set of
roles than `grantable_roles`. The policy is not in the repos of the teams and is changed through the
PIM path.

`deploy.yml` requests an OIDC token with the audience of the broker and sends
`POST /grant {"request": "deploy-<environment>"}`. The response contains the client ID of the work
identity and the grant ID. At the end follows `POST /revoke` with a new token of the same job.

### 7.2 Order of the decision

`broker.decision` is a pure function of token, GitHub facts and policy. It trusts the token only for
which job this is; whether the job may deploy, it reads from GitHub itself. It denies with the first
reason that applies:

1. **Token** (`broker.oidc`): signature through discovery and JWKS of the issuer, audience of the
   broker, `exp`, `iat`, `nbf`, and the required claims, including `check_run_id`.
2. **Registration**: the job has an environment, and (repo, environment) is in the policy.
3. **Token against policy**: `repository_id` and `repository_owner_id` equal; event `push` or
   `workflow_dispatch`; `ref` is the default branch; `job_workflow_ref` is the central
   `deploy.yml@refs/heads/main`; if the policy names `deploy_workflow_shas`, also that SHA; a
   GitHub-hosted runner if the policy requires it. `github-hosted` is a policy choice, not proof of
   trusted code.
4. **Job** (`GET /repos/{r}/actions/jobs/{check_run_id}`): `run_id`, `run_attempt` and `head_sha`
   equal to the token, `run_attempt == 1`, status `in_progress`. Deploying again is a new run with a
   new approval.
5. **Protection, now**: the default branch of the repo is the one from the policy; the environment
   exists, has reviewers, `prevent_self_review` is on, admins cannot bypass, and the deployment
   branch policy is exactly `[main]`.
6. **Approval** (`GET /repos/{r}/actions/runs/{run_id}/approvals`): no `rejected`, and at least one
   `approved` for this environment by a `User` with an ID other than whoever started the run,
   without `[bot]` and not in `broker.agents` of the policy. With `run_attempt == 1` that approval
   belongs to this execution. Remaining limit: `type == User` does not prove a person behind the
   account.
7. **Request**: is in `access.yaml` at `head_sha`, for this environment, with a duration up to
   `max_duration_minutes`, every role in the registration, every scope within the scopes of the
   registration.
8. **Time**: `expires = job.started_at + duration`. If that has passed, the broker denies: the queue
   or the approval took longer than the duration.

The grant ID is `uuid5(repo, run_id, run_attempt, check_run_id, sha, request)`. The same job gets
the same grant when it repeats the request.

### 7.3 Register, assign, roll back

The broker keeps a register in SQLite on a persistent volume (`BEGIN IMMEDIATE`,
`synchronous=FULL`). Per request, under one lock per work identity:

1. **Reserve**: per `(repo, run_id, environment)` the first `check_run_id`. Another job from the
   same run gets nothing, not even after the first lease has been revoked; the same job may resume.
   A denied reservation gets the status `denied` and does not count as active.
2. **One active grant per work identity**, checked in the register and in ARM. The concurrency group
   of `deploy.yml` makes a second one impossible in the normal route; the broker does not rely on
   that.
3. **Assign** through ARM (`roleAssignments`, 2022-04-01), with a fixed name per grant and role and
   the description `authorization v=2 grant=<id> run=<repo>#<run>.<attempt> job=<check_run_id>
   sha=<7> expires=<iso>`. If the assignment already exists with the same description, the broker
   returns it unchanged; it denies a different description.
4. **On an error** it reads the assignment back before it decides: if the write succeeded and the
   response was lost, it continues. Otherwise it rolls back what this call created, and nothing
   else.
5. **Status** `issued` or `rolled_back`. The binding of run to job always stays.

If the process stops between steps 3 and 5, the reservation stays bound to that job. A new request
for the identity sees the active lease and is denied; the cleaner removes it after `expires`. v2
runs the broker as one instance: at the start the register takes a lock on the register path and
refuses a second instance. Several instances need a shared lock, for example a lease lock in Azure
Storage.

Every decision goes to the log as a JSON line: decision ID, grant ID, run, job, actor, identity,
roles and expiry, or the reason of the denial, with `x-ms-request-id` when Azure returns it. No
tokens.

### 7.4 Revoke and clean up

`POST /revoke` with a token of the same job removes the leases of that grant, and only those. The
register records the revocation first, in the same transaction as looking up the job's grants; the
register denies a grant that comes in for that job after that. That way a revocation that runs
before the reservation cannot let a lease come into being. The cleaner
(`authorization cleanup --policy policy.yaml --interval 15`) is its own process: in compose its own
container, in production a scheduled job with an alert on leftovers. It only reads Azure: all
assignments under the subscriptions from the policy, paginated, filtered locally on `createdBy`
equal to the broker and the prefix of the description, and removes those whose `expires` has passed.
It also works when the broker and the register are gone.

## 8. What the broker itself cannot do

- Assign Owner, User Access Administrator or another role outside the condition: Azure denies it.
- Give a grantable role to a principal other than the work identities of that scope: Azure denies
  it.
- Add or change a federation: it has no rights on `rg-identities`, and the Policy denies every FIC
  outside the policy.
- Leases on a scope outside the policy: it has no assignment there.

## 9. Detection

Prevention is not enough: a layer can be set wrong without anyone noticing. Four detections in
[docs/detection/](detection/), each with the caller and the receiving principal apart:

| File | Source | What |
|---|---|---|
| `role-assignment-outside-broker.kql` | AzureActivity | role assignment on a deploy scope by someone other than the broker |
| `federation-outside-pim.kql` | AzureActivity, AuditLogs | writing or deleting a FIC that does not fall within a granted PIM activation (status Provisioned, or after approval the PIM event in AuditLogs) of the same person, of an admin role, on a scope that contains the FIC, within the requested duration or until an earlier deactivation; when in doubt it alerts |
| `expired-leases.kql` | Resource Graph | leases that the cleaner should have removed, and assignments with a forged prefix |
| `github-protection.kql` | GitHubAuditLogsV2_CL (Sentinel) | change of environment protection, branch protection or rulesets, or a renamed or deleted repo |

GitHub logs no audit event for a change of the OIDC subject template, the org opt-in for the
immutable subject or the deployment branch policy of an environment (checked on 22-10-2026 against
the page text of §12, sha-256 `a393f4abca81a3ae…`: only `environment.*` for protection rules,
secrets and variables). A scheduled job watches those with `gh api` against the policy. A template
that has been put back fails closed (the subject then no longer matches the FIC), but it is a
signal.

A query is only a detection when the log source really comes in. The queries are written against the
documented schemas and have not been run against real data; every detection therefore has an
acceptance test (§10).

## 10. Production prerequisites and acceptance tests

The demo replaces Entra ID, ARM and GitHub with emulators. What those emulators do proves nothing
about Azure or GitHub. Before use in production:

| # | Prerequisite or test | Done when |
|---|---|---|
| A1 | `fic-policy` in a test subscription: a FIC PUT with a difference in case in the subject, an extra audience and a flexible expression | all three `RequestDisallowedByPolicy`, the registered subject 201 |
| A2 | `identity-types-policy`: a storage account in `rg-identities` | denied |
| A3 | ABAC: the broker assigns Owner, and a grantable role to another principal | both 403 from Azure |
| A4 | A real deploy run after switching the template | `sub` equal to the registered subject |
| A5 | A job that waits for approval: is `started_at` before or after the approval? | measured; in both cases the broker fails closed, only the effective duration differs |
| A6 | Cleaner as a scheduled job with an alert, `Role Assignment Reader` on every subscription | a lease is gone within one interval after `expires`; alert on a leftover |
| A7 | Every detection from §9 | an event caused on purpose shows up in the query |
| A8 | Ingress | `/grant` and `/revoke` only reachable from GitHub runners and the platform network |
| A9 | Audit log of the broker | to storage that the broker cannot change, with retention |
| A10 | PIM path | activation of Owner requires approval by a second administrator, at most 1 hour, and is in AuditLogs |

## 11. Introduction in an organization

1. `collect` and `scan` with Reader. That changes nothing and yields the headline figure and the
   urgency report. Exit: the report is with the decision maker, including what could not be
   verified.
2. Group A and the repo settings. Exit: the headline figure drops, no pipeline fails.
3. The gate in the platform pipeline, first as a warning, then blocking. The Policy first on Audit,
   and after the inventory of runtime federations on Deny. Exit: no new open federation or standing
   Owner possible any more.
4. The central workflows, the broker, the cleaner and the PIM path; groups B and M per team, group C
   with the owner. Exit: every deployment through `deploy.yml`, no standing role on a work identity,
   all migration FICs gone.
5. The detections and the acceptance tests from §10. Exit: every test green, every log source comes
   in.

Steps 1 to 3 do not need the broker and already bring the headline figure down. Step 4 removes the
standing rights that are still on the identities after that.

## 12. Sources

Consulted on 21 and 22 October 2026, unless another date is given. Per source the choice that
follows from it.

| Source | What it says | Choice in this design |
|---|---|---|
| Microsoft, [SFI progress report July 2026](https://www.microsoft.com/en-us/trust-center/security/secure-future-initiative/sfi-progress-report-july-2026) | 93% of the critical build pipelines and 90% of the release pipelines on centrally managed templates; the remaining gaps are in non-human identities | §2.1: all Azure access through central workflows |
| Microsoft Learn, [migration to immutable subjects](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-github-immutable-subjects) | reusable names, detached FICs, migration with two FICs side by side, at most 20 FICs | §1, group M in §5, M10 and M11 |
| Microsoft Learn, [flexible FICs](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials) | a GitHub expression must check `sub` and an ID claim | P01 refuses them altogether; M04 for existing ones |
| Microsoft Learn, [ABAC attributes for role assignments](https://learn.microsoft.com/en-us/azure/role-based-access-control/conditions-authorization-actions-attributes) | `RoleDefinitionId`, `PrincipalId`, `PrincipalType` in `@Request` and `@Resource` | §3.4 |
| Microsoft Learn, [role definitions](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-definitions) | NotActions is not a deny; a second role can still give the right | effective rights over all roles in `roles.py`; M14 |
| Microsoft Learn, [credentials of an app registration](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials) (25-12-2026) | a client secret lives at most 24 months; less than 12 months is recommended; in production a certificate or federated credential | §4.1, M16 and M17 |
| Microsoft Learn, [owners, sponsors and managers of agents](https://learn.microsoft.com/en-us/entra/agent-id/agent-owners-sponsors-managers) (25-12-2026) | every agent identity and blueprint needs at least one sponsor; owners are optional | §4.1, M19 |
| Microsoft Graph, [passwordCredential](https://learn.microsoft.com/en-us/graph/api/resources/passwordcredential) and [keyCredential](https://learn.microsoft.com/en-us/graph/api/resources/keycredential) (25-12-2026) | `hint` holds the first three characters of the secret; `key` the raw certificate data | §4.1: only the name and the dates |
| GitHub, [OIDC reference](https://docs.github.com/en/actions/reference/security/oidc) and [REST for the subject template](https://docs.github.com/en/rest/actions/oidc) | claims such as `job_workflow_ref` and `check_run_id`; template per org and repo; immutable subject | §1, §2.1, decision step 4 |
| GitHub, [audit log events of an organization](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization) | events for environment protection, branch protection and rulesets; no event for the OIDC template or the branch policy (read 22-10-2026) | §9 |
| AWS, [identity provider controls for shared OIDC providers](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html) | IAM refuses a trust policy for GitHub that does not check `sub` or `job_workflow_ref` | §3.3: the platform denies, not only the pipeline |
| Google Cloud, [best practices for Workload Identity Federation](https://cloud.google.com/iam/docs/best-practices-for-using-workload-identity-federation) | required attribute conditions for GitHub, immutable attributes, pools in a separate project, audit trail | §1, §3.1 (separate resource groups), §7.3 (log) |
| Anthropic, [Trustworthy agents in practice](https://www.anthropic.com/research/trustworthy-agents) | no single layer stops prompt injection; think about which rights and environments an agent gets | the layers above; a coding agent counts as a writer, never as an approver |
| Anthropic, [security of claude-code-action](https://github.com/anthropics/claude-code-action/blob/main/docs/security.md) | only writers start the action, bots not by default; minimal permissions | decision step 6: `[bot]` and `broker.agents` do not count as an approver |
