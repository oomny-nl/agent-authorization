# Threat model

[Nederlands](THREAT_MODEL.nl.md)

Per threat: what this repo does, which test proves it and what remains open. After that the mapping
to the [OWASP Non-Human Identities Top 10 (2025)](https://owasp.org/www-project-non-human-identities-top-10/2025/top-10-2025/).
The layers themselves are described in [DESIGN.md](DESIGN.md).

Status:
- **proven**: the measure is in the code and the named tests run in CI;
- **partial**: the measure helps but does not cover the threat completely, or the evidence comes
  from an emulator and the acceptance test in a real tenant (DESIGN §10) is still open;
- **out of scope**: deliberately not in this repo; listed under "What this does not solve" in the
  README.

Test names refer to `tests/` (u) and `tests/integration/` (i). The integration tests run in Docker
against the real processes: issuer, broker, cleaner, the Azure emulator and the GitHub emulator. For
`test_refusals` the reason the test checks is in parentheses.

## Assumptions and trust boundaries

| Component | Trusted for | Not trusted for |
|---|---|---|
| GitHub (OIDC issuer, environments, approvals, jobs API) | Correct claims in the token; enforcing reviewers, `prevent_self_review` and the branch policy; correct answers about jobs and approvals | The content of a workflow in a team repo; whether there is a person behind a `User` |
| Entra ID and Azure RBAC | Exchanging tokens according to the FIC; enforcing ABAC conditions, NotActions and Policy | |
| Central policy (`policy.yaml`) | Which repos, roles, scopes and duration the broker may hand out | |
| `lindevoort/platform` and its reviewers | The content of `deploy.yml` and `plan.yml` | A reviewer of platform is a dormant back door: whoever gets two approvals there changes every deployment |
| `access.yaml` at the commit of the job | What a team requests for a deployment, within the policy | More than the review on `main` is worth |
| Broker | Deciding and assigning within the policy | Roles or principals outside the ABAC condition: Azure denies those |
| Reviewer of the environment | Approving a deployment from `main` | |
| PIM approvers | A second look at every change of identities, FICs, Policy and broker conditions | |
| Writers and coding agents | Nothing: a run they start without a second person gets no rights | |
| Microsoft Graph | Correct dates of credentials and correct numbers of owners and sponsors | What it does not return: that is unknown, not safe |
| Demo issuer and emulators | Playing GitHub and ARM in the demo | Evidence about the behaviour of GitHub or Azure: that is what the acceptance tests are for |

A compromised GitHub organization owner, an Azure Owner or a reviewer who approves everything fall
outside this model. They can switch off the protection themselves; the detections (DESIGN §9) make
that visible afterwards.

## Threats

### A run that should not get rights

| # | Threat | Measure | Status | Evidence |
|---|---|---|---|---|
| D01 | A writer or coding agent opens a pull request; the PR run gets an identity with Owner | Scan M01 with the headline figure; remediation to `plan.yml` with a read identity; `deploy.yml` only runs on `main`; the broker never gives a pull request rights | proven | `test_pr_token_becomes_owner_on_production`, `test_headline`, `test_refusals` ("never gets rights") (u), `test_without_approval_and_from_a_pull_request` (i) |
| D02 | A run names an environment that one person can pass alone | Scan M02; remediation sets reviewers, `prevent_self_review`, no admin bypass and the branch policy `[main]`; the broker checks that protection again on every request, and counts a tag policy as a deviation from `[main]`; the scan counts `protected_branches` as every branch, because a new branch under a wildcard rule is allowed too | proven | `test_access_to_an_environment`, `test_protected_environment_is_no_route`, `test_source_counts_a_tag_policy`, `test_protected_branches_allow_every_branch`, `test_rules_on_lindevoort`, `test_refusals` ("no reviewers", "prevent_self_review", "can_admins_bypass", "not exactly") (u) |
| D03 | A push to a branch or tag of one's own, or a dispatch, gets a token | Scan M03, also through an existing dispatchable caller of a reusable workflow (M02), with the ref that caller names in `uses`; the subject contains `job_workflow_ref@refs/heads/main`; the broker requires the default branch | proven | `test_rules_on_lindevoort`, `test_existing_dispatchable_caller_on_main_is_a_route`, `test_dispatchable_caller_keeps_its_own_ref`, `test_refusals` ("is not the default branch", "Default branch is develop") (u) |
| D04 | A flexible FIC with a wildcard accepts every repo or every event | Gate P01, Policy denies `claimsMatchingExpression`; the scan evaluates existing expressions the way Entra ID does (M04) | proven in the evaluator; Azure itself is A1 | `test_expression_against_claims`, `test_wildcards`, `test_m04_flexible_without_repository_id`, `test_rejected_plan`, `test_deviating_federation_is_denied` ("flexible") (u) |
| D05 | A repo is renamed or deleted and someone else creates one with the same name | Immutable subject with IDs; scan M10 and M11; the broker checks `repository_id` and `repository_owner_id` | proven | `test_refusals` ("repository_id differs", "repository_owner_id differs"), `test_m11_federation_outside_the_own_organization`, `test_rules_on_lindevoort` (M10), `test_template_waits_for_everything_it_touches`, `test_job_workflow_ref_without_ids_also_waits_for_the_template`, `test_incomplete_usage_check_goes_to_group_v`, `test_only_a_404_means_no_workflows` (u) |
| D06 | A team writes a workflow of its own that federates with the deploy identity | The subject contains the `job_workflow_ref` of `platform`; gate P07 and Policy only allow that subject; the broker checks `job_workflow_ref` | proven | `test_refusals` ("not in lindevoort/platform"), `test_federation_only_exactly_as_registered`, `test_fic_parent_known_only_at_apply` (u); demo scenario 6 |
| D07 | A job on a self-hosted runner, or an unexpected version of `deploy.yml` | The policy requires a GitHub-hosted runner and can pin `deploy_workflow_shas` | proven | `test_self_hosted_runner_and_workflow_sha` (u) |
| D08 | A forged token, a token for another service, or an expired token | Signature through discovery and JWKS, audience, `exp`, `iat`, `nbf`, required claims (also `check_run_id`, `sha` and `actor_id`) | proven | `test_verifier_requires_issuer_audience_lifetime_and_claims`, `test_http_entry_denies_tokens` (u), `test_other_audience_is_denied`, `test_foreign_key_with_real_kid_is_denied` (i) |

### Bypassing the approval

| # | Threat | Measure | Status | Evidence |
|---|---|---|---|---|
| D09 | Whoever started the run approves their own deployment, or a coding agent approves | `prevent_self_review`; the broker requires an `approved` by a `User` with another ID, without `[bot]`, not in `broker.agents`, and no `rejected` | partial: `type == User` does not prove a person behind the account | `test_refusals` ("No approval", "rejected") (u), `test_without_approval_and_from_a_pull_request` (i); demo scenario 6 |
| D10 | A repeated attempt or a second job in the same run uses an earlier approval | `run_attempt == 1`; the register binds the first job per run and environment, also after revoking | proven | `test_refusals` ("repeated attempt"), `test_register_binds_the_first_job_of_a_run`, `test_granted_and_the_same_job_resumes_the_same_grant`, `test_register_no_resume_after_revoke`, `test_after_revoke_the_same_job_gets_nothing` (u) |
| D11 | An approval from hours ago gives a full lease | `expires = started_at + duration`; past that is denied | proven; whether `started_at` falls before or after the approval is A5 | `test_refusals` ("longer than") (u) |
| D12 | Two runs get a lease for the same identity at the same time | One active grant per identity, in the register and in ARM, under a lock; the register belongs to one broker instance; revoking waits until a running grant is done, and a revocation before the reservation makes the register record it so that no grant follows; concurrency group in `deploy.yml` | proven for one instance; a second instance on the same register is refused by the lock; instances with a register of their own are not covered | `test_concurrent_runs_for_one_identity`, `test_register_concurrent_one_winner`, `test_register_active_counts_only_running_grants`, `test_register_one_broker_instance`, `test_revoke_waits_for_a_running_grant`, `test_revoke_before_the_reservation_makes_the_grant_do_nothing` (u) |

### More rights than needed

| # | Threat | Measure | Status | Evidence |
|---|---|---|---|---|
| D13 | A PR changes `access.yaml` to request more rights | The broker reads the file at the `head_sha` of a job on `main`; so a change first has to pass the review | proven | `test_refusals` ("is not in access.yaml"), `test_access_invalid` (u) |
| D14 | A merged `access.yaml` requests Owner, a role outside the registration or a scope of another team | The policy limits role, scope and duration; Owner-equivalent roles and roles that write federations cannot be granted; every scope is a canonical ARM resource ID; a work identity is in exactly one registration | proven | `test_request_stays_within_the_registration`, `test_policy_refuses_crossed_boundaries` (u); demo scenario 6 |
| D15 | Terraform gives a work identity a standing role, or a read identity a write role | Gate P08 | proven | `test_standing_role_for_work_identity`, `test_read_identity_outside_its_roles`, `test_principal_through_a_reference_stays_unknown` (u) |
| D16 | The broker has a bug or is taken over and hands out Owner, or gives a role to another principal | ABAC conditions per scope on role, principal and type; Terraform and Python produce the same condition; the gate refuses a deviating condition (P03) | partial: in the demo and tests the emulator enforces the condition, not Azure (A3); the broker keeps `*/read` and `Microsoft.Resources/deployments/*` on every deploy scope | `test_broker_cannot_assign_another_pair`, `test_effective_pairs_are_exactly_the_policy`, `test_condition_over_8_kb_is_refused`, `test_terraform_conditions_equal_python`, `test_rbac_administrator_only_with_the_broker_condition_of_that_scope` (u), `test_abac_denies_owner_even_for_the_broker` (i) |
| D17 | A test identity gets rights on production | Scan M06; gate P05 | proven | `test_test_identity_on_production`, `test_rules_on_lindevoort` (u) |
| D18 | One identity is shared by several repos | Scan M09; remediation group C; the policy gives every repo and environment a work identity of its own | proven | `test_rules_on_lindevoort`, `test_remediation_plan` (u) |

### Staying after the run

| # | Threat | Measure | Status | Evidence |
|---|---|---|---|---|
| D19 | With a lease an attacker puts a federation on an identity and so keeps access after the run | Deployment Contributor has `federatedIdentityCredentials/write` and `/delete` as NotActions; identities are outside every deploy scope; the Policy denies every FIC that is not exactly in the policy, also in the subscription of a runtime identity | proven in the evaluator; Azure itself is A1 | `test_azure_policy_allows_only_the_registered_federation`, `test_runtime_identity_in_another_subscription_falls_under_the_policy`, `test_deviating_federation_is_denied`, `test_subject_belongs_to_exactly_one_identity`, `test_role_catalog` (u) |
| D20 | With a lease an attacker puts compute in the identity resource group, or attaches a privileged identity to compute | `identity-types-policy`; scan M13 and M14 | partial: within the team's own resource group a lease can attach the team's own work identity to compute; that compute then gets the rights of a next lease | `test_azure_policy_keeps_the_identity_rg_clean`, `test_identities_rg_holds_only_identities`, `test_m13_sees_a_system_assigned_identity`, `test_rules_on_lindevoort` (M13, M14) (u) |
| D21 | A run crashes or is cancelled and the leases stay behind | Expiry in the description; the cleaner is its own process that only reads Azure, with `Role Assignment Reader` on every subscription; an unreadable subscription or a 403 does not stop it for the rest, and a container restart brings it back | proven | `test_cleaner_removes_only_expired_leases`, `test_cleaner_reports_leftovers`, `test_cleaner_continues_when_a_subscription_is_unreadable`, `test_cleaner_continues_after_a_403`, `test_crash_after_the_first_write_keeps_the_reservation` (u), `test_cleaner_as_its_own_process_removes_forgotten_leases` (i) |
| D22 | An assignment fails halfway, or the response from ARM gets lost | Reading back before deciding; only rolling back its own writes; if Azure denies the rollback, the original error remains and the reservation keeps the cleaner at work; revoking only for its own grant, with a report of leftovers | proven | `test_error_after_the_first_write_rolls_back`, `test_lost_response_after_successful_write`, `test_azure_denies_rollback_the_original_error_remains`, `test_revoke_reports_leftovers`, `test_register_error_on_revoke_is_503_with_reason`, `test_revoke_cleans_up_only_its_own_job`, `test_arm_deleting_what_is_gone_is_no_error_and_get_returns_none` (u), `test_valid_job_receives_rights_and_revokes_them` (i) |
| D23 | An Azure token issued within the lease stays valid after revoking | Short duration per request | out of scope: Azure does not revoke an issued token | |

### Changes around the layers

| # | Threat | Measure | Status | Evidence |
|---|---|---|---|---|
| D24 | The deploy workflow in `platform` is changed | Two approvals on `platform/main`; scan M15 checks the contract; optionally `deploy_workflow_shas` | proven for the contract; the review is organizational | `test_m15_deploy_workflow_outside_the_contract`, `test_after_remediation_only_remaining_findings`, `test_self_hosted_runner_and_workflow_sha` (u); demo scenario 6 |
| D25 | Someone switches off the protection of an environment, or puts the subject template back | The broker reads the protection on every request; a template that has been put back no longer matches the FIC (fails closed); detection `github-protection.kql` and a scheduled API check | partial: GitHub logs no event for the template and the branch policy; the query has not been run against real data (A7) | `test_refusals` (protection), `test_github_emulator_shows_the_state_before_or_after_remediation` (u) |
| D26 | An administrator assigns a role around the broker, or writes a FIC without PIM | PIM path; detections `role-assignment-outside-broker.kql` and `federation-outside-pim.kql`; the Policy also denies through the portal and `az`; the FIC query only counts a change as covered within a granted PIM activation (status Provisioned or the PIM event after approval; person, admin role, scope, requested duration), and alerts when in doubt | partial: whoever has Owner can change the Policy itself; the queries have not been run against real data (A7) | `test_azure_policy_allows_only_the_registered_federation` (u) |
| D27 | Tokens and secrets leak through debug logging | Scan M08; the workflows mask the OIDC token | partial: the scan sees `TF_LOG` on debug or trace and `ACTIONS_STEP_DEBUG` in workflows, not as a repo variable or secret | `test_debug_logging` (u) |

### Secrets and responsibility in Entra ID

| # | Threat | Measure | Status | Evidence |
|---|---|---|---|---|
| D32 | A client secret or certificate of an app leaks, or stays in place long after anyone needs it | Scan M17 for secrets with a lifetime of 12 months or more where a federation is possible, M16 for what has expired or is about to; what cannot be read is reported as not verified | partial: the scan sees the dates, not whether a secret has leaked or is still used, and the remediation plan does not change app registrations | `test_m16_expired_or_about_to_expire`, `test_m17_only_a_long_lived_secret_on_an_app_registration`, `test_unreadable_never_counts_as_safe`, `test_collect_apps_reads_metadata_only` (u) |
| D33 | An app or AI agent that nobody answers for keeps its access | Scan M18 for apps without an owner, M19 for agent identities and blueprints without a sponsor | partial: a number above zero does not show that the owner still works there or knows about it | `test_m18_the_registration_answers_for_its_own_service_principal`, `test_m19_blueprint_and_agent_need_a_sponsor`, `test_collect_without_access_to_agent_identities`, `test_coverage_names_what_was_not_collected` (u) |

### Out of scope

| # | Threat | Why |
|---|---|---|
| D28 | Within a lease all code of the job runs with the rights of the lease | Azure RBAC has no isolation per run; the lease is short and narrow, the code has been reviewed on `main` |
| D29 | The broker is unavailable | The deployment gets no rights and stops (fails closed); availability belongs to the setup |
| D30 | A reviewer approves a malicious deployment | The review remains a human check; the broker only proves that a second account approved |
| D31 | Lateral routes within the roles that a lease gives: AcrPush of a test identity to the data plane, Key Vault Secrets User to secrets | M07 and M06 make them visible; the data plane falls outside this repo |

## OWASP Non-Human Identities Top 10 (2025)

| Risk | What this repo does | Status |
|---|---|---|
| NHI1 Improper Offboarding | Leases expire per run; the cleaner removes leftovers; retired registrations can only be deleted; M11 finds federations to repos that no longer exist; M16 finds apps with expired credentials, M18 and M19 apps and agents without an owner or sponsor | partial: the scan does not see from sign-ins whether an identity is still used |
| NHI2 Secret Leakage | The pipelines have no secrets, only federation. M08 for debug logging, M17 for secrets on apps that could do without | partial (D27, D32) |
| NHI3 Vulnerable Third-Party NHI | Coding agents and GitHub Apps count in the headline figure; a bot never counts as an approver; M11 reports federations to another organization; M18 reports an application from another tenant without an owner | proven for GitHub (D01, D09); partial for applications from outside |
| NHI4 Insecure Authentication | Federation without a secret, on an immutable subject with `job_workflow_ref`; the broker checks IDs and the job itself | proven (D01 to D08) |
| NHI5 Overprivileged NHI | Work identities have no standing role (P08); leases within the policy; ABAC on the broker; Deployment Contributor without federation rights | proven (D14, D15, D19); partial for D16 |
| NHI6 Insecure Cloud Deployment Configurations | The core of the repo: finding open federations in CI/CD (scan), fixing them (remediation plan), stopping them (gate and Policy) and watching them (detection) | proven in the evaluator and emulators; Azure and GitHub themselves are A1 to A7 |
| NHI7 Long-Lived Secrets | The pipelines have no secrets; tokens live for minutes, leases at most `max_duration_minutes`; M17 finds long-lived client secrets on app registrations | proven for the pipelines (D21), partial for apps (D32); D23 remains |
| NHI8 Environment Isolation | M06 and P05: no test identity on production; identities in a resource group of their own; scopes per repo in the policy | proven (D17), partial for D20 |
| NHI9 NHI Reuse | M09; one work identity per repo and environment; one FIC per identity | proven (D18) |
| NHI10 Human Use of NHI | The work identity only has a federation with the central subject and no standing role; a person cannot do anything with it | partial: an administrator with PIM Owner can add a FIC; D26 makes that visible |

## Why this is also about AI agents

A coding agent with write access is, in this model, a writer like any other, only faster and easier
to steer. A prompt injection in an issue, a dependency or a web page makes the agent change a
workflow or open a pull request. Anthropic writes that no single layer of defence stops prompt
injection completely, and that it matters which rights and environments an agent gets
([Trustworthy agents in practice](https://www.anthropic.com/research/trustworthy-agents)).

That is why this repo limits the damage outside the agent. A run that an agent starts gets no
identity with rights without approval by a second person (D01, D09). An agent in `broker.agents` or
with `[bot]` never counts as an approver. A merged change by an agent also gets no further than what
the policy allows for that repo (D14). And an agent with an identity of its own in Entra Agent ID
needs a sponsor, a person who answers for it (D33).
