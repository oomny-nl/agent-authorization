# Dreigingsmodel

[English](THREAT_MODEL.md)

Per dreiging: wat deze repo doet, welke test het bewijst en wat open blijft. Daarna de koppeling met
de [OWASP Non-Human Identities Top 10
(2025)](https://owasp.org/www-project-non-human-identities-top-10/2025/top-10-2025/). De lagen zelf
staan in [DESIGN.nl.md](DESIGN.nl.md).

Status:
- **bewezen**: de maatregel zit in de code en de genoemde tests draaien in CI;
- **gedeeltelijk**: de maatregel helpt, maar dekt de dreiging niet volledig, of het bewijs
  komt van een emulator en de acceptatietest in een echte tenant (DESIGN §10) staat nog open;
- **buiten scope**: bewust niet in deze repo; staat bij "Wat dit niet oplost" in de README.

Testnamen verwijzen naar `tests/` (u) en `tests/integration/` (i). De integratietests draaien in
Docker tegen de echte processen: uitgever, makelaar, opruimer, de Azure-emulator en de
GitHub-emulator. Bij `test_refusals` staat tussen haakjes de reden waarop de test toetst.

## Aannames en vertrouwensgrenzen

| Component | Vertrouwd voor | Niet vertrouwd voor |
|---|---|---|
| GitHub (OIDC-issuer, environments, goedkeuringen, jobs-API) | Juiste claims in het token; afdwingen van reviewers, `prevent_self_review` en de branchpolicy; juiste antwoorden over jobs en goedkeuringen | De inhoud van een workflow in een teamrepo; of achter een `User` een mens zit |
| Entra ID en Azure RBAC | Inwisselen van tokens volgens de FIC; afdwingen van ABAC-condities, NotActions en Policy | |
| Centraal beleid (`policy.yaml`) | Welke repo's, rollen, scopes en duur de makelaar mag uitdelen | |
| `lindevoort/platform` en zijn reviewers | De inhoud van `deploy.yml` en `plan.yml` | Een reviewer van platform is een sluimerende achterdeur: wie daar twee goedkeuringen haalt, verandert elke uitrol |
| `access.yaml` op de commit van de job | Wat een team voor een uitrol vraagt, binnen het beleid | Meer dan de review op `main` waard is |
| Makelaar | Beslissen en toewijzen binnen het beleid | Rollen of principals buiten de ABAC-conditie: die weigert Azure |
| Reviewer van de environment | Goedkeuren van een uitrol vanaf `main` | |
| PIM-goedkeurders | Een tweede blik op elke wijziging van identities, FIC's, Policy en makelaarscondities | |
| Schrijvers en codeeragents | Niets: een run die zij zonder tweede mens starten, krijgt geen rechten | |
| Microsoft Graph | Juiste datums van credentials en juiste aantallen eigenaren en sponsors | Wat het niet teruggeeft: dat is onbekend, niet veilig |
| Demo-uitgever en emulators | Spelen van GitHub en ARM in de demo | Bewijs over het gedrag van GitHub of Azure: dat zijn de acceptatietests |

Een gecompromitteerde GitHub-organisatiebeheerder, een Azure Owner of een reviewer die alles
goedkeurt, vallen buiten dit model. Zij kunnen de bescherming zelf uitzetten; de detecties
(DESIGN §9) maken dat achteraf zichtbaar.

## Dreigingen

### Een run die geen rechten hoort te krijgen

| # | Dreiging | Maatregel | Status | Bewijs |
|---|---|---|---|---|
| D01 | Een schrijver of codeeragent opent een pull request; de PR-run krijgt een identity met Owner | Scan M01 met kerncijfer; herstel naar `plan.yml` met een leesidentity; `deploy.yml` draait alleen op `main`; de makelaar geeft een pull request nooit rechten | bewezen | `test_pr_token_becomes_owner_on_production`, `test_headline`, `test_refusals` ("never gets rights") (u), `test_without_approval_and_from_a_pull_request` (i) |
| D02 | Een run noemt een environment die één persoon zelf passeert | Scan M02; herstel zet reviewers, `prevent_self_review`, geen admin-bypass en de branchpolicy `[main]`; de makelaar vraagt die bescherming bij elke aanvraag opnieuw na, en telt een tagpolicy mee als afwijking van `[main]`; de scan telt `protected_branches` als elke branch, want een nieuwe branch onder een jokerregel mag ook | bewezen | `test_access_to_an_environment`, `test_protected_environment_is_no_route`, `test_source_counts_a_tag_policy`, `test_protected_branches_allow_every_branch`, `test_rules_on_lindevoort`, `test_refusals` ("no reviewers", "prevent_self_review", "can_admins_bypass", "not exactly") (u) |
| D03 | Een push naar een eigen branch of tag, of een dispatch, krijgt een token | Scan M03, ook via een bestaande dispatchbare aanroeper van een herbruikbare workflow (M02), met de ref die die aanroeper in `uses` noemt; het subject bevat `job_workflow_ref@refs/heads/main`; de makelaar eist de standaardbranch | bewezen | `test_rules_on_lindevoort`, `test_existing_dispatchable_caller_on_main_is_a_route`, `test_dispatchable_caller_keeps_its_own_ref`, `test_refusals` ("is not the default branch", "Default branch is develop") (u) |
| D04 | Een flexibele FIC met een joker accepteert elke repo of elk event | Poort P01, Policy weigert `claimsMatchingExpression`; de scan rekent bestaande expressies door zoals Entra ID (M04) | bewezen in de evaluator; Azure zelf is A1 | `test_expression_against_claims`, `test_wildcards`, `test_m04_flexible_without_repository_id`, `test_rejected_plan`, `test_deviating_federation_is_denied` ("flexible") (u) |
| D05 | Een repo wordt hernoemd of verwijderd en een ander maakt er een met dezelfde naam | Onveranderlijk subject met ID's; scan M10 en M11; de makelaar toetst `repository_id` en `repository_owner_id` | bewezen | `test_refusals` ("repository_id differs", "repository_owner_id differs"), `test_m11_federation_outside_the_own_organization`, `test_rules_on_lindevoort` (M10), `test_template_waits_for_everything_it_touches`, `test_job_workflow_ref_without_ids_also_waits_for_the_template`, `test_incomplete_usage_check_goes_to_group_v`, `test_only_a_404_means_no_workflows` (u) |
| D06 | Een team schrijft een eigen workflow die met de uitrolidentity federeert | Het subject bevat `job_workflow_ref` van `platform`; poort P07 en Policy laten alleen dat subject toe; de makelaar toetst `job_workflow_ref` | bewezen | `test_refusals` ("not in lindevoort/platform"), `test_federation_only_exactly_as_registered`, `test_fic_parent_known_only_at_apply` (u); demo scenario 6 |
| D07 | Een job op een zelf-gehoste runner, of een onverwachte versie van `deploy.yml` | Het beleid eist een GitHub-hosted runner en kan `deploy_workflow_shas` vastzetten | bewezen | `test_self_hosted_runner_and_workflow_sha` (u) |
| D08 | Een vervalst token, een token voor een andere dienst, of een verlopen token | Handtekening via discovery en JWKS, audience, `exp`, `iat`, `nbf`, verplichte claims (ook `check_run_id`, `sha` en `actor_id`) | bewezen | `test_verifier_requires_issuer_audience_lifetime_and_claims`, `test_http_entry_denies_tokens` (u), `test_other_audience_is_denied`, `test_foreign_key_with_real_kid_is_denied` (i) |

### Goedkeuring omzeilen

| # | Dreiging | Maatregel | Status | Bewijs |
|---|---|---|---|---|
| D09 | De starter keurt zijn eigen uitrol goed, of een codeeragent keurt goed | `prevent_self_review`; de makelaar eist een `approved` van een `User` met een ander ID, zonder `[bot]`, niet in `broker.agents`, en geen `rejected` | gedeeltelijk: `type == User` bewijst geen mens achter het account | `test_refusals` ("No approval", "rejected") (u), `test_without_approval_and_from_a_pull_request` (i); demo scenario 6 |
| D10 | Een herhaalde poging of een tweede job in dezelfde run gebruikt een eerdere goedkeuring | `run_attempt == 1`; het register bindt de eerste job per run en omgeving, ook na intrekken | bewezen | `test_refusals` ("repeated attempt"), `test_register_binds_the_first_job_of_a_run`, `test_granted_and_the_same_job_resumes_the_same_grant`, `test_register_no_resume_after_revoke`, `test_after_revoke_the_same_job_gets_nothing` (u) |
| D11 | Een goedkeuring van uren geleden geeft een volle lease | `expires = started_at + duration`; voorbij is geweigerd | bewezen; of `started_at` voor of na de goedkeuring valt, is A5 | `test_refusals` ("longer than") (u) |
| D12 | Twee runs krijgen tegelijk een lease voor dezelfde identity | Eén actieve uitgifte per identity, in register en in ARM, onder een lock; het register hoort bij één makelaarinstantie; intrekken wacht tot een lopende uitgifte klaar is, en een intrekking vóór de reservering laat het register vastleggen zodat er geen uitgifte meer volgt; concurrency-groep in `deploy.yml` | bewezen voor één instantie; een tweede instantie op hetzelfde register weigert het slot; instanties met elk een eigen register zijn niet afgedekt | `test_concurrent_runs_for_one_identity`, `test_register_concurrent_one_winner`, `test_register_active_counts_only_running_grants`, `test_register_one_broker_instance`, `test_revoke_waits_for_a_running_grant`, `test_revoke_before_the_reservation_makes_the_grant_do_nothing` (u) |

### Meer rechten dan nodig

| # | Dreiging | Maatregel | Status | Bewijs |
|---|---|---|---|---|
| D13 | Een PR wijzigt `access.yaml` om meer rechten te vragen | De makelaar leest het bestand op `head_sha` van een job op `main`; een wijziging moet dus eerst door de review | bewezen | `test_refusals` ("is not in access.yaml"), `test_access_invalid` (u) |
| D14 | Een gemergede `access.yaml` vraagt Owner, een rol buiten de registratie of een scope van een ander team | Het beleid begrenst rol, scope en duur; Owner-gelijke en federatieschrijvende rollen zijn niet uitdeelbaar; elke scope is een canoniek ARM-resource-ID; een werk-identity staat in precies één registratie | bewezen | `test_request_stays_within_the_registration`, `test_policy_refuses_crossed_boundaries` (u); demo scenario 6 |
| D15 | Terraform geeft een werk-identity een vaste rol, of een leesidentity een schrijfrol | Poort P08 | bewezen | `test_standing_role_for_work_identity`, `test_read_identity_outside_its_roles`, `test_principal_through_a_reference_stays_unknown` (u) |
| D16 | De makelaar heeft een fout of wordt overgenomen en deelt Owner uit, of geeft een rol aan een andere principal | ABAC-condities per scope op rol, principal en type; Terraform en Python maken dezelfde conditie; de poort weigert een afwijkende conditie (P03) | gedeeltelijk: in demo en tests dwingt de emulator de conditie af, niet Azure (A3); de makelaar houdt `*/read` en `Microsoft.Resources/deployments/*` op elke uitrolscope | `test_broker_cannot_assign_another_pair`, `test_effective_pairs_are_exactly_the_policy`, `test_condition_over_8_kb_is_refused`, `test_terraform_conditions_equal_python`, `test_rbac_administrator_only_with_the_broker_condition_of_that_scope` (u), `test_abac_denies_owner_even_for_the_broker` (i) |
| D17 | Een test-identity krijgt rechten op productie | Scan M06; poort P05 | bewezen | `test_test_identity_on_production`, `test_rules_on_lindevoort` (u) |
| D18 | Eén identity wordt door meerdere repo's gedeeld | Scan M09; herstelgroep C; het beleid geeft per repo en omgeving een eigen werk-identity | bewezen | `test_rules_on_lindevoort`, `test_remediation_plan` (u) |

### Blijven na de run

| # | Dreiging | Maatregel | Status | Bewijs |
|---|---|---|---|---|
| D19 | Met een lease zet een aanvaller een federatie op een identity en houdt zo toegang na de run | Deployment Contributor heeft `federatedIdentityCredentials/write` en `/delete` als NotActions; identities staan buiten elke uitrolscope; de Policy weigert elke FIC die niet precies in het beleid staat, ook in de subscription van een runtime-identity | bewezen in de evaluator; Azure zelf is A1 | `test_azure_policy_allows_only_the_registered_federation`, `test_runtime_identity_in_another_subscription_falls_under_the_policy`, `test_deviating_federation_is_denied`, `test_subject_belongs_to_exactly_one_identity`, `test_role_catalog` (u) |
| D20 | Met een lease zet een aanvaller compute in de identity-resourcegroep, of koppelt hij een geprivilegieerde identity aan compute | `identity-types-policy`; scan M13 en M14 | gedeeltelijk: binnen de eigen team-RG kan een lease de eigen werk-identity aan compute koppelen; die compute krijgt dan de rechten van een volgende lease | `test_azure_policy_keeps_the_identity_rg_clean`, `test_identities_rg_holds_only_identities`, `test_m13_sees_a_system_assigned_identity`, `test_rules_on_lindevoort` (M13, M14) (u) |
| D21 | Een run crasht of wordt afgebroken en de leases blijven staan | Vervaltijd in de beschrijving; de opruimer is een eigen proces dat alleen Azure leest, met `Role Assignment Reader` op elke subscription; een onleesbare subscription of een 403 stopt hem niet voor de rest, en een container-herstart brengt hem terug | bewezen | `test_cleaner_removes_only_expired_leases`, `test_cleaner_reports_leftovers`, `test_cleaner_continues_when_a_subscription_is_unreadable`, `test_cleaner_continues_after_a_403`, `test_crash_after_the_first_write_keeps_the_reservation` (u), `test_cleaner_as_its_own_process_removes_forgotten_leases` (i) |
| D22 | Een toewijzing mislukt halverwege, of het antwoord van ARM gaat verloren | Teruglezen vóór beslissen; alleen de eigen writes terugdraaien; weigert Azure het terugdraaien, dan blijft de oorspronkelijke fout staan en houdt de reservering de opruimer aan het werk; intrekken alleen voor de eigen uitgifte, met een melding van achterblijvers | bewezen | `test_error_after_the_first_write_rolls_back`, `test_lost_response_after_successful_write`, `test_azure_denies_rollback_the_original_error_remains`, `test_revoke_reports_leftovers`, `test_register_error_on_revoke_is_503_with_reason`, `test_revoke_cleans_up_only_its_own_job`, `test_arm_deleting_what_is_gone_is_no_error_and_get_returns_none` (u), `test_valid_job_receives_rights_and_revokes_them` (i) |
| D23 | Een Azure-token dat binnen de lease is uitgegeven, blijft geldig na intrekken | Korte duur per aanvraag | buiten scope: Azure trekt een uitgegeven token niet in | |

### Wijzigingen buiten de lagen om

| # | Dreiging | Maatregel | Status | Bewijs |
|---|---|---|---|---|
| D24 | De uitrolworkflow in `platform` wordt aangepast | Twee goedkeuringen op `platform/main`; scan M15 toetst het contract; optioneel `deploy_workflow_shas` | bewezen voor het contract; de review is organisatorisch | `test_m15_deploy_workflow_outside_the_contract`, `test_after_remediation_only_remaining_findings`, `test_self_hosted_runner_and_workflow_sha` (u); demo scenario 6 |
| D25 | Iemand zet de bescherming van een environment uit, of zet het subjectsjabloon terug | De makelaar leest de bescherming bij elke aanvraag; een teruggezet sjabloon past niet meer op de FIC (faalt gesloten); detectie `github-protection.kql` en een geplande API-controle | gedeeltelijk: GitHub logt geen event voor het sjabloon en de branchpolicy; de query is niet tegen echte data gedraaid (A7) | `test_refusals` (bescherming), `test_github_emulator_shows_the_state_before_or_after_remediation` (u) |
| D26 | Een beheerder wijst buiten de makelaar om een rol toe, of schrijft een FIC zonder PIM | PIM-beheerpad; detecties `role-assignment-outside-broker.kql` en `federation-outside-pim.kql`; de Policy weigert ook via portal en `az`; de FIC-query telt een wijziging alleen als gedekt binnen een verleende PIM-activering (status Provisioned of de PIM-gebeurtenis na goedkeuring; persoon, beheerrol, scope, gevraagde duur), en meldt bij twijfel | gedeeltelijk: wie Owner heeft, kan de Policy zelf wijzigen; de queries zijn niet tegen echte data gedraaid (A7) | `test_azure_policy_allows_only_the_registered_federation` (u) |
| D27 | Tokens en geheimen lekken via debuglogging | Scan M08; de workflows maskeren het OIDC-token | gedeeltelijk: de scan ziet `TF_LOG` op debug of trace en `ACTIONS_STEP_DEBUG` in workflows, niet als repo-variabele of geheim | `test_debug_logging` (u) |

### Geheimen en verantwoordelijkheid in Entra ID

| # | Dreiging | Maatregel | Status | Bewijs |
|---|---|---|---|---|
| D32 | Een client secret of certificaat van een app lekt, of blijft staan lang nadat iemand het nodig had | Scan M17 voor secrets met een looptijd van 12 maanden of meer waar een federatie kan, M16 voor wat verlopen is of bijna verloopt; wat niet te lezen is, staat als niet geverifieerd in het rapport | gedeeltelijk: de scan ziet de datums, niet of een secret gelekt is of nog gebruikt wordt, en het herstelplan wijzigt geen app registrations | `test_m16_expired_or_about_to_expire`, `test_m17_only_a_long_lived_secret_on_an_app_registration`, `test_unreadable_never_counts_as_safe`, `test_collect_apps_reads_metadata_only` (u) |
| D33 | Een app of AI-agent waar niemand voor instaat, houdt zijn toegang | Scan M18 voor apps zonder eigenaar, M19 voor agent-identities en blueprints zonder sponsor | gedeeltelijk: een aantal boven nul toont niet dat de eigenaar er nog werkt of ervan weet | `test_m18_the_registration_answers_for_its_own_service_principal`, `test_m19_blueprint_and_agent_need_a_sponsor`, `test_collect_without_access_to_agent_identities`, `test_coverage_names_what_was_not_collected` (u) |

### Buiten scope

| # | Dreiging | Waarom |
|---|---|---|
| D28 | Binnen een lease draait alle code van de job met de rechten van de lease | Azure RBAC kent geen isolatie per run; de lease is kort en smal, de code is gereviewd op `main` |
| D29 | De makelaar is niet bereikbaar | De uitrol krijgt geen rechten en stopt (faalt gesloten); beschikbaarheid hoort bij de inrichting |
| D30 | Een reviewer keurt een kwaadaardige uitrol goed | De review blijft een menselijke controle; de makelaar bewijst alleen dat een tweede account goedkeurde |
| D31 | Laterale routes binnen de rollen die een lease geeft: AcrPush van een test-identity naar het dataplane, Key Vault Secrets User naar geheimen | M07 en M06 maken ze zichtbaar; het dataplane valt buiten deze repo |

## OWASP Non-Human Identities Top 10 (2025)

| Risico | Wat deze repo doet | Status |
|---|---|---|
| NHI1 Improper Offboarding | Leases verlopen per run; de opruimer haalt achterblijvers weg; uitgefaseerde registraties blijven alleen verwijderbaar; M11 vindt federaties naar repo's die niet meer bestaan; M16 vindt apps met verlopen credentials, M18 en M19 apps en agents zonder eigenaar of sponsor | gedeeltelijk: de scan ziet niet aan aanmeldingen of een identity nog gebruikt wordt |
| NHI2 Secret Leakage | De pipelines hebben geen geheimen, alleen federatie. M08 voor debuglogging, M17 voor secrets op apps die zonder kunnen | gedeeltelijk (D27, D32) |
| NHI3 Vulnerable Third-Party NHI | Codeeragents en GitHub Apps tellen mee in het kerncijfer; een bot telt nooit als goedkeurder; M11 meldt federaties naar een andere organisatie; M18 meldt een applicatie uit een andere tenant zonder eigenaar | bewezen voor GitHub (D01, D09); gedeeltelijk voor applicaties van buiten |
| NHI4 Insecure Authentication | Federatie zonder geheim, op een onveranderlijk subject met `job_workflow_ref`; de makelaar toetst ID's en de job zelf | bewezen (D01 tot en met D08) |
| NHI5 Overprivileged NHI | Werk-identities hebben geen vaste rol (P08); leases binnen het beleid; ABAC op de makelaar; Deployment Contributor zonder federatierechten | bewezen (D14, D15, D19); gedeeltelijk voor D16 |
| NHI6 Insecure Cloud Deployment Configurations | De kern van de repo: open federaties in CI/CD vinden (scan), herstellen (herstelplan), tegenhouden (poort en Policy) en bewaken (detectie) | bewezen in de evaluator en emulators; Azure en GitHub zelf zijn A1 tot en met A7 |
| NHI7 Long-Lived Secrets | De pipelines hebben geen geheimen; tokens leven minuten, leases hooguit `max_duration_minutes`; M17 vindt langlevende client secrets op app registrations | bewezen voor de pipelines (D21), gedeeltelijk voor apps (D32); D23 blijft |
| NHI8 Environment Isolation | M06 en P05: geen test-identity op productie; identities in een eigen resourcegroep; scopes per repo in het beleid | bewezen (D17), gedeeltelijk voor D20 |
| NHI9 NHI Reuse | M09; één werk-identity per repo en omgeving; één FIC per identity | bewezen (D18) |
| NHI10 Human Use of NHI | De werk-identity heeft alleen een federatie met het centrale subject en geen vaste rol; een mens kan er niets mee | gedeeltelijk: een beheerder met PIM-Owner kan een FIC toevoegen; D26 maakt dat zichtbaar |

## Waarom dit ook over AI-agents gaat

Een codeeragent met schrijfrechten is in dit model een schrijver zoals elke andere, alleen sneller
en makkelijker om te sturen. Een prompt-injectie in een issue, een afhankelijkheid of een
webpagina laat de agent een workflow wijzigen of een pull request openen. Anthropic schrijft dat
geen enkele verdedigingslaag prompt-injectie volledig tegenhoudt, en dat het ertoe doet welke
rechten en omgevingen een agent krijgt
([Trustworthy agents in practice](https://www.anthropic.com/research/trustworthy-agents)).

Daarom begrenst deze repo de schade buiten de agent. Een run die een agent start, krijgt geen
identity met rechten zonder goedkeuring door een tweede mens (D01, D09). Een agent in
`broker.agents` of met `[bot]` telt nooit als goedkeurder. Ook een gemergede wijziging van een
agent komt niet verder dan wat het beleid voor die repo toestaat (D14). En een agent met een eigen
identity in Entra Agent ID heeft een sponsor nodig, iemand die ervoor instaat (D33).
