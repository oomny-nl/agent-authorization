# Ontwerp

[English](DESIGN.md)

Deze repo dwingt één patroon af: een pipeline-identity in Azure is alleen te bereiken vanuit de
centrale uitrolworkflow, op de standaardbranch, na goedkeuring door een tweede mens. Die identity
heeft zelf geen rechten. Per goedgekeurde job krijgt hij een lease met een vervaltijd. Elke laag
staat los van de andere, zodat een fout in één laag nog niet tot Owner leidt.

| Laag | Waar | Wat hij tegenhoudt |
|---|---|---|
| Centrale workflows | `lindevoort/platform`: `deploy.yml`, `plan.yml` | een eigen workflow, een andere branch of een pull request met een uitrolidentity |
| Exact subject | één FIC per identity, onveranderlijk subject met `job_workflow_ref` | een hernoemde repo, een andere repo, een andere environment |
| Azure Policy | `terraform/policies/*.json`, Deny op de subscription | elke andere federatie, ook via `az` of de portal; compute naast de identities |
| Makelaar | `authorization broker` | een run zonder goedkeuring van een ander mens, een herhaalde poging, rechten buiten het beleid |
| ABAC-conditie | op de toewijzing van de makelaar, per scope | een makelaar die Owner of een ander paar (principal, rol) toewijst |
| Opruimer | `authorization cleanup`, eigen proces | leases die na uitval van runner of makelaar blijven staan |
| Poort | `authorization gate` op `terraform show -json` | een plan dat een van bovenstaande lagen ondermijnt |
| Scan en herstel | `authorization collect`, `scan`, `remediate` | de bestaande open routes in een tenant |
| Detectie | `docs/detection/*.kql` | wijzigingen buiten de lagen om, achteraf zichtbaar |

Waar de keuzes vandaan komen, staat in [§12](#12-bronnen).

## 1. Hoe Entra ID een GitHub-token inwisselt

Een workflow met `permissions: id-token: write` krijgt een OIDC-token van GitHub. `azure/login`
stuurt dat naar Entra ID met de client-id van een managed identity. Entra ID zoekt op die identity
een federated identity credential (FIC) waarvan issuer, audience en subject precies overeenkomen,
en geeft een token van de identity terug. Alles wat die identity mag, mag de workflow dan ook.

Zonder aanpassing hangt het subject af van het event en de job:

| Run | `sub` |
|---|---|
| job met `environment: X`, elk event | `repo:org/app:environment:X` |
| pull request, zonder environment | `repo:org/app:pull_request` |
| push of dispatch op branch B, zonder environment | `repo:org/app:ref:refs/heads/B` |
| tag T, zonder environment | `repo:org/app:ref:refs/tags/T` |

Het environment-subject bevat geen event en geen branch. Een PR-job die een environment noemt,
krijgt hetzelfde subject als een uitrol vanaf `main`. De FIC bewijst dus niets over goedkeuring;
die zit in GitHub (environment-bescherming) en, in dit patroon, bij de makelaar.

Twee instellingen maken het subject sterker. De organisatie zet `use_immutable_subject: true`,
waarmee het repo-segment de ID's krijgt (`repo:org@42/app@7001:...`); een repo van na 15 juli 2026
krijgt dat standaard (gemeten op 21-10-2026). Per repo zet een sjabloon welke claims in het
subject staan:

```http
PUT /orgs/lindevoort/actions/oidc/customization/sub
{"use_immutable_subject": true, "include_claim_keys": ["repo", "context", "job_workflow_ref"]}

PUT /repos/lindevoort/permits-api/actions/oidc/customization/sub
{"use_default": false, "include_claim_keys": ["repo", "context", "job_workflow_ref"]}
```

`job_workflow_ref` is het pad en de ref van de workflow waarin de job draait. Bij een job in een
herbruikbare workflow is dat de herbruikbare workflow met de ref waaronder hij is aangeroepen,
niet de workflow van de aanroeper (gemeten op 21-10-2026, en zo beschreven door GitHub).

## 2. Het patroon

### 2.1 Alle Azure-toegang loopt via centrale workflows

`lindevoort/platform` heeft twee herbruikbare workflows. Teamrepo's roepen ze aan; een workflow
in een teamrepo kan met geen enkele identity federeren.

| Workflow | Wanneer | Identity | Subject |
|---|---|---|---|
| `deploy.yml@main` | push of dispatch op `main`, per omgeving | werk-identity van repo en omgeving, zonder vaste rol | `repo:lindevoort@4242001/permits-api@7001:environment:production:job_workflow_ref:lindevoort/platform/.github/workflows/deploy.yml@refs/heads/main` |
| `plan.yml@main` | pull request | leesidentity van de repo, alleen leesrollen | `repo:lindevoort@4242001/permits-api@7001:pull_request:job_workflow_ref:lindevoort/platform/.github/workflows/plan.yml@refs/heads/main` |

Elke identity heeft precies één FIC, op precies dat subject. Nergens een flexibele FIC
(`claimsMatchingExpression`): de poort weigert ze (P01) en de Policy weigert ze. De scan blijft
bestaande expressies wel doorrekenen (M04).

De workflows staan in [examples/lindevoort/workflows/platform/](../examples/lindevoort/workflows/platform/).
Wijzigen vraagt twee onafhankelijke goedkeuringen op `platform/main`, waarvan minstens één van
een code owner. CODEOWNERS met meerdere teams garandeert geen review per team; functiescheiding
tussen platform en security is een organisatorische eis die GitHub niet afdwingt.

### 2.2 Wat een pull request tegenhoudt

Een PR die `deploy.yml@main` aanroept, krijgt hetzelfde environment-subject als een uitrol. Drie
dingen houden hem tegen, elk onafhankelijk van de andere:

1. `deploy.yml` heeft op de job `if: github.ref == 'refs/heads/main' &&` event `push` of
   `workflow_dispatch`. De aanroeper kan dat niet wijzigen: de workflow komt van `platform@main`.
2. De environment staat alleen de standaardbranch toe en vereist een reviewer met
   `prevent_self_review`, zonder admin-bypass.
3. De werk-identity heeft geen vaste rechten. Rechten komen alleen van de makelaar, en die weigert
   elk event buiten `push` en `workflow_dispatch`, ook als 1 en 2 zijn uitgezet.

### 2.3 Het contract van `deploy.yml` (M15)

De scan toetst het platformbestand aan dit contract:

- precies één job, met `environment: ${{ inputs.environment }}` op die job (een aanroepende job kan
  het keyword niet dragen);
- de enige input is `environment`, en de `if` beperkt die tot een vaste, niet-lege lijst omgevingen
  (of die lijst gelijk is aan het beleid, toetst de makelaar bij elke aanvraag, niet de scan);
- `concurrency: deploy-${{ github.repository }}-${{ inputs.environment }}` zonder annuleren;
- de eerste stap vraagt de lease aan, vóór elke checkout; daarna `azure/login` met de client-id uit
  het antwoord van de makelaar; daarna `actions/checkout` op `github.sha`;
- alle actions op een commit-sha gepind, geen `continue-on-error`;
- intrekken met `if: always()`.

Restrisico: binnen een lease draait alle code van die job, dus de uitrolcode van het team op die
sha, met de rechten van de lease. Azure RBAC kent geen isolatie per run. Een al uitgegeven
Azure-token blijft na het intrekken geldig tot zijn eigen vervaltijd.

## 3. Inrichting in Azure

### 3.1 Waar de identities staan

Alle werk- en leesidentities staan in `rg-identities`, de makelaar in `rg-broker`. Geen van
beide valt binnen een uitrolscope:

- `central_policy.load` weigert een registratie (uitrol of lezen) met een scope binnen of boven een
  van die resourcegroepen;
- poortregel P06 weigert een plan dat een geregistreerde identity ergens anders zet;
- de Policy `identity-types-policy` staat in die twee resourcegroepen alleen
  `Microsoft.ManagedIdentity/userAssignedIdentities` en hun FIC's toe. Wie daar compute maakt om
  er een identity aan te hangen, krijgt een Deny.

Er is geen lease op deze resourcegroepen, ook niet voor het platformteam. Ze worden alleen via het
PIM-beheerpad gewijzigd (§3.5).

### 3.2 Rollen

`Deployment Contributor` is Contributor met twee extra NotActions:
`federatedIdentityCredentials/write` en `/delete`. Daarmee kan een lease geen federatie toevoegen
op een identity en die identity zo overnemen. De NotActions van Contributor zelf
(`Microsoft.Authorization/*/Write` en `*/Delete`, `elevateAccess/Action` en zeven andere) blijven
staan; ze zijn op 21-10-2026 uit `az role definition list` overgenomen. `assign/action` blijft
toegestaan, omdat een app zijn eigen runtime-identity moet kunnen krijgen; het risico daarvan
bewaakt M13.

`roles.py` rekent effectieve rechten uit als Actions min NotActions, met de jokersemantiek van
Azure (hoofdletterongevoelig, `*` over segmenten heen). Owner-gelijk is een rol die
`roleAssignments/write`, `roleDefinitions/write` of Policy-beheer (`policyAssignments/write` en
`/delete`, `policyExemptions/write`, `policyDefinitions/write`) geeft: wie die heeft, kan het
Policy-vangnet op die scope uitzetten. Namen en GUID's worden vóór elke controle naar GUID
genormaliseerd.

### 3.3 Azure Policy

Twee eigen definities in `terraform/policies/`, met effect Deny:

- `fic-policy` op elke subscription met een geregistreerde identity, ook die van een
  runtime-identity. Een FIC mag alleen als de sleutel
  `toLower(<identity-resource-id>)|<issuer>|<subject>` in de parameter `allowedFederations`
  staat, als `audiences` precies `["api://AzureADTokenExchange"]` is, en als er geen
  `claimsMatchingExpression` is. De sleutel bevat de parent-identity (`field('fullName')` is
  `<identity>/<fic>`), dus het subject van repo A op de identity van repo B wordt geweigerd. De
  makelaar heeft geen sleutel: elke FIC op `id-broker` wordt geweigerd.
- `identity-types-policy` op `rg-identities` en `rg-broker` (§3.1).

De ingebouwde preview-definities voor FIC's (`2571b7c3`, toegestane issuertypen, en `fd1a8e20`,
GitHub-repo-eigenaren) gebruiken we bewust niet: ze toetsen issuer of eigenaar, niet het volledige
subject per identity, en laten een andere repo van dezelfde eigenaar of een extra audience door.
De eigen regel dekt beide en meer; wie ze toch wil, kan ze er op Audit naast zetten.

`in` en `notIn` vergelijken in Azure Policy hoofdletterongevoelig; daarom gebruikt de regel
`contains()` uit de ARM-templatefuncties, die hoofdlettergevoelig is. Alleen het resource-ID wordt
genormaliseerd, omdat ARM-ID's hoofdletterongevoelig zijn. Entra vergelijkt issuer en subject exact;
een FIC met `refs/heads/Main` is een andere federatie en wordt dus geweigerd. Het teken `|` mag niet
in een geregistreerde issuer of een geregistreerd subject staan (`central_policy.load`), zodat een
sleutel niet door verschuiving kan samenvallen met een andere.

De parameter komt uit `authorization policy federations policy.yaml`. Runtime-federaties (AKS
workload identity) staan als `runtime` in het beleid, met hun eigen issuer en subject, op een eigen
runtime-identity; zonder registratie weigert de Policy ze. Breng ze eerst in kaart en zet de Policy
eerst op Audit, dan op Deny.

`src/authorization/azure_policy.py` evalueert precies deze JSON, inclusief parameters en de
toewijzingssemantiek (scope, `notScopes`, effect). Een onbekende constructie is een fout, geen
`false`. Dat toetst de betekenis zoals deze evaluator haar leest; of Azure haar net zo evalueert,
is acceptatietest A1 (§10). FIC's op app registrations zijn geen ARM-resource en vallen buiten de
Policy.

### 3.4 De makelaar en zijn ABAC-condities

De makelaar heeft geen schrijfrechten op resources. Wel geeft Role Based Access Control
Administrator ook `*/read` en `Microsoft.Resources/deployments/*` op elke uitrolscope: de makelaar
kan daar alles lezen en een ARM-deployment starten, die alleen doet wat de makelaar zelf mag (de
roltoewijzingen uit de conditie). Dat restrecht staat bij D16. Per scope uit het beleid heeft hij
één toewijzing van Role Based Access Control Administrator met een ABAC-conditie (versie 2.0).
Azure staat per principal, rol en scope maar één toewijzing toe; daarom staan alle registraties op
een scope in dezelfde conditie. Schrijven toetst de nieuwe toewijzing (`@Request`), verwijderen de
bestaande (`@Resource`):

```text
((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR
 ((@Request[...:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {<rollen van deze scope>}
   AND @Request[...:PrincipalId] ForAnyOfAnyValues:GuidEquals {<werk-identities van deze scope>}
   AND @Request[...:PrincipalType] ForAnyOfAnyValues:StringEqualsIgnoreCase {'ServicePrincipal'})))
AND
((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})) OR
 ((@Resource[...:RoleDefinitionId] ... AND @Resource[...:PrincipalId] ... AND ...)))
```

Registraties met verschillende rolsets op dezelfde scope worden aparte groepen, met `OR` ertussen.
Een test rekent alle paren (principal, rol, scope) uit die de condities samen toestaan, inclusief
overerving naar onderliggende scopes, en eist dat die gelijk zijn aan de geregistreerde paren. Hij
bewaakt ook de lengte: een conditie hooguit 8 KB, een beschrijving hooguit 512 tekens (Azure
staat 2.048 toe; 512 is onze eigen grens).

`abac.condition` maakt de conditie in Python, `local.conditions` in `terraform/broker.tf` in
Terraform; `tests/test_terraform.py` vergelijkt ze per scope letterlijk via `terraform console`.
`abac.recognize` leest een bestaande conditie terug. De scan laat een conditie alleen als
vrijstelling gelden als de houder de makelaar is (`--policy`), de rol buiten roltoewijzingen geen
Owner-gelijke actie heeft (`roles.only_manages_assignments`), hij de conditie exact herkent en de
rollen erin niet Owner-gelijk zijn; elke andere conditie is M05 met de uitleg dat hij handmatig moet
worden getoetst.

Een registratie die weggaat terwijl er nog leases kunnen staan, komt in `retired` met
`{scope, principal_id, roles}`. Die tuples staan alleen in het verwijderdeel van de conditie.
Een tuple mag uit het beleid zodra `authorization cleanup --check <scope>` nul leases telt.

Daarnaast heeft de makelaar op elke subscription uit het beleid de custom rol `Role Assignment
Reader` met alleen `Microsoft.Authorization/roleAssignments/read`, zodat de opruimer ook leases ziet
op scopes waar de makelaar geen toewijzing meer heeft. Reader zou hem alle resources laten lezen.

### 3.5 Het PIM-beheerpad

Identities, FIC's, de Policy-parameter, de makelaarscondities en de makelaar zelf vragen schrijven
op Owner-niveau. Dat gaat nooit via een pipeline met een vaste Owner, en nooit via een lease:

1. een PR op het beleid of de platform-Terraform, met twee goedkeuringen;
2. `terraform plan` via `plan.yml` met de leesidentity;
3. de apply door een platformbeheerder na PIM-activering van Owner op `rg-identities`,
   `rg-broker` of de subscription, met goedkeuring door een tweede beheerder, hooguit 1 uur;
4. controle achteraf met de detecties uit §9.

Een nieuwe repo onboarden is dus: identity en FIC (PIM), Policy-parameter (PIM), registratie in het
beleid, makelaarsconditie (PIM). Hetzelfde pad is het break-glass-pad als de makelaar uitvalt; er
blijft geen vaste Owner "voor noodgevallen" staan.

PIM-toewijzingen met een eindtijd zijn getoetst als vervanging van de leases en verworpen: delegatie
met condities werkt niet via PIM voor custom rollen (Microsoft Learn, "Delegate Azure access
management", Known issues), en de makelaar deelt juist de custom rol Deployment Contributor uit.

## 4. De scan

`authorization collect` haalt het tenantbeeld op, alleen lezend: met `az` (Resource Graph:
identities, FIC's, roltoewijzingen, roldefinities, koppelingen van identities aan compute) en met
`gh` (repo's, ID's, standaardbranches, environments met reviewers en branchpolicy, rulesets,
schrijvers inclusief teamleden en admins, workflows, subjectsjablonen). Met `--apps` ook app
registrations, service principals en agent-identities via Microsoft Graph (§4.1).

Resource Graph wordt bevraagd met `authorizationScopeFilter` op `AtScopeAboveAndBelow`. Standaard
geeft het geen roldefinities terug en laat het toewijzingen op een managementgroep of de root weg,
zodat een geërfde Owner onzichtbaar blijft (gemeten op 25 december 2026). Zulke toewijzingen
overleven ook het abonnement van een managed identity. Een service principal die wel een rol heeft
maar bij geen identity, resource of app past, staat daarom met haar ID in de dekking van de scan.

`federation.routes` maakt per repo alle runs die een schrijver zonder review kan starten: een pull
request vanuit elke bestaande workflow en vanuit een nieuwe, een push naar een eigen branch of tag,
een push naar de standaardbranch als daar geen review op staat, een dispatch, en elk van die runs
met elke environment die hij zonder tweede persoon in komt. `dynamic` (onder meer Dependabot)
staat apart, omdat een schrijver dat event niet zelf kiest. Voor elke run berekent hij de claims
zoals GitHub ze uitgeeft, ook met sjabloon en onveranderlijk subject; `federation.accepts`
toetst ze tegen elke FIC zoals Entra dat doet, inclusief flexibele expressies.

Het kerncijfer telt per actor de mensen en agents met schrijfrechten die zo een identity met een
Owner-gelijke rol op productie bereiken. Een login op `[bot]` telt als agent. Een admin-bypass telt
alleen voor admins. Wat niet te verifiëren is (een workflow die niet te ontleden is, een repo
zonder leesrechten, app registrations zonder `--apps`), staat naast het kerncijfer en telt nooit
als nul.

| Regel | Bevinding | Ernst |
|---|---|---|
| M01 | Pull request krijgt een token voor deze identity | kritiek bij een Owner-gelijke rol op productie, hoog bij een andere rol op productie, anders midden |
| M02 | Environment die één persoon zelf passeert, geeft een token | idem |
| M03 | Branch, tag of dispatch zonder verplichte review geeft een token | idem |
| M04 | Flexibele federatie zonder `repository_id` of `repository_owner_id` | hoog |
| M05 | Vaste Owner-gelijke rol | kritiek op productie, anders hoog |
| M06 | Test-identity met een rol op productie | hoog |
| M07 | Rol waarmee sleutels buiten Entra ID om uit te lezen zijn | hoog op productie, anders midden |
| M08 | Debuglogging in een workflow | hoog |
| M09 | Eén identity voor meerdere repo's | volgt de identity |
| M10 | Federatie op een naamgebaseerd subject (een repo-naam is herbruikbaar) | hoog bij een geprivilegieerde rol, anders midden |
| M11 | Federatie die niet bij een repo van de eigen organisatie hoort: `detached`, `id-mismatch`, `external-owner` of `unverifiable` | kritiek bij een Owner-gelijke rol op productie, anders hoog |
| M12 | Pipeline-identity in een scope waar een ander schrijfrechten heeft | hoog |
| M13 | Identity aan compute in een uitrolscope, met rechten buiten die scope (een lease op die scope is code-uitvoering als die identity) | kritiek bij Owner-gelijk, anders hoog |
| M14 | Federatieschrijver (`federatedIdentityCredentials/write`) of koppelaar (`assign/action`) op een scope met een geprivilegieerde identity | kritiek voor schrijvers, hoog voor koppelaars |
| M15 | Herbruikbare uitrolworkflow wijkt af van het contract (§2.3) | kritiek als een vertrouwende identity Owner-gelijk is op productie, anders hoog (de makelaar toetst event en ref nog zelf) |
| M16 | Client secret of certificaat dat verlopen is of binnen 30 dagen verloopt | midden |
| M17 | Client secret met een looptijd van 12 maanden of meer op een app registration, waar een federatie kan | volgt de rollen van de app: kritiek, hoog of midden |
| M18 | App registration zonder eigenaar, of een service principal van een applicatie uit een andere tenant zonder eigenaar | midden |
| M19 | Microsoft Entra Agent ID-identity of blueprint zonder sponsor | hoog |

Een ongeldige expressie in een FIC stopt de scan met de positie van de fout; een stille aanname
zou daar een route missen. M13 ziet koppelingen via ARM (`identity.userAssignedIdentities`,
system-assigned `principalId`), niet via het dataplane (AKS workload identity).

### 4.1 App registrations, service principals en agent-identities

M16 tot en met M19 kijken niet naar een route vanuit GitHub, maar naar wat in Entra ID achterblijft:
een secret dat niemand vervangt, een app waar niemand voor instaat, een agent zonder sponsor.
`collect --apps` leest dat met `GET`-aanroepen op Microsoft Graph v1.0 (documentatie gelezen op
25-12-2026):

| Aanroep | Gebruikte eigenschappen | Minste rechten volgens de documentatie |
|---|---|---|
| [`/applications`](https://learn.microsoft.com/en-us/graph/api/application-list) | `id`, `appId`, `displayName`, `passwordCredentials`, `keyCredentials`, en `@odata.type` om een blueprint te herkennen | `Application.Read.All` |
| [`/applications/{id}/federatedIdentityCredentials`](https://learn.microsoft.com/en-us/graph/api/application-list-federatedidentitycredentials) | de federaties, zoals voorheen | `Application.Read.All` |
| [`/applications/{id}/owners`](https://learn.microsoft.com/en-us/graph/api/application-list-owners) | het aantal | `Application.Read.All` |
| [`/servicePrincipals`](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list) | dezelfde als bij applicaties, plus `servicePrincipalType` | `Application.Read.All` |
| [`/servicePrincipals/{id}/owners`](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-owners) | het aantal | `Application.Read.All` |
| [`/applications/{id}/microsoft.graph.agentIdentityBlueprint/sponsors`](https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list-sponsors) | het aantal | `Application.Read.All` |
| [`/servicePrincipals/microsoft.graph.agentIdentity`](https://learn.microsoft.com/en-us/graph/api/agentidentity-list) | `id`, `displayName` | `AgentIdentity.Read.All` |
| [`/servicePrincipals/{id}/microsoft.graph.agentIdentity/sponsors`](https://learn.microsoft.com/en-us/graph/api/agentidentity-list-sponsors) | het aantal | `AgentIdentity.ReadWrite.All` (een schrijfrecht; niet aangevraagd) |

- **Alleen metadata.** Van een secret of certificaat bewaart het tenantbeeld de soort, de naam (of
  de `keyId`) en de begin- en einddatum, uit een gesloten lijst velden. `hint` (de eerste drie
  tekens van een secret), `secretText` en `key` komen nooit in het tenantbeeld; een test bewaakt
  dat. Van eigenaren en sponsors staat er alleen het aantal, niet de namen.
- **Onbekend is niet veilig.** Een lijst die niet te lezen is, blijft `None`. De scan geeft dan één
  bevinding per regel met de namen van de objecten die hij niet kon beoordelen, en het rapport zet
  het aantal naast het kerncijfer. Hetzelfde geldt voor een credential zonder begin- of einddatum.
  Voor de sponsors van agent-identities is dat met alleen leesrechten de normale uitkomst, zolang de
  documentatie daar geen leesrecht voor noemt.
- **Grenzen.** Microsoft raadt voor een client secret een looptijd van minder dan 12 maanden aan, en
  raadt client secrets in productie af
  ([bron](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials)); dat is
  de grens van M17. De 30 dagen van M16 zijn onze eigen keuze. Beide worden vergeleken met de
  `timestamp` van het tenantbeeld, niet met de klok.
- **Waar een federatie kan.** Een federatie hoort op een app registration van de eigen tenant. M17
  kijkt daarom naar app registrations en blueprints, niet naar een service principal van een
  applicatie uit een andere tenant. Of de workload een OIDC-issuer heeft, ziet de scan niet; het
  advies noemt daarom ook een certificaat of een korter secret.
- **Eigenaren.** Bij een eigen service principal is de app registration leidend. Microsoft raadt
  twee eigenaren aan per [app
  registration](https://learn.microsoft.com/en-us/graph/api/resources/application) en [service
  principal](https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal); de scan meldt
  alleen het geval dat er geen enkele is. Bij agent-identities en blueprints is een eigenaar
  optioneel en [een sponsor
  verplicht](https://learn.microsoft.com/en-us/entra/agent-id/agent-owners-sponsors-managers).
- **Selectie.** Een service principal staat in het tenantbeeld als hij een eigen credential heeft,
  of als hij bij een applicatie uit een andere tenant hoort en hier een Azure-rol heeft. Hoeveel
  andere applicaties van buiten er zijn, staat bij de dekking.

Deze regels geven alleen advies; het herstelplan (§5) wijzigt geen app registrations. App
registrations met een FIC doen daarnaast mee in de routes hierboven, zoals voorheen.

## 5. Het herstelplan

`authorization remediate` deelt elke identity met een bevinding in één groep in, en geeft per groep
gestructureerde operaties (`RemoveFederation`, `RemoveAssignment`, `ProtectEnvironment`,
`SetSubjectTemplate`, `AddFederation`). Wat het plan noemt, is precies wat uitgevoerd wordt.

| Groep | Wanneer | Wat |
|---|---|---|
| V | het gebruik is niet volledig onderzocht: een workflow met `id-token: write` zonder herkende login, of een aanroep van een herbruikbare workflow in een andere repo | eerst verifiëren; niets weghalen |
| A | binnen de onderzochte dekking gebruikt niets de identity | open federaties en vaste Owner direct weg |
| B | een workflow leunt erop | eerst omzetten: een PR-workflow naar `plan.yml` met een leesidentity, een uitrol naar `deploy.yml` met de makelaar; dan de oude federatie en de vaste rol weg |
| C | de identity hoort bij een ander team, of de federatie is losgekoppeld | handmatig door de eigenaar |
| M | de federatie moet naar het onveranderlijke, centrale subject | migreren zonder onderbreking |

Migratie (groep M), per FIC:

1. de Policy-parameter krijgt het nieuwe subject (PIM-pad);
2. de nieuwe FIC naast de oude (een identity heeft hooguit 20 FIC's);
3. het subjectsjabloon van de repo omzetten;
4. één groene run, en het `sub` uit dat token vergelijken met de nieuwe FIC;
5. de oude FIC weg, daarna de parameter opschonen.

Het sjabloon geldt voor de hele repo. Vóór het omzetten zoekt het plan daarom elke federatie op
het oude subject van die repo die het plan niet zelf vervangt of verwijdert, ook buiten het beleid,
en elke job met `id-token: write` zonder herleidbare login (`remediation._after_template`). Vindt
het er één, dan gaat het sjabloon niet om en wordt het groep V. Daarna volgen de repo-instellingen:
reviewers met `prevent_self_review` en zonder admin-bypass op elke environment, alleen de
standaardbranch. De verificatiestappen staan in `remediation.VERIFICATION`, waaronder een terugblik
in de aanmeldlogboeken van de identity: is er de afgelopen 90 dagen met een PR-subject ingelogd, dan
is het een incident en geen opruimklus.

## 6. De poort

De poort draait na `terraform plan` en vóór de apply, op `terraform show -json`. De geplande
eindtoestand (`planned_values`) is leidend; `prior_state` en data sources vullen alleen aan.

| Regel | Weigering |
|---|---|
| P01 | Een flexibele federatie (`claimsMatchingExpression`), welke vorm ook |
| P03 | Een vaste rol uit `standing_roles.forbidden` (Owner, User Access Administrator), een makelaarsconditie die afwijkt van wat het beleid voor die scope maakt, of een makelaarsconditie op een andere houder dan de makelaar of op een rol die meer kan dan roltoewijzingen beheren |
| P04 | Een rol uit `standing_roles.only_with_condition` (RBAC Administrator) zonder conditie |
| P05 | Een identity met een andere `environment` dan production krijgt een rol op productie |
| P06 | Een geregistreerde identity buiten `rg-identities` |
| P07 | Een federatie die niet precies (identity, issuer, subject) uit het beleid is, of een andere audience |
| P08 | Een vaste rol voor een werk-identity, of een leesidentity met een rol buiten haar registratie |
| E2 | Pas bij de apply bekend (`after_unknown`): subject, issuer, audiences, parent-identity, principal, roldefinitie, scope of conditie |
| E3 | Een principal met een schrijfrol die niet te classificeren is |
| W01 | Waarschuwing: `principal_type` ontbreekt |
| W02 | Waarschuwing: het tenantbeeld heeft een tijdstip; een snapshot bewijst geen actuele bescherming |

Een toewijzing wordt aan zijn identity gekoppeld via de bekende `principal_id`, een federatie via
het bekende resource-ID van haar parent. Een verwijzing in `configuration` bewijst die waarde niet
(een `try()` of `replace()` kan naar iets anders uitkomen), dus een principal of parent die pas bij
de apply bekend is, geeft altijd E2. Een nieuwe identity met federatie of rol gaat daarom in twee
applies: eerst de identity, daarna de FIC en de toewijzing. Dat geldt ook voor de eerste uitrol
van de makelaar zelf: zonder bekende principal is ze voor de poort niet van een lookalike te
onderscheiden, en geeft haar makelaarsconditie E2 (P03 zodra de principal bekend is maar niet de
makelaar). Een federatie met een onbekende parent waarvan issuer en subject nergens in het beleid
staan, krijgt meteen P07: die past bij geen enkele identity. De poort werkt alleen in Terraform; de
Policy werkt ook daarbuiten. Een goedgekeurd plan geeft geen uitzondering op de Policy.

## 7. De makelaar

### 7.1 Aanvraag

Het team beschrijft in `.github/access.yaml` wat een uitrol nodig heeft. De makelaar leest dat
bestand op de commit van de job (`head_sha`), zodat een aanvraag bij precies die code hoort en
een wijziging eerst door de review op `main` moet:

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

Wat een team mag aanvragen, staat in het centrale beleid
([examples/lindevoort/policy.yaml](../examples/lindevoort/policy.yaml)): per repo en
omgeving een registratie met `repository_id`, de werk-identity, de scopes en eventueel een
smallere rolset dan `grantable_roles`. Het beleid staat niet in de repo's van de teams en wordt
via het PIM-pad gewijzigd.

`deploy.yml` vraagt een OIDC-token met de audience van de makelaar en stuurt
`POST /grant {"request": "deploy-<environment>"}`. Het antwoord bevat de client-id van de
werk-identity en het uitgifte-ID. Aan het eind volgt `POST /revoke` met een nieuw token van
dezelfde job.

### 7.2 Beslisvolgorde

`broker.decision` is een zuivere functie van token, GitHub-feiten en beleid. Hij vertrouwt het
token alleen voor wie de job is; of de job mag uitrollen, leest hij uit GitHub zelf. Hij weigert
met de eerste reden die opgaat:

1. **Token** (`broker.oidc`): handtekening via discovery en JWKS van de issuer, audience van de
   makelaar, `exp`, `iat`, `nbf`, en de verplichte claims, waaronder `check_run_id`.
2. **Registratie**: de job heeft een environment, en (repo, environment) staat in het beleid.
3. **Token tegen beleid**: `repository_id` en `repository_owner_id` gelijk; event `push` of
   `workflow_dispatch`; `ref` is de standaardbranch; `job_workflow_ref` is de centrale
   `deploy.yml@refs/heads/main`; als het beleid `deploy_workflow_shas` noemt, ook die sha; een
   GitHub-hosted runner als het beleid dat eist. `github-hosted` is een beleidskeuze, geen bewijs
   van vertrouwde code.
4. **Job** (`GET /repos/{r}/actions/jobs/{check_run_id}`): `run_id`, `run_attempt` en `head_sha`
   gelijk aan het token, `run_attempt == 1`, status `in_progress`. Heruitrollen is een nieuwe run
   met een nieuwe goedkeuring.
5. **Bescherming, nu**: de standaardbranch van de repo is die uit het beleid; de environment
   bestaat, heeft reviewers, `prevent_self_review` staat aan, admins kunnen niet omzeilen, en de
   deployment-branchpolicy is precies `[main]`.
6. **Goedkeuring** (`GET /repos/{r}/actions/runs/{run_id}/approvals`): geen `rejected`, en
   minstens één `approved` voor deze environment door een `User` met een ander ID dan de starter,
   zonder `[bot]` en niet in `broker.agents`. Met `run_attempt == 1` hoort die goedkeuring bij
   deze uitvoering. Restgrens: `type == User` bewijst geen mens achter het account.
7. **Aanvraag**: staat in `access.yaml` op `head_sha`, voor deze omgeving, met een duur tot
   `max_duration_minutes`, elke rol in de registratie, elke scope binnen de scopes van de
   registratie.
8. **Tijd**: `expires = job.started_at + duration`. Is dat al voorbij, dan weigert hij: de wachtrij
   of de goedkeuring duurde langer dan de duur.

Het uitgifte-ID is `uuid5(repo, run_id, run_attempt, check_run_id, sha, request)`. Dezelfde job
krijgt bij herhaling dezelfde uitgifte.

### 7.3 Register, toewijzen, terugrollen

De makelaar houdt een register in SQLite op een persistent volume (`BEGIN IMMEDIATE`,
`synchronous=FULL`). Per aanvraag, onder een lock per werk-identity:

1. **Reserveren**: per `(repo, run_id, environment)` het eerste `check_run_id`. Een andere job uit
   dezelfde run krijgt niets, ook niet nadat de eerste lease is ingetrokken; dezelfde job mag
   hervatten. Een geweigerde reservering krijgt de status `denied` en telt niet als actief.
2. **Eén actieve uitgifte per werk-identity**, gecontroleerd in het register én in ARM. De
   concurrency-groep van `deploy.yml` maakt een tweede in de normale route onmogelijk; de makelaar
   vertrouwt daar niet op.
3. **Toewijzen** via ARM (`roleAssignments`, 2022-04-01), met een vaste naam per uitgifte en rol en
   de beschrijving `authorization v=2 grant=<id> run=<repo>#<run>.<attempt> job=<check_run_id>
   sha=<7> expires=<iso>`. Bestaat de toewijzing al met dezelfde beschrijving, dan geeft hij haar
   ongewijzigd terug; een andere beschrijving weigert hij.
4. **Bij een fout** leest hij de toewijzing terug voordat hij beslist: is de write gelukt en het
   antwoord verloren, dan gaat hij door. Anders draait hij terug wat deze aanroep maakte, en niets
   anders.
5. **Status** `issued` of `rolled_back`. De binding run naar job blijft altijd staan.

Stopt het proces tussen stap 3 en 5, dan blijft de reservering aan die job gebonden. Een nieuwe
aanvraag voor de identity ziet de actieve lease en weigert; de opruimer verwijdert hem na
`expires`. v2 draait de makelaar als één instantie: het register neemt bij de start een slot op
het registerpad en weigert een tweede instantie. Meerdere instanties vragen een gedeeld slot,
bijvoorbeeld een lease-lock in Azure Storage.

Elk besluit gaat als JSON-regel naar het log: besluit-ID, uitgifte-ID, run, job, actor, identity,
rollen en vervaltijd, of de reden van de weigering, met `x-ms-request-id` als Azure die geeft. Geen
tokens.

### 7.4 Intrekken en opruimen

`POST /revoke` met een token van dezelfde job verwijdert de leases van die uitgifte, en alleen
die. Het register legt de intrekking eerst vast, in dezelfde transactie als het weghalen van de
job; een uitgifte die daarna nog voor die job binnenkomt, weigert het register. Zo kan een
intrekking die vóór de reservering loopt, geen lease laten ontstaan. De opruimer
(`authorization cleanup --policy policy.yaml --interval 15`) is een eigen proces: in compose een
eigen container, in productie een geplande job met een alert op achterblijvers. Hij leest alleen
Azure: alle toewijzingen onder de subscriptions uit het beleid, gepagineerd, lokaal gefilterd op
`createdBy` gelijk aan de makelaar en het voorvoegsel van de beschrijving, en verwijdert die waarvan
`expires` voorbij is. Hij werkt ook als de makelaar en het register weg zijn.

## 8. Wat de makelaar zelf niet kan

- Owner, User Access Administrator of een andere rol buiten de conditie toewijzen: Azure weigert.
- Een uitdeelbare rol aan een andere principal geven dan de werk-identities van die scope:
  Azure weigert.
- Een federatie zetten of wijzigen: hij heeft geen rechten op `rg-identities`, en de Policy
  weigert elke FIC buiten het beleid.
- Leases op een scope buiten het beleid: daar heeft hij geen toewijzing.

## 9. Detectie

Preventie is niet genoeg: een laag kan verkeerd staan zonder dat iemand het ziet. Vier detecties
in [docs/detection/](detection/), elk met de caller en de ontvangende principal apart:

| Bestand | Bron | Wat |
|---|---|---|
| `role-assignment-outside-broker.kql` | AzureActivity | roltoewijzing op een uitrolscope door een ander dan de makelaar |
| `federation-outside-pim.kql` | AzureActivity, AuditLogs | FIC-schrijven of -verwijderen dat niet valt binnen een verleende PIM-activering (status Provisioned, of na goedkeuring de PIM-gebeurtenis in AuditLogs) van dezelfde persoon, van een beheerrol, op een scope die de FIC omvat, binnen de gevraagde duur of tot een eerdere deactivering; bij twijfel volgt een melding |
| `expired-leases.kql` | Resource Graph | leases die de opruimer had moeten weghalen, en toewijzingen met een nagemaakt voorvoegsel |
| `github-protection.kql` | GitHubAuditLogsV2_CL (Sentinel) | wijziging van environment-bescherming, branchbescherming, rulesets, of een hernoemde of verwijderde repo |

GitHub logt geen auditevent bij een wijziging van het OIDC-subjectsjabloon, de org-opt-in voor het
onveranderlijke subject of de deployment-branchpolicy van een environment (gecontroleerd op
22-10-2026 tegen de paginatekst van §12, sha-256 `a393f4abca81a3ae…`: alleen `environment.*`
voor protection rules, secrets en variabelen). Die bewaakt een geplande job met `gh api` tegen het
beleid. Een teruggezet sjabloon faalt gesloten (het subject past dan niet meer op de FIC), maar is
wel een signaal.

Een query is pas een detectie als de logbron werkelijk binnenkomt. De queries zijn geschreven
tegen de gedocumenteerde schema's en niet tegen echte data gedraaid; elke detectie heeft daarom
een acceptatietest (§10).

## 10. Productievoorwaarden en acceptatietests

De demo vervangt Entra ID, ARM en GitHub door emulators. Wat die emulators doen, bewijst niets over
Azure of GitHub. Vóór gebruik in productie:

| # | Voorwaarde of test | Klaar als |
|---|---|---|
| A1 | `fic-policy` in een testsubscription: een FIC-PUT met hoofdletterverschil in het subject, een extra audience en een flexibele expressie | alle drie `RequestDisallowedByPolicy`, het geregistreerde subject 201 |
| A2 | `identity-types-policy`: een storage account in `rg-identities` | geweigerd |
| A3 | ABAC: de makelaar wijst Owner toe, en een uitdeelbare rol aan een andere principal | beide 403 van Azure |
| A4 | Een echte uitrolrun na omzetten van het sjabloon | `sub` gelijk aan het geregistreerde subject |
| A5 | Een job die op goedkeuring wacht: ligt `started_at` vóór of ná de goedkeuring? | gemeten; in beide gevallen faalt de makelaar gesloten, alleen de effectieve duur verschilt |
| A6 | Opruimer als geplande job met alert, `Role Assignment Reader` op elke subscription | een lease na `expires` is binnen één interval weg; alert bij een achterblijver |
| A7 | Elke detectie uit §9 | een opzettelijk veroorzaakte gebeurtenis verschijnt in de query |
| A8 | Ingress | `/grant` en `/revoke` alleen bereikbaar vanaf GitHub-runners en het platformnetwerk |
| A9 | Auditlog van de makelaar | naar opslag die de makelaar niet kan wijzigen, met retentie |
| A10 | PIM-beheerpad | activering van Owner vraagt goedkeuring van een tweede beheerder, hooguit 1 uur, en staat in AuditLogs |

## 11. Invoering in een organisatie

1. `collect` en `scan` met Reader. Dat wijzigt niets en levert het kerncijfer en het
   urgentierapport op. Exit: het rapport ligt bij de beslisser, met wat niet te verifiëren was.
2. Groep A en de repo-instellingen. Exit: kerncijfer daalt, geen pipeline faalt.
3. De poort in de platformpipeline, eerst als waarschuwing, dan blokkerend. De Policy eerst op
   Audit, na de inventaris van runtime-federaties op Deny. Exit: geen nieuwe open federatie of
   vaste Owner meer mogelijk.
4. De centrale workflows, de makelaar, de opruimer en het PIM-beheerpad; groep B en M per team,
   groep C bij de eigenaar. Exit: elke uitrol via `deploy.yml`, geen vaste rol op een werk-identity,
   alle migratie-FIC's weg.
5. De detecties en de acceptatietests uit §10. Exit: elke test groen, elke logbron komt binnen.

Stap 1 tot en met 3 hebben de makelaar niet nodig en halen het kerncijfer al omlaag. Stap 4 haalt
de vaste rechten weg die daarna nog op de identities staan.

## 12. Bronnen

Geraadpleegd op 21 en 22 oktober 2026, tenzij er een andere datum bij staat. Per bron de keuze die
eruit volgt.

| Bron | Wat er staat | Keuze in dit ontwerp |
|---|---|---|
| Microsoft, [SFI-voortgangsrapport juli 2026](https://www.microsoft.com/en-us/trust-center/security/secure-future-initiative/sfi-progress-report-july-2026) | 93% van de kritieke buildpipelines en 90% van de releasepipelines op centraal beheerde templates; de resterende gaten zitten in niet-menselijke identities | §2.1: alle Azure-toegang via centrale workflows |
| Microsoft Learn, [migratie naar onveranderlijke subjects](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-github-immutable-subjects) | herbruikbare namen, losgekoppelde FIC's, migratie met twee FIC's naast elkaar, hooguit 20 FIC's | §1, groep M in §5, M10 en M11 |
| Microsoft Learn, [flexibele FIC's](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials) | een GitHub-expressie moet `sub` en een ID-claim toetsen | P01 weigert ze helemaal; M04 voor bestaande |
| Microsoft Learn, [ABAC-attributen voor roltoewijzingen](https://learn.microsoft.com/en-us/azure/role-based-access-control/conditions-authorization-actions-attributes) | `RoleDefinitionId`, `PrincipalId`, `PrincipalType` in `@Request` en `@Resource` | §3.4 |
| Microsoft Learn, [roldefinities](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-definitions) | NotActions is geen deny; een tweede rol kan het recht alsnog geven | effectieve rechten over alle rollen in `roles.py`; M14 |
| Microsoft Learn, [credentials van een app registration](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials) (25-12-2026) | een client secret leeft hooguit 24 maanden; minder dan 12 maanden is het advies; in productie een certificaat of federated credential | §4.1, M16 en M17 |
| Microsoft Learn, [eigenaren, sponsors en managers van agents](https://learn.microsoft.com/en-us/entra/agent-id/agent-owners-sponsors-managers) (25-12-2026) | elke agent-identity en blueprint heeft minstens één sponsor nodig; eigenaren zijn optioneel | §4.1, M19 |
| Microsoft Graph, [passwordCredential](https://learn.microsoft.com/en-us/graph/api/resources/passwordcredential) en [keyCredential](https://learn.microsoft.com/en-us/graph/api/resources/keycredential) (25-12-2026) | `hint` bevat de eerste drie tekens van het secret; `key` de ruwe certificaatgegevens | §4.1: alleen de naam en de datums |
| GitHub, [OIDC-referentie](https://docs.github.com/en/actions/reference/security/oidc) en [REST voor het subjectsjabloon](https://docs.github.com/en/rest/actions/oidc) | claims zoals `job_workflow_ref` en `check_run_id`; sjabloon per org en repo; onveranderlijk subject | §1, §2.1, beslisstap 4 |
| GitHub, [auditlogevents van een organisatie](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization) | events voor environment-bescherming, branchbescherming en rulesets; geen event voor het OIDC-sjabloon of de branchpolicy (gelezen 22-10-2026) | §9 |
| AWS, [identity-provider controls voor gedeelde OIDC-providers](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html) | IAM weigert een trust policy voor GitHub die `sub` of `job_workflow_ref` niet toetst | §3.3: het platform weigert, niet alleen de pipeline |
| Google Cloud, [best practices voor Workload Identity Federation](https://cloud.google.com/iam/docs/best-practices-for-using-workload-identity-federation) | verplichte attribute conditions bij GitHub, onveranderlijke attributen, pools in een apart project, audit trail | §1, §3.1 (aparte resourcegroepen), §7.3 (log) |
| Anthropic, [Trustworthy agents in practice](https://www.anthropic.com/research/trustworthy-agents) | geen enkele laag stopt prompt-injectie; denk na over welke rechten en omgevingen een agent krijgt | de lagen hierboven; een codeeragent telt als schrijver, nooit als goedkeurder |
| Anthropic, [beveiliging van claude-code-action](https://github.com/anthropics/claude-code-action/blob/main/docs/security.md) | alleen schrijvers starten de action, bots standaard niet; minimale permissies | beslisstap 6: `[bot]` en `broker.agents` tellen niet als goedkeurder |
