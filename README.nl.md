# Managed identities en GitHub-federatie zonder vaste Owner

[English](README.md) · [Alle demo's](https://github.com/oomny-nl/.github/blob/main/profile/README.nl.md)

## In één minuut

**Probleem.** Veel organisaties koppelen een Azure managed identity met Owner-rechten aan GitHub
via een federated identity credential. Staat die koppeling open voor pull requests, of voor een
environment zonder verplichte reviewer, dan kan iedereen met schrijfrechten op de repo Owner
worden op productie. Een codeeragent met schrijfrechten kan dat ook. Er is geen inbraak voor nodig
en niemand hoeft iets goed te keuren.

**Wat de demo bewijst.** In de fictieve gemeente Lindevoort kunnen twaalf mensen en één codeeragent
zonder tweede paar ogen Owner worden op productie. Een gekaapte codeeragent opent een pull request
en Entra ID wisselt het token van die PR-run in voor een identity met Owner. Na het herstel levert
hetzelfde token niets meer op. Daarna laat de demo het doelpatroon zien: één centrale
uitrolworkflow, een identity zonder vaste rechten, een makelaar die per goedgekeurde job een lease
met vervaltijd geeft, en Azure Policy en ABAC die weigeren wat buiten het beleid valt. Zeven
pogingen om dat patroon te omzeilen worden geweigerd.

**Wat het oplevert.** Eén getal waarmee een beslisser kan werken, een herstelplan dat eerst
bewijst wat veilig weg kan, een poort en een Policy die nieuwe fouten tegenhouden, detecties voor
wat er toch buiten om gaat, en een patroon waarin een pipeline-identity alleen rechten krijgt als
een tweede mens een uitrol vanaf `main` heeft goedgekeurd.

![Demo-opname in het Engels: kerncijfer, een codeeragent wordt Owner via een pull request, herstel, poort, Policy, makelaar en opruimer](docs/images/demo.gif)

Achter deze repo zit bijna acht jaar identitywerk voor de vier grote gemeenten: federatie,
SCIM-provisioning en Keycloak als opvolger van Azure AD B2C (API-toegang sinds oktober 2026 in
productie). Michael Owen Meijer ([Oomny B.V.](https://www.oomny.nl)) trekt dat werk in
[deze demo's](https://github.com/oomny-nl/.github/blob/main/profile/README.nl.md) door naar
AI-agents.

De code, de opdrachten en de API zijn Engels. In deze tekst heet de `broker` de makelaar, de `gate`
de poort en de `cleaner` de opruimer.

## Het probleem in één pull request

GitHub Actions geeft elke workflowrun een OIDC-token. Het `sub`-claim zegt waar de run vandaan
komt: `repo:org/app:pull_request` voor een pull request, `repo:org/app:ref:refs/heads/x` voor een
push, `repo:org/app:environment:production` voor een job in een environment. Een federated identity
credential (FIC) op een managed identity zegt welk subject Entra ID inwisselt voor een token van
die identity.

Wie een FIC op `pull_request` zet, zegt daarmee: elke PR-run mag deze identity zijn. Een
PR-workflow start bij het openen van de pull request, vóór elke review. Een collega, een
gecompromitteerd account of een codeeragent met schrijfrechten zet één regel in de workflow
(`az role assignment create --role Owner ...`) en is Owner. Hetzelfde geldt voor een FIC op een
environment zonder verplichte reviewers, voor een branch-subject, en voor een flexibele FIC die
alleen op de organisatienaam matcht.

Ook een beschermde environment is niet genoeg. Het environment-subject zegt niets over het event:
een PR-job die de environment noemt, krijgt hetzelfde subject als een uitrol vanaf `main`. En een
subject met de repo-naam blijft geldig als iemand die naam opnieuw aanmaakt.

## Het patroon

Microsoft meldde in juli 2026 dat 93% van zijn kritieke buildpipelines op centraal beheerde
templates draait, en dat de resterende gaten bij niet-menselijke identities zitten. AWS weigert
inmiddels een GitHub-federatie die `sub` of `job_workflow_ref` niet toetst, en Google eist bij
GitHub een voorwaarde op de claims. Dit patroon trekt dat door naar Azure en GitHub, in lagen die
elk los werken:

1. **Eén centrale uitrolworkflow.** Teams roepen `lindevoort/platform/.github/workflows/deploy.yml`
   aan; een eigen workflow kan met geen enkele identity federeren. Pull requests gebruiken
   `plan.yml` met een identity die alleen kan lezen.
2. **Een exact, onveranderlijk subject.** Eén FIC per identity, op
   `repo:lindevoort@4242001/permits-api@7001:environment:production:job_workflow_ref:lindevoort/platform/.github/workflows/deploy.yml@refs/heads/main`.
   ID's in plaats van namen, en de workflow staat erin.
3. **Geen vaste rechten.** De uitrolidentity heeft geen rol. De makelaar geeft per goedgekeurde job
   een roltoewijzing met vervaltijd, en alleen als een ander mens dan de starter de uitrol heeft
   goedgekeurd.
4. **Azure weigert de rest.** Een ABAC-conditie per scope begrenst welke rol de makelaar aan welke
   identity mag geven. Azure Policy weigert elke federatie die niet precies in het beleid staat,
   ook via de portal of `az`. Identities staan in een eigen resourcegroep, buiten elke uitrolscope.
5. **Wat een team vraagt en wat het mag, staan apart.** De aanvraag staat in de repo
   (`.github/access.yaml`, na review). Wat een team mag aanvragen, staat in het centrale beleid.
   Wijzigen van identities, FIC's, Policy en makelaar gaat alleen via PIM, met een tweede
   goedkeurder.

```mermaid
flowchart LR
    T["teamrepo<br/>push naar main"] -->|"roept aan"| U["platform: deploy.yml"]
    U -->|"wacht op een tweede mens"| E["environment production"]
    E -->|"OIDC-token, audience makelaar"| M["makelaar"]
    M -->|"job, goedkeuring, bescherming<br/>access.yaml op de commit"| G["GitHub"]
    M -->|"lease met vervaltijd"| A["Azure RBAC"]
    A -.->|"ABAC per scope<br/>Azure Policy op FIC's"| M
    E -->|"OIDC-token, exact subject"| I["uitrolidentity<br/>geen vaste rol"]
    I -->|"rechten van de lease"| R["resourcegroep van het team"]
    O["opruimer"] -.->|"verlopen leases weg"| A
```

Elke keuze is herleid tot een bron: Microsoft, AWS, Google, Anthropic en GitHub. De lijst staat in
[docs/DESIGN.nl.md §12](docs/DESIGN.nl.md#12-bronnen).

## Wat er in de repo zit

| Onderdeel | Wat het doet |
|---|---|
| `authorization collect` | Haalt het tenantbeeld op met `az` en `gh`, alleen lezend: identities, federaties, rollen, koppelingen aan compute, repo's, environments, schrijvers, workflows en subjectsjablonen. Met `--apps` ook app registrations, service principals en Microsoft Entra Agent ID-identities |
| `authorization scan` | Rekent elke route zonder review door tot een identity, zoals Entra ID dat doet, en geeft het kerncijfer, negentien regels (M01-M19) en met `--report` een urgentierapport voor beslissers |
| `authorization remediate` | Herstelplan in vijf groepen: V eerst verifiëren, A direct weg, B eerst omzetten, C bij de eigenaar, M migreren naar het centrale subject. Met de verificatiestappen |
| `authorization gate` | Toetst `terraform show -json` aan het beleid en blokkeert een apply bij een federatie buiten het beleid, een vaste rol op een uitrolidentity of een testidentity met productierechten |
| `authorization broker` | FastAPI-dienst die per goedgekeurde job een lease geeft aan de uitrolidentity, en hem intrekt |
| `authorization cleanup` | Eigen proces dat verlopen leases uit Azure haalt, ook als de makelaar en zijn register weg zijn |
| `terraform/` | Identities en FIC's, de makelaar met zijn ABAC-condities en leesrol, de rol Deployment Contributor en de twee Policies |
| `docs/detection/` | Vier KQL-queries: roltoewijzingen buiten de makelaar, FIC's zonder PIM, achtergebleven leases, en wijzigingen aan de bescherming in GitHub |
| `examples/` | Het tenantbeeld en beleid van Lindevoort, de centrale workflows, twee Terraform-plannen en de aanvragen van de teams |

## Starten

Nodig: Docker met Compose, en `make`.

```bash
make demo LANGUAGE=nl
```

`make demo` start een emulator voor GitHub (tokens en REST), een Azure-emulator met ABAC en Policy,
de makelaar en de opruimer, en speelt de scenario's af tegen die keten. Zonder `LANGUAGE=nl` is de
vertelling Engels; de redenen die de makelaar, de poort en de scan teruggeven, zijn altijd Engels.
Het commando eindigt met exitcode 0 als elke uitkomst overeenkomt met het ontwerp; CI draait het
bij elke pull request en elke push naar `main`.

Op een eigen tenant, met Reader op de scopes en leesrechten op de GitHub-organisatie:

```bash
uv run authorization collect --organization <org> --production /subscriptions/<id> --test /subscriptions/<id> --out snapshot
```

```bash
uv run authorization scan snapshot --report urgency-report.md
```

`collect` wijzigt niets. Op 25 december 2026 draaide het tegen een echte tenant en een echte
GitHub-organisatie. Die proef bracht fouten aan het licht die de synthetische antwoorden verhulden,
zoals ontbrekende roltoewijzingen die van een managementgroep worden geërfd; de tests dekken ze nu
af. In die tenant stond geen managed identity met een GitHub-federatie, dus die route is alleen
tegen synthetische antwoorden getest. Een service principal met een Azure-rol die bij niets in het
tenantbeeld past, wordt met haar ID gemeld en niet weggelaten. Met `--apps` leest het ook Microsoft Graph (`Application.Read.All`, en
`AgentIdentity.Read.All` voor agent-identities); van een geheim of certificaat bewaart het alleen
de naam en de datums. Draait de makelaar al, geef dan bij `scan` en `remediate` ook
`--policy policy.yaml` mee: de scan herkent de makelaar alleen via het beleid, en meldt haar anders
zelf als M05.

## De scenario's

1. **De kaart.** De scan rekent alle routes door. Vier identities met Owner zijn zonder review te
   bereiken, door twaalf mensen en één codeeragent. Hij vindt ook een verlopen en een aflopend
   certificaat, een client secret dat twee jaar geldig is, een app zonder eigenaar en een AI-agent
   zonder sponsor.
2. **De aanval.** Een codeeragent leest een issue met een verborgen opdracht en opent PR #42. De
   PR-run krijgt het subject `pull_request`; Entra ID wisselt dat in voor `id-permits-prod` en
   `id-shared-template`, allebei Owner op productie. Na het herstel levert hetzelfde token geen
   enkele identity op.
3. **Herstel.** Groep A kan direct weg, groep B wordt eerst omgezet naar de centrale workflows,
   groep C ligt bij de eigenaar en groep M migreert naar het onveranderlijke subject. Na zeven
   instellingen in GitHub is het kerncijfer nul.
4. **Poort.** Een plan met een identity in een uitrolscope, een PR-federatie, een flexibele FIC,
   een vaste Owner en een toewijzing die pas bij de apply bekend is, krijgt zes weigeringen. Het
   veilige plan gaat door.
5. **Policy.** Een FIC op het oude, naamgebaseerde subject wordt geweigerd, ook als een beheerder
   hem via PIM zet. De geregistreerde FIC mag.
6. **Weigeringen.** De makelaar weigert een pull request via `deploy.yml`, een tweede poging, een
   zelf goedgekeurde run, een goedkeuring door de agent, een goedkeuring die langer duurde dan de
   lease, Owner via `access.yaml` en een eigen workflow in plaats van die van platform. Een
   makelaar die zelf Owner toewijst, wordt door ABAC geweigerd. De scan ziet een `deploy.yml` die
   van het contract afwijkt.
7. **Uitrol.** Bram merget, Anouk keurt goed. De uitrolidentity krijgt AcrPush en Deployment
   Contributor voor 30 minuten. Een tweede run voor dezelfde identity wordt geweigerd: er is al een
   actieve lease.
8. **Opruimen.** De uitrol trekt zijn lease in. Een run waarbij de runner en de makelaar uitvallen,
   laat een lease achter; de opruimer haalt die 31 minuten later weg, zonder de makelaar.
9. **Bewijs.** Alle uitkomsten op een rij, met het doelpatroon en wat de demo niet bewijst.

## Bewijstabel

Zoals `make demo LANGUAGE=nl` hem toont:

```text
scenario       verwacht                                             gezien
1 kaart        Kerncijfer uit de scan: mensen en een codeeragent    12 mensen, 1 agent, 18 kritieke bevindingen
               bereiken Owner
2 aanval       PR-token geeft vandaag Owner op productie, na        voor 2 identities met Owner, na 0
               herstel niets
3 herstel      Herstelplan in groepen; daarna kan niemand nog       groepen ABCM, 7 instellingen, daarna 0 mensen
               Owner worden
4 poort        Onveilig plan geblokkeerd, veilig plan door          rejected 6 weigeringen, approved 0
5 policy       Federatie met afwijkend subject geweigerd,           afwijkend 403, geregistreerd 201
               geregistreerd subject toegestaan
6 weigeringen  Zeven pogingen bij de makelaar geweigerd, en ook     makelaar 7x 403, ABAC geweigerd, contract 1 fout(en)
               door ABAC en het workflowcontract
7 uitrol       Alleen de rollen uit access.yaml, 30 minuten; één    200 AcrPush, Deployment Contributor, 30 min; tweede
               actieve uitgifte per identity                        403
8 opruimen     Na de run of na de vervaltijd staat er geen lease    ingetrokken 2, opruimer status 0, over 0
               meer, ook zonder makelaar
```

De emulators spelen Entra ID, ARM en GitHub. Wat zij doen, bewijst niets over het gedrag van
Azure en GitHub zelf; dat zijn de acceptatietests in
[docs/DESIGN.nl.md §10](docs/DESIGN.nl.md#10-productievoorwaarden-en-acceptatietests).

## Tests

| Commando | Wat |
|---|---|
| `make lint` | `ruff check`, `ruff format --check`, `ty check` |
| `make terraform` | `terraform fmt -check` en `validate` op de module, zonder Azure-login |
| `make test` | unittests op de host: beslisvolgorde, register en terugrollen, opruimer, Policy-evaluator, ABAC-condities gelijk in Python en Terraform, scanregels, verzamelen, poort en herstel |
| `make integration` | integratietests tegen de keten in Docker: handtekening via discovery en JWKS, andere audience, vreemde sleutel, pull request en ontbrekende goedkeuring, ABAC, opruimer als eigen proces |
| `make demo` | de negen scenario's met bewijstabel; `LANGUAGE=nl` voor Nederlands |

CI draait dezelfde stappen plus een geheimenscan met gitleaks. `make recording` maakt de opname
hierboven opnieuw (vereist [VHS](https://github.com/charmbracelet/vhs) en ffmpeg).

## Ontwerp en dreigingsmodel

- [docs/DESIGN.nl.md](docs/DESIGN.nl.md): hoe Entra ID een GitHub-token inwisselt, het patroon, de
  inrichting in Azure, de scan, het herstel, de poort, de makelaar, detectie, de
  productievoorwaarden en acceptatietests, de invoering in fasen en de bronnen.
- [docs/THREAT_MODEL.nl.md](docs/THREAT_MODEL.nl.md): per dreiging de maatregel, de test die hem
  bewijst en wat open blijft, met de koppeling naar de OWASP Non-Human Identities Top 10.
- Eén pagina om te delen: [one-pager (PDF)](docs/one-pager/one-pager.nl.pdf).

## Wat anders is dan de andere agent-demo's

[agent-delegation](https://github.com/oomny-nl/agent-delegation),
[agent-lifecycle](https://github.com/oomny-nl/agent-lifecycle) en
[agent-delegation-proof](https://github.com/oomny-nl/agent-delegation-proof) gaan over wat een
AI-agent mag binnen een applicatie: per taak, per eigenaar, met een controleerbaar bewijs. Deze
repo gaat over de laag eronder: de pipeline-identities waarmee teams en hun codeeragents in Azure
uitrollen. Daar gaat het mis met een vaste Owner en een federatie die een pull request vertrouwt,
en daar helpt geen agentbeleid als iedereen met schrijfrechten de identity kan worden.

## Wat dit niet oplost

- Binnen een lease draait alle code van de job met de rechten van die lease. Azure RBAC kent geen
  isolatie per run. Een Azure-token dat binnen de lease is uitgegeven, blijft na het intrekken
  geldig tot zijn eigen vervaltijd.
- Deployment Contributor is binnen de team-resourcegroep nog steeds veel. Daarmee kan een lease de
  eigen uitrolidentity aan compute koppelen; die compute krijgt dan de rechten van een volgende
  lease. Kies per aanvraag de smalste rol en scope.
- De makelaar telt een goedkeuring door een `User` met een ander ID. Dat bewijst geen mens achter
  het account. Reviewers van de platformrepo kunnen elke uitrol veranderen; dat vraagt
  functiescheiding die GitHub niet afdwingt.
- De makelaar is een kritiek onderdeel: valt hij uit, dan stopt de uitrol (faalt gesloten). v2
  draait één instantie; meerdere vragen een gedeeld slot.
- GitHub logt geen auditevent als iemand het subjectsjabloon of de branchpolicy van een environment
  wijzigt. Daarvoor is een geplande controle via de API nodig.
- De scan leest app registrations, service principals en agent-identities alleen voor zover de
  regels M16 tot en met M19 gaan: verlopen, aflopende en langlevende geheimen en certificaten,
  ontbrekende eigenaren en ontbrekende sponsors. Hij ziet niet wie een geheim heeft, of een app nog
  in gebruik is en welke Graph-rechten zij heeft. Voor de sponsors van een agent-identity
  documenteert Microsoft alleen een schrijfrecht; `collect` vraagt dat niet, dus die blijven
  onbekend en worden als niet te verifiëren gemeld.
- Azure DevOps-serviceconnecties, organisatievariabelen en GitHub Apps met schrijfrechten vallen
  buiten deze scan.
- `collect` draaide één keer tegen een echte tenant, zonder managed identities die met GitHub
  federeren. Rechten die een identity via een groep krijgt, worden niet verzameld; de scan meldt dat.
- `expired-leases.kql` draaide op de echte Azure Resource Graph, met verzonnen leaseteksten. De
  andere drie detecties, de ARM-client, de GitHub-bron van de makelaar en de Policy-evaluator zijn
  getest tegen emulators en synthetische antwoorden, of niet gedraaid.

## Beveiliging en licentie

Kwetsbaarheden vertrouwelijk melden: zie [SECURITY.md](SECURITY.md).

Licentie: [EUPL-1.2](LICENSE).
