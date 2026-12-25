---
pagetitle: "Managed identities en GitHub-federatie zonder vaste Owner"
lang: nl
---

# Managed identities en GitHub-federatie zonder vaste Owner

**Hoe een pull request vandaag Owner wordt op productie, en het patroon dat dat voorkomt.**

Michael Owen Meijer, Oomny B.V. · senior identity-architect en AI-engineer voor overheid en cloud

## Het probleem

Teams rollen uit naar Azure met een managed identity die via een federated identity credential aan
GitHub gekoppeld is. Geen geheimen meer: dat is goed. Maar vaak heeft die identity Owner, en
accepteert de federatie ook een pull request of een environment zonder reviewers. Dan kan iedereen
met schrijfrechten op de repo Owner worden op productie, door één regel in een workflow te zetten.
Ook een codeeragent die via een issue een verborgen opdracht krijgt. Er is geen inbraak voor nodig
en niemand hoeft iets goed te keuren. In de logboeken ziet het eruit als een gewone pipeline-run.

## De aanpak

- **Meten.** Een scan rekent elke route zonder review door tot een identity, zoals Entra ID dat
  doet, en levert één getal op: zoveel mensen en agents kunnen vandaag Owner worden op productie.
  Hij toont ook verlopen en langlevende secrets, apps zonder eigenaar en AI-agents zonder sponsor.
  Alleen leesrechten nodig.
- **Herstellen zonder iets te breken.** Een herstelplan zoekt per identity uit of een workflow hem
  gebruikt (wat het niet volledig kan nagaan, gaat eerst naar verificatie), en migreert naar een
  onveranderlijk subject zonder onderbreking.
- **Eén uitrolpad.** Alle Azure-toegang loopt via een centrale workflow van het platformteam, op
  een exact subject met repo-ID en die workflow. Een pull request of een eigen workflow krijgt geen
  token voor de uitrolidentity.
- **Geen vaste rechten.** De uitrolidentity heeft geen rol. Een makelaar geeft per goedgekeurde job
  een lease met vervaltijd, alleen als een ander mens dan de starter heeft goedgekeurd; een
  opruimer haalt achterblijvers weg.
- **Azure weigert de rest.** ABAC-condities begrenzen wat de makelaar mag uitdelen. Azure Policy
  weigert elke federatie buiten het beleid, ook via de portal. Een poort toetst elk Terraform-plan,
  en vier detecties tonen wat er toch buiten om gaat.

## Het bewijs

Een repo met een werkende demo in één commando (`make demo`), zonder Azure-account. In de fictieve
gemeente Lindevoort kunnen twaalf mensen en één codeeragent Owner worden. Een gekaapte codeeragent
opent een pull request en krijgt twee identities met Owner; na het herstel krijgt hetzelfde token
niets. Daarna weigeren makelaar, ABAC en Policy zeven pogingen om het patroon te omzeilen, en krijgt
een goedgekeurde uitrol 30 minuten precies de rollen die hij nodig heeft.

Meer dan 190 unittests en 6 integratietests tegen de keten in Docker. Een dreigingsmodel met 33
dreigingen, gekoppeld aan de OWASP Non-Human Identities Top 10. Keuzes herleid tot Microsoft, AWS,
Google, Anthropic en GitHub, en een eerlijke paragraaf over wat dit niet oplost.

## Waarom van mij

Identity en security sinds 2011, bijna acht jaar voor de vier grote gemeenten: federatie,
SCIM-provisioning, PIM met access reviews in Entra ID, en Keycloak als opvolger van Azure AD B2C
(API-toegang sinds oktober 2026 in productie). Sinds 2026 bouw ik AI-agents met tool calling en MCP.
Deze repo meet hoe groot het probleem is en laat zien hoe het anders kan.

**Repo:** github.com/oomny-nl/agent-authorization · **Site:** www.oomny.nl · **Mail:**
michael@oomny.nl
