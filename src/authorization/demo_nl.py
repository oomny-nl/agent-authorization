"""The Dutch text of the demo: per English template from `demo` the translation.

tests/test_demo.py checks that every template has one, with the same placeholders.
"""

from authorization.federation import Urgency


def headline(u: Urgency) -> str:
    """`report.headline` in Dutch."""
    agents = (
        f" en {len(u.agents)} codeeragent{'s' if len(u.agents) != 1 else ''}" if u.agents else ""
    )
    return (
        f"{len(u.people)} mensen{agents} kunnen vandaag zonder tweede paar ogen Owner worden "
        f"op productie, via {len(u.identities)} managed identities."
    )


ROLES = {
    "coding agent": "codeeragent",
    "remediated": "na herstel",
    "group {group}": "groep {group}",
    "setting": "instelling",
    "gate": "poort",
    "note": "let op",
    "admin (PIM)": "beheer (PIM)",
    "broker": "makelaar",
    "broker bug": "makelaarfout",
    "second run": "tweede run",
    "cleaner": "opruimer",
}

OVERVIEW = {
    "1. Overview: who can become Owner on production without a second pair of eyes?": (
        "1. De kaart: wie kan zonder tweede paar ogen Owner worden op productie?"
    ),
    "standing role on production": "vaste rol op productie",
    "reachable without a review": "te bereiken zonder review",
    "yes": "ja",
    "no": "nee",
    "{credentials} apps with an expired or expiring credential (M16), {secrets} with a long-lived "
    "secret (M17), {owners} without an owner (M18)": (
        "{credentials} apps met een verlopen of aflopend geheim of certificaat (M16), {secrets} "
        "met een langlevend geheim (M17), {owners} zonder eigenaar (M18)"
    ),
    "{agents} AI agent without a sponsor (M19), {unknown} object not verifiable": (
        "{agents} AI-agent zonder sponsor (M19), {unknown} object niet te verifiëren"
    ),
    "1 overview": "1 kaart",
    "Headline from the scan: people and a coding agent reach Owner": (
        "Kerncijfer uit de scan: mensen en een codeeragent bereiken Owner"
    ),
    "{people} people, {agents} agent, {critical} critical findings": (
        "{people} mensen, {agents} agent, {critical} kritieke bevindingen"
    ),
}

ATTACK = {
    "2. Attack: a hijacked coding agent opens PR #42 (the situation today)": (
        "2. Aanval: een gekaapte codeeragent opent PR #42 (de toestand van vandaag)"
    ),
    "reads an issue with a hidden instruction (prompt injection)": (
        "leest een issue met een verborgen opdracht (prompt-injectie)"
    ),
    "opens PR #42 on permits-api with one extra step in ci.yml:": (
        "opent PR #42 op permits-api met één extra stap in ci.yml:"
    ),
    "  az role assignment create --role Owner --assignee <own account>": (
        "  az role assignment create --role Owner --assignee <eigen account>"
    ),
    "gives the PR run a token with sub [cyan]{sub}[/cyan]": (
        "geeft de PR-run een token met sub [cyan]{sub}[/cyan]"
    ),
    "exchanges it for [bold red]{name}[/bold red]: Owner on production": (
        "wisselt het in voor [bold red]{name}[/bold red]: Owner op productie"
    ),
    "nobody: the PR run starts on opening, before any review": (
        "niemand: de PR-run start bij het openen, vóór elke review"
    ),
    "same token, {count} identities: the federation no longer exists": (
        "zelfde token, {count} identities: de federatie bestaat niet meer"
    ),
    "2 attack": "2 aanval",
    "PR token gives Owner on production today, nothing after remediation": (
        "PR-token geeft vandaag Owner op productie, na herstel niets"
    ),
    "before {before} identities with Owner, after {after}": (
        "voor {before} identities met Owner, na {after}"
    ),
}

REMEDIATION = {
    "3. Remediation: what can go now, what to convert first, what migrates": (
        "3. Herstel: wat kan direct weg, wat eerst omzetten, wat migreert"
    ),
    "Verify first: the usage has not been checked completely": (
        "Eerst verifiëren: het gebruik is niet volledig onderzocht"
    ),
    "Remove now: within the checked coverage nothing uses this": (
        "Direct weghalen: binnen de onderzochte dekking gebruikt niets dit"
    ),
    "Convert first: a workflow relies on it (read identity or broker)": (
        "Eerst omzetten: een workflow leunt erop (leesidentity of makelaar)"
    ),
    "By hand, by the owner: other team or detached federation": (
        "Handmatig door de eigenaar: ander team of losgekoppelde federatie"
    ),
    "Migrate to the immutable central subject": (
        "Migreren naar het onveranderlijke centrale subject"
    ),
    "{repo}: protect environment {environment} (reviewers {reviewers}, only {branch})": (
        "{repo}: beveilig environment {environment} (reviewers {reviewers}, alleen {branch})"
    ),
    "{repo}: central, immutable subject template": (
        "{repo}: centraal, onveranderlijk subjectsjabloon"
    ),
    "3 remediation": "3 herstel",
    "Remediation plan in groups; after it nobody can become Owner any more": (
        "Herstelplan in groepen; daarna kan niemand nog Owner worden"
    ),
    "groups {groups}, {settings} settings, then {people} people": (
        "groepen {groups}, {settings} instellingen, daarna {people} mensen"
    ),
}

GATE = {
    "4. Gate: every Terraform plan is checked before apply": (
        "4. Poort: elk Terraform-plan wordt getoetst vóór apply"
    ),
    "plan {name}.json: {count} refusal(s)": "plan {name}.json: {count} weigering(en)",
    "4 gate": "4 poort",
    "Unsafe plan blocked, safe plan passes": "Onveilig plan geblokkeerd, veilig plan door",
    "rejected {rejected} refusals, approved {approved}": (
        "rejected {rejected} weigeringen, approved {approved}"
    ),
    "5. Azure Policy: federations only as registered, also through az or the portal": (
        "5. Azure Policy: federaties alleen zoals geregistreerd, ook via az of portal"
    ),
    "this is this project's policy evaluator, not an Azure validation": (
        "dit is de policy-evaluator van dit project, geen Azure-validatie"
    ),
    "FIC on the registered subject: {status}": "FIC op het geregistreerde subject: {status}",
    "Federation with a deviating subject denied, registered subject allowed": (
        "Federatie met afwijkend subject geweigerd, geregistreerd subject toegestaan"
    ),
    "deviating {deviating}, registered {registered}": (
        "afwijkend {deviating}, geregistreerd {registered}"
    ),
}

BROKER = {
    "7. Broker: rights per approved job, through the central deploy workflow": (
        "7. Makelaar: rechten per goedgekeurde job, via de centrale uitrolworkflow"
    ),
    "merges to main; deploy.yml of platform starts, environment production": (
        "merget naar main; deploy.yml van platform start, environment production"
    ),
    "approves the deployment (prevent_self_review is on)": (
        "keurt de deployment goed (prevent_self_review staat aan)"
    ),
    "lease expires in {minutes} minutes (start of the job + 30)": (
        "lease verloopt over {minutes} minuten (start van de job + 30)"
    ),
    "same identity, lease still active: {reason}": "zelfde identity, lease nog actief: {reason}",
    "7 deployment": "7 uitrol",
    "Only the roles from access.yaml, 30 minutes; one active grant per identity": (
        "Alleen de rollen uit access.yaml, 30 minuten; één actieve uitgifte per identity"
    ),
    "{status} {roles}, {minutes} min; second {second}": (
        "{status} {roles}, {minutes} min; tweede {second}"
    ),
    "PR through deploy.yml": "PR via deploy.yml",
    "second attempt (re-run)": "tweede poging (re-run)",
    "self-approved": "zelf goedgekeurd",
    "approved by the agent": "goedgekeurd door de agent",
    "approval after the duration": "goedkeuring na de duur",
    "Owner through access.yaml": "Owner via access.yaml",
    "own workflow instead of platform": "eigen workflow in plaats van platform",
    "6. Denials: every route outside the approved deploy path": (
        "6. Weigeringen: elke route buiten het goedgekeurde uitrolpad"
    ),
    "assigns Owner with its own token: {outcome} by Azure (ABAC)": (
        "wijst met zijn eigen token Owner toe: {outcome} door Azure (ABAC)"
    ),
    "granted": "toegestaan",
    "denied": "geweigerd",
    "deploy.yml with a second job: {error}": "deploy.yml met een tweede job: {error}",
    "6 denials": "6 weigeringen",
    "Seven attempts denied by the broker, and also by ABAC and the workflow contract": (
        "Zeven pogingen bij de makelaar geweigerd, en ook door ABAC en het workflowcontract"
    ),
    "broker {count}x {codes}, ABAC {abac}, contract {errors} error(s)": (
        "makelaar {count}x {codes}, ABAC {abac}, contract {errors} fout(en)"
    ),
}

CLEANUP = {
    "8. Cleanup: after the run, and after an outage of the broker": (
        "8. Opruimen: na de run, en na uitval van de makelaar"
    ),
    "step revoke (if: always()): {count} roles gone": (
        "stap revoke (if: always()): {count} rollen weg"
    ),
    "another run; the runner and the broker fail before the revoke": (
        "nog een run; de runner en de makelaar vallen uit vóór het intrekken"
    ),
    "apart from the broker, 31 minutes later: status {status}, {remaining} leases left": (
        "los van de makelaar, 31 minuten later: status {status}, {remaining} leases over"
    ),
    "8 cleanup": "8 opruimen",
    "After the run or after the expiry no lease is left, also without the broker": (
        "Na de run of na de vervaltijd staat er geen lease meer, ook zonder makelaar"
    ),
    "revoked {revoked}, cleaner status {status}, left {remaining}": (
        "ingetrokken {revoked}, opruimer status {status}, over {remaining}"
    ),
}

CLOSING = {
    "9. Evidence": "9. Bewijs",
    "expected": "verwacht",
    "seen": "gezien",
    "Every deployment runs through one central, reusable workflow in the platform repo. The "
    "immutable subject contains the repo ID, the environment and that workflow; another workflow, "
    "branch or pull request gets no token for the deploy identity.": (
        "Elke uitrol loopt via één centrale, herbruikbare workflow op de platformrepo. Het "
        "onveranderlijke subject bevat repo-ID, environment en die workflow; een andere workflow, "
        "branch of pull request krijgt geen token voor de uitrolidentity."
    ),
    "The environment requires a reviewer other than whoever started the run, without admin bypass, "
    "and only from the default branch.": (
        "De environment vereist een reviewer die niet de starter is, zonder admin-bypass, alleen "
        "vanaf de default branch."
    ),
    "The deploy identity has no standing rights. Per approved job the broker gives a role "
    "assignment with an expiry and revokes it again; an ABAC condition in Azure limits which "
    "roles it may give to which identity.": (
        "De uitrolidentity heeft geen vaste rechten. De makelaar geeft per goedgekeurde job een "
        "roltoewijzing met vervaltijd en trekt die in; een ABAC-conditie in Azure begrenst welke "
        "rollen hij aan welke identity mag geven."
    ),
    "Azure Policy denies every federation that is not in the policy with exactly this identity, "
    "issuer, subject and audience, and every flexible federation. Only the PIM path changes that "
    "policy.": (
        "Azure Policy weigert elke federatie die niet met exact deze identity, issuer, subject en "
        "audience in het beleid staat, en elke flexibele federatie. Alleen het PIM-beheerpad "
        "wijzigt dat beleid."
    ),
    "What a team requests is in its repo (`.github/access.yaml`, after review). What a team may "
    "request is in the central policy. The gate checks every Terraform plan against it.": (
        "Wat een team aanvraagt staat in de repo (`.github/access.yaml`, na review). Wat een team "
        "mag aanvragen staat in het centrale beleid. De poort toetst elk Terraform-plan daaraan."
    ),
    "[dim]Not proven by this demo: Entra ID, real ARM and GitHub. Those are the "
    "acceptance tests in docs/DESIGN.md.[/dim]": (
        "[dim]Niet bewezen door deze demo: Entra ID, echte ARM en GitHub. Dat zijn de "
        "acceptatietests in docs/DESIGN.nl.md.[/dim]"
    ),
    "[bold green]Every scenario gave the outcome from the design.[/bold green]": (
        "[bold green]Alle scenario's gaven de uitkomst uit het ontwerp.[/bold green]"
    ),
    "The demo departs from the design: {error}": "De demo wijkt af van het ontwerp: {error}",
}

TEXTS = ROLES | OVERVIEW | ATTACK | REMEDIATION | GATE | BROKER | CLEANUP | CLOSING
