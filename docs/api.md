# Addresses

What FlawForge promises to scripts, links and bookmarks. The description for programs is at `/api/v1/openapi.json` (OpenAPI 3.1). It is made from the same table that answers the requests, and the tests compare it with what the program sends.

## API

```sh
curl -H "Authorization: Bearer $TOKEN" "https://<host>/api/v1/vulnerabilities?state=needs-review&severity=critical,high"
```

- **Who.** An API token from Settings, Access. A token of the kind *read* can ask for what a reader sees, so not for what is for administrators only, such as tokens, accounts, settings and ticket systems, and it changes nothing. A token of the kind *reports* uploads reports and nothing else. A token of the kind *decisions* (*Read and decide* in the pages) reads like the first, and [saves decisions](#decisions-from-a-script). A token of the kind *calendar* [fetches the calendar of deadlines](#deadlines-in-a-calendar) and nothing else. A token ends at its date, or when the FlawForge account that made it is deleted, disabled or no administrator any more, or when FlawForge accounts are switched off; the list then says `ended`. Of people from single sign-on FlawForge learns that only when they sign in again: then the token ends, as it does when single sign-on is switched off. A token of such a person is also suspended when this person has not signed in for 90 days (`TOKEN_MAKER_DAYS`), and works again after the next sign-in as an administrator. In the list, `makerSignIn` has the last sign-in, when the token stops without another one, and whether it is suspended. All other changes come from people who are signed in, from our own pages. The rights of each route stand beside it in one table (`internal/server/api.go`).
- **Addresses** are nouns: a collection and its items. An ID that has a slash (images do) is encoded as usual, `%2F`. When a proxy refuses that, write `~1` for `/` and `~0` for `~`.
- **Methods.** `GET` asks (`HEAD` works too), `POST` adds, `PUT` replaces, `PATCH` changes what is given, `DELETE` removes. A few actions have an address of their own: `preview`, `approve`, `undo`. `DELETE` of a decision takes a JSON body with the reason: a reason can be long, and addresses end up in the logs of proxies.
- **Answers.** 200, 201 with `Location` for one new thing, 202 when the work goes on, 204 without content.
- **Lists** are `{"items": [], "total": 0, "limit": 25, "offset": 0}`. Long lists have a limit of 25 unless `limit` says another one, up to 500. Short lists come whole, and `limit` is `null` then.
- **Team readers.** Someone with the role *team reader* gets answers as if only the hosts of the own teams existed: another host is a 404 like one that was never there. Addresses that also tell about others answer 403 ([which](technical.md#own-teams-only)). A *team analyst* gets the same answers and can also use the addresses that save, change, revoke and undo decisions, for hosts of the own teams by name; anything wider is a 403.
- **Errors** are problems as in RFC 9457 (`application/problem+json`). `detail` is a sentence for people. 400: the request is wrong, also for an unknown parameter or field, so that a typing error does not list everything. 401: not signed in, or the token does not work: it is unknown, has expired or ended, or is suspended because the person from single sign-on who made it [has not signed in for too long](technical.md#api-tokens-and-people-who-leave). 403: not allowed. 404, 405 with `Allow`. 409: something changed meanwhile, also when `revision` is an old one. 413: too large. 429 with `Retry-After`: 30 changes a minute for each person and 300 reports for each token. Every replica counts for itself, so with two replicas it can be up to twice as many. 502: the ticket system or the mail server said no. 503 with `Retry-After`: no data yet (`"code": "starting"`), the database is away, or others are uploading reports. After a replica was lost that can last up to two minutes. **A script should try again** after 429 and 503, as long as `Retry-After` says and a limited number of times: `curl --retry 5` does that. The same report uploaded twice changes nothing the second time.
- **Values.** Field names are camelCase. Fixed values are words in small letters with hyphens, such as `needs-review`. Two are words of others and stay as they are: the reasons of VEX documents (`component_not_present`) and the names of scanners (`Trivy`). Times are RFC 3339 in UTC, days `2027-01-31`. Five numbers in a row are severities from unknown to critical.
- **Changes on top of others.** A decision is previewed first. Saving it needs the `fingerprint` of the preview; everything else that changes decisions needs the `revision` of the latest summary.
- **New fields** can appear at any time. Anything that would break a script gets a new number in the address.

| Address below `/api/v1` | What it is about |
| --- | --- |
| `GET /summary`, `GET /me` | The figures and settings that every page needs, and who is asking |
| `PUT /me/password`, `PUT /me/start-page`, `GET` and `PUT /me/appearance` | The own password, the page that opens first, and how the pages look |
| `GET /about`, `GET` and `POST /sync` | Version and sources; when the scanners were read, and have them read now |
| `GET /vulnerabilities`, `/vulnerabilities/{cve}`, `…/details`, `…/hosts`, `…/hosts/{id}`, `…/changes` | The list, one of them, what the scanners say about it, the list of its hosts alone, why one host has it, and where it was fixed or came back |
| `…/{cve}/comments`, `…/tickets`, `…/requests` | The discussion, the tickets, and requests for an exception |
| `…/{cve}/taken`, `…/ratings` | `PUT` assigns it to yourself and `DELETE` unassigns yourself; `POST` sets a custom rating that is higher than the one of the scanner, and `DELETE …/{id}` takes it back |
| `GET /hosts`, `/hosts/{id}`, `…/installed`, `…/changes`, `…/report-changes` | The list, one of them, its packages, what was fixed on it or came back, and which reports opened or closed findings on it |
| `POST /hosts/{id}/decisions`, `…/preview` | Several vulnerabilities of one host at once |
| `GET /packages`, `/checks`, `/checks/{key}`, `/checks/unread` | Packages, and the failed configuration checks of Wazuh |
| `GET /plan`, `/plan/hosts?update=`, `/plan/commands?update=` | The patch plan, the hosts of a step, and the commands and the Ansible playbook for it |
| `POST /plan/decisions`, `…/preview`, `POST /plan/tickets` | A decision and a ticket for a step |
| `GET /decisions`, with `?list=rules`, `expiring`, `approvals`, `my-teams` | The lists of decisions; `?history=true` for everything ever saved |
| `POST /decisions/preview`, `POST /decisions`, `GET`, `PATCH` and `DELETE /decisions/{id}` | Preview, save, read, edit and revoke a decision |
| `POST /decisions/approve`, `/decisions/undo`, `/decisions/{id}/approve`, `…/undo` | Approve or take back up to 1,000 at once, or one |
| `POST /decisions/unreported`, `…/preview`, `POST /vex` | Close findings that nobody reports any more, and read the VEX file of a vendor |
| `/decision-sets` | One decision for many findings: `GET`, `POST` with the fingerprint of `…/preview`, `DELETE` to revoke, `…/{id}/approve` and `…/{id}/undo`. `/decisions` lists them with `many` and without a CVE |
| `GET /requests`, `POST /requests/{id}/answer` | Requests for an exception, and the answer to one |
| `GET /tickets`, `/tickets/{id}`, `/ticket-systems` | Tickets, and the systems they are in. Only administrators can read and change the systems |
| `GET /scanners`, `POST /reports` | Where the findings come from, and the upload of a report |
| `GET /assets`, `/assets/{id}`, `DELETE`, `PUT` and `DELETE /assets/{id}/host` | What the reports are about, remove it, and join it with a host or separate it. `DELETE /assets` removes several |
| `/connections` | The scanners that are asked: `GET`, `POST`, `PATCH` and `DELETE`, `…/{id}/check`, `…/{id}/fetch` and `…/{id}/confirm`. Changes need the `mark` of the settings, which works like a `revision` |
| `GET /teams`, `/teams/{id}` | The owner teams with their figures |
| `GET /remediation?days=`, `/remediation/changes`, `/comparison` | What was fixed and how fast, the list of every fix and every return, and the report that compares two dates |
| `GET /exports/…` | Lists as files: `vulnerabilities`, `vulnerability-hosts`, `hosts`, `packages`, `checks`, `decisions`, `decision-set`, `findings-to-accept`, `tickets`, `plan`, `remediation`, `comparison` and `audit-trail`, each with `.csv` or `.xlsx`; also `comparison.pdf`, `evidence.zip`, `csaf.json`, `openvex.json` and `cyclonedx.json` |
| `/views` | The saved views of the person who asks: `GET`, `POST`, `PATCH` and `DELETE /views/{id}` |
| `/tokens`, `/users` | API tokens and FlawForge accounts, with `POST /users/{username}/password` |
| `GET` and `PATCH /settings`, `GET /settings/teams`, `PUT` and `DELETE /settings/logo`, `POST /settings/test-message` | The settings, which hosts belong to which team, the logo, and a test message |
| `PUT /exploit-data` | The KEV catalog or the EPSS scores as a file |
| `DELETE /demo/copy` | Public demo only: throw the own copy away |

Some answers and parameters that the table does not show:

- `/api/v1/vulnerabilities` counts in `risk` what each filter would list, together with all others that are set: beside `overdue`, `kev` and `mine` also `unconfirmed` (marked as fixed, but still reported), `unreported` (no longer reported) and `unlisted` (of these, those that `why=only-while-signed-in` lists).
- `/api/v1/plan?update=` returns only this update, by its key or by another of its packages, wherever it is in the plan and with the figures that it has there. `kind` and the other parameters say which plan. `steps` is empty when no open finding needs the update.
- `/api/v1/exports/remediation.csv` takes the parameters of the list `/api/v1/remediation/changes`: `days` (30, 90 or 365), `change` (`fixed` or `reopened`), `sort` (`day`, `kind`, `cve`, `host`, `severity` or `days`) and `direction` (`asc` or `desc`).
- `/api/v1/remediation`, `/api/v1/teams` and `/api/v1/comparison` count a fix only when it has a proof and its finding did not come back in the time. What they leave out is in `cameBack` (found again later) and `unproven` (no record of what was seen), in the comparison under `repairs`. In `/api/v1/remediation/changes` these have the `kind` `found-again` and `no-record`; `change=fixed` lists only what counts.
- `parts` in `/api/v1/comparison` add up to the change of the open findings. `fixed`, `cameBack` and `unproven` are fixes, and `closed` is what the other parts have although a decision had closed it already.
- A ticket for an update has `kind`: `host`, `image` or `app`.
- The accepted risks in `/api/v1/comparison` have `by`: who accepted the risk and when, and in `approval` who approved it.

## Decisions from a script

An administrator makes a token *Read and decide* under Settings, Access. Besides reading, it can `POST /decisions/preview`, `POST /decisions`, `PATCH /decisions/{id}` and `DELETE /decisions/{id}`: one vulnerability at a time, on a host, chosen hosts, an image, a group, an operating system or everywhere. The rules are those of an analyst in the pages: the reason, the longest duration, the severity it covers, the fingerprint of the preview and the revision.

It cannot approve, decide on many vulnerabilities at once, mark anything as fixed or as no longer reported (nor edit such a decision and keep it so), comment, create tickets, or change anything else. Where decisions need approval, what it saves waits for a person, who cannot be the administrator that made the token. The decision and the audit trail name the token and who made it: *API token bot (made by Ana)*.

- **422** with the reason in words: the rules refuse the decision.
- **409**: something changed since the preview or the revision. Preview again. The same request sent twice saves one decision: the second time it gets 409, and after a new preview the answer names the one that is there, with `unchanged`.
- **429** with `Retry-After`: one token adds at most 300 entries to the history in an hour, on all replicas together, besides the limits of everyone.

The token comes from a file that only you can read, and `curl` gets it on its input, so that it is in no command line:

```sh
fw() { at=$1; shift; printf 'Authorization: Bearer %s\n' "$(cat ~/.flawforge-token)" | curl -sS --fail-with-body -H @- "https://<host>/api/v1$at" "$@"; }
decision='{"cve":"CVE-2026-0001","scope":"host","value":"<ID of the host>","severity":"all","state":"not-affected","owner":"<team>","justification":"component_not_present","reason":"The module is not installed"}'
fingerprint=$(fw /decisions/preview -d "$decision" | jq -r .fingerprint)
fw /decisions -d "$(echo "$decision" | jq --arg f "$fingerprint" '.fingerprint = $f')"
```

## Pages

| Page | Address |
| --- | --- |
| Overview | `/overview`; `/` opens the page that someone chose to start with |
| Vulnerabilities | `/vulnerabilities`, with filters such as `?state=needs-review&severity=critical,high` |
| One vulnerability | `/vulnerabilities/CVE-2027-1`; over other pages `?cve=CVE-2027-1` |
| Hosts, packages, insecure settings, other results | `/hosts`, `/hosts/{id}`, `/packages`, `/configuration`, `/other-results` |
| Updates | `/updates/systems`, `/updates/end-of-life`, `/updates/no-fix`, `/updates/maintenance`, and all of them in one order at `/plan` |
| Decisions | `/decisions`, `/decisions/rules`, `/decisions/expiring`, `/decisions/approvals`, `/decisions/my-teams`, `/decisions/many`, `/decisions/many/{id}`, `/decisions/requests` |
| Tickets | `/tickets` |
| Scanners | `/scanners`, `/scanners/reports`, `/scanners/hand-in` |
| Reports | `/reports`, `/reports/summary`, `/reports/fixes`, `/reports/evidence` |
| Teams | `/teams`, `/teams/{id}` |
| Settings | `/settings`, and below it `/teams`, `/host-facts`, `/notifications`, `/ticket-systems`, `/appearance`, `/access`, `/history` |
| Your profile, about | `/profile`, `/profile/appearance`, `/profile/password`, `/about` |

- A person who is not signed in lands at the link after the sign-in, also through single sign-on. Only addresses of FlawForge count.
- Any other address is a page with status 404.

## Deadlines in a calendar

Make a token of the kind *Calendar* under Settings, Access, for one owner team or for all. The page shows the address once: `<PUBLIC_ORIGIN>/api/v1/calendar.ics?token=<token>`. Subscribe to it in the calendar program (Outlook: *Add calendar*, *Subscribe from web*). The program decides how often it fetches it.

- **What is in it:** all-day entries with the number of open findings that become due on that day, by severity, and the number of decisions that end; one entry on today with what is past due already. It reaches 400 days ahead. For a team, a decision counts when it holds a finding of one of its hosts today. Every entry names the team and links to a page of FlawForge, which needs the usual sign-in.
- **What is not in it:** no host names and no CVE numbers, because calendar programs cannot sign in and many fetch a calendar from servers of their vendors. Findings that no scanner reports any more and that are not proven to be fixed have no entry. Maintenance windows are not in it.
- **The address is a secret.** FlawForge keeps the path without the token in its log, and no error repeats it. A proxy or ingress in front of FlawForge may log whole addresses: look at its settings. Delete the token to end the subscription.
- The token works only here, and nothing else opens this address. If its team is deleted, the answer is an error, not an empty calendar.

It was checked against RFC 5545 by tests only, not tried with Outlook or another calendar program.
