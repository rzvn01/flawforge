# Settings

Every setting is an environment variable. The Helm column names the chart value that sets it; "Secret" means a key in `existingSecret`. All settings are checked at start-up. A wrong value stops the process with one JSON log line (`"level":"fatal"`) that lists every problem.

| Variable | Helm value | Default | Meaning |
| --- | --- | --- | --- |
| `MODE` | always `live` | `demo` (image: `live`) | `live` uses PostgreSQL and reads Wazuh when it is configured; `demo` uses synthetic data, SQLite, no sign-in, loopback only |
| `PORT` | fixed 4317 | `4317` | HTTP port |
| `METRICS_PORT` | fixed 9464 | `9464` (live and public demo), off (demo) | Prometheus port; `0` turns it off; must differ from `PORT` |
| `PUBLIC_ORIGIN` | `host` | required | HTTPS address users open, for example `https://flawforge.example.com` |
| `APP_VERSION` | `image.tag` | the version in the program | Version shown on About and in `flawforge_info` |
| `TRUST_PROXY` | `trustedProxies` | `0` (chart `1`) | Number of proxies in front that append to `X-Forwarded-For` (the ingress, plus any gateway). The client address for sign-in throttling, and for the limits of the public demo, is the entry that many places from the right; entries further left are ignored because the client can set them. |
| `DATABASE_URL` | Secret | required | PostgreSQL URL, for example `postgresql://user:password@host:5432/flawforge?sslmode=verify-full`. Every installation needs a database of its own, and not only a schema of its own: the locks count for the whole database, so two installations in one would wait for each other. `sslmode=verify-full` checks the certificate and the host name, with the CAs of the system and of `EXTRA_CA_CERTS`; `require`, `prefer` and `verify-ca` do the same here. `no-verify` takes any certificate, and `disable` is for a database without TLS in a network that no one else can reach. FlawForge does not start without `sslmode`, unless PostgreSQL runs on the same computer (`localhost`, a loopback address or a socket) |
| `REPORT_DAYS` | `reportDays` | `30` | Days after which the report of another scanner is marked as old, 1 to 3650. Its findings stay |
| `CONNECTIONS` | `connections.list` | none | JSON list of other scanners that FlawForge asks by itself, see [below](#connections) |
| `CONNECTIONS_FILE` | none | none | The same list in a file, instead of `CONNECTIONS` |
| `CONNECTIONS_EDIT` | `connections.edit` | `on` | `off`: only this list counts. Nothing can be changed on the page Scanners, and what was changed there before is ignored |
| `CONNECTIONS_KEY` | Secret | empty | Encrypts the passwords that administrators type on the page: at least 32 random bytes as Base64 or hexadecimal digits, for example from `openssl rand -base64 32`. Without it, only connections of the list can have a password. `CONNECTIONS_KEY_FILE` names a file with it |
| `CONNECTIONS_KEY_OLD` | Secret | empty | The key before. To change the key, set both: every password is encrypted again at the start, and then the old key can go. Also as `CONNECTIONS_KEY_OLD_FILE` |
| `CONNECTIONS_ALLOW` | `connections.allow` | empty | Hosts and networks that connections typed on the page may reach, with commas between them: `*.example.org,10.20.0.0/16`. Empty: all but FlawForge itself, link-local addresses and the metadata services of clouds, which are never allowed |
| `INDEXER_URL` | Secret | none | Wazuh indexer, `https://` only, without credentials. Not needed: Wazuh servers can be added on the page Scanners |
| `INDEXER_USERNAME` | Secret | with `INDEXER_URL` | Read-only indexer user. It needs to read `WAZUH_INDEX`, `WAZUH_MONITORING_INDEX` and `wazuh-states-inventory-packages-*` (the installed programs, so that findings that Wazuh lost do not count as fixed, and to see which hosts have no list of programs). For Wazuh 5: `wazuh-states-vulnerabilities*`, `wazuh-states-inventory-packages*` and `wazuh-metrics-agents*`. With Wazuh 5, it also needs the right `indices:data/read/scroll/clear`: without it, each question with many answers stays open on the indexer for some minutes, although nothing is wrong with what was read |
| `INDEXER_PASSWORD` | Secret | with `INDEXER_URL` | Its password |
| `WAZUH_INDEX` | `wazuh.index` | `wazuh-states-vulnerabilities-*` | Vulnerability index pattern. With this default, the copies that a Wazuh upgrade leaves (`-*-backup`) are left out, and with Wazuh 5 `wazuh-states-vulnerabilities` is read ([Wazuh 5](technical.md#wazuh-5)) |
| `WAZUH_MONITORING_INDEX` | `wazuh.monitoringIndex` | `wazuh-monitoring-*` | Agent status index pattern. With this default, `wazuh-metrics-agents` is read with Wazuh 5 |
| `AGENT_STATUS` | `wazuh.agentStatus` | `on` | `on` or `off`: read agent status and Wazuh groups |
| `STALE_DAYS` | `wazuh.staleDays` | `7` | Agents not seen for this many days are flagged as out of date. The days count to the last time that the list of agents was read |
| `WAZUH_DASHBOARD_URL` | `wazuh.dashboardUrl` | empty | Wazuh dashboard address; adds links from hosts to the agent in Wazuh. For the server in `INDEXER_URL`; each other one has a field for it on the page Scanners |
| `WAZUH_API_URL` | `wazuh.api.url` | empty | Wazuh server API (port 55000) for configuration assessment (SCA) of the server in `INDEXER_URL`. Each other one has fields for it on the page Scanners |
| `WAZUH_API_USERNAME` | Secret | empty | Read-only Wazuh API user (agent:read, sca:read); a user that can change anything is refused |
| `WAZUH_API_PASSWORD` | Secret | empty | Its password |
| `SCA_HOURS` | `wazuh.api.scaHours` | `12` | Hours between configuration assessment reads, 1 to 168 |
| `WAZUH_API_RATE` | `wazuh.api.requestsPerMinute` | `100` | Most requests a minute to the Wazuh API. Wazuh allows 300 for all its clients together and refuses everyone above that, its own dashboard too; keep this well below its `max_request_per_minute` |
| `WAZUH_API_FINGERPRINT` | `wazuh.api.fingerprint` | empty | SHA-256 fingerprint of a self-signed API certificate (Wazuh's default); only that certificate is accepted |
| `WAZUH_API_ALLOW_WRITE_USER` | `wazuh.api.allowWriteUser` | `no` | `yes` allows an API user that can change Wazuh (not recommended); FlawForge still only reads |
| `AGENT_STATUS_MINUTES` | `extraEnv` | `90` | Look-back for agent status snapshots, 20 to 10080 |
| `LISTEN_MINUTES` | `listenMinutes` | `15` | Minutes from one look at Wazuh to the next, 0 to 1440. A look finds what changed, and only that is read. On a large index the pause is longer: 50 times as long as a look takes. Analysts can start one sooner with the Sync button. Then hosts that changed are read completely even when that was done less than 6 hours ago. `0` turns the looks off, and every read is a full one |
| `REFRESH_MINUTES` | `refreshMinutes` | `1440` | Minutes between full reads of Wazuh, 10 to 1440. With `LISTEN_MINUTES` at `0`, set it to about 360 |
| `ASSET_GROUPS` | `hostGroups` | `{}` | JSON object: exact host name to group |
| `HOST_GROUPS` | `hostGroupRules` | `[]` | JSON list of `{"match": "web-*", "group": "Web"}`; `*` matches any characters |
| `TICKET_SYSTEMS` | `tickets.systems` | none | JSON list of ticket systems: Jira, GitHub, GitLab, Gitea, Forgejo, YouTrack, Redmine, Azure DevOps, ServiceNow, osTicket and webhooks, see [below](#ticket-systems) |
| `APPROVAL` | `approval` | `off` | Second person for risk accepted, not affected, false positive, duplicate and no longer reported, and for a claim that something is fixed that gives the scanner more time to confirm it than an earlier claim did: `off`, `analyst` or `admin`. Whoever can make accounts can also make the second person: the names of others are refused, the account stands beside each name, and the audit trail has every account that was made, changed or deleted. Switching it on can bring findings back to review that an old decision had closed ([how](technical.md#decisions)). No account can approve its own decision, but one person with two accounts can: see [sign-in](technical.md#sign-in) |
| `APPEARANCE` | `appearance` | look of FlawForge, as the computer is set, compact | How the pages look for everyone who has not chosen, and on the sign-in page. JSON `{"look": "blue", "mode": "system", "density": "compact", "language": "auto", "accent": "#0b5fa5", "organization": "Example"}`. `look`: `flawforge`, `blue`, `contrast` or `quiet`; `mode`: `system`, `light` or `dark`; `density`: `compact` or `comfortable`; `layout`: `classic`, `dashboard` or `workbench`; `language`: `auto` or a code such as `de`; `overview`: the blocks of Overview. See [Appearance](#appearance) |
| `REASON_REQUIRED` | `reasonRequired` | `critical` | Which decisions that close a finding without a fix (risk accepted, not affected, false positive, duplicate) need a reason in the note: `off`, `critical` (critical findings and known exploited CVEs) or `always`. For not affected, a justification is a reason too |
| `NOTIFY` | `notify` | off, 06:00 UTC, weekly on Monday | JSON `{"enabled": true, "hour": 6, "weekday": 1, "dueDays": 3, "newFindings": "critical", "monthDay": 1, "recipients": [{"team": "all", "emails": ["a@example.org"]}]}`: daily digest, weekly report and alerts for known exploited CVEs. A recipient with `"only": "weekly"` gets the weekly report alone, and those in `monthlyRecipients`, a list like `recipients`, get the monthly one alone. `monthDay` is the day, 1 to 28, on which the report about the month before goes out ([how](technical.md#monthly-report-by-mail)); without it there is none. `newFindings` is `critical`, `high` (with critical) or `off`, the default ([how](technical.md#messages-about-new-findings)) |
| `SMTP_URL` | Secret | empty | Mail server: `smtps://user:password@host:465` or `smtp://user:password@host:587`. With `smtp://`, STARTTLS is used when the server offers it. Without it a message goes out as it is, with a warning in the log; `?requireTLS=true` sends nothing then, and `?ignoreTLS=true` says that this is meant. A password is never sent without encryption: the message fails instead, unless `?ignoreTLS=true` is set. Write `/`, `#`, `?` and `%` in the password as `%2F`, `%23`, `%3F` and `%25` |
| `SMTP_FROM` | `notify.from` | empty | Sender address, required with `SMTP_URL` |
| `NOTIFY_WEBHOOK_URL` | Secret | empty | One chat channel for the messages about all teams |
| `NOTIFY_WEBHOOK_FORMAT` | `notify.webhookFormat` | `json` | `json`, `teams` (adaptive card), `slack`, `discord`, `googlechat`, `ntfy`, `gotify` or `telegram`, see [chats](technical.md#chats-for-messages). Mattermost takes `slack` |
| `EVENTS` | `events` | off | JSON `{"url": "https://siem.example.org/in", "format": "json", "names": false}`: every change of the history and the audit trail goes to a SIEM, from the moment this is set. `format` is `json` or `splunk`. Without `names`, no host name and no free text leaves ([what leaves](technical.md#events-for-a-siem)) |
| `EVENTS_TOKEN` | Secret | empty | The token of that address. Or `EVENTS_TOKEN_FILE` |
| `HISTORY_DAYS` | `historyDays` | `730` | Days to keep the fixed and reopened history, and the notes of which reports opened or closed findings and on which days hosts were scanned, 90 to 3650. What people decided, set or wrote is not removed by age. When someone deletes a comment, its text is gone and an entry stays: who deleted whose comment, and when. |
| `HISTORY_LINES_A_DAY` | `historyLinesADay` | `100000` | How many findings of one asset the reports that are uploaded can close, let go or bring back in one day (UTC), 1000 to 10000000. Each of them is a line of the history, and those stay for `HISTORY_DAYS`. A report that would add more is refused as a whole and says from when it works again. Nothing of it is stored, so no finding counts as fixed by it. The first report of a day that changes an asset always fits, whatever its size. The page Scanners names such assets to administrators. An honest scanner stays far below it: the default is as much as the largest report can have findings. |
| `FIX_VERIFY_DAYS` | `fixVerifyDays` | `7` | Days the scanner has to confirm a "Fixed" decision (the finding disappears) before its hosts return to review, 1 to 90. A finding that no scanner reports any more needs no confirmation, unless its program is still installed in a version with the flaw |
| `FIX_CONFIRM_HOURS` | `fixConfirmHours` | `24` | For Wazuh only: a finding counts as fixed when two complete reads of its host, at least this many hours apart, do not have it and its program has a version without the flaw, 0 to 720. An update that is seen in the list of programs counts at the next look, whatever this says. You can set less, and with `0` one read and that proof are enough. But an old version that was there beside the new one, such as a kernel, always has to be missing for 24 hours, and the list of programs of a new host counts as complete after 6 hours at the earliest. A program that is only missing in the list closes nothing, however long that lasts: a person closes its findings, under *Program not in the list* |
| `AUTH` | `auth.mode` | `local` without an issuer, else `oidc` (chart `oidc`) | `local`, `oidc` or `oidc,local` |
| `OIDC_ISSUER` | `auth.issuer` | none | HTTPS issuer URL |
| `OIDC_CLIENT_ID` | `auth.clientId` | none | OIDC client ID |
| `OIDC_CLIENT_SECRET` | Secret | none | OIDC client secret |
| `ENTRA_TENANT` | `auth.entraTenant` or Secret | none | Entra tenant ID; sets the issuer and checks the token's tenant |
| `ENTRA_CLIENT` | Secret | none | Entra client ID (alternative to `OIDC_CLIENT_ID`) |
| `ENTRA_SECRET` | Secret | none | Entra client secret (alternative to `OIDC_CLIENT_SECRET`) |
| `OIDC_NAME` | `auth.name` | `Microsoft` (Entra), `single sign-on` | Button text on the sign-in page |
| `OIDC_SCOPES` | `auth.scopes` | `openid profile email` | Requested scopes, separated by spaces. `openid` must be among them |
| `OIDC_ROLES_CLAIM` | `auth.rolesClaim` | `roles` | Claim path with role names |
| `OIDC_GROUPS_CLAIM` | `auth.groupsClaim` | `groups` | Claim path with group values for owner teams |
| `OIDC_ID_CLAIM` | `auth.idClaim` | `oid` (Entra), `sub` | Claim that identifies a user. It must never change and never be given to another person: the history, the comments and the rule that a second person approves go by it. A name or mail address that people can edit is wrong here |
| `OIDC_DEFAULT_ROLE` | `auth.defaultRole` | none | `reader`, `analyst` or `admin` for users without a matching role. It is not given to someone whose roles come from the groups when Entra sends no list of them |
| `SESSION_HOURS` | `auth.sessionHours` | `8` | Longest session, 1 to 24. With single sign-on it ends with the ID token of the provider, but not in the first hour. For people with own teams only it ends after 30 minutes at the latest |
| `TOKEN_MAKER_DAYS` | `auth.tokenMakerDays` | `90` | Only with single sign-on: an API token is suspended when the person who made it has not signed in for so many days, 1 to 730. It works again after the next sign-in of this person as an administrator ([why](technical.md#api-tokens-and-people-who-leave)) |
| `ROLES_READER` | `roles.reader` | `Triage.Reader` | Comma-separated role names |
| `ROLES_TEAM_READER` | `roles.teamReader` | none | Comma-separated role names of people who see only the hosts of their owner teams ([how](technical.md#own-teams-only)). With another role as well, someone sees everything |
| `ROLES_TEAM_ANALYST` | `roles.teamAnalyst` | none | The same for people who also decide on the hosts of their owner teams ([how](technical.md#analysts-with-own-teams)) |
| `TEAM_READER_NOTES` | `teamReaderNotes` | `hidden` | Whether team readers see the notes of decisions on their hosts and who decided: `hidden` or `shown`. Administrators can change it in the app |
| `ASK_EXCEPTIONS` | `askExceptions` | `off` | Whether people who can only read can request an exception on a CVE for hosts that they see ([how](technical.md#requesting-an-exception)): `off` or `readers`. Administrators can change it in the app |
| `ROLES_ANALYST` | `roles.analyst` | `Triage.Analyst` | Comma-separated role names |
| `ROLES_ADMIN` | `roles.admin` | `Triage.Admin` | Comma-separated role names |
| `ADMIN_USERNAME` | Secret | none | First local administrator, used only while no local account exists |
| `ADMIN_PASSWORD` | Secret | none | Its initial password, at least 12 characters; must be changed at first sign-in. When strangers guess it before that, the log has an address that lets you in ([how](technical.md#sign-in)) |
| `DEFAULT_EXPIRY_DAYS` | `decisions.defaultDays` | `30` | Default decision length, 1 to 1095 |
| `MAX_EXPIRY_DAYS` | `decisions.maxDays` | `365` | Longest decision length, 1 to 1095 |
| `QUIET_DAYS` | `quietDays` | `30` | A finding that is missing without a proof of a repair stays open. After so many days, in which at least three complete scans of the same kind did not find it, it leaves as "no longer reported", never as fixed. One whose version with the flaw is still seen on the host never leaves this way. Critical and known exploited ones never do, nor do those that no one has rated; and without a list of exploited CVEs nothing does. 0 to 1095; `0`: only people close them. Administrators can change it in the app |
| `SCAN_DAYS` | `scanDays` | `14` | A host counts as scanned when a scanner looked at it in so many days, today included, 1 to 365 ([more](technical.md#how-much-is-scanned)). Administrators can change it in the app |
| `SUPPORT_MONTHS` | `supportMonths` | `6` | So many months before the vendor stops to repair a system or program, the pages say so ([more](technical.md#end-of-support)). 0 to 60; `0`: only when it has ended. Administrators can change it in the app |
| `HOST_SUPPORT` | `hostSupport` | `[]` | JSON list of what you know about the support of the systems of some hosts: `{"match": "<group or host name>", "until": "2028-10-10", "paid": true}` for a contract, or `{"match": "...", "until": "2027-12-31", "reason": "The machine needs it"}` for systems that stay without support. At most 500 entries; each needs `"paid": true` or a `reason` of up to 200 characters. Administrators can change it under Settings, Host facts |
| `NOTICE` | `notice` | empty | Plain text shown above every page, up to 300 characters |
| `OWNER_GROUPS` | `ownerGroups` | `{}` | JSON object: groups claim value to team name; empty keeps owners as free text |
| `HOST_CONTEXT` | `hostContext` | `[]` | JSON list of host facts: `{"match": "<group or host name>", "critical": true, "exposed": true, "control": "<text>", "window": "2nd Sunday"}`. `exposed` marks hosts that can be reached from the internet: they can be filtered, and their deadlines stay the same |
| `HOST_OWNERS` | `hostOwners` | `[]` | JSON list of `{"match": "<group or host name>", "team": "<OWNER_GROUPS key>"}` |
| `DEADLINE_RULES` | `deadlineRules` | `[]` | JSON list of up to 50 rules `{"match": "<group or host name>", "days": {"critical": 7, "high": 14, "medium": 30, "low": 90, "unknown": 90}, "kev": 7}`, or with `"team": "<OWNER_GROUPS key>"` instead of `match`. The first fitting rule counts, other hosts have the days of `SLA` ([more](technical.md#other-deadlines-for-some-hosts)) |
| `SLA` | `sla` | Critical 15, High 30, Medium 90, Low 180, KEV 15, critical hosts 50%, list of CISA | JSON `{"days": {...}, "kev": n, "criticalShare": percent, "exploitedLists": "both"}`: remediation days from first detection; business-critical hosts get that share of the time. `exploitedLists` says which lists make a vulnerability known to be exploited: `cisa`, `eu` or `both` ([more](technical.md#lists-of-exploited-vulnerabilities)) |
| `FEEDS` | `feeds.enabled` | `on` | `on` or `off`: download CISA KEV and EPSS, and the list of the EU when `exploitedLists` has it. Administrators can also upload the files, or all in one zip, on the About page |
| `FEED_HOURS` | `feeds.hours` | `24` | Feed download interval, 1 to 720 |
| `KEV_URL` | `feeds.kevUrl` | CISA KEV JSON | Address of the KEV catalog, for a mirror of your own. The usual one is `www.cisa.gov`; when it fails, FlawForge asks `raw.githubusercontent.com`, where CISA publishes the same file. A mirror has no second address |
| `EPSS_URL` | `feeds.epssUrl` | EPSS CSV (gzip) | The same for the EPSS scores: `epss.cyentia.com`, then `epss.empiricalsecurity.com` |
| `EU_KEV_URL` | `feeds.euKevUrl` | EU KEV JSON | The same for the list of the EU at `raw.githubusercontent.com`. It is asked for only when `exploitedLists` has it. There is no second address |
| `WINDOWS_UPDATES` | `feeds.windowsUpdates` | `off` | `on` downloads which update (KB) brings each build of Windows 10, Windows 11 and Windows Server from 2016 on, so that the update list and the panel of a CVE name the update to install. Nothing is downloaded with `FEEDS=off`. The documents come from the API of Microsoft: read its terms of use before you turn this on |
| `WINDOWS_UPDATES_URL` | `feeds.windowsUpdatesUrl` | `https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/` | Where the documents of the Security Update Guide of Microsoft are, for a mirror of your own. The month comes behind it, such as `2024-Jan`, and the answer has to be the JSON form |
| `FEEDS_DIR` | `feeds.configMap` | none | Folder with `known_exploited_vulnerabilities.json(.gz)`, `epss_scores-current.csv(.gz)` and `eukev.json(.gz)`, read when a download fails. New files, like a new address, count from the next download on, also after a restart; a file uploaded on the page About counts at once |
| `EXTRA_CA_CERTS` | `caConfigMap` | none | PEM file with extra CAs; must exist. With Docker Compose, use `WAZUH_ROOT_CA` |
| `GOMEMLIMIT` | `extraEnv` | 85% of the container limit | Memory at which the program starts to clean up more often, for example `800MiB` |
| `DEMO_DB` | none | `demo.sqlite` | Demo SQLite file |
| `BENCHMARK` | none | `0` | `1`: demo with 1,500 hosts and 5 million host and CVE pairs (`scale-5m.sqlite`) |
| `DEMO_ADMIN` | none | `1` | `0`: the demo user is not an administrator |
| `DEMO_TEAM_READER` | none | `0` | `1`: the demo user has the role [team reader](technical.md#own-teams-only) and sees only the hosts of one team |
| `DEMO_ORIGIN` | none | none | With `MODE=demo`: a demo for everyone on the internet at this `https://` address, with a private copy for each visitor. See [technical.md](technical.md#public-demo). Cannot be combined with `SMTP_URL`, `NOTIFY_WEBHOOK_URL`, `EVENTS`, `TICKET_SYSTEMS`, `DEMO_DB` or `BENCHMARK`, nor with the settings of a real installation such as `DATABASE_URL`, `INDEXER_URL`, `WAZUH_DASHBOARD_URL` or `NOTIFY`: every visitor could read them |

Helm-only values: `connections.readCluster`, `connections.createRights`, `replicaCount` (default 2; 1 without high availability), `requireSeparateNodes` (default `false`; `true`: a pod waits rather than sharing a node), `image.repository`, `image.tag`, `image.pullPolicy`, `imagePullSecrets`, `existingSecret`, `ingress.enabled`, `ingress.className`, `ingress.annotations`, `ingress.tlsSecret`, `networkPolicy.enabled` (default `false`), `networkPolicy.appFrom`, `networkPolicy.metricsFrom` (who may reach the app and `/metrics`), `resources`, `extraEnv`, `podAnnotations`, `pdb.enabled`, `affinity`, `priorityClassName`, `nodeSelector`, `tolerations`.

Administrators can override `SLA`, `DEADLINE_RULES`, `OWNER_GROUPS`, `HOST_OWNERS`, `HOST_CONTEXT`, `NOTIFY`, `APPROVAL`, `REASON_REQUIRED`, `APPEARANCE`, `QUIET_DAYS`, `SUPPORT_MONTHS`, `SCAN_DAYS`, `HOST_SUPPORT`, `ASK_EXCEPTIONS`, the decision lengths and `NOTICE` on the Settings page. Each change is kept in `triage_settings` with the administrator and time, reaches every replica on its next request and can be reset to the configured value.

## Ticket systems

Set them up in Settings, Ticket systems, or with `TICKET_SYSTEMS`, at most 50 in the list. `CONNECTIONS_EDIT`, `CONNECTIONS_KEY` and `CONNECTIONS_ALLOW` hold for them as for connections. Each entry of the list is an object with these fields and those of its kind:

| Field | Meaning |
| --- | --- |
| `name` | Unique. The tickets belong to it, so do not rename it |
| `kind` | One of the kinds below |
| `address`, `username`, `caFile`, `ca`, `fingerprint`, `proxy`, `allowHTTP`, `paused` | As for [connections](#connections) |
| `passwordFile`, `passwordEnv` | A file with the token, which is read again each time, or the name of an environment variable that begins with `TICKET_`. In the chart, `passwordKey` names a key in `existingSecret` instead |
| `teams` | IDs of the owner teams whose tickets go there by default. Empty: those of all teams without a system of their own. Whoever makes a ticket can choose another system |
| `comment` | `true`: a comment when every finding of a ticket is proven to be fixed. Not for `osticket` and `webhook`, which cannot be read |

A token needs to create and read issues in one project, and nothing else. *Check the connection* reads the project and searches it, and creates nothing.

**`jira-cloud`** and **`jira`** (Jira Data Center 8.14 or later). Tried against a stand-in only.

| Field | Meaning |
| --- | --- |
| `address` | `https://example.atlassian.net`, or the address of your own Jira. For a Cloud token with scopes: `https://api.atlassian.com/ex/jira/<cloud ID>`, and the address for people in `site` |
| `username` | Jira Cloud only: the e-mail address of the account |
| token | Jira Cloud: an API token, with the scopes `read:jira-work` and `write:jira-work`. Jira Data Center: a personal access token |
| `project`, `issueType` | Key of the project, and the name of the type of issue |
| `priorities` | List such as `["Critical: Highest", "High: High"]`. What is not listed gets the priority that Jira gives |
| `labels`, `components` | Lists of names. Components have to be there |
| `fields` | Fixed values for other fields, such as `["customfield_10010: Security"]`. For a field with a list of values, write one of them; for anything else, JSON as in the REST API |

The account needs *Browse projects*, *Create issues* and, for comments, *Add comments*, in this project only. The first deadline of the hosts is the due date when the project has that field. *Check the connection* says which fields the project asks for.

**`github`** and GitHub Enterprise Server. Tried against a stand-in only.

| Field | Meaning |
| --- | --- |
| `address` | `https://github.com`, or the address of your own server |
| token | A fine-grained personal access token for this repository only, with *Issues: Read and write*. *Metadata: Read* comes with it |
| `repository` | `owner/name` |
| `labels`, `severityLabels` | List of labels, and a list such as `["Critical: urgent"]` |

**`gitlab`**, also on a server of your own. Tried against a stand-in only.

| Field | Meaning |
| --- | --- |
| `address` | `https://gitlab.com`, or the address of your own server |
| token | A project access token with the scope `api` and the role Planner, or Reporter before GitLab 17.7 |
| `project` | Path with all groups, or the ID |
| `labels`, `severityLabels` | As for GitHub |
| `confidential` | `true`: confidential issues. Tickets name your hosts, so set it when others can see the project |

**`azure-devops`**, work items of Azure DevOps Boards. Tried against a stand-in only.

| Field | Meaning |
| --- | --- |
| `address` | `https://dev.azure.com/<organization>`, or the collection of an Azure DevOps Server 2022 or later |
| token | A personal access token of this organization with the scope *Work Items: Read & write* and nothing else |
| `project`, `workItemType` | Name of the project, and of the type, such as `Task` |
| `labels`, `severityLabels` | Tags, and a list such as `["Critical: urgent"]` |

A token cannot be tied to one project, so give it to an account that may only see and edit work items in this project (and *Create tag definition* for new tags). The deadline is in the text. A state counts as closed when Azure DevOps puts it in the category *Completed* or *Removed*; *Resolved* is still open.

**`servicenow`**, incidents of ServiceNow or records of another task table. Tried against a stand-in only.

| Field | Meaning |
| --- | --- |
| `address` | `https://<instance>.service-now.com` |
| `username`, password | An account for FlawForge alone, with *Web service access only*. Its password is given like the token of the other kinds |
| `table` | Empty: `incident`. Another table has to be a task table |

The account needs to create and read records of this table and to add work notes, nothing more. Which role does that depends on your instance (for incidents often `itil`, which allows more than needed). A record counts as closed when its field `active` is false, so a resolved incident is still open. ServiceNow leaves out what an account may not write, without an error: look at the first ticket and its first comment. The description has at most 4,000 characters.

**`gitea`** and **`forgejo`** (tried against a stand-in only).

| Field | Meaning |
| --- | --- |
| `address` | The address of your server, with its path when it has one |
| token | An access token with `write:issue`, `read:repository` and `read:user`. A token reaches every repository of its account, so make an account of its own that is in this repository only, with write access when labels or due dates are wanted |
| `repository` | `owner/name` |
| `labels`, `severityLabels` | As for GitHub. The labels have to be there, among those of the repository |

**`youtrack`** (tried against a stand-in only).

| Field | Meaning |
| --- | --- |
| `address` | `https://example.youtrack.cloud`, or the address of your own server, with its path when it has one |
| token | A permanent token with the scope *YouTrack* only. It has the rights of its account, so make an account of its own that has, in this project only: *Read Project Basic*, *Read Issue*, *Create Issue*, and for comments *Create Comment* |
| `project` | The ID of the project, such as `SEC` |

**`redmine`** (tried with Redmine 6.1).

| Field | Meaning |
| --- | --- |
| `address` | The address of your server, with its path when it has one |
| token | An API access key, from *My account*. It has the rights of its account, so make an account of its own whose role in this project can only view and add issues and add notes. An administrator has to enable the REST web service under *Administration*, *Settings*, *API* |
| `project` | The identifier of the project, as in its address |
| `tracker` | The name of a tracker of the project. Without it, Redmine takes the first one |
| `format` | `Markdown` (the default) or `Textile`, as under *Administration*, *Settings*, *General* |

Redmine leaves out what an account may not write, such as a note, without an error: look at the first ticket and its first comment. An issue gets a due date only when that is after today, because Redmine refuses one that is due before it starts.

**`osticket`**: `address` is `https://<server>/api/tickets.json`, and the token is an API key of osTicket. The key is tied to the address that osTicket sees, which is its reverse proxy if there is one. `email` is the requester, `link` the address of a ticket with `{number}` in it, for example `https://<server>/scp/tickets.php?number={number}`, and `topics` a list of help topics such as `["default: 1", "<team ID>: 12"]`.

**`webhook`**: `address` receives each ticket as JSON, with the token as a bearer token; the token is optional, and `link` is as for osTicket. `title` and `text` are for people. `pkg`, `cve` and the names in `hosts` are for programs, exactly as the scanner wrote them: escape them before you show them. When the hosts of a ticket have the CVE in several packages, `pkg` is one of them, the one under which it is listed there; `text` names up to 20 with the version that fixes each and the number of hosts, those on most hosts first, and says how many more there are.

## Connections

The list has at most 50 connections. Each entry is an object with these fields and those of its kind:

| Field | Meaning |
| --- | --- |
| `name` | Unique. What was fetched belongs to it, so do not rename it |
| `kind` | One of the kinds below |
| `address` | Host with an optional port and path |
| `username` | When the kind needs one |
| `passwordFile`, `passwordEnv` | A file with the password or token, which is read again each time, or the name of an environment variable that begins with `CONNECTION_`. In the chart, `passwordKey` names a key in `existingSecret` instead |
| `caFile`, `ca` | The CA of the source, as a file or as PEM text. Without them, the CAs of the system and `EXTRA_CA_CERTS` count |
| `fingerprint` | SHA-256 fingerprint: only this certificate is accepted |
| `proxy` | `none`, or the address of another proxy than `HTTPS_PROXY` |
| `allowHTTP` | `true` allows an `http://` address |
| `minutes` | Minutes between two fetches, 5 to 1440 |
| `goneDays` | Days until something leaves that the source does not list any more, 1 to 365. Default 3 for images, and `REPORT_DAYS` for scans |
| `group` | Host group for everything from here |
| `paused` | `true`: nothing is fetched, and nothing leaves |

**`trivy-operator`** reads the VulnerabilityReports of the Trivy Operator from the Kubernetes API. Every 15 minutes by default. Images leave when nothing lists them any more.

| Field | Meaning |
| --- | --- |
| `address` | The Kubernetes API, for example `https://kubernetes.example.org:6443`. Empty: the cluster that FlawForge runs in |
| `passwordFile`, `passwordEnv` | A token of a service account. Not needed for the own cluster |
| `namespaces` | List of namespaces. Empty: all |

It needs `get` and `list` on `vulnerabilityreports` in the group `aquasecurity.github.io`, and nothing else. For the own cluster, the chart makes a service account with this right when `connections.list` has such an entry without an address, or when `connections.readCluster` is `true`; with `namespaces` in the entry, the right is given only there. Otherwise the pods have no token. With `connections.createRights: false`, bind the right to the service account `<release>-connections` yourself.

**`greenbone`** asks gvmd, the manager of Greenbone, with GMP: the last finished report of every scan task. Every 60 minutes by default. Assets stay until an administrator removes them.

| Field | Meaning |
| --- | --- |
| `address` | `greenbone.example.org:9390`, or `unix:///run/gvmd/gvmd.sock` for a socket on the same host (only in the configuration) |
| `uncertain` | `true`: also results with a quality of detection below 70 %, which Greenbone leaves out of its own pages too. A scan that does not sign in to the hosts has many of them. When it is switched off again, they leave, which is no fix. Default: left out |
| `username`, `passwordFile` or `passwordEnv` | A user of Greenbone with the role Observer, added as observer to the tasks that it may see |
| `fingerprint` | Usually needed: the certificates that Greenbone makes itself do not name a host. `openssl x509 -noout -fingerprint -sha256 -in /var/lib/gvm/CA/servercert.pem` shows it |

gvmd listens on a socket only, unless it is started with `--listen=0.0.0.0 --port=9390`. Greenbone appliances offer GMP over SSH only, which FlawForge does not speak: upload their reports.

**`wazuh`** reads a Wazuh server. Every 15 minutes by default. Up to six servers are possible, the one in `INDEXER_URL` included, if there is one.

| Field | Meaning |
| --- | --- |
| `address` | The indexer, not the dashboard: `https://wazuh-indexer.example.org:9200` |
| `username`, `passwordFile` or `passwordEnv` | A user of the indexer with read-only rights, see [technical.md](technical.md) |
| `index`, `monitoringIndex` | As `WAZUH_INDEX` and `WAZUH_MONITORING_INDEX`, when they are not the usual ones |
| `dashboard` | The Wazuh dashboard of this server, for the link *Open in Wazuh* on its hosts: `https://wazuh.example.org`. FlawForge does not connect to it |
| `apiAddress` | The Wazuh API of this server, for its configuration checks (Wazuh 4 only): `https://wazuh-manager.example.org:55000`. Without it, there are none |
| `apiUsername`, `apiPasswordFile` or `apiPasswordEnv` | A user of the API with only `agent:read` and `sca:read`. The variable begins with `CONNECTION_`. In the chart, `apiPasswordKey` names a key in `existingSecret` instead |
| `apiFingerprint` | SHA-256 fingerprint of the certificate of the API. Usually needed, because the API makes its certificate itself |

`LISTEN_MINUTES`, `REFRESH_MINUTES` and `FIX_CONFIRM_HOURS` count for all of them. [technical.md](technical.md#several-wazuh-servers) says how their hosts come together. `SCA_HOURS`, `WAZUH_API_RATE` (for each server) and `WAZUH_API_ALLOW_WRITE_USER` count for the APIs of all servers.

Administrators can overrule each field on the page Scanners, except `name`, `passwordFile`, `passwordEnv`, `apiPasswordFile`, `apiPasswordEnv`, `caFile`, `proxy` and `allowHTTP`. What they did not change keeps following the configuration.

### Harbor

`kind: harbor` reads what Trivy found in the images of a Harbor registry (2.x). `username` and the password are those of a robot account with the rights *list repository*, *list artifact* and *read artifact addition*. FlawForge never starts a scan.

| Field | Meaning |
| --- | --- |
| `projects` | Only these projects, `*` for any characters. Default: all that the account may read |
| `newest` | How many images of each repository count, the last pushed first, 1 to 1000. Default 10 |
| `untagged` | `true`: also images without a tag |
| `oneName` | `true`: an image with several tags is listed once, under its longest version. Default: under each of its tags, 20 at most |
| `registry` | What the names of the images begin with when they are pulled. Default: the host of `address`. Needed when Harbor names another one, because the name decides which reports are about the same image |

Images that were not scanned, or whose scan failed, are counted in a note on the page. They never count as free of findings, and what was known of them stays. An image that is deleted or not among the newest any more leaves after `goneDays`, which is no fix. Findings of all platforms of an image count together. Results of another scanner than Trivy are not read.

### Dependency-Track

`kind: dependency-track` reads the findings of the active projects. `address` is that of the API server. The password is the API key of a team with the permissions `VIEW_PORTFOLIO` and `VIEW_VULNERABILITY`.

| Field | Meaning |
| --- | --- |
| `projects`, `tags` | Only projects with these names and with one of these tags, `*` for any characters |
| `latest` | `true`: only the version of each project that is marked as latest, listed without its version, so that history goes on with the next one. Default: every active version on its own |
| `judged` | `true`: leaves out what is suppressed, not affected, false positive or resolved there. What is judged there later is gone here, but not fixed. Default: it is listed like everything else |

Projects are apps. Those of the type *container*, or with a package URL of the kind `oci` or `docker`, are images. A finding without a CVE is listed under its own name, such as `GHSA-…`. Dependency-Track does not say which version has the fix.

### Nessus

`kind: nessus` exports the last finished run of every scan from a Nessus Professional, Expert or Manager server. `username` is the access key, the password is the secret key. Nessus Essentials cannot export scans. It was tried against a stand-in only, and not against a real server.

`kind: tenable` does the same with Tenable Vulnerability Management at `https://cloud.tenable.com`. Its user needs the role Scan Operator and *Can View* on the scans. It was tried against a stand-in only, and not against the real cloud service.

| Field | Meaning |
| --- | --- |
| `folders`, `scans` | Only scans in these folders and with these names, `*` for any characters. Default: all but the trash |
| `days` | Scans that did not finish a run in this time are left out, 1 to 3650. Default 90 |

Runs that were stopped or aborted are not used; the finished one before still counts.

### Microsoft Defender Vulnerability Management

`kind: defender` reads the vulnerabilities and the programs of the machines that report to Microsoft Defender for Endpoint. Every 6 hours by default: Microsoft makes its lists anew every 6 to 24 hours. It was tried against a stand-in only, and not on a real tenant.

**Rights.** Register an app of its own in Microsoft Entra ID, add these three application permissions of *WindowsDefenderATP*, and grant admin consent. They can only read, and nothing else is needed:

| Permission | For |
| --- | --- |
| `Machine.Read.All` | The machines: name, system, group, when they reported last |
| `Vulnerability.Read.All` | The vulnerabilities of each machine |
| `Software.Read.All` | The programs of each machine |

| Field | Meaning |
| --- | --- |
| `address` | `https://api.security.microsoft.com`, or the one of a region, such as `https://eu.api.security.microsoft.com`. GCC: `https://api-gcc.securitycenter.microsoft.us`. GCC High and DoD: `https://api-gov.securitycenter.microsoft.us`. No other address is possible |
| `tenant` | Directory (tenant) ID, or a domain of the tenant |
| `username` | Application (client) ID |
| `passwordFile` or `passwordEnv` | The client secret. Or a file with a certificate of the app and its RSA key, both as PEM text without a password |
| `groups` | Only machines in these groups of Defender, `*` for any characters. Default: all |
| `days` | Machines that did not report in this time are left out, 1 to 180. Default 30 |

**Addresses that are asked**, all with HTTPS on port 443. With `CONNECTIONS_ALLOW`, a connection typed on the page needs both hosts in it.

| Address | For |
| --- | --- |
| `login.microsoftonline.com` (GCC High and DoD: `login.microsoftonline.us`), `/<tenant>/oauth2/v2.0/token` | The sign-in. Only this host gets the secret |
| The host in `address`, `/api/machines`, `/api/machines/SoftwareInventoryByMachine` and `/api/machines/SoftwareVulnerabilitiesByMachine` | The three lists |

It reads up to 5,000 machines and 2 million findings. What Defender does not list any more never counts as fixed: a person can have made an exception for it there, and the interface does not say so. When the program has a higher version, a finding that was never critical or known to be exploited leaves as *gone with the new version*; everything else stays open until it leaves after the quiet days like that of any other scanner, or a person closes it.

### Rapid7 InsightVM

`kind: insightvm` reads the hosts and their vulnerabilities from a Security Console of InsightVM or Nexpose, with version 3 of its API. Every 4 hours by default. It was tried against a stand-in only, and not against a real console.

**Rights.** A user of its own with a custom role that has only the permission to view the data of assets in sites (*View Site Asset Data*), and access to the sites that it may see. An account that needs a second factor cannot be used.

| Field | Meaning |
| --- | --- |
| `address` | That of the console, usually with port 3780: `https://insightvm.example.org:3780` |
| `username`, `passwordFile` or `passwordEnv` | The user and its password |
| `fingerprint` or `ca` | Usually needed, because the console makes its certificate itself |
| `sites` | Only hosts of these sites, `*` for any characters. Default: all that the user sees |
| `days` | Hosts that were not scanned in this time are left out, 1 to 3650. Default 90 |

**Addresses that are asked:** only the console, with `GET`: `/api/3/assets`, `/api/3/assets/<id>`, `/api/3/assets/<id>/vulnerabilities`, `/api/3/vulnerabilities/<id>`, `/api/3/scans/<id>`, and with `sites` also `/api/3/sites` and `/api/3/sites/<id>/assets`.

The console does not say with which settings a host was scanned, nor whether the scan could sign in. So **nothing that InsightVM does not list any more counts as fixed or leaves by itself.** It stays open, marked *No longer reported*, until a person closes it. A vulnerability with an exception for every place where it is counts as left out at the source, which is no fix either.

### Qualys VMDR

`kind: qualys` reads the detections of Qualys VM or VMDR, with version 6.0 of the host detections and version 4.0 of the KnowledgeBase. Every 6 hours by default. It was tried against a stand-in only, and not on a real subscription.

**Rights.** A user of its own with the role Reader, access to the API, and the asset groups that it may see. The subscription needs the right to download the KnowledgeBase: ask Qualys for it.

| Field | Meaning |
| --- | --- |
| `address` | The API server of your platform, such as `https://qualysapi.qg2.apps.qualys.com` |
| `username`, `passwordFile` or `passwordEnv` | The user and its password |
| `groups` | Only hosts in the asset groups with exactly these titles. Default: all that the user sees |
| `days` | Hosts that were not scanned in this time are left out, 1 to 3650. Default 90 |

**Addresses that are asked:** only the API server, with `POST` and `action=list`, which changes nothing: `/api/6.0/fo/asset/host/vm/detection/` and `/api/4.0/fo/knowledge_base/vuln/`. FlawForge asks one question at a time and waits when Qualys says that the limit of the subscription is reached; the limit counts for all programs together. It reads up to 5,000 hosts and 4 million detections.

A finding counts as fixed only when Qualys has surely looked for it again; its word *Fixed* alone is not enough ([when it is](technical.md#a-new-connector)). What is ignored or disabled there is left out at the source, which is no fix.

### GitHub Dependabot

`kind: dependabot` reads the Dependabot alerts of repositories on GitHub or GitHub Enterprise Server with the REST API, every 6 hours by default. It was tried against a stand-in only, and not against GitHub.

**Token.** A fine-grained personal access token with the repository permission *Dependabot alerts: Read-only* (GitHub adds *Metadata: Read-only* itself) and nothing else. For an organization: the organization as resource owner, all repositories, made by someone who may see all its alerts, such as an owner or a security manager. The organization may have to approve it.

| Field | Meaning |
| --- | --- |
| `address` | `https://api.github.com`, or the address of GitHub Enterprise Server (`/api/v3` is added) |
| `passwordFile` or `passwordEnv` | The token |
| `organization` | All its repositories that have alerts. Empty: only those in `repositories` |
| `repositories` | A list of `owner/name`. With an organization: only these, `*` for any characters |
| `judged` | `true` leaves out what was dismissed on GitHub. Default: dismissed alerts are listed like the others |

Each repository is an app. An alert without a CVE is listed under its GitHub name (`GHSA-…`). GitHub does not say which version is installed. **An alert that GitHub calls fixed or does not list any more never counts as fixed here.** It stays open, marked *No longer reported*, until it leaves after the quiet days like that of any other scanner, or a person closes it. A repository that is deleted, archived or without alerts for the token stays as it was. When GitHub says to wait, FlawForge waits up to 10 minutes, and else tries again at the next round.

### AWS Inspector

`kind: aws-inspector` reads the package vulnerabilities that AWS Inspector has found on EC2 instances and in ECR images, with `ListFindings` of Inspector2, every 6 hours by default. One connection per region. It was tried against a stand-in only, and not against AWS.

**Rights.** An IAM user of its own with this one permission: `inspector2:ListFindings` (resource `*`). Temporary credentials with a session token are not supported.

| Field | Meaning |
| --- | --- |
| `address` | `https://inspector2.<region>.amazonaws.com` |
| `region` | Only for an address that does not name the region |
| `username` | Access key ID |
| `passwordFile` or `passwordEnv` | Secret access key |
| `judged` | `true` leaves out what was suppressed in Inspector. Default: listed like the others |

An instance is a host named by its instance ID, so it is not put together with the same machine of another scanner. An image is named by its repository and tag. **A finding that Inspector has closed or does not list any more is no repair by itself:** it counts as fixed only when a report shows one, such as the package in a version without the flaw, as for other scanners.

### Fleet

`kind: fleet` reads the hosts of [Fleet](https://fleetdm.com) and the vulnerabilities of their software over its REST API. Every 6 hours by default. It was tried against a stand-in only, and not against a real server.

**Rights.** A user of its own with API access only (`fleetctl user create --api-only`) and the role Observer. Its token is the password.

| Field | Meaning |
| --- | --- |
| `address` | The address of Fleet, such as `https://fleet.example.org` |
| `passwordFile` or `passwordEnv` | The API token |
| `teams` | Only hosts in these teams (newer versions call them fleets), `*` for any characters. Default: all that the user sees |
| `days` | Hosts that did not send their details in this time are left out, 1 to 3650. Default 30 |

**Addresses that are asked:** only with `GET`: `/api/v1/fleet/me`, `/api/v1/fleet/hosts` and `/api/v1/fleet/hosts/{id}`, one request for each host once a day and when it changes. It waits when Fleet answers 429. It reads up to 5,000 hosts.

The flaws of the operating system itself are not read, and scores are there with Fleet Premium only. Nothing that Fleet does not list any more counts as fixed ([why](technical.md#a-new-connector)).

### CrowdStrike Falcon Spotlight

`kind: crowdstrike` reads the open and reopened vulnerabilities of the hosts from Falcon Spotlight. Every 6 hours by default. It was tried against a stand-in only, and not on a real tenant.

**Rights.** An API client of its own with the scope *Vulnerabilities: Read* (`spotlight-vulnerabilities:read`).

| Field | Meaning |
| --- | --- |
| `address` | The API of your cloud: `https://api.crowdstrike.com`, `https://api.us-2.crowdstrike.com`, `https://api.eu-1.crowdstrike.com` or `https://api.laggar.gcw.crowdstrike.com` |
| `username` | The client ID |
| `passwordFile` or `passwordEnv` | The client secret |

**Addresses that are asked:** `POST /oauth2/token` to sign in, and `GET /spotlight/combined/vulnerabilities/v1`. It waits when CrowdStrike says that it is asked too often. It reads up to 5,000 hosts and 500,000 open vulnerabilities.

A host without anything open is not listed, so what was found on it before stays open. Nothing that is missing counts as fixed ([why](technical.md#a-new-connector)).

## Appearance

Everyone chooses for themselves in the menu under their name, and the choice is kept with the account. An administrator sets the default in Settings, Appearance, with a name of the organization of up to 60 characters. The sign-in page uses this default.

| Look | For |
| --- | --- |
| FlawForge (`flawforge`) | The default |
| Clear blue (`blue`) | People who also work with a Wazuh dashboard: white and blue, large tables as grids |
| High contrast (`contrast`) | People who see badly: every text has a contrast of at least 7 to 1, and what a colour says is said by a shape or a sign too |
| Quiet grey (`quiet`) | Long hours: grey surfaces, and only what is urgent has a colour |

![The four looks side by side: FlawForge, Clear blue, High contrast and Quiet grey](looks.webp)

Each look is there in light and dark, and in two densities: comfortable has larger rows and text; in tables the text grows only in a window that is wide enough, and a phone has only one density. FlawForge also follows the contrast themes of Windows.

**Language.** The pages are available in English, Brazilian Portuguese, Chinese (simplified), Czech, Dutch, French, German, Hungarian, Italian, Japanese, Korean, Polish, Romanian, Spanish and Turkish. Without a choice they use the language of the browser, and dates and numbers follow it. Descriptions of vulnerabilities, texts of scanners, messages of the server, notifications, exports and the API are in English. The translations were made by a machine; [corrections are welcome](../CONTRIBUTING.md#translations).

**Layout.** How the app is arranged. A link works in every layout: it opens the same page with the same filters in the layout of whoever follows it.

| Layout | For |
| --- | --- |
| Classic (`classic`) | The default: a menu on the left, and a CVE opens in a panel over the page |
| Dashboard (`dashboard`) | Looking and searching: a bar at the top with the search, the menu behind a button, parts of a page as tabs, filters that are set as chips, and the full width for data |
| Workbench (`workbench`) | Deciding all day: filters, the list and the open finding side by side, and a key for each decision |

Windows narrower than 1,281 pixels look the same in all three, and so does paper. The Workbench says when the window is too narrow for it.

In the Workbench, `J` and `K` or the arrows go through the list, `Enter` opens a finding, and the open one then follows the list. The line above the keys says for which hosts a key decides: the ticked ones, or else all that are listed and await review. A key never changes a decision on a host that no one ticked, also when a colleague decides in the same moment. On the page of a host it is that host alone. A key only fills in the form: you see the preview, and you can undo after saving. Closing a finding on more than 25 hosts asks once more. `?` in the panel shows all keys and turns them off for this browser.

**Overview.** Everyone can arrange its blocks: Arrange on that page moves, widens, hides and adds them, with the mouse or the keyboard. Besides the usual ones there are past-due findings by team, your decisions that end soon, the state of the scanners, how many hosts were scanned lately, the hosts that need a restart for a repaired kernel, and your saved views as lists. With *Set as default* there, an administrator sets the arrangement for everyone who has none of their own; saved views are left out. In the configuration it is a line of names with widths from 1 to 3, such as `figures:3 next:2 todo:1`. The names are `figures`, `next`, `todo`, `plan`, `hosts`, `trend`, `teams`, `ending`, `scanners`, `scanned` and `restart`.

**Accent colour.** For links and buttons, in every look but high contrast. FlawForge refuses a colour whose contrast to white is below 4.5 to 1, and makes the lighter shade for dark pages itself. Red, orange and yellow are possible but mean severity here.

**Logo.** A PNG of up to 2,000 by 2,000 pixels or an SVG, up to 100 KB, uploaded in Settings, Appearance and shown beside the name of FlawForge. Anybody who can reach the sign-in page can see it. An SVG may only draw: a file with scripts, links, animations, pictures or addresses outside of itself is refused, and the server also sends it in a way that forbids the browser to run or load anything from it. The logo is not a part of the Helm values.
