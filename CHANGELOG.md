# Changelog

All notable changes to FlawForge are documented in this file. Back up the PostgreSQL database before you update.

## Unreleased

### Added

- The pages are also available in Brazilian Portuguese, Chinese (simplified), Czech, Dutch, Hungarian, Italian, Japanese, Korean, Polish and Turkish. The translations were made by a machine, and corrections are welcome.

### Fixed

- Counts such as "20 hosts" have the right form in every language, and the last English words are gone from the translated pages.
- The form that edits a decision has a full stop again between the decision and the sentence about its hosts.

## 1.0.0 - first release

This is a beta release. It is complete and in daily use with Wazuh, but several other integrations have only been tested against simulated servers (see *Known limitations*). Please [report](https://github.com/rzvn01/flawforge/issues/new/choose) any problems. The `latest` image tag will be available with 1.0.0; until then, use the version number.

### Changed since 1.0.0-beta.3

- The pages are available in French, German, Romanian and Spanish. FlawForge uses the language of the browser, and everyone can choose another one under *Appearance*. Administrators set the default. The translations were made by a machine, and corrections are welcome.
- A risk that was accepted while there was no fix awaits review again once a fix is known. The list of hosts says why. Decisions from before this version stay as they are.
- The SIEM gets an event for each new finding of Wazuh (`finding-new`).
- *Host facts* can mark hosts that are reachable from the internet. *Hosts* and *Vulnerabilities* have a filter for them.
- Tickets in Redmine, tested with Redmine 6.1.
- Decisions as a CSAF 2.0 document (profile VEX).
- Configuration checks and the link *Open in Wazuh* for every Wazuh server. The address of its API and of its dashboard can be set on the page *Scanners*, under *More*, or in the configuration of the connection. So nothing of Wazuh needs the settings file any more. With `INDEXER_URL`, everything stays as it is.
- *Other results* lists what scanners find besides vulnerabilities, such as an expired certificate, with severity, host and port. It is there after the next report of each host.
- With several replicas, one that was stopped at the moment when it took over some work could hold that work back for all others, for 2 minutes with connections to scanners and for longer with some notifications.

### Changed since 1.0.0-beta.2

- FlawForge can be used without a Wazuh server in its configuration, and every Wazuh server can be added on the page *Scanners*, like any other scanner. An installation with `INDEXER_URL` goes on as it is. Configuration checks and links to the Wazuh dashboard still need the server in the configuration.
- In the Helm chart, `wazuh.enabled` is `auto`: the Wazuh server in the Secret is read when it is there, and FlawForge starts without it. With `true`, the keys are required as before.
- The first page of an empty installation names Wazuh among the other scanners.
- **Sync** reads the hosts that changed in Wazuh completely as soon as their records are at rest, also when they were read less than 6 hours ago. Repaired findings of such hosts close sooner.
- With several Wazuh servers, a repaired finding of a further server could stay open for up to 6 hours longer than one of the first server.

### Changed since 1.0.0-beta.1

- Reading Wazuh 5 was tested with the official images of Wazuh 5.0.0: Linux hosts, and records of Windows hosts. The page Scanners and the documentation say so.
- A decision for one host without an earlier decision, rule or approval is saved at the first press. Everything else shows the impact first, as before.
- The CVE panel names the severity, and *Create rule* is no longer the highlighted button.
- *Decisions* shows the whole scope on a laptop. The note needs a wide window, and a narrow one shows the end date instead of who saved it.
- On narrow screens the filters above a list take less height.
- The question before unsaved input is lost starts on *Cancel*.
- The filter buttons in column headings are larger, and enlarged text no longer hides the names of hosts.
- The sign-in page and the page for a wrong address have the colours of the app.

### Features

- **Scanners:** Dependency-Track, Greenbone, Grype, Harbor, Nessus, Trivy, Wazuh 4 and 5 and others, through a connection or an imported report. Findings of several scanners on the same host are merged.
- **Updates:** prioritized list of software and operating system updates with affected hosts, removed findings and commands, plus end-of-life systems, findings without a fix and maintenance windows.
- **Triage:** risk acceptance, false positives, rules and bulk decisions with an owner, a reason and an expiry date. Optional approval by a second person and exception requests.
- **Deadlines:** by severity, shorter for known exploited vulnerabilities, with EPSS scores and a calendar feed.
- **Verified fixes:** findings are closed only when there is evidence that they are fixed.
- **Configuration checks:** insecure settings from the Wazuh security configuration assessment.
- **Access control:** administrator, analyst and reader roles, for all hosts or the own teams only, with single sign-on or local accounts.
- **Reports:** web page, PDF, Excel and CSV, audit evidence, OpenVEX and CycloneDX export.
- **Integrations:** Jira, GitHub, GitLab, Azure DevOps, ServiceNow and other ticket systems, mail and chat notifications, SIEM events and a REST API.
- **AI assistant (optional):** read-only access through the `flawforge assistant` command.

### Known limitations

- **Tested against simulated servers only,** not against the real product: the connections to Nessus, Tenable, Microsoft Defender, InsightVM, Qualys, GitHub Dependabot, AWS Inspector, Fleet, CrowdStrike and version 5 of Dependency-Track; the tickets in Jira Cloud, Jira Data Center, GitHub, GitLab, Azure DevOps, ServiceNow, Gitea, Forgejo and YouTrack; the messages to Discord, Google Chat, ntfy, Gotify and Telegram; and the events for a SIEM.
- **Several Wazuh servers** were never tried with two real installations side by side. Wazuh 5.0.0 was tested with Linux hosts and with records of Windows hosts, macOS and the update from Wazuh 4 only with a simulated server.
- **A FlawForge account whose username is a mail address** keeps it as the ID of the account, and the API and the files name that ID to everybody. The pages show the domain to administrators only. Choose usernames that are not mail addresses.
- **The lists of known exploited vulnerabilities and EPSS** are downloaded from the internet. Behind a proxy that does not let them through, upload them under *About*, *Exploit data*, or turn them off with `FEEDS=off`; deadlines for known exploited findings need the list.
- **Commands and the Ansible playbook** for an update were checked as text only, not run against real hosts.
- **Tables fit their columns to what they show,** so a column can stand in another place on the next page of a list or after a filter.
