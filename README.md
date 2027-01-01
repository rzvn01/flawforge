# FlawForge

Open-source vulnerability management for the scanners you already have. FlawForge has connectors for 18 of them, from Trivy and Greenbone to Nessus, Defender and Wazuh. It combines their findings in one place, shows which updates to install first, and tracks each finding until it is fixed.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/updates-dark.webp">
  <img src="docs/updates-light.webp" alt="FlawForge: updates in order of priority, with the number of hosts and findings for each">
</picture>

**[Demo](https://demo.flawforge.org)** · **[Documentation](https://flawforge.org/docs/)** · **[Configuration](docs/settings.md)** · **[Architecture](docs/technical.md)** · **[API](docs/api.md)** · **[Changelog](CHANGELOG.md)**

> [!NOTE]
> FlawForge is in beta. See [Limitations](#limitations) before you use it in production.

## Features

- **One list for all scanners,** with duplicates removed. Use one connector or many. Filter by severity, status, scanner, team, due date and known exploited vulnerabilities.
- **Prioritized updates:** what to update, on which hosts, and how many findings each update removes. End-of-life systems, findings without a fix and maintenance windows are listed separately.
- **Triage:** accept a risk, mark a false positive or plan a fix, for one host, a group or all hosts. Decisions have an owner, a reason and an expiry date, and can require a second approver.
- **Remediation deadlines** by severity, shorter for known exploited vulnerabilities (CISA KEV or the EU list), with EPSS scores.
- **Verified fixes:** a finding is closed when there is evidence, such as a newer package version, and not only because it is missing from a scan.
- **Reports** for any period as a web page, PDF, Excel or CSV, and VEX export (CSAF, CycloneDX, OpenVEX).
- **Integrations:** single sign-on, ticket systems, mail and chat notifications, SIEM events and a REST API.
- **Optional AI assistant** with read-only access and without host names by default ([details](docs/technical.md#questions-from-an-ai-assistant)).

## Requirements

| | Up to 1 million findings | Up to 3 million findings |
| --- | --- | --- |
| CPU | 1 core | 2 cores |
| Memory, per replica | 1 GB (default) | 2 GB |
| Database | PostgreSQL, 10 GB of disk | PostgreSQL, 20 GB of disk |

- **Platform:** Linux with Docker Compose 2.24 or later, or Kubernetes with Helm
- **Example:** an installation with 2.9 million findings uses between 670 and 830 MB of memory per replica
- **Disk** usage depends on how much changes and how long the history is kept (two years by default)

The memory of PostgreSQL and of your scanners is not included. See [sizing](https://flawforge.org/docs/size) for details and limits.

## Quick start

PostgreSQL and HTTPS are included in the Docker Compose file.

```sh
git clone https://github.com/rzvn01/flawforge.git && cd flawforge
cat > .env <<EOF
FLAWFORGE_IMAGE=ghcr.io/rzvn01/flawforge/server:1.0.0-beta.4
POSTGRES_PASSWORD=$(openssl rand -hex 16)
ADMIN_PASSWORD=$(openssl rand -hex 12)
CONNECTIONS_KEY=$(openssl rand -base64 32)
EOF
chmod 600 .env
docker compose up -d
```

Open https://localhost:8443 and sign in as `admin` with the password from `.env`. The certificate is self-signed, so the browser shows a warning. Then [connect a scanner](https://flawforge.org/docs/connections) or upload a report.

- **Docker:** [step-by-step guide](https://flawforge.org/docs/docker)
- **Kubernetes:** [Helm chart](charts/flawforge), needs an existing PostgreSQL database
- **Monitoring:** [Grafana dashboard and Prometheus alerts](deploy/monitoring)

### Try the demo locally

With Go 1.27 or later:

```sh
go run ./cmd/flawforge
```

Then open http://127.0.0.1:4317. The demo uses sample data and needs no sign-in.

## Connectors

Each scanner is a connector of its own, and none of them is required.

| Scanner | Connection | File import |
| --- | --- | --- |
| AWS Inspector (EC2, ECR) | yes¹ | |
| CrowdStrike Falcon Spotlight | yes¹ | |
| Dependency-Track | yes | |
| Fleet | yes¹ | |
| GitHub Dependabot | yes¹ | |
| Greenbone (OpenVAS) | yes, over GMP | XML |
| Grype, OSV-Scanner 2, Vuls | | JSON |
| Harbor | yes | |
| Microsoft Defender Vulnerability Management | yes¹ | |
| Nessus, Tenable Vulnerability Management | yes¹ | `.nessus` |
| Qualys VMDR | yes¹ | |
| Rapid7 InsightVM | yes¹ | |
| Trivy | Trivy Operator, Harbor | JSON |
| Wazuh 4.8 or later | yes | |
| Wazuh 5 | yes, tested with Linux hosts and with records of Windows hosts | |
| Others | | CycloneDX, SARIF 2.1.0 |

¹ Tested against a simulated server only. Feedback from real installations is welcome.

A read-only account is enough for most scanners. The required permissions are in the [documentation](docs/settings.md).

## Roles

Roles come from single sign-on groups or from local accounts.

| Role | Permissions |
| --- | --- |
| Administrator | full access, including settings, users and teams |
| Analyst | triage, rules, approvals, tickets and report upload |
| Reader | read and export |

Analysts and readers can be limited to the hosts of their own teams ([details](docs/technical.md#own-teams-only)).

## Limitations

- FlawForge is not a scanner and does not install updates.
- Up to six Wazuh servers are supported. Configuration checks are read only from one in the configuration (`INDEXER_URL`).
- Deadlines and decisions are for software vulnerabilities. Other scanner results, such as an expired certificate, are listed for reading only.
- The connections to Nessus, Tenable, Microsoft Defender, InsightVM, Qualys, GitHub Dependabot, AWS Inspector, Fleet, CrowdStrike and version 5 of Dependency-Track have been tested against simulated servers only, not against the real product.
- The same applies to tickets in Jira Cloud, Jira Data Center, GitHub, GitLab, Azure DevOps, ServiceNow, Gitea, Forgejo and YouTrack, to notifications in Discord, Google Chat, ntfy, Gotify and Telegram, and to SIEM events. SARIF and VEX import have been tested with handwritten files.

## Documentation

The full documentation is available at [flawforge.org/docs](https://flawforge.org/docs/).

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) to get started.

## Security

Please report security vulnerabilities as described in the [security policy](SECURITY.md), not through public issues.

## License

[Apache License 2.0](LICENSE). Licenses of the included libraries and fonts are in [web/licenses](web/licenses) and [web/public/licenses.txt](web/public/licenses.txt). The kernel list in `internal/triage/redhat9.txt` is based on security data of Red Hat, Inc., licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

FlawForge is an independent project and is not affiliated with any scanner vendor.
