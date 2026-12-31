// Answers as real installations give them, made from those of the demo: many CVEs, long names, empty places, old data.

/** Has a page show an installation that reads Wazuh and nothing else, for an administrator who can add connections. */
export const wazuhAlone = (p) => p.route(/\/api\/v1\/(summary|sync|scanners|connections)$/, async (route) => {
  const response = await route.fetch()
  const a = await response.json()
  const quiet = { connections: 1, failing: [] }
  const own = { sync: () => ({ ...a, ...quiet }), summary: () => ({ ...a, sync: { ...a.sync, ...quiet }, live: true, demo: null, scanners: ['Wazuh'], kinds: { host: a.hosts } }), scanners: () => ({ ...a, items: a.items.filter((s) => s.read) }), connections: () => ({ ...a, items: a.items.filter((c) => c.kind === 'wazuh'), editing: { on: true, may: true, key: true, ignored: 0 } }) }
  await route.fulfill({ response, json: own[new URL(route.request().url()).pathname.split('/').at(-1)]() })
})

const at = '/api/v1/'
const isCve = (path) => /^\/api\/v1\/vulnerabilities\/[^/]+$/.test(path)
const isHost = (path) => /^\/api\/v1\/hosts\/[^/]+$/.test(path)
const isTeam = (path) => /^\/api\/v1\/teams\/[^/]+$/.test(path)
const lists = ['vulnerabilities', 'hosts', 'packages', 'checks', 'tickets', 'decisions'].map((name) => at + name)
const unrated = { severity: 'unknown', cvss: null }
const packages = [
  'Example Operating System 10 Pro for Workstations 10.0.19045.5608',
  'Example Browser 72.0.1 (x86 en-US)',
  'Example Visual Runtime 2015-2022 Redistributable (x64) - 14.38.33130',
  'openssl',
  'Example Office Professional Plus 2019 - en-us - Volume Licence Edition 16.0.10417.20020',
  'libexample-graphics-perl-with-a-very-long-package-name-0.3.11-2ubuntu1.22.04.4',
]
const versions = ['10.0.19045.7846', '151.0.7922.71', '14.44.35211', '3.0.18-1~deb12u2', '16.0.10417.20083', '1:0.3.11-2ubuntu1.22.04.9+esm3']
const pkgOf = (i) => packages[i % packages.length] + (i >= packages.length ? ' build ' + i : '')
const n3 = (i) => String(12 + i).padStart(3, '0')
/** Names as agents have them: often with the address behind the name, which then tells the hosts apart. */
const hostOf = (i) => {
  const address = `10.0.${53 + (i % 100)}.${234 - (i % 200)}`
  return [`DESKTOP-AB${n3(i)}CD3-${address}`, `ABC_S_2${n3(i)}-${address}`, `SRV00${n3(i)}`, `PC-LINE4-TESTBENCH-0${n3(i)}-${address}`, `web-${n3(i)}.prod.example.org`][i % 5]
}
const service = 'registry.example.org/team/product/service:2026.12.23-build4711'
const scanners = ['Wazuh', 'Trivy', 'Greenbone', 'Vulnerability Scanner of a Supplier']
const images = [service, 'registry.example.org/production-line-4/test-benches/warehouse-terminals/label-printer-gateway@sha256:3e671687395b41f5a30fa58921a69b793e671687395b41f5a30fa58921a69b79', 'web:1']
/** Every third row is an image or an app, found by some of the scanners. */
const seenBy = (i, name) => ({ scanners: scanners.slice(i % 2, 1 + (i % 4)).concat(i % 4 ? [] : 'Trivy'), ...(i % 3 === 1 && { kind: i % 2 ? 'image' : 'app' }), name: i % 3 === 1 ? images[i % 3 ? Math.floor(i / 3) % 3 : 0] : name })
const times = (factor) => (n) => Math.round(n * factor)
const total = 2559789

const taken = (i) => ({ hosts: 1160 - i, mine: i % 4 ? 0 : 1020, names: ['Analyst with a long name of two families', 'Ada Example', 'local:analyst'].slice(i % 3) })
/** Why one of the made-up hosts has a CVE: the server does not know them. */
export const largeWhy = (p) => p.route(/\/vulnerabilities\/[^/]+\/hosts\/h\d+$/, (route) => {
  const [cve, , host] = new URL(route.request().url()).pathname.split('/').slice(-3)
  const i = Number(host.slice(1))
  const where = ['usr/lib/x86_64-linux-gnu/perl5/5.34/auto/libexample-graphics/libexample-graphics.so.3', '443/tcp']
  const json = {
    cve, host, ...seenBy(i, hostOf(i)), kind: 'host', group: 'Production line 4, test benches and warehouse terminals (building 7)', os: 'Example Operating System 10 Enterprise LTSC 2021', state: 'needs-review', seen: '2026-01-31',
    packages: scanners.map((scanner, n) => ({ scanner, pkg: packages[n % 2 ? 5 : 0], version: versions[n], fix: n ? { version: versions[5], exact: true } : null, fixed: n ? versions[5] + ', 1:0.3.12' : undefined, source: n ? undefined : 'National Vulnerability Database', where: n ? where : undefined, kept: n === 2 })),
    looks: scanners.map((scanner, n) => ({ scanner, at: '2026-12-01T23:30:00.000Z', ...(n ? { limits: 'The scan could not sign in to this host with SMB, so it saw only what is open on the network' } : { agentSeen: '2026-12-01T23:20:00.000Z' }) })),
    stale: 'Not seen for 31 days; findings may be out of date',
    closes: ['Install ' + packages[5] + ' ' + versions[5] + ' or later.', 'It stays open as long as one of them reports it: ' + scanners.join(', ') + '.'],
    unknown: ['Trivy found several versions of ' + packages[5] + ' and does not say which one is in which of these places.'],
  }
  return route.fulfill({ json })
})

/** 40,000 CVEs, 2,559,789 findings, 1,160 hosts, and a severity that Wazuh does not know. */
export function large(path, query, a) {
  const more = times(total / 11397)
  if (path === at + 'summary') {
    const severities = [48213, 611482, 1190344, 598321, 111429]
    const share = (part) => severities.map((n) => Math.round(n * part))
    const byStatus = [0.94, 0.02, 0.02, 0.01, 0.005, 0.005, 0, 0].map(share)
    return {
      ...a,
      hosts: 1160,
      kinds: { host: 1102, image: 47, app: 11 },
      scanners,
      cves: 40000,
      total,
      records: 3104556,
      pendingCVEs: 39871,
      critical: 104743,
      criticalHosts: 1097,
      lateHosts: 1151,
      overdue: 1846221,
      overdueBySeverity: share(0.7),
      openBySeverity: share(0.98),
      severities,
      byStatus,
      totals: byStatus.map((row) => row.reduce((x, y) => x + y, 0)),
      kevCVEs: 912,
      kevPending: 911,
      kevOverdue: 128443,
      toApprove: 14,
      mine: 212,
      myHosts: 844,
      expiring: 1204,
      unconfirmed: 3120,
      waiting: 14,
      approval: 'analyst',
      groups: [...a.groups, 'Production line 4, test benches and warehouse terminals (building 7)'],
      agents: { total: 1160, byStatus: { active: 1093, disconnected: 52, never_connected: 15 }, noData: 41, clean: 3, noPrograms: 12 },
      unchecked: { hosts: 1097, systems: [{ name: 'Microsoft Windows Embedded Standard', hosts: 897 }, { name: 'Unheard Linux 3', hosts: 200 }] },
      history: a.history.map((d) => ({ ...d, values: [48213, ...d.values.slice(1).map(more)] })),
      priority: a.priority.map((c, i) => ({ ...c, pkg: pkgOf(i), pending: 1160 - i * 37, allHosts: 1160, critical: 1020 - i * 150, overdue: 5000 - i * 31 })),
      topHosts: a.topHosts.map((h, i) => ({ ...h, name: hostOf(i), overdue: 5210 - i, critical: 411 - i })),
    }
  }
  if (path === at + 'vulnerabilities') {
    const items = a.items.map((c, i) => {
      const counts = [i % 3 ? 0 : 160, 120 + i, 288, 311, 281 - i]
      return { ...c, pkg: pkgOf(i), counts, total: counts.reduce((x, y) => x + y, 0), allHosts: 1204, overdue: 5000 - i, multiple: i % 4 === 1, scanners: seenBy(i).scanners, kinds: { host: 60, image: i }, taken: i % 2 ? taken(i) : undefined }
    })
    return { ...a, items, total: 40000, findings: total, risk: { overdue: 1846221, kev: 911, mine: 1720334, unconfirmed: 3120, unreported: 20144, unlisted: 1204, fixable: 1512004, noFix: { unexplained: 402113, 'not-yet': 1846221, deferred: 20144, 'will-not-fix': 312208 }, taken: 1048211 }, ...(a.scope && { scope: a.scope.map((row) => row.map((n, i) => (i ? more(n) : 48213))) }) }
  }
  if (path === at + 'tickets') {
    const items = Array.from({ length: 12 }, (_, i) => ({ id: 't' + i, cve: 'CVE-2021-4422' + i, pkg: pkgOf(i), number: String(1048211 + i), title: pkgOf(i) + ': CVE-2021-4422' + i, team: 'all', teamName: 'Production line 4, test benches and warehouse terminals', actor: 'ada', name: 'Ada Example', at: '2026-12-01T23:30:00.000Z', count: 1160, left: i ? 1102 : 0 }))
    return { ...a, total: items.length, items }
  }
  if (lists.includes(path))
    return {
      ...a,
      total: a.total && a.total * 41,
      items: a.items.map((row, i) => ({
        ...row,
        ...(row.pkg && { pkg: pkgOf(i), scanners: seenBy(i).scanners, pending: 8888888 - i, critical: 1018220, overdue: 8190221, cves: 12812, hosts: 1160, kev: 112, fixVersions: { Windows: versions[i % versions.length] } }),
        ...(row.os && { ...seenBy(i, hostOf(i)), os: 'Example Operating System 10 Enterprise LTSC 2021 10.0.19044.5608', total: 12811, pending: 11020, critical: 1033, overdue: 9984 }),
        ...(row.cve && { scope: 'selection', hostNames: [hostOf(i), hostOf(i + 1)], count: 1160, covered: 1160, overdue: 5000, reason: 'Waits for the maintenance window of the supplier, agreed in the weekly meeting with the line owners' }),
      })),
    }
  if (isCve(path)) {
    const hosts = Array.from({ length: 412 }, (_, i) => ({ ...a.hosts[i % a.hosts.length], id: 'h' + i, kind: 'host', ...seenBy(i, hostOf(i)), ...(i % 9 === 0 && unrated), taken: i % 2 ? { actor: 'local:' + (i % 3), name: ['Analyst with a long name of two families', 'Ada Example', ''][i % 3], at: '2026-12-01T23:30:00.000Z' } : undefined }))
    return { ...a, pkg: packages[0], hosts }
  }
  if (path.startsWith(at + 'vulnerabilities/') && path.endsWith('/details')) return { ...a, installed: Object.fromEntries(Array.from({ length: 412 }, (_, i) => ['h' + i, [
      { pkg: packages[0], version: '10.0.19045.5608', fix: { version: versions[0], exact: true }, scanner: 'Wazuh' },
      { pkg: packages[5], version: versions[5], fix: { version: versions[5], exact: true }, scanner: 'Trivy', fixed: versions[5] + ', 1:0.3.12', where: ['usr/lib/x86_64-linux-gnu/perl5/5.34/auto/libexample-graphics/libexample-graphics.so.3', '443/tcp'] },
    ]])) }
  if (path === at + 'scanners')
    return { ...a, address: 'https://vulnerabilities.production.example.org/api/v1/reports', items: a.items.map((s, i) => ({ ...s, scanner: i ? scanners[i + 1] : s.scanner, assets: 1160, findings: 2559789, old: 1160 - i })) }
  if (path === at + 'connections')
    return { ...a, items: a.items.map((c, i) => ({ ...c, name: 'Production network, building ' + (i + 7) + ', second floor', host: 'kubernetes-api.production.internal.example.org:6443', assets: 11160, findings: 2559789, running: i === 1, unread: i === 2 ? ['warehouse-terminals: The token may not read the reports of the Trivy Operator (403).'] : undefined, badCount: i * 1204, bad: ['production-line-4/label-printer-gateway: The file ends in the middle. Hand in the complete report.'] })) }
  if (path === at + 'assets')
    return { total: 5000, items: Array.from({ length: 25 }, (_, i) => ({ ...a.items[i % a.items.length], id: 'r' + i, kind: 'host', ...seenBy(i, hostOf(i)), scanner: scanners[1 + (i % 3)], shown: hostOf(i + 1), joined: i % 2 === 0, findings: 100000 - i, skipped: 1200, used: i % 3 === 1 ? ['production-line-4/Deployment/label-printer-gateway (label-printer-gateway)', 'b/Job/c'] : undefined, partial: i % 5 ? undefined : 'The scan did not finish: Stopped', old: i % 4 === 3 })) }
  if (path.endsWith('/report-changes'))
    return { total: 200, items: Array.from({ length: 200 }, (_, i) => ({ at: new Date(Date.now() - i * 7200000).toISOString(), name: ['Production network, building 7, second floor', 'Analyst with a long name of two families', 'nightly-pipeline-of-production-line-4'][i % 3], actor: ['connection:1', 'local:analyst', 'token:1'][i % 3], scanner: scanners[1 + (i % 3)], asset: images[i % 3], new: i % 2 ? 0 : 12811, gone: i % 3 ? 10422 : 0, left: i % 3 === 1 ? 10422 : i % 3 ? 1204 : 0, ...(i % 6 === 5 && { why: 'renamed' }) })) }
  if (isHost(path))
    return { ...a, scanners, support: ['ended', 'soon', 'depends', 'paid', 'stays'].map((state, i) => ({ name: i ? pkgOf(i) : 'Example Operating System 10 Enterprise LTSC 2021', kind: i ? 'program' : 'system', ends: '2032-01-13', state, until: '2033-01-13', reason: 'The machine of production line 4 needs it until it is replaced', depends: 'Which date counts depends on the edition.', page: i % 2 ? '' : 'https://example.org/lifecycle' })), reports: a.reports?.map((r) => ({ ...r, scanner: scanners[3], name: images[1], partial: 'The scan did not finish: Stopped', kept: 12811, used: ['production-line-4/Deployment/label-printer-gateway (label-printer-gateway)', 'b/Job/c', 'd/Job/e'] })), name: a.kind !== 'host' ? service : hostOf(7), os: 'Example Operating System 10 Enterprise LTSC 2021 10.0.19044.5608', total: 12811, pending: 11020, critical: 1033, cves: a.cves.map((c, i) => ({ ...c, scanners: seenBy(i).scanners, pkg: pkgOf(i), ...(i % 5 === 0 && unrated) })) }
  const figures = { hosts: 1160, open: 8846221, pending: 1720334, critical: 1104743, kev: 1128443, overdue: 8240221, fixed: 1048211, ontime: 930112 }
  if (path === at + 'teams') return { ...a, items: a.items.map((t) => ({ ...t, ...figures })) }
  if (isTeam(path)) return { ...a, ...figures, total: 9100000, topHosts: a.topHosts.map((h, i) => ({ ...h, name: hostOf(i), overdue: 5210 - i, critical: 1411 })) }
  const many = { findings: 1888888, critical: 104743, exploited: 128443, late: 1240221, pending: 1720334 }
  const support = ['ended', 'soon', 'depends', 'paid', 'stays', 'unknown'].map((state) => ({ name: 'Windows 10 IoT Enterprise LTSC 2021', kind: 'system', ends: '2032-01-13', state, until: '2033-01-13', reason: 'The machine of production line 4 needs it until it is replaced', depends: 'Which date counts depends on the edition.', page: '', hosts: 1160, kinds: { host: 1160, image: 12812 } }))
  if (path === at + 'plan')
    return {
      ...a,
      hosts: 1160,
      all: { findings: total, critical: 111429, exploited: 134443, late: 1846221, pending: 2399011 },
      steps: a.steps.map((s, i) => ({ ...s, ...many, name: pkgOf(i), hosts: 1160, cves: 12812, shared: 128443, packages: i % 2 ? undefined : packages, fixVersions: { [packages[0]]: versions[i % versions.length], ...(i % 3 && { Windows: versions[0] }) }, after: many })),
      noFix: { ...a.noFix, ...many, hosts: 1160, more: 1212, packages: a.noFix.packages.map((p, i) => ({ ...p, ...many, name: pkgOf(i) })) },
      unsupported: [{ name: 'Microsoft Windows Server 2012', ended: '2023-10-10', hosts: 1160 }],
      support,
      windows: a.windows.map((w, i) => ({ ...w, ...many, hosts: 1160, ...(i === 0 && { names: ['last Wednesday', '2nd Wednesday'] }), steps: [1, 2, 4, 7, 9, 11, 13, 20].map((n) => ({ n, hosts: 1160 })) })),
    }
  if (path === at + 'plan/hosts') return { items: Array.from({ length: 1160 }, (_, i) => ({ ...a.items[i % a.items.length], ...(i % 2 && many), id: 'h' + i, name: hostOf(i), group: 'Production line 4, test benches and warehouse terminals (building 7)' })) }
  if (path === at + 'comparison') {
    const ends = { then: 9846221, now: 8846221 }
    const cause = (c, i) => ({ ...c, pkg: i ? pkgOf(i) : '', hosts: 1160, findings: 1048211 - i, critical: 1018220 - i, cves: 12812 })
    const causes = (c) => ({ ...c, packages: c.packages.map(cause), more: 1204, moreFindings: 1048211, findings: 2048211 })
    const moves = { ...ends, new: 1190344, reopened: 1131220, fixed: 2248211, other: -1048211 }
    return {
      ...a,
      unchecked: { hosts: 1097, systems: [{ name: 'Microsoft Windows Embedded Standard', hosts: 897 }, { name: 'Unheard Linux 3', hosts: 200 }] },
      sentence: 'Critical findings fell by 1,018,220 (>99%) in the last 30 days, mostly because ' + packages[4] + ' was updated or removed on 1,160 hosts.',
      ...Object.fromEntries(['open', 'critical', 'exploited', 'overdue'].map((k) => [k, { ...a[k], ...ends }])),
      balance: { ...a.balance, levels: a.balance.levels.map(() => moves), all: moves },
      fixes: { fixed: 2248211, ontime: 1130112, medianDays: 1107, reopened: 1131220 },
      fixed: causes(a.fixed),
      new: causes(a.new),
      hosts: { ...a.hosts, joined: [0, 1, 2, 3].map(hostOf), joinedCount: 1160, joinedFindings: 1048211, joinedCritical: 1018220, left: [4, 5, 6, 7].map(hostOf), leftCount: 1104, leftFindings: 1048211, leftCritical: 1018220 },
      decisions: { ...a.decisions, risks: a.decisions.risks.map((r, i) => ({ ...r, pkg: pkgOf(i), applies: hostOf(i), hosts: 1160 })), riskCount: 1204 },
      next: { support, kind: a.next.kind, steps: a.next.steps.map((s, i) => ({ ...s, name: pkgOf(i), hosts: 1160, cves: 12812, fixVersions: { Windows: versions[i % versions.length] }, findings: 1888888, critical: 104743, exploited: 128443 })), open: [1, 1, 1, 1, 1].map(() => 1846221), overdue: [1, 1, 1, 1, 1].map(() => 1128443), lateHosts: 1151, oldest: 1107, topHosts: a.next.topHosts.map((h, i) => ({ ...h, name: hostOf(i), overdue: 5210 - i, critical: 1411 })) },
      trend: a.trend.map((d) => ({ ...d, open: 8846221, overdue: 8240221 })),
    }
  }
  if (path === at + 'remediation') return { ...a, fixed: 1048211, reopened: 131220, cameBack: 131220, unproven: 11204, bySeverity: a.bySeverity.map((s) => ({ ...s, fixed: 1248211, reopened: 1131220, medianDays: 1107 })), perDay: a.perDay.map((d) => ({ ...d, n: d.n * 411 })) }
  if (path === at + 'remediation/changes') return { ...a, total: 1179431, items: a.items.map((x, i) => ({ ...x, name: hostOf(i) })) }
  return a
}

/** Wazuh is the only scanner, as before there were others. */
export function onlyWazuh(path, query, a) {
  const own = (row) => ({ ...row, scanners: ['Wazuh'], kinds: undefined })
  if (path === at + 'summary') return { ...a, scanners: ['Wazuh'], kinds: { host: a.agents.total }, hosts: a.agents.total, sync: { ...a.sync, connections: 1, failing: [], synced: a.sync.checked } }
  if (path === at + 'connections') return { ...a, items: a.items.slice(0, 1) }
  if (path === at + 'sync') return { ...a, connections: 1, failing: [], synced: a.checked }
  if (path === at + 'scanners') return { ...a, items: a.items.slice(0, 1) }
  if (path === at + 'assets') return { total: 0, items: [] }
  if (lists.includes(path)) return { ...a, items: a.items.filter((row) => row.wazuh !== undefined && row.kind === 'host' || !row.os).map(own) }
  if (isCve(path)) return { ...a, hosts: a.hosts.filter((h) => h.kind === 'host' && h.wazuh).map(own) }
  if (isHost(path)) return { ...a, scanners: ['Wazuh'], reports: undefined, cves: a.cves.map(own) }
  if (path.startsWith(at + 'vulnerabilities/') && path.endsWith('/details')) return { ...a, installed: Object.fromEntries(Object.entries(a.installed).map(([id, all]) => [id, all.filter((p) => p.scanner === 'Wazuh')])) }
  return a
}

/** A new installation: no teams, no decisions, one day of history, nothing fixed. */
export function empty(path, query, a) {
  const none = { total: 0, items: [] }
  if (path === at + 'summary')
    return {
      ...a,
      user: { ...a.user, groups: [] },
      owners: [],
      hostRules: 0,
      contextRules: 0,
      myHosts: 0,
      mine: 0,
      expiring: 0,
      toApprove: 0,
      fixed30: 0,
      history: a.history.slice(-1),
      byStatus: [a.severities, ...a.states.slice(1).map(() => [0, 0, 0, 0, 0])],
      totals: [a.total, 0, 0, 0, 0, 0, 0, 0],
      feeds: { loaded: false, updated: null, error: 'HTTP 403' },
    }
  if ([at + 'decisions', at + 'tickets', at + 'packages', at + 'checks'].includes(path)) return none
  if (path === at + 'plan') return { ...a, steps: [], windows: [], windowNames: [], unsupported: [], noFix: { ...a.noFix, findings: 0, packages: [], more: 0 } }
  if (path === at + 'teams') return { ...a, items: [{ ...a.items.at(-1), overdue: 120, open: 900 }] }
  if (path === at + 'remediation') return { days: a.days, since: a.since, fixed: 0, reopened: 0, cameBack: 0, unproven: 0, medianDays: null, ontime: null, bySeverity: a.bySeverity.map(() => ({ fixed: 0, reopened: 0 })), perDay: [], recent: [] }
  if (path === at + 'remediation/changes') return { ...a, total: 0, items: [] }
  if (path.endsWith('/changes')) return none
  if (path === at + 'settings') return { ...a, values: { ...a.values, owners: {}, hostOwners: [], hostContext: [] } }
  return a
}

/** The data is too old; `reading` says whether a new read is running. */
export const old = (reading) => (path, query, a) => {
  // Only Wazuh is connected.
  const alone = { connections: 1, failing: [] }
  if (path === at + 'summary') return { ...a, stale: true, sync: { ...a.sync, reading, ...alone } }
  if (path === at + 'sync') return { ...a, stale: true, reading, ...alone }
  return a
}
