import test from 'node:test'
import assert from 'node:assert/strict'
import { client, decide, metricsUrl, withDemo } from './fixture.js'

const parse = (text) =>
  text
    .replace(/^\ufeff/, '')
    .trimEnd()
    .split('\r\n')
    .map((line) => line.match(/("([^"]|"")*"|[^,]*)(,|$)/g).map((c) => c.replace(/,$/, '')))

test('responses carry security headers and a request ID', async () => {
  await withDemo(4391, false, async (base) => {
    const r = await fetch(base + '/api/v1/summary', { headers: { 'X-Request-ID': 'check-123' } })
    assert.equal(r.headers.get('x-request-id'), 'check-123')
    const generated = await fetch(base + '/api/v1/summary', { headers: { 'X-Request-ID': 'bad id <script>' } })
    assert.match(generated.headers.get('x-request-id'), /^[0-9a-f-]{36}$/)
    for (const h of ['content-security-policy', 'permissions-policy', 'cross-origin-opener-policy', 'x-content-type-options'])
      assert.ok(r.headers.get(h), h)
    assert.equal(r.headers.get('cache-control'), 'no-store')
  })
})

test('CSV export matches the list, escapes formulas and covers every kind', async () => {
  await withDemo(4392, false, async (base) => {
    const api = client(base)
    const { get } = api
    const { total } = await get('vulnerabilities?state=needs-review')
    const r = await fetch(base + '/api/v1/exports/vulnerabilities.csv?state=needs-review')
    assert.equal(r.status, 200)
    assert.match(r.headers.get('content-type'), /^text\/csv/)
    assert.match(r.headers.get('content-disposition'), /attachment; filename="flawforge-vulnerabilities-\d{4}-\d\d-\d\d\.csv"/)
    const rows = parse(await r.text())
    assert.equal(rows[0][0], 'CVE')
    assert.equal(rows.length, total + 1)
    for (const kind of ['hosts.csv', 'packages.csv', 'decisions.csv', 'decisions.csv?list=rules', 'decisions.csv?list=expiring', 'tickets.csv']) {
      const e = await fetch(base + '/api/v1/exports/' + kind)
      assert.equal(e.status, 200, kind)
    }
    assert.equal((await fetch(base + '/api/v1/exports/secrets.csv')).status, 404)

    const data = await get('summary')
    const cve = data.priority[0].id
    const { hosts } = await get('vulnerabilities/' + cve)
    const item = {
      cve,
      scope: 'host',
      value: hosts[0].id,
      severity: hosts[0].severity,
      state: 'risk-accepted',
      owner: 'g-platform',
      reason: '=HYPERLINK("http://example.invalid","x")',
      expires: new Date(Date.now() + 3 * 86400000).toISOString().slice(0, 10),
    }
    assert.equal((await decide(api, item)).status, 201)
    const events = parse(await (await fetch(base + '/api/v1/exports/decisions.csv')).text())
    const row = events.find((r) => r[0] === cve && r[1] === 'host')
    const col = (name) => row[events[0].indexOf(name)]
    assert.equal(col('Owner'), 'Platform team')
    assert.equal(col('Owner group ID'), 'g-platform')
    assert.notEqual(col('Applies to'), item.value, 'the host name, not the agent id')
    assert.equal(col('Note'), `"'=HYPERLINK(""http://example.invalid"",""x"")"`)
  })
})

test('expiring view lists active decisions inside the window, soonest first', async () => {
  await withDemo(4393, false, async (base) => {
    const { get } = client(base)
    const limit = (days) => new Date(Date.now() + days * 86400000).toISOString().slice(0, 10)
    const week = await get('decisions?list=expiring&days=7')
    const month = await get('decisions?list=expiring')
    assert.ok(month.total >= week.total)
    assert.ok(month.total > 0)
    assert.ok(month.items.every((e) => e.active && e.expires <= limit(30)))
    assert.ok(month.items.every((e, i) => !i || e.expires >= month.items[i - 1].expires))
    assert.equal((await get('summary')).expiring, month.total)
  })
})

test('host detail lists every CVE of the host with its decision', async () => {
  await withDemo(4394, false, async (base) => {
    const { get } = client(base)
    const host = (await get('hosts')).items[0]
    const detail = await get('hosts/' + encodeURIComponent(host.id))
    assert.equal(detail.name, host.name)
    assert.equal(detail.cves.length, host.total)
    assert.equal(detail.cves.filter((c) => c.state === 'needs-review').length, host.pending)
    const prev = (i) => detail.cves[i - 1]
    const rank = (c) => ['unknown', 'low', 'medium', 'high', 'critical'].indexOf(c.severity) * 100 + (c.cvss ?? -1)
    assert.ok(
      detail.cves.every(
        (c, i) => !i || Number(c.overdue) < Number(prev(i).overdue) || (c.overdue === prev(i).overdue && rank(c) <= rank(prev(i))),
      ),
    )
    assert.ok(detail.cves.every((c) => /^\d{4}-\d\d-\d\d$/.test(c.seen)))
    assert.ok(detail.cves.every((c) => (c.due === null) === !['needs-review', 'investigating', 'remediation-required'].includes(c.state)))
    assert.equal((await fetch(base + '/api/v1/hosts/missing')).status, 404)
  })
})

test('about reports version, inventory and the signed-in user', async () => {
  await withDemo(4395, false, async (base) => {
    const { get } = client(base)
    const a = await get('about')
    const s = await get('summary')
    assert.ok(a.version)
    assert.equal(a.hosts, s.hosts)
    assert.equal(a.pairs, s.total)
    assert.equal(a.user.edit, true)
    assert.equal(a.live, false)
  })
})

test('metrics are served on their own port only', async () => {
  await withDemo(
    4396,
    false,
    async (base) => {
      const text = await (await fetch(metricsUrl(4397))).text()
      for (const name of ['flawforge_inventory_pairs', 'flawforge_inventory_stale', 'flawforge_refresh_seconds', 'flawforge_info'])
        assert.match(text, new RegExp('^' + name, 'm'))
      assert.match(text, /^# TYPE flawforge_refresh_total counter$/m)
      assert.equal((await fetch(metricsUrl(4397, '/other'))).status, 404)
      const app = await fetch(base + '/metrics')
      assert.notEqual(app.headers.get('content-type'), 'text/plain; version=0.0.4')
    },
    { METRICS_PORT: '4397' },
  )
})

test('changes are rate limited per user', async () => {
  await withDemo(4398, false, async (base) => {
    const { send } = client(base)
    const statuses = []
    for (let i = 0; i < 32; i++) statuses.push((await send('POST', 'decisions', { cve: 'none' })).status)
    assert.ok(statuses.slice(0, 30).every((s) => s === 400))
    assert.equal(statuses.at(-1), 429)
    assert.equal((await send('POST', 'decisions/preview', { cve: 'none' })).status, 400, 'previews change nothing and are not limited')
  })
})
