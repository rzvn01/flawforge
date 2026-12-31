import test from 'node:test'
import assert from 'node:assert/strict'
import { zip } from './zip.js'
import { withDemo, metricsUrl } from './fixture.js'

test('an administrator uploads exploit data and it applies at once', async () => {
  await withDemo(4461, false, async (base) => {
    const get = (p) => fetch(base + '/api/v1/' + p).then((r) => r.json())
    const send = (body, headers = {}) => fetch(base + '/api/v1/exploit-data', { method: 'PUT', headers: { Origin: base, 'Content-Type': 'application/octet-stream', ...headers }, body })
    const id = (await get('vulnerabilities?limit=1&sort=id&q=CVE-')).items[0].id
    const catalog = (version) => JSON.stringify({ catalogVersion: version, count: 1, vulnerabilities: [{ cveID: id, dateAdded: version.replaceAll('.', '-'), dueDate: '2026-12-22', knownRansomwareCampaignUse: 'Known' }] })
    assert.equal((await send(catalog('2026.12.20'), { Origin: 'https://other.example' })).status, 403)
    assert.equal((await send('hello')).status, 400)
    assert.equal((await send(Buffer.alloc(33e6))).status, 413)
    const r = await send(zip({ 'kev.json': catalog('2026.12.20') }))
    assert.equal(r.status, 200)
    assert.deepEqual((await r.json()).loaded, [{ kind: 'kev', count: 1, date: '2026-12-20' }])
    assert.equal((await get('summary')).kevCVEs, 1)
    const { feeds } = await get('about')
    assert.equal(feeds.kev, 1)
    assert.equal(feeds.kevFrom.from, 'uploaded by Demo analyst')
    assert.ok(feeds.epss > 0, 'the other feed stays')
    const older = await send(catalog('2026.12.19'))
    assert.equal(older.status, 409)
    assert.match((await older.json()).detail, /2026-12-20\) is newer than this file \(2026-12-19/)
    assert.deepEqual((await get('settings')).history[0].changed, ['exploitData'])
  })
})

test('suggested updates count only what the update fixes', async () => {
  await withDemo(4462, false, async (base) => {
    const { updates } = await fetch(base + '/api/v1/summary').then((r) => r.json())
    assert.equal(updates.length, 6)
    for (const p of updates) {
      assert.ok(p.fixes.pending > 0 && p.fixes.pending <= p.pending && p.fixes.critical <= p.critical)
      if (p.fixed !== p.cves) continue
      const { exploited, ...fixes } = p.fixes
      assert.deepEqual(fixes, { pending: p.pending, critical: p.critical, overdue: p.overdue })
      // p.kev counts CVEs, exploited counts findings
      assert.ok(exploited >= p.kev && exploited <= p.pending && exploited > 0 === p.kev > 0, JSON.stringify(p))
    }
    assert.ok(updates.some((p) => p.fixed < p.cves && p.fixes.pending < p.pending))
    const rank = updates.map((p) => [p.fixes.exploited, p.fixes.critical])
    assert.deepEqual(rank, [...rank].sort((a, b) => b[0] - a[0] || b[1] - a[1]), 'known exploited first, then critical')
  })
})

test('queue filters for known exploited and overdue, team list and exports', async () => {
  await withDemo(4401, false, async (base) => {
    const get = (p) => fetch(base + '/api/v1/' + p).then((r) => r.json())
    const s = await get('summary')
    assert.ok(s.overdue > 0 && s.kevCVEs > 0)
    assert.deepEqual(s.sla.days.critical, 15)
    assert.equal(s.owners.length, 3)
    const kev = await get('vulnerabilities?kev=true')
    assert.ok(kev.total > 0 && kev.items.every((c) => c.kev))
    assert.equal(kev.total, s.kevCVEs)
    const overdue = await get('vulnerabilities?overdue=true')
    assert.ok(overdue.total > 0 && overdue.items.every((c) => c.overdue > 0 && c.due))
    const ranked = await get('vulnerabilities?sort=epss&direction=desc')
    assert.ok(ranked.items.every((c, i) => !i || c.epss.score <= ranked.items[i - 1].epss.score))
    const { hosts } = await get('vulnerabilities/' + overdue.items[0].id)
    const late = hosts.filter((h) => h.overdue)
    assert.equal(overdue.items[0].counts.reduce((a, b) => a + b), late.length)
    const mine = await get('decisions?list=my-teams')
    assert.ok(mine.total > 0 && mine.items.every((e) => e.ownerGroup === 'g-platform' && e.covered >= 0))
    assert.ok(mine.items.every((e, i) => !i || e.overdue <= mine.items[i - 1].overdue))
    const csv = await (await fetch(base + '/api/v1/exports/vulnerabilities.csv?kev=true')).text()
    assert.equal(csv.trim().split('\r\n').length, kev.total + 1)
    assert.match(csv.split('\r\n')[0], /Known exploited,EPSS,EPSS percentile,Hosts,Overdue hosts,Earliest due/)
    const about = await get('about')
    assert.equal(about.feeds.source, 'Demo data')
    assert.ok(about.feeds.kev > 0)
    const metrics = await (await fetch(metricsUrl(4402))).text()
    assert.match(metrics, new RegExp('^flawforge_overdue_findings ' + s.overdue + '$', 'm'))
  }, { METRICS_PORT: '4402' })
})
