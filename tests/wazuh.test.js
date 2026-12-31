import test from 'node:test'
import assert from 'node:assert/strict'
import { withDemo } from './fixture.js'

test('demo: package fix versions, CVE details, out-of-date agents and configuration checks over HTTP', async () => {
  await withDemo(4420, false, async (base) => {
    const get = (p) => fetch(base + '/api/v1/' + p).then((r) => r.json())
    const packs = await get('packages?limit=100')
    assert.ok(packs.items.some((p) => Object.keys(p.fixVersions).length && p.fixed > 0), 'packages know which version fixes their CVEs')
    const summary = await get('summary')
    const d = await get('vulnerabilities/' + summary.priority[0].id)
    assert.equal(d.info, undefined, 'the panel data does not wait for the index')
    const more = await get(`vulnerabilities/${summary.priority[0].id}/details`)
    assert.match(more.info.description, /Log4j2/)
    assert.ok(d.hosts.every((h) => more.installed[h.id]?.[0]?.version), 'installed version per host')
    const stale = await get('hosts?agent=stale&limit=200')
    assert.ok(stale.total > 0 && stale.items.every((h) => h.stale), 'out-of-date agents are listed with a reason')
    assert.ok(summary.checks.enabled && summary.checks.checks > 0)
    const checks = await get('checks?limit=50')
    assert.ok(checks.total > 0 && checks.items[0].hosts >= checks.items.at(-1).hosts, 'most-failed checks first')
    const one = await get('checks/' + encodeURIComponent(checks.items[0].key))
    assert.equal(one.hostList.length, checks.items[0].hosts)
    assert.ok(one.remediation)
    const host = await get('hosts/' + encodeURIComponent(one.hostList[0].id))
    assert.ok(host.checks[0].failed.some((f) => f.key === checks.items[0].key))
  })
})
