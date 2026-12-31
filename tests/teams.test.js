import test from 'node:test'
import assert from 'node:assert/strict'
import { withDemo } from './fixture.js'

test('team figures add up to the fleet and to the filtered lists they link to', async () => {
  await withDemo(4428, false, async (base) => {
    const get = (p) => fetch(base + '/api/v1/' + p).then((r) => r.json())
    const s = await get('summary')
    const { items: teams } = await get('teams')
    const sum = (k) => teams.reduce((a, t) => a + t[k], 0)
    assert.equal(sum('hosts'), s.hosts)
    assert.equal(sum('total'), s.total)
    assert.equal(sum('overdue'), s.overdue)
    assert.equal(sum('critical'), s.critical)
    const t = await get('teams/g-ot')
    assert.ok(t.trend.length > 30)
    assert.deepEqual([t.trend.at(-1).open, t.trend.at(-1).overdue], [t.open, t.overdue], 'the last point is today')
    assert.ok(t.topHosts.every((h, i) => !i || h.overdue <= t.topHosts[i - 1].overdue))
    for (const [query, value] of [['state=needs-review', t.pending], ['overdue=yes', t.overdue], ['', t.total], ['state=needs-review&severity=critical', t.critical], ['state=open', t.open], ['state=open&kev=yes', t.kev]])
      assert.equal((await get('vulnerabilities?team=g-ot&' + query)).findings, value, query)
    assert.equal((await get('hosts?team=g-ot')).total, t.hosts)
    // my teams' hosts and another team at once: never the wrong team's findings
    const own = s.user.groups[0],
      other = teams.find((x) => x.id !== 'none' && !s.user.groups.includes(x.id)).id
    assert.equal((await get('vulnerabilities?mine=yes&team=' + other)).findings, 0)
    assert.equal((await get('vulnerabilities?mine=yes&team=' + own)).findings, teams.find((x) => x.id === own).total)
    assert.ok(t.fixed > 0 && t.ontime <= t.fixed && Number.isInteger(t.medianDays))
    assert.equal((await fetch(base + '/api/v1/teams/nobody')).status, 404)
  })
})
