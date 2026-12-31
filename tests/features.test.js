import test from 'node:test'
import assert from 'node:assert/strict'
import { client, decide, withDemo } from './fixture.js'

const day = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10)

test('packages, my teams hosts, bulk host decisions, edit and change history over HTTP', async () => {
  await withDemo(4416, false, async (base) => {
    const api = client(base)
    const { get, send } = api
    const summary = await get('summary')
    // Packages
    const packs = await get('packages?limit=100')
    assert.ok(packs.total > 1)
    const top = packs.items[0]
    assert.ok(top.hosts > 0 && top.cves > 0)
    const inPack = await get('vulnerabilities?pkg=' + encodeURIComponent(top.pkg) + '&limit=200')
    assert.equal(inPack.total, top.cves)
    assert.ok(inPack.items.every((c) => c.pkg === top.pkg))
    // Default owners: the demo user is in g-platform, which owns application and database servers
    assert.ok(summary.myHosts > 0)
    const mine = await get('hosts?mine=yes&limit=200')
    assert.equal(mine.total, summary.myHosts)
    assert.ok(mine.items.every((h) => h.team === 'Platform team'))
    // Bulk decisions on one host, across severities, in one step
    const host = mine.items[0]
    const detail = await get('hosts/' + encodeURIComponent(host.id))
    assert.equal(detail.teamName, 'Platform team')
    const open = detail.cves.filter((c) => c.state === 'needs-review').slice(0, 5)
    const body = { cves: open.map((c) => c.id), state: 'remediation-required', owner: 'g-platform', expires: day(30), revision: summary.revision }
    const at = `hosts/${encodeURIComponent(host.id)}/decisions`
    const preview = await send('POST', at + '/preview', body)
    assert.equal(preview.count, 5)
    assert.equal((await send('POST', at, { ...body, cves: [...body.cves, 'CVE-0000-0000'] })).status, 409, 'nothing saved when one CVE is invalid')
    assert.equal((await get('summary')).revision, summary.revision)
    assert.equal((await send('POST', at, body)).status, 201)
    const after = await get('hosts/' + encodeURIComponent(host.id))
    for (const id of body.cves) assert.equal(after.cves.find((c) => c.id === id).state, 'remediation-required')
    // Edit / extend
    const s2 = await get('summary')
    const ex = await get('decisions?limit=20')
    const target = ex.items.find((e) => e.expires)
    const later = day(60)
    assert.equal((await send('PATCH', 'decisions/' + target.id, { expires: later, revision: s2.revision })).status, 200)
    const ex2 = await get('decisions?limit=200')
    assert.ok(!ex2.items.some((e) => e.id === target.id), 'old version is no longer current')
    assert.ok(ex2.items.some((e) => e.replaces === target.id && e.expires === later))
    // Change history
    const r = await get('remediation?days=90')
    assert.ok(r.fixed > 0 && r.ontime >= 0 && r.ontime <= 1)
    assert.ok(r.recent.length > 0)
    const one = r.recent[0]
    assert.ok((await get(`vulnerabilities/${one.cve}/changes`)).items.length > 0)
    const csv = await (await fetch(base + '/api/v1/exports/remediation.csv?days=30')).text()
    assert.match(csv, /Day,Change,CVE,Host/)
  })
})

test('with a filter on, the strip and status counts are counted for that filter', async () => {
  await withDemo(4421, false, async (base) => {
    const { get } = client(base)
    const summary = await get('summary')
    const group = summary.groups[0]
    const plain = await get('vulnerabilities?state=needs-review')
    assert.equal(plain.scope, undefined, 'no filter: fleet numbers from the summary')
    assert.equal(plain.findings, summary.totals[0])
    const r = await get('vulnerabilities?state=needs-review&group=' + encodeURIComponent(group))
    const awaiting = r.scope[0].reduce((a, b) => a + b, 0)
    assert.equal(awaiting, r.findings, 'the strip for the queue adds up to the findings listed')
    const all = await get('vulnerabilities?group=' + encodeURIComponent(group))
    assert.equal(all.scope.flat().reduce((a, b) => a + b, 0), all.findings)
    assert.ok(all.findings < summary.total)
    const hosts = await get('hosts?limit=200&group=' + encodeURIComponent(group))
    assert.equal(all.findings, hosts.items.reduce((a, h) => a + h.total, 0), 'same total as the hosts of that group')
  })
})

test('risk counts follow filters, hosts sort, checks say how many hosts were assessed, time to fix is a median', async () => {
  await withDemo(4422, false, async (base) => {
    const { get } = client(base)
    const summary = await get('summary')
    const group = encodeURIComponent(summary.groups[0])
    // each risk count is what its click would list
    const r = await get('vulnerabilities?group=' + group)
    const late = await get('vulnerabilities?overdue=yes&group=' + group)
    assert.equal(r.risk.overdue, late.findings)
    const kev = await get('vulnerabilities?kev=yes&group=' + group)
    assert.equal(r.risk.kev, kev.total)
    assert.ok(r.risk.overdue < summary.overdue, 'fewer than the whole fleet')
    assert.ok(summary.kevOverdue >= 0)
    // hosts sort both ways
    const up = await get('hosts?limit=200&sort=overdue&direction=asc')
    const down = await get('hosts?limit=200&sort=overdue&direction=desc')
    assert.ok(up.items.every((h, i) => !i || h.overdue >= up.items[i - 1].overdue))
    assert.equal(down.items[0].overdue, Math.max(...down.items.map((h) => h.overdue)))
    const names = (await get('hosts?limit=200&sort=name&direction=asc')).items.map((h) => h.name)
    assert.deepEqual(names, names.slice().sort((a, b) => a.localeCompare(b, 'en', { numeric: true })))
    // configuration checks
    const checks = await get('checks?limit=50')
    assert.ok(checks.items.every((c) => c.assessed >= c.hosts && c.assessed > 0))
    const policy = summary.checks.policies[0]
    const one = await get('checks?limit=50&policy=' + encodeURIComponent(policy.id))
    assert.ok(one.total > 0 && one.items.every((c) => c.policy === policy.id))
    // median is a whole number of days that half of the fixes reach
    const rem = await get('remediation?days=90')
    assert.ok(Number.isInteger(rem.medianDays) && rem.medianDays >= 0)
    assert.ok(rem.bySeverity.some((s) => Number.isInteger(s.medianDays)))
  })
})

test('a selection across severities is one decision, and its hosts are named in the list', async () => {
  await withDemo(4423, false, async (base) => {
    const api = client(base)
    const { get, send } = api
    const summary = await get('summary')
    let d, picks
    for (const c of (await get('vulnerabilities?state=needs-review&limit=200')).items) {
      d = await get('vulnerabilities/' + c.id)
      const open = d.hosts.filter((h) => h.state === 'needs-review')
      const levels = [...new Set(open.map((h) => h.severity))]
      if (levels.length > 1) {
        picks = [open.find((h) => h.severity === levels[0]), open.find((h) => h.severity === levels[1])]
        break
      }
    }
    assert.ok(picks, 'the demo has a CVE with two severities')
    const input = { cve: d.id, scope: 'selection', value: 'Selected hosts', hosts: picks.map((h) => h.id), severity: 'all', state: 'duplicate', owner: 'g-platform', reason: 'Tracked elsewhere' }
    assert.equal((await send('POST', 'decisions/preview', input)).count, 2)
    assert.equal((await decide(api, input)).status, 201)
    const saved = (await get('decisions?limit=200')).items.find((e) => e.cve === d.id && e.scope === 'selection')
    assert.deepEqual(saved.hostNames.sort(), picks.map((h) => h.name).sort())
    assert.equal(saved.maxSeverity, summary.levels[Math.max(...picks.map((h) => summary.levels.indexOf(h.severity)))])
  })
})

test('comments on a CVE and saved views per person', async () => {
  await withDemo(4424, false, async (base) => {
    const api = client(base)
    const { get, send } = api
    const cve = (await get('summary')).priority[0].id
    const at = `vulnerabilities/${cve}/comments`
    assert.equal((await send('POST', at, { text: '  ' })).status, 400)
    assert.equal((await send('POST', 'vulnerabilities/CVE-0000-0/comments', { text: 'x' })).status, 404)
    assert.equal((await send('POST', at, { text: 'Vendor says the fix ships in January. <b>bold</b>' })).status, 201)
    const { items: comments } = await get(at)
    assert.equal(comments.length, 1)
    assert.deepEqual([comments[0].name, comments[0].own, comments[0].text], ['Demo analyst', true, 'Vendor says the fix ships in January. <b>bold</b>'])
    assert.equal((await get(at + '/' + comments[0].id)).text, comments[0].text)
    assert.equal((await send('DELETE', at + '/' + comments[0].id)).status, 204)
    const { items: left } = await get(at)
    assert.equal(left.length, 1, 'a deleted comment leaves a trace')
    assert.ok(left[0].deleted && !left[0].text, JSON.stringify(left[0]))
    assert.ok(!JSON.stringify(left).includes('Vendor says'), 'without its text')
    // views
    assert.equal((await send('POST', 'views', { name: '', path: '/hosts' })).status, 400)
    const kiosks = await send('POST', 'views', { name: 'Kiosks past due', path: '/vulnerabilities?group=Kiosks&overdue=yes', start: true })
    assert.equal(kiosks.status, 201)
    const hosts = await send('POST', 'views', { name: 'All hosts', path: '/hosts', start: true })
    assert.deepEqual((await get('views')).items.map((v) => [v.name, v.start]), [['All hosts', true], ['Kiosks past due', false]], 'one start view at a time')
    assert.equal((await send('DELETE', 'views/' + hosts.id)).status, 204)
    assert.deepEqual((await get('views')).items, [{ id: kiosks.id, name: 'Kiosks past due', path: '/vulnerabilities?group=Kiosks&overdue=yes', start: false }])
  })
})

test('undo takes back decisions just saved by the same person', async () => {
  await withDemo(4425, false, async (base) => {
    const api = client(base)
    const { get, send } = api
    const s = await get('summary')
    const cve = s.priority[0].id
    const h = (await get('vulnerabilities/' + cve)).hosts.find((x) => x.state === 'needs-review')
    const input = { cve, scope: 'host', value: h.id, severity: 'all', state: 'duplicate', owner: 'g-platform', reason: 'Tracked elsewhere' }
    const saved = await decide(api, input)
    assert.equal(saved.status, 201)
    const state = async () => (await get('vulnerabilities/' + cve)).hosts.find((x) => x.id === h.id).state
    assert.equal(await state(), 'duplicate')
    assert.equal((await send('POST', 'decisions/undo', { ids: ['not-a-decision'] })).status, 409)
    assert.equal((await send('POST', 'decisions/undo', { ids: [saved.id] })).status, 204)
    assert.equal(await state(), 'needs-review')
    assert.equal((await send('POST', `decisions/${saved.id}/undo`)).status, 409, 'already undone')
    // a demo decision made earlier by "Demo analyst" is older than ten minutes
    const old = (await get('decisions?limit=20')).items[0]
    assert.equal((await send('POST', `decisions/${old.id}/undo`)).status, 409)
  })
})
