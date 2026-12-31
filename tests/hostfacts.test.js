import test from 'node:test'
import assert from 'node:assert/strict'
import { withDemo } from './fixture.js'

test('host facts reach the lists, the host page and the deadlines, and can be changed in Settings', async () => {
  await withDemo(4426, false, async (base) => {
    const get = (p) => fetch(base + '/api/v1/' + p).then((r) => r.json())
    const crit = await get('hosts?context=critical&limit=200')
    assert.ok(crit.total > 0 && crit.items.every((h) => h.group === 'Database servers' && h.context.critical))
    const host = await get('hosts/' + encodeURIComponent(crit.items[0].id))
    assert.match(host.context.next, /^\d{4}-\d\d-\d\d$/)
    assert.equal(host.beforeWindow, host.cves.filter((c) => c.due && c.due < host.context.next).length)
    const high = host.cves.find((c) => c.severity === 'high' && c.due && !c.kev)
    assert.equal((Date.parse(high.due) - Date.parse(high.seen)) / 86400000, 15, 'half of 30 days')
    // past-due counts agree between the host list, the host page and the filtered CVE list
    assert.equal(crit.items[0].overdue, host.cves.filter((c) => c.overdue).length)
    const late = await get('vulnerabilities?overdue=yes&host=' + encodeURIComponent(host.id))
    assert.equal(late.findings, crit.items[0].overdue)
    const st = await get('settings')
    const save = (values, revision) => fetch(base + '/api/v1/settings', { method: 'PATCH', headers: { Origin: base, 'Content-Type': 'application/json' }, body: JSON.stringify({ values, revision }) })
    assert.equal((await save({ hostContext: [{ match: 'x', window: 'never' }] }, st.revision)).status, 400)
    assert.equal((await save({ hostContext: [] }, st.revision)).status, 200)
    assert.equal((await get('hosts?context=critical')).total, 0)
    const after = (await get('hosts/' + encodeURIComponent(host.id))).cves.find((c) => c.id === high.id)
    assert.equal((Date.parse(after.due) - Date.parse(after.seen)) / 86400000, 30, 'back to the normal time')
  })
})
