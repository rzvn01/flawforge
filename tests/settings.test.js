import test from 'node:test'
import assert from 'node:assert/strict'
import { client, withDemo } from './fixture.js'

test('administrators change settings, everyone sees the effect, history and reset work', async () => {
  await withDemo(4411, false, async (base) => {
    const { get, send } = client(base)
    const before = await get('summary')
    let st = await get('settings')
    assert.equal(st.revision, 0)
    assert.deepEqual(st.overrides, [])
    assert.equal((await send('PATCH', 'settings', { values: { notice: 'x' }, revision: 5 })).status, 409)
    assert.equal((await send('PATCH', 'settings', { values: { sla: { days: { high: -1 } } }, revision: 0 })).status, 400)
    const save = await send('PATCH', 'settings', {
      values: {
        sla: { days: { critical: 1, high: 30, medium: 90, low: 180 }, kev: 1 },
        owners: { ...Object.fromEntries(before.owners.map((o) => [o.id, o.name])), 'sg-example-team': 'Example line' },
        notice: 'Maintenance on Friday from 18:00',
        maxExpiryDays: 90,
      },
      revision: 0,
    })
    assert.equal(save.status, 200)
    const after = await get('summary')
    assert.equal(after.notice, 'Maintenance on Friday from 18:00')
    assert.equal(after.sla.days.critical, 1)
    assert.ok(after.overdue > before.overdue, 'shorter deadlines make more findings late')
    assert.equal(after.owners.length, before.owners.length + 1)
    assert.equal(after.maxExpiryDays, 90)
    st = await get('settings')
    assert.equal(st.revision, 1)
    assert.deepEqual(st.history[0].changed.sort(), ['maxExpiryDays', 'notice', 'owners', 'sla'])
    assert.equal(st.history[0].name, 'Demo analyst')
    assert.equal((await send('PATCH', 'settings', { values: { notice: 'Maintenance on Friday from 18:00' }, revision: 1 })).status, 400, 'nothing changed')
    const { priority } = after
    const { hosts } = await get('vulnerabilities/' + priority[0].id)
    const h = hosts.find((x) => x.state === 'needs-review')
    const tooLong = await send('POST', 'decisions/preview', {
      cve: priority[0].id, scope: 'host', value: h.id, severity: h.severity, state: 'risk-accepted',
      owner: 'g-platform', reason: 'Checking this host', expires: new Date(Date.now() + 120 * 86400000).toISOString().slice(0, 10),
    })
    assert.match(tooLong.detail, /at most 90 days/)
    assert.equal((await send('PATCH', 'settings', { values: { sla: null, notice: null }, revision: 1 })).status, 200)
    const reset = await get('summary')
    assert.equal(reset.notice, '')
    assert.equal(reset.sla.days.critical, 15)
    assert.equal(reset.overdue, before.overdue)
    st = await get('settings')
    assert.deepEqual(st.overrides, ['maxExpiryDays', 'owners'])
  })
})

test('settings are refused without the administrator role', async () => {
  await withDemo(
    4412,
    false,
    async (base) => {
      const { send } = client(base)
      assert.equal((await fetch(base + '/api/v1/settings')).status, 403)
      assert.equal((await send('PATCH', 'settings', { values: { notice: 'x' }, revision: 0 })).status, 403)
    },
    { DEMO_ADMIN: '0' },
  )
})
