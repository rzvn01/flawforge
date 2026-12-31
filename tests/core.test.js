import test from 'node:test'
import assert from 'node:assert/strict'
import { withDemo } from './fixture.js'

const input = {
  cve: 'X',
  state: 'not-affected',
  severity: 'High',
  scope: 'group',
  value: 'Apps',
  expires: '2099-01-01',
  owner: 'Ops',
  reason: 'Verified on this system',
}

const result = (inv, events) =>
  Object.fromEntries(detail(inv, summarize(inv, events), 'X').hosts.map((h) => [h.id, h.state]))

test('Sync reads again at once and tells when it is over', async () => {
  await withDemo(4387, false, async (base) => {
    const get = () => fetch(base + '/api/v1/sync').then((r) => r.json())
    const before = await get()
    assert.equal(before.reading, false)
    assert.equal(before.everyMinutes, 15)
    assert.equal(before.checked, before.updated)
    assert.equal(Date.parse(before.next) - Date.parse(before.checked), 15 * 60000)
    const asked = await fetch(base + '/api/v1/sync', { method: 'POST', headers: { Origin: base } })
    assert.equal(asked.status, 202)
    assert.equal((await asked.json()).started, true)
    let after
    for (let i = 0; i < 100 && (!after || after.reading || after.updated === before.updated); i++) {
      await new Promise((r) => setTimeout(r, 50))
      after = await get()
    }
    assert.ok(after.updated > before.updated && !after.reading)
  })
})

test('same-origin and preview checks, revision invalidation, rule audit and revocation', async () => {
  await withDemo(4389, false, async (base) => {
    const get = (path) => fetch(base + '/api/v1/' + path).then((r) => r.json())
    const send = (method, path, input, origin = base) =>
      fetch(base + '/api/v1/' + path, {
        method,
        headers: { Origin: origin, 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      })
    const data = await get('summary')
    const item = {
      ...input,
      expires: new Date(Date.now() + 60 * 86400000).toISOString().slice(0, 10),
      owner: 'g-secops',
      scope: 'all',
      value: '*',
      cve: data.priority[0].id,
      severity: 'critical',
      future: true,
    }
    assert.equal((await send('POST', 'decisions/preview', item, 'http://other.invalid')).status, 403)
    const tooLong = await send('POST', 'decisions/preview', { ...item, expires: '2099-01-01' })
    assert.equal(tooLong.status, 400)
    assert.match((await tooLong.json()).detail, /at most 365 days/)
    assert.equal((await send('POST', 'decisions', item)).status, 409)
    const preview = await (await send('POST', 'decisions/preview', item)).json()
    const save = { ...item, fingerprint: preview.fingerprint }
    assert.equal((await send('POST', 'decisions', save)).status, 201)
    assert.equal((await send('POST', 'decisions', save)).status, 409)
    const record = (await get('decisions?list=rules')).items[0]
    assert.equal(record.cve, item.cve)
    assert.equal(
      (await send('DELETE', 'decisions/' + record.id, { revision: data.revision + 1, reason: 'Test revoke' })).status,
      204,
    )
    assert.equal((await get('decisions?list=rules')).total, 0)
    assert.equal((await get('decisions?history=true')).items[0].state, 'revoked')
  })
})

test('queue splits count each filtered asset once and sorting includes the whole result set', async () => {
  await withDemo(4390, false, async (base) => {
    const get = (path) => fetch(base + '/api/v1/' + path).then((r) => r.json())
    const { levels } = await get('summary')
    for (const query of [
      'state=needs-review',
      'group=Application+servers&state=needs-review',
      'severity=high',
      'sort=hosts&direction=asc',
    ]) {
      const { items } = await get('vulnerabilities?' + query)
      assert.ok(items.length)
      for (const item of items)
        assert.equal(
          item.counts.reduce((x, y) => x + y),
          item.total,
        )
      const first = items[0]
      const { hosts } = await get('vulnerabilities/' + first.id)
      const counts = levels.map(() => 0)
      for (const h of hosts) {
        if (query.includes('group=') && h.group !== 'Application servers') continue
        if (query.includes('state=') && h.state !== 'needs-review') continue
        if (query.includes('severity=') && h.severity !== 'high') continue
        counts[levels.indexOf(h.severity)]++
      }
      assert.deepEqual(counts, first.counts)
      if (query.includes('direction=asc'))
        assert.ok(items.every((r, i) => !i || r.total >= items[i - 1].total))
    }
  })
})
