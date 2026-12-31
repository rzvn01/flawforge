import test from 'node:test'
import assert from 'node:assert/strict'
import { withDemo, metricsUrl } from './fixture.js'

test('bad requests get error replies and the server keeps running', async () => {
  await withDemo(4413, false, async (base) => {
    const send = (method, p, body) =>
      fetch(base + '/api/v1/' + p, { method, headers: { Origin: base, 'Content-Type': 'application/json' }, body })
    // An export with an unknown host used to send headers, then crash the process.
    const bad = await fetch(base + '/api/v1/exports/vulnerabilities.csv?host=bogus')
    assert.equal(bad.status, 400)
    assert.match((await bad.json()).detail, /Unknown host/)
    assert.equal((await fetch(base + '/api/v1/summary')).status, 200, 'still serving after the bad export')
    for (const body of ['null', '[]', '7', '"x"']) assert.equal((await send('POST', 'decisions/preview', body)).status, 400, body)
    assert.equal((await send('PATCH', 'settings', 'null')).status, 400)
    // Unknown paths share one metrics label.
    for (const p of ['a1', 'b2', 'c3']) await fetch(base + '/api/v1/' + p)
    const { summary } = { summary: await (await fetch(base + '/api/v1/summary')).json() }
    const cve = summary.priority[0].id
    const { hosts } = await (await fetch(base + '/api/v1/vulnerabilities/' + cve)).json()
    const h = hosts.find((x) => x.state === 'needs-review')
    const day = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10)
    const input = (expires) =>
      JSON.stringify({ cve, scope: 'host', value: h.id, severity: h.severity, state: 'risk-accepted', owner: 'g-platform', expires, reason: 'Isolated' })
    assert.match((await (await send('POST', 'decisions/preview', input('2027-02-30'))).json()).detail, /valid end date/)
    assert.match((await (await send('POST', 'decisions/preview', input(day(366)))).json()).detail, /at most 365 days/)
    assert.equal((await send('POST', 'decisions/preview', input(day(365)))).status, 200)
  })
})

test('unknown API paths do not add metric series', async () => {
  await withDemo(
    4414,
    false,
    async (base) => {
      for (let i = 0; i < 5; i++) await fetch(base + '/api/random-' + i)
      await new Promise((r) => setTimeout(r, 100))
      const text = await (await fetch(metricsUrl(4415))).text()
      assert.ok(!text.includes('random-'), 'no series per unknown path')
      assert.match(text, /route="other",status="404"} 5/)
    },
    { METRICS_PORT: '4415' },
  )
})
