import test from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { withDemo } from './fixture.js'

test('a ticket is created once for the open findings of a team, listed and audited', async () => {
  const got = []
  let status = 201
  const desk = createServer(async (req, res) => {
    let body = ''
    for await (const part of req) body += part
    got.push(JSON.parse(body))
    res.writeHead(status).end('70' + got.length)
  }).listen(0, '127.0.0.1')
  await once(desk, 'listening')
  try {
    await withDemo(
      4438,
      false,
      async (base) => {
        const get = (p) => fetch(base + '/api/v1/' + p).then((r) => r.json())
        const post = async ({ cve, ...b }) => {
          const r = await fetch(base + `/api/v1/vulnerabilities/${cve}/tickets`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: base }, body: JSON.stringify(b) })
          return { ...(await r.json()), status: r.status }
        }
        const cve = (await get('summary')).priority[0].id
        const { hosts } = await get('vulnerabilities/' + cve)
        const mine = hosts.filter((h) => h.due && h.team === 'g-ot')
        assert.ok(mine.length && mine.length < hosts.length)
        const ask = { cve, team: 'g-ot', title: 'Patch it', note: 'soon' }
        // two clicks at once: one ticket
        const both = await Promise.all([post(ask), post(ask)])
        assert.deepEqual(both.map((r) => r.status).sort(), [201, 409])
        assert.equal(got.length, 1)
        assert.equal(got[0].message.match(/^- /gm).length, mine.length)
        // a refusal is not saved and can be tried again at once
        status = 400
        assert.equal((await post({ ...ask, team: 'all' })).status, 502)
        status = 201
        assert.equal((await post({ ...ask, team: 'all' })).status, 201)
        assert.equal((await post({ ...ask, title: 'a\nb' })).status, 400)
        assert.equal((await post({ ...ask, team: 'removed' })).status, 409)
        const { items: tickets } = await get(`vulnerabilities/${cve}/tickets`)
        assert.deepEqual(tickets.map((t) => [t.number, t.teamName, t.left === t.count]), [['703', 'All teams', true], ['701', 'OT engineering', true]])
        assert.equal((await get('tickets?q=OT+eng')).total, 1)
        const audit = await fetch(base + '/api/v1/exports/audit-trail.csv').then((r) => r.text())
        assert.match(audit, /Ticket created/)
        assert.match(await fetch(base + '/api/v1/exports/tickets.csv').then((r) => r.text()), /701/)
      },
      { TICKET_SYSTEMS: JSON.stringify([{ name: 'osTicket', kind: 'osticket', address: 'http://127.0.0.1:' + desk.address().port + '/api/tickets.json', allowHTTP: true, email: 'sec@example.org', passwordEnv: 'TICKET_KEY' }]), TICKET_KEY: 'k' },
    )
  } finally {
    desk.close()
  }
})
