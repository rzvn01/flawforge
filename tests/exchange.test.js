import test from 'node:test'
import assert from 'node:assert/strict'
import { withDemo } from './fixture.js'

test('API tokens read data and nothing else; audit and VEX exports are complete', async () => {
  await withDemo(4427, false, async (base) => {
    const send = (method, p, body, headers = {}) => fetch(base + '/api/v1/' + p, { method, headers: { Origin: base, 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) })
    assert.equal((await send('POST', 'tokens', { name: '', days: 5 })).status, 400)
    assert.equal((await send('POST', 'tokens', { name: 'grafana', days: 5000 })).status, 400)
    const { token } = await (await send('POST', 'tokens', { name: 'grafana', days: 30 })).json()
    assert.match(token, /^ff_[\w-]{43}$/)
    assert.equal((await send('POST', 'tokens', { name: 'grafana', days: 30 })).status, 409)
    const bearer = { Authorization: 'Bearer ' + token }
    const as = (p) => fetch(base + '/api/v1/' + p, { headers: bearer })
    const s = await (await as('summary')).json()
    assert.deepEqual([s.user.name, s.user.edit, s.user.admin], ['API token grafana', false, false])
    assert.equal((await as('vulnerabilities')).status, 200)
    for (const p of ['settings', 'users', 'tokens']) assert.equal((await as(p)).status, 403, p)
    assert.equal((await send('POST', 'decisions/undo', { ids: ['x'] }, bearer)).status, 403)
    assert.equal((await fetch(base + '/', { headers: bearer })).status, 403, 'not for the pages')
    assert.equal((await fetch(base + '/api/v1/summary', { headers: { Authorization: 'Bearer ff_' + 'a'.repeat(43) } })).status, 401)
    const { items: tokens } = await (await fetch(base + '/api/v1/tokens')).json()
    assert.ok(tokens[0].used)
    assert.ok(!JSON.stringify(tokens).includes(token.slice(3)), 'the token is never returned again')
    assert.equal(Object.hasOwn(tokens[0], 'hash'), false)
    // audit: every event of the history, what was done to the token, and last where the file comes from
    const audit = await (await fetch(base + '/api/v1/exports/audit-trail.csv')).text()
    const about = await (await fetch(base + '/api/v1/about')).json()
    const did = audit.trim().split(/\r?\n/).slice(1).map((line) => line.split(',')[1])
    const others = ['API token created', 'Exported']
    assert.deepEqual(did.slice(-2), others)
    assert.equal(did.length - others.length, about.events, 'the figure on the page is the history of decisions')
    // VEX: as many statements as decisions in force that VEX knows
    const vex = await (await as('exports/openvex.json')).json()
    assert.ok(vex.statements.length > 10 && vex.statements.every((x) => x.products.length))
    const dx = await (await as('exports/cyclonedx.json')).json()
    assert.equal(dx.vulnerabilities.length, vex.statements.length)
    assert.equal((await send('DELETE', 'tokens/' + tokens[0].id)).status, 204)
    assert.equal((await as('summary')).status, 401, 'a deleted token stops at once')
  })
})
