import test from 'node:test'
import assert from 'node:assert/strict'
import { client, decide, withDemo } from './fixture.js'

const later = new Date(Date.now() + 9 * 86400000).toISOString().slice(0, 10)

const all = (api, cve, state, reason = 'The segment is isolated') => decide(api, { cve, scope: 'all', value: '*', severity: 'all', state, owner: 'g-ot', expires: state === 'risk-accepted' ? later : '', reason })

test('with approval on, closing decisions wait and nobody approves their own', async () => {
  await withDemo(
    4437,
    false,
    async (base) => {
      const api = client(base),
        { get, send } = api
      const start = await get('summary')
      assert.equal(start.waiting, 5)
      assert.equal(start.toApprove, 5)
      const cve = start.priority[0].id
      const waits = await all(api, cve, 'risk-accepted')
      assert.deepEqual([waits.status, waits.waiting], [201, true])
      let s = await get('summary')
      assert.deepEqual([s.waiting, s.toApprove, s.pendingCVEs], [6, 5, start.pendingCVEs], 'the CVE stays in the queue')
      const asked = await get('vulnerabilities/' + cve)
      assert.equal(asked.history[0].status, 'awaiting-approval')
      assert.ok(asked.hosts.every((h) => h.waiting?.state === 'risk-accepted' && !h.waiting.edit), 'every host row says so')
      const onHost = (await get('hosts/' + encodeURIComponent(asked.hosts[0].id))).cves.find((c) => c.id === cve)
      assert.equal(onHost.waiting.state, 'risk-accepted')
      assert.equal((await send('POST', `decisions/${waits.id}/approve`)).status, 403)
      // a colleague's decision takes effect, with its approver on record
      const { items } = await get('decisions?list=approvals')
      const first = items.find((e) => e.mayApprove)
      assert.equal((await send('POST', 'decisions/approve', { ids: [first.id] })).status, 204)
      assert.equal((await send('POST', 'decisions/approve', { ids: [first.id] })).status, 409)
      const seen = (await get('vulnerabilities/' + first.cve)).history
      assert.deepEqual([seen[0].status, seen[1].status, seen[1].approvedBy], ['approval', 'active', 'Demo analyst'])
      // an edit of it waits; the version in force stays, and a second edit is refused
      s = await get('summary')
      const change = { state: first.state, owner: 'g-ot', expires: first.expires, reason: 'longer', revision: s.revision }
      const edited = await send('PATCH', 'decisions/' + first.id, change)
      assert.equal(edited.waiting, true, JSON.stringify(edited))
      assert.ok((await get('decisions?q=' + first.cve)).items.some((e) => e.id === first.id && e.editWaiting))
      assert.equal((await send('PATCH', 'decisions/' + first.id, { ...change, reason: 'again', revision: s.revision + 1 })).status, 409)
      // withdrawing needs nobody, and open work never waits
      assert.equal((await send('POST', `decisions/${edited.id}/undo`)).status, 204)
      assert.equal((await send('POST', 'decisions/undo', { ids: [waits.id] })).status, 204)
      assert.equal((await all(api, cve, 'investigating')).waiting, false)
      const other = items.filter((e) => e.mayApprove)[1]
      s = await get('summary')
      assert.equal((await send('DELETE', 'decisions/' + other.id, { reason: 'no', revision: s.revision })).status, 204)
      assert.equal((await get('vulnerabilities/' + other.cve)).history[0].state, 'rejected')
      const audit = await fetch(base + '/api/v1/exports/audit-trail.csv').then((r) => r.text())
      for (const word of ['Approved', 'Rejected', 'Withdrawn', 'Edited, needs approval']) assert.ok(audit.includes(word), word)
      // the withdrawn edit changed nothing, so the decision in force is not reported as edited
      const line = audit.split(/\r?\n/).find((l) => /,"?Decided/.test(l) && l.split(/[,"]+/).includes(first.id))
      assert.ok(line, 'the approved decision is in the trail')
      assert.match(line, /approved 20/)
      assert.doesNotMatch(line, /edited 20/)
      assert.match(audit, /withdrawn 20/)
      // VEX dates it from the approval
      const vex = await get('exports/openvex.json')
      const said = vex.statements.filter((x) => x.vulnerability.name === first.cve).map((x) => x.timestamp)
      if (said.length) assert.ok(said.some((t) => Date.now() - Date.parse(t) < 60000), 'approval time, not request time')
    },
    { APPROVAL: 'analyst' },
  )
})

test('with approval off nothing waits', async () => {
  await withDemo(4436, false, async (base) => {
    const api = client(base)
    const s = await api.get('summary')
    assert.deepEqual([s.approval, s.waiting], ['off', 0])
    assert.equal((await all(api, s.priority[0].id, 'risk-accepted')).waiting, false)
    assert.equal((await api.get('summary')).pendingCVEs, s.pendingCVEs - 1)
  })
})

test('a new installation asks for a reason when a decision closes a critical finding without a fix', async () => {
  await withDemo(4435, false, async (base) => {
    const api = client(base)
    const s = await api.get('summary')
    const cve = s.priority[0].id
    assert.equal(s.reasonRequired, 'critical')
    const refused = await all(api, cve, 'risk-accepted', '')
    assert.equal(refused.status, 400)
    assert.match(refused.detail, /Enter a reason/)
    assert.equal((await api.get('summary')).revision, s.revision, 'nothing was saved')
    assert.equal((await all(api, cve, 'investigating', '')).status, 201, 'open work needs none')
    assert.equal((await all(api, cve, 'risk-accepted')).status, 201)
  })
})
