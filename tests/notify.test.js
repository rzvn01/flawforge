import test from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:net'
import { once } from 'node:events'
import { withDemo } from './fixture.js'

test('a team that still receives notifications cannot be removed', async () => {
  await withDemo(4439, false, async (base) => {
    const get = (p) => fetch(base + '/api/v1/' + p).then((r) => r.json())
    const save = async (values) => {
      const { revision } = await get('settings')
      const r = await fetch(base + '/api/v1/settings', { method: 'PATCH', headers: { 'Content-Type': 'application/json', Origin: base }, body: JSON.stringify({ values, revision }) })
      return { ...(await r.json()), status: r.status }
    }
    const { values } = await get('settings')
    const notify = (recipients) => ({ ...values.notify, recipients })
    assert.equal((await save({ owners: { ...values.owners, temp: 'Temp' } })).status, 200)
    assert.equal((await save({ notify: notify([{ team: 'temp', emails: ['t@example.org'] }]) })).status, 200)
    const no = await save({ owners: values.owners })
    assert.equal(no.status, 400)
    assert.match(no.detail, /Temp still receives notifications/)
    assert.equal((await save({ owners: values.owners, notify: notify([]) })).status, 200)
  })
})

test('an administrator can send a message to one address over SMTP', async () => {
  // A mail server that accepts everything and keeps what it was given.
  const mail = []
  const smtp = createServer((s) => {
    let data = false
    s.write('220 test\r\n')
    s.on('data', (d) => {
      for (const line of d.toString().split('\r\n').filter((l, i, a) => l || i < a.length - 1)) {
        mail.push(line)
        if (data) {
          if (line === '.') {
            data = false
            s.write('250 ok\r\n')
          }
        } else if (line === 'DATA') {
          data = true
          s.write('354 go\r\n')
        } else if (line === 'QUIT') s.end('221 bye\r\n')
        else s.write('250 ok\r\n')
      }
    })
    s.on('error', () => {})
  }).listen(0, '127.0.0.1')
  await once(smtp, 'listening')
  try {
    await withDemo(
      4429,
      false,
      async (base) => {
        const post = (body) =>
          fetch(base + '/api/v1/settings/test-message', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: base }, body: JSON.stringify(body) })
        for (const kind of ['digest', 'weekly']) {
          const res = await post({ kind, email: 'lead@example.org', team: 'g-ot' })
          assert.equal(res.status, 200, await res.text())
        }
        assert.equal((await post({ kind: 'digest', email: 'a@b.c, d@e.f' })).status, 400)
      },
      { SMTP_URL: 'smtp://127.0.0.1:' + smtp.address().port, SMTP_FROM: 'FlawForge <flawforge@example.org>' },
    )
    assert.equal(mail.filter((l) => l === 'RCPT TO:<lead@example.org>').length, 2)
    assert.ok(mail.includes('MAIL FROM:<flawforge@example.org>'))
    assert.ok(mail.some((l) => /^Subject: \[FlawForge\] .*week in review/.test(l)))
  } finally {
    smtp.close()
  }
})
