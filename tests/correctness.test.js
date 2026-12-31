import test from 'node:test'
import assert from 'node:assert/strict'
import { withDemo } from './fixture.js'

test('filtered lists count overdue hosts and the earliest due date within the filter', async () => {
  await withDemo(4431, false, async (base) => {
    const get = (p) => fetch(base + '/api/v1/' + p).then((r) => r.json())
    const group = 'Application servers'
    const { items } = await get('vulnerabilities?overdue=yes&limit=50&group=' + encodeURIComponent(group))
    assert.ok(items.length)
    let differs = 0
    for (const c of items) {
      const { hosts } = await get('vulnerabilities/' + encodeURIComponent(c.id))
      const mine = hosts.filter((h) => h.group === group)
      assert.equal(c.overdue, mine.filter((h) => h.overdue).length, c.id)
      assert.equal(c.due, mine.map((h) => h.due).filter(Boolean).sort()[0], c.id)
      if (hosts.filter((h) => h.overdue).length !== c.overdue) differs++
    }
    assert.ok(differs > 0, 'the fixture has CVEs that are overdue outside the group too')
    const one = items[0]
    const { hosts } = await get('vulnerabilities/' + encodeURIComponent(one.id))
    const h = hosts.find((x) => x.group === group && x.overdue)
    const onHost = await get('vulnerabilities?host=' + encodeURIComponent(h.id) + '&q=' + encodeURIComponent(one.id))
    assert.equal(onHost.items[0].overdue, 1, 'the host page counts this host only')
    const plain = await fetch(base + '/api/v1/exports/vulnerabilities.csv')
    assert.equal(plain.status, 200, 'an export without a kind is the CVE list')
    assert.match(await plain.text(), /^\ufeff?CVE,Package/)
  })
})
