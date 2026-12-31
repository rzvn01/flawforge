// One decision for many findings: choosing, the list that is signed, accepting, undo, what the other pages say about it,
// revoking and accepting again. FLAWFORGE_BIN=<file> node tests/many.js
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { chromium } from 'playwright-core'
import { withDemo } from './fixture.js'
import { serve } from './serve.js'

const axe = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8')

await withDemo(4490, false, async (origin, own) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  try {
    const context = await browser.newContext({ viewport: { width: 1366, height: 768 }, acceptDownloads: true })
    const p = await context.newPage(), errors = []
    p.setDefaultTimeout(10_000)
    p.on('pageerror', (e) => errors.push(e.message))
    const shot = (name) => process.env.OUT && p.screenshot({ path: `${process.env.OUT}/${name}.png` })
    const ready = () => p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
    const json = async (path) => (await fetch(origin + '/api/v1/' + path)).json()
    /** Nothing is wider than a phone, and axe finds nothing serious in both themes. */
    async function look(name, of = 'body') {
      for (const [width, height] of [[1366, 768], [390, 844]]) {
        await p.setViewportSize({ width, height })
        assert.ok((await p.evaluate(() => document.documentElement.scrollWidth - innerWidth)) <= 1, `${name} is wider than ${width}`)
        assert.ok(await p.evaluate((s) => [...document.querySelectorAll(s)].every((e) => e.scrollWidth - e.clientWidth <= 1), of), `${name}: ${of} is wider than its place at ${width}`)
        await shot(`${name}-${width}`)
        for (const scheme of ['light', 'dark']) {
          await p.emulateMedia({ colorScheme: scheme })
          await p.evaluate(axe)
          const found = await p.evaluate(async (s) => (await window.axe.run(document.querySelector(s))).violations.filter((v) => ['serious', 'critical'].includes(v.impact)).map((v) => v.id + ' ' + v.nodes[0].html), of)
          assert.deepEqual(found, [], `${name} at ${width}, ${scheme}`)
        }
        await p.emulateMedia({ colorScheme: 'light' })
      }
      await p.setViewportSize({ width: 1366, height: 768 })
    }

    // A package of which some can be accepted and some never are.
    let pkg, seen
    const day = (n) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10)
    for (const { pkg: name } of (await json('packages?limit=500&sort=pending')).items) {
      const r = await fetch(origin + '/api/v1/decision-sets/preview', { method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify({ package: name, severity: 'high', expires: day(30) }) })
      const list = await r.json()
      assert.equal(r.status, 200, JSON.stringify(list))
      if (list.count > 1 && list.leftOut.some((l) => ['critical', 'exploited'].includes(l.why)) && (!seen || list.count > seen.count)) [pkg, seen] = [name, list]
    }
    assert.ok(pkg, 'the demo has such a package')

    await p.goto(origin + '/packages')
    await ready()
    await look('packages', 'main')
    await p.locator('[data-action=many]').click()
    const form = p.locator('#modal')
    await form.locator('[name=package]').fill(pkg)
    await form.locator('[name=severity]').selectOption('high')
    assert.equal(await form.locator('[name=expires]').getAttribute('max'), day(30), 'High lasts 30 days at most')
    await look('choice', '#modal')
    await form.locator('[name=package]').press('Enter')
    const list = form.locator('#impact')
    await list.waitFor()
    // The first three lines can be read without scrolling, on a laptop and on a phone.
    for (const [width, height] of [[1366, 768], [390, 844]]) {
      await p.setViewportSize({ width, height })
      for (const line of [list.locator('[data-slot=signed]'), list.locator('[data-slot=left-out]')]) {
        const box = await line.boundingBox()
        assert.ok(box && box.y >= 0 && box.y + box.height <= height, `the list begins out of sight at ${width}`)
      }
    }
    assert.match(await list.innerText(), new RegExp(`^${seen.count} findings: ${seen.cves} CVE`))
    assert.match(await list.innerText(), /Left out, and not accepted: \d/)
    await list.locator('summary').click()
    await look('list', '#modal')
    const [file] = await Promise.all([p.waitForEvent('download'), list.locator('[data-export="csv"]').click()])
    assert.equal(readFileSync(await file.path(), 'utf8').trim().split('\r\n').length, seen.count + 1, 'the file has every finding')
    const accept = form.locator('button[type=submit]')
    assert.equal(await accept.innerText(), `Accept ${seen.count} findings`)
    // Without a reason nothing is sent.
    await accept.click()
    assert.equal(await form.locator('[name=reason]').evaluate((e) => e.validity.valueMissing), true)
    assert.equal((await json('decision-sets')).total, 0)
    // Somebody decides on one of them meanwhile: the page says what changed and shows the new list.
    const one = seen.top[0].id, alone = { cve: one, scope: 'all', value: '*', severity: 'all', state: 'investigating', owner: (await json('summary')).owners[0].id }
    const send = (path, body, method = 'POST') => fetch(origin + '/api/v1/' + path, { method, headers: { Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
    alone.fingerprint = (await (await send('decisions/preview', alone)).json()).fingerprint
    const decided = await (await send('decisions', alone)).json()
    await form.locator('[name=reason]').fill('Test network, replaced in March')
    await accept.click()
    await form.getByRole('alert').getByText(/The list changed since the preview: \d+ findings? went\. Nothing was saved/).waitFor()
    await p.waitForFunction((n) => !document.querySelector('#modal button[type=submit]').innerText.includes(`Accept ${n} finding`), seen.count)
    await shot('list-changed')
    const count = Number(/Accept (\d+)/.exec(await accept.innerText())[1])
    assert.ok(count < seen.count)
    assert.equal(await form.locator('[name=reason]').inputValue(), 'Test network, replaced in March', 'the reason stays')
    await accept.click()
    const toast = p.getByText(`${count} findings accepted`)
    await toast.waitFor()
    assert.equal(await form.count(), 0)

    // Undo, and once more.
    await p.getByRole('button', { name: 'Undo' }).click()
    await p.getByText('Undone').waitFor()
    assert.equal((await json('decision-sets')).items[0].ended.how, 'undone')
    await p.goto(origin + '/decisions/many')
    await ready()
    await p.locator('[data-set]').first().click()
    await p.locator('[data-slot=set]').waitFor()
    await p.locator('[data-action=again]').click()
    await form.locator('button[type=submit]').click()
    await list.waitFor()
    assert.equal(await form.locator('[name=reason]').inputValue(), 'Test network, replaced in March')
    await form.locator('button[type=submit]').click()
    await toast.waitFor()

    // It is on all pages that show decisions.
    const set = (await json('decision-sets')).items[0]
    await p.goto(origin + '/decisions/many')
    await ready()
    await look('sets', 'main')
    await p.goto(origin + '/decisions')
    await ready()
    assert.equal(await p.locator(`[data-open="${set.id}"]`).count(), 1, 'among the current decisions')
    await look('decisions', 'main')
    await p.locator(`[data-open="${set.id}"]`).click()
    await p.locator('[data-slot=set]').waitFor()
    assert.ok(p.url().endsWith('/decisions/many/' + set.id))
    assert.match(await p.locator('[data-slot=set]').innerText(), new RegExp(`Accepted now\\s+${count} findings`))
    await look('set', 'main')
    const cve = (await json('decision-sets/' + set.id), readSet(await (await fetch(origin + '/api/v1/exports/decision-set.csv?id=' + set.id)).text()))
    await p.goto(origin + '/vulnerabilities/' + cve)
    await p.locator('[data-slot=accepted-with]').first().waitFor()
    await look('cve', '#drawer')
    await p.locator('[data-slot=accepted-with] a').click()
    await p.locator('[data-slot=set]').waitFor()

    // A decision on one CVE takes it out for good.
    const more = { ...alone, cve, state: 'duplicate' }
    more.fingerprint = (await (await send('decisions/preview', more)).json()).fingerprint
    const own2 = await (await send('decisions', more)).json()
    const { revision } = await json('summary')
    assert.equal((await send('decisions/' + own2.id, { revision }, 'DELETE')).status, 204)
    await p.goto(origin + '/decisions/many/' + set.id)
    await p.getByText(/came back, and that is for good/).waitFor()
    assert.match(await p.locator('[data-slot=set-back]').innerText(), /someone decided on them alone/)
    await look('set-back', 'main')
    assert.match(await p.locator('[data-slot=set-new]').innerText(), /fits? the same choice now/)

    // All of it is taken back in one step.
    await p.locator('[data-action=end]').click()
    await form.locator('[name=reason]').fill('Not needed any more')
    await look('revoke', '#modal')
    await form.locator('button[type=submit]').click()
    await p.getByText('Decision revoked').waitFor()
    assert.match(await p.locator('[data-slot=set]').innerText(), /Revoked/)
    assert.ok(decided.id)

    // On the page of what no update fixes.
    await p.goto(origin + '/updates/no-fix')
    await ready()
    const there = p.locator('main [data-action=many]')
    if (await there.count()) {
      await there.click()
      assert.equal(await form.locator('[name=subject]').inputValue(), 'nofix')
      assert.equal(await form.locator('[name=severity] option').count(), 2, 'without a fix, Medium is the highest')
      await form.locator('button[type=submit]').click()
      await list.waitFor()
      await look('nofix', '#modal')
    } else assert.fail('the plan has nothing without a fix')

    // A colleague's request, with what is asked for and what is left of it today. The demo has one person, so the answer is made up.
    const asked = { ...set, state: 'waiting', holds: count, own: false, undo: false, mayApprove: true, new: undefined, name: 'Ana Pop', today: { ...seen, leftOut: [] } }
    const pages = await serve(4697 + Number(process.env.TEST_PORT_OFFSET || 60), own, { change: (path, _, answer) => (path === '/api/v1/decision-sets/' + set.id ? asked : answer) })
    try {
      if (process.env.PAGES !== 'server') {
        await p.goto(pages.origin + '/decisions/many/' + set.id)
        await p.locator('[data-slot=set-today]').waitFor()
        assert.equal(await p.locator('[data-action=approve]').innerText(), `Approve ${seen.count} findings`)
        await look('approval', 'main')
      }
    } finally {
      pages.close()
    }
    assert.deepEqual(errors, [])
    console.log('Many passed')
  } finally {
    await browser.close()
  }
})

/** A CVE that the decision holds for, from its file. */
function readSet(text) {
  return text.split('\r\n').find((line) => line.includes(',Accepted,')).split(',')[0]
}
