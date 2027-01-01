// The layouts: the keys of the workbench, the tabs and filters of the dashboard layout, the blocks of Overview, and that a
// change of layout loses nothing. Every other page test runs in a layout too, with APPEARANCE='{"layout":"workbench"}'.
//   FLAWFORGE_BIN=<program> node tests/layouts.js [frame|keys|overview]
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { withDemo } from './fixture.js'

const only = process.argv[2]
const layouts = ['classic', 'dashboard', 'workbench']
const queue = '/vulnerabilities?state=needs-review'
const errors = []
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
const ready = (p) => p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))

/** What is cut on Overview: the number, the severity or the mark of a CVE, or the title of a block. */
function cutNow() {
  const found = []
  for (const el of document.querySelectorAll('main :is(td a, [data-block] h2, [data-slot=tools] strong)')) {
    const text = el.innerText.trim()
    if (!text || !el.checkVisibility() || (el.closest('td') && !/^CVE-/.test(text))) continue
    const range = document.createRange()
    range.selectNodeContents(el)
    const end = range.getBoundingClientRect().right
    const box = el.closest('td, section, [data-slot=tools]').getBoundingClientRect().right
    if (el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).display !== 'inline' || end > box + 1) found.push(`${text} at ${innerWidth}`)
  }
  // Who decides what comes first reads the severity, and the mark KEV beside the number.
  for (const row of document.querySelectorAll('[data-block=next] tbody tr')) {
    const [first, , severity] = row.cells
    for (const [cell, el] of [[severity, severity.firstElementChild], [first, first.querySelector('[data-slot=kev]')]])
      if (el && (!el.checkVisibility() || el.getBoundingClientRect().right > cell.getBoundingClientRect().right + 1 || !el.getBoundingClientRect().width)) found.push(`${el.innerText || 'severity'} of ${first.innerText.slice(0, 14)} at ${innerWidth}`)
  }
  return found
}

try {
  if (!only || only === 'frame') await withDemo(4400, false, async (origin, api) => {
    const choose = (own) => fetch(api + '/api/v1/me/appearance', { method: 'PUT', headers: { 'Content-Type': 'application/json', origin: api }, body: JSON.stringify(own) }).then((r) => assert.equal(r.status, 200))
    async function page(layout, address, width = 1366) {
      await choose({ layout })
      const p = await browser.newPage({ viewport: { width, height: 800 } })
      p.setDefaultTimeout(8000)
      p.on('pageerror', (e) => errors.push(e.message))
      await p.goto(origin + address)
      await ready(p)
      return p
    }
    const focused = (p) => p.evaluate(() => document.activeElement.textContent)
    const opened = (p, id) => p.locator('#drawer h2', { hasText: id }).waitFor()
    const press = async (p, ...keys) => {
      for (const key of keys) await p.keyboard.press(key)
    }
    const rows = (p) => p.locator('#results tr[data-cve]').evaluateAll((all) => all.map((row) => row.dataset.cve))

    // The workbench: through the list, and the open finding follows.
    let p = await page('workbench', queue)
    const [first, second, third] = await rows(p)
    await press(p, 'j')
    assert.equal(await focused(p), first)
    await press(p, 'j', 'k')
    assert.equal(await p.locator('#drawer').count(), 0, 'nothing opens before Enter')
    await press(p, 'Enter')
    await opened(p, first)
    assert.equal(new URL(p.url()).pathname, '/vulnerabilities/' + first)
    assert.equal(await focused(p), first, 'the keyboard stays in the list')
    await press(p, 'ArrowDown')
    await opened(p, second)
    assert.equal(await p.locator('tr[data-open]').getAttribute('data-cve'), second)

    // Every decision has its key in sight, however narrow the finding is.
    for (const width of [1281, 1500, 1905, 1366]) {
      await p.setViewportSize({ width, height: 800 })
      await p.waitForTimeout(60)
      const keys = await p.locator('[data-slot=decide] [data-decide]').evaluateAll((all) => all.filter((e) => {
        const { width, left, right, bottom } = e.getBoundingClientRect()
        return width > 0 && left >= 0 && right <= innerWidth && bottom <= innerHeight
      }).map((e) => e.dataset.decide))
      assert.deepEqual(keys.toSorted(), ['duplicate', 'false-positive', 'fixed', 'investigating', 'not-affected', 'remediation-required', 'risk-accepted'], 'keys at ' + width)
    }

    // A key asks for the preview, names the number, and the next finding opens. Undo is there.
    const hosts = Number(/all (\d+) /.exec(await p.locator('[data-slot=decide-on]').innerText())[1])
    assert.equal(hosts, await p.locator('#results tr[data-open] [data-slot=host-count]').innerText().then(Number))
    await press(p, 'i')
    const form = p.locator('#modal')
    await form.waitFor()
    assert.equal(await form.locator('[name=state]').inputValue(), 'investigating')
    assert.equal(await focused(p), 'Preview impact')
    await press(p, 'Enter')
    await form.locator('#impact', { hasText: `All ${hosts} ` }).waitFor()
    assert.match(await focused(p), new RegExp(`^Save for ${hosts} (hosts|images)`))
    await press(p, 'Enter')
    await form.waitFor({ state: 'detached' })
    await opened(p, third)
    assert.ok(!(await rows(p)).includes(second))
    await p.locator('#toast button', { hasText: 'Undo' }).click()
    await p.locator(`#results tr[data-cve="${second}"]`).waitFor()

    // Closing many findings wants a second look.
    await press(p, 'm')
    await form.waitFor()
    await press(p, 'Enter')
    await form.locator('[name=sure]').waitFor()
    await press(p, 'Enter')
    assert.equal(await form.locator('[name=sure]').evaluate((e) => e === document.activeElement && !e.checked), true)
    await press(p, 'Escape')
    await p.locator('#modal').waitFor({ state: 'detached' }).catch(() => p.getByRole('button', { name: 'Close without saving' }).click())
    await form.waitFor({ state: 'detached' })

    // Keys do nothing with Ctrl, Alt, Meta or Shift, while somebody types, and when they are off.
    const nothing = async (why) => (await p.waitForTimeout(150), assert.equal(await form.count(), 0, why))
    await p.locator('tr[data-open] a[data-row]').focus()
    for (const held of ['Control', 'Alt', 'Meta', 'Shift']) await press(p, held + '+i')
    await nothing('with a key held down')
    await press(p, '/')
    await p.keyboard.type('n')
    await nothing('while typing')
    assert.equal(await p.locator('main input[type=search]').inputValue(), 'n')
    await p.locator('main input[type=search]').fill('')
    await p.locator('#host-search').fill('f')
    await nothing('while looking for a host')
    await p.locator('#host-search').fill('')
    await p.locator('[data-slot=decide] [data-action=keys]').click()
    await p.locator('#all-keys [name=keys]').uncheck()
    await press(p, 'Escape')
    await p.locator('#results a[data-row]').first().focus()
    await press(p, 'j', 'i')
    await nothing('switched off')
    assert.equal(await focused(p), (await rows(p))[0])
    await p.locator('[data-slot=decide] [data-action=keys]').click()
    await p.locator('#all-keys [name=keys]').check()
    await press(p, 'Escape')

    // A comment that is not sent stays: another finding asks first, and a smaller window keeps the text.
    await p.locator('#comments summary').click()
    const comment = p.locator('#drawer [data-slot=comment-form] textarea')
    await comment.fill('half a sentence')
    await p.locator('#results tr[data-cve] a[data-row]').nth(3).click()
    await p.getByRole('button', { name: 'Cancel' }).click()
    assert.equal(await comment.inputValue(), 'half a sentence')
    await p.setViewportSize({ width: 1200, height: 800 })
    assert.equal(await p.locator('#drawer').evaluate((e) => e.matches(':modal')), true)
    assert.equal(await comment.inputValue(), 'half a sentence')
    await p.locator('#toast', { hasText: 'too narrow for the Workbench' }).waitFor()
    await p.setViewportSize({ width: 1366, height: 800 })
    assert.equal(await p.locator('#drawer').evaluate((e) => e.matches(':modal')), false)
    assert.equal(await comment.inputValue(), 'half a sentence')
    await comment.fill('')
    await p.locator('[data-slot=decide] [data-decide=risk-accepted]').click()
    await form.locator('[name=reason]').fill('a reason')
    await p.setViewportSize({ width: 1200, height: 800 })
    await p.setViewportSize({ width: 1366, height: 800 })
    assert.equal(await form.locator('[name=reason]').inputValue(), 'a reason')
    await p.close()

    // On the page of a host a key decides for that host only. Escape closes the finding and gives its row the keyboard; Back closes it too.
    p = await page('workbench', '/hosts/demo-1')
    await press(p, 'j', 'Enter')
    await p.locator('#drawer').waitFor()
    assert.match(await p.locator('[data-slot=decide-on]').innerText(), /decides for DB-0002\./)
    for (const from of ['[data-action=close]', '[data-pick]']) {
      await p.locator('#drawer ' + from).first().focus()
      await press(p, 'Escape')
      await p.locator('#drawer').waitFor({ state: 'detached' })
      await press(p, 'Enter')
      await p.locator('#drawer').waitFor()
    }
    await p.locator('#drawer').waitFor()
    await p.goBack()
    await p.locator('#drawer').waitFor({ state: 'detached' })
    assert.equal(new URL(p.url()).pathname, '/hosts/demo-1')
    await p.close()

    // The dashboard layout: all filters in sight, parts as tabs, the search on top, the menu behind a button.
    p = await page('dashboard', queue)
    assert.equal(await p.locator('#side').isVisible(), false)
    await p.locator('[data-action=menu]').click()
    await p.locator('#side').waitFor()
    await press(p, 'Escape')
    await p.locator('#side').waitFor({ state: 'hidden' })
    await p.locator('[data-slot=filters] [name=severity]').selectOption('critical')
    assert.equal(new URL(p.url()).search, '?state=needs-review&severity=critical')
    await p.getByRole('tab', { name: 'By status and severity' }).click()
    assert.match(p.url(), /part=matrix/)
    await p.locator('[data-slot=filters] [name=severity]').selectOption('')
    await p.waitForFunction(() => location.search === '?state=needs-review&part=matrix')
    await p.locator('#part-matrix tbody tr').first().locator('a').first().click()
    await p.waitForFunction(() => location.search === '?state=needs-review&severity=critical')
    await p.locator('[role=tab][aria-selected=true]', { hasText: 'CVEs' }).waitFor()
    await p.close()

    // One search over everything, in each layout, with the mouse and with Ctrl+K.
    for (const layout of layouts) {
      p = await page(layout, '/overview')
      await p.locator('[data-action=find]').filter({ visible: true }).click()
      await p.locator('[data-slot=find] input').fill('DB-0002')
      await p.locator('[data-slot=find] a', { hasText: 'DB-0002' }).first().click()
      await p.locator('main h1', { hasText: 'DB-0002' }).waitFor()
      assert.equal(await p.locator('#modal').count(), 0, 'the search goes away')
      await press(p, 'Control+k')
      await p.locator('[data-slot=find] input').fill('DB-0')
      await p.locator('[data-slot=find] a', { hasText: 'Show all' }).filter({ visible: true }).last().click()
      await p.waitForFunction(() => location.search.includes('q=DB-0'))
      await p.close()
    }

    // The filter in a heading works for all pages of a list: what it says is what the list has then, also after a reload.
    p = await page('classic', '/hosts')
    await p.locator('th[data-column=group] [data-column-filter]').click()
    const value = p.locator('[data-slot=column-menu] label').first()
    await value.waitFor()
    const [group, count] = await value.locator('span').allInnerTexts()
    await p.locator('[data-slot=column-menu]').getByText('Select none').click()
    await p.locator('[data-slot=column-menu] label', { hasText: group }).first().click()
    await press(p, 'Escape')
    const has = p.locator('#results [data-slot=pager] small', { hasText: new RegExp(` of ${count}$`) })
    await has.waitFor()
    assert.deepEqual([...new Set(await p.locator('main tbody tr td:nth-child(3)').allInnerTexts())], [group])
    await p.reload()
    await has.waitFor()
    await p.locator('[data-drop=columns]').click()
    await has.waitFor({ state: 'detached' })
    await p.close()

    // On from one vulnerability to the next of the list, without closing it.
    p = await page('classic', queue)
    const listed = await p.locator('main tr[data-cve]').evaluateAll((all) => all.slice(0, 2).map((tr) => tr.dataset.cve))
    await p.locator('main tr[data-cve] a[data-row]').first().click()
    await p.locator('#drawer [data-action=next]').click()
    await p.locator('#drawer h2', { hasText: listed[1] }).waitFor()
    await p.locator('#drawer [data-action=previous]').click()
    await p.locator('#drawer h2', { hasText: listed[0] }).waitFor()
    assert.ok(await p.locator('#drawer [data-action=previous]').isDisabled())
    await p.close()

    // Every filter is in sight in every layout and in a narrow window: in the column, or in the line above the list.
    for (const [layout, width] of [...layouts.map((l) => [l, 1366]), ['classic', 1100], ['classic', 390]]) {
      p = await page(layout, queue + '&mine=yes', width)
      // A phone has one button for all of them, which says how many are set.
      if (width < 640) await p.getByRole('button', { name: 'Filters (2)' }).click()
      for (const name of ['state', 'kev', 'overdue', 'mine', 'match', 'fix', 'taken', 'unconfirmed', 'unreported', 'why'])
        assert.ok(await p.locator(`[data-slot=filters] [name=${name}], [data-slot=facets] :is([data-facet=${name}], [data-${name}])`).filter({ visible: true }).count(), `${name} in ${layout} at ${width}`)
      const mine = p.locator('[data-slot=filters] [name=mine]')
      if (await mine.isVisible()) assert.equal(await mine.inputValue(), 'yes')
      else assert.equal(await p.locator('[data-slot=facets] [data-facet=mine]').getAttribute('aria-pressed'), 'true')
      await p.close()
    }

    // Answers come in the wrong order while filters, a tab and the search change: none of them is lost, and the rows are those of the last address.
    p = await page('dashboard', queue)
    let slowOne = true
    await p.route('**/api/v1/vulnerabilities?**', async (r) => {
      const wait = slowOne ? 1500 : 50
      slowOne = false
      await new Promise((done) => setTimeout(done, wait))
      await r.continue().catch(() => undefined)
    })
    await p.locator('[data-slot=filters] [name=severity]').selectOption('high')
    await p.getByRole('tab', { name: 'By status and severity' }).click()
    await p.locator('main [data-slot=search] input').fill('ssl')
    await p.getByRole('tab', { name: 'CVEs' }).click()
    await p.waitForTimeout(2200)
    await ready(p)
    assert.equal(new URL(p.url()).search, '?state=needs-review&severity=high&q=ssl')
    assert.equal(await p.locator('main select[name=severity]').inputValue(), 'high')
    const wanted = await (await fetch(api + '/api/v1/vulnerabilities?state=needs-review&severity=high&q=ssl&limit=25')).json()
    assert.deepEqual(await rows(p), wanted.items.map((c) => c.id))
    await p.close()

    // A link works in every layout, asks for the same, and fits.
    const asked = {}
    for (const layout of layouts) {
      await choose({ layout })
      for (const [address, inPage] of [['/overview'], [queue], [`/vulnerabilities/${third}?state=needs-review`, '#drawer'], ['/hosts/demo-1?part=more', '#part-more'], ['/hosts/demo-1?severity=critical'], ['/packages'], ['/decisions']])
        for (const width of [1280, 1366, 1905]) {
          p = await browser.newPage({ viewport: { width, height: 800 } })
          p.setDefaultTimeout(8000)
          p.on('pageerror', (e) => errors.push(e.message))
          const calls = []
          // How current the data is, is asked again from time to time.
          p.on('request', (r) => /\/api\/(?!v1\/sync)/.test(r.url()) && calls.push(new URL(r.url()).pathname))
          await p.goto(origin + address)
          await ready(p)
          if (inPage) await p.locator(inPage + ' >> visible=true').first().or(p.locator(inPage + ' >> summary').first()).first().waitFor()
          await p.waitForLoadState('networkidle')
          const at = `${address} at ${width}`
          // The figures are asked for again when the server says that it has newer ones.
          const now = calls.filter((c, i) => c !== '/api/v1/summary' || calls.indexOf(c) === i).sort().join(' ')
          asked[at] ??= now
          assert.equal(now, asked[at], `${at} asks for the same in ${layout}`)
          assert.equal(p.url(), origin + address, 'the address stays')
          const over = await p.evaluate(() => [document.documentElement.scrollWidth - innerWidth, document.documentElement.scrollHeight - innerHeight * (innerWidth > 1280 ? 1 : 99), ...[...document.querySelectorAll('[data-slot=table-scroll]')].map((e) => e.scrollWidth - e.clientWidth)].filter((n) => n > 2))
          assert.deepEqual(over, [], `${at} fits in ${layout}`)
          await p.close()
        }
    }

    // Nothing is too wide in the very moment in which the window gets narrow.
    for (const layout of layouts) {
      p = await page(layout, '/overview')
      await p.evaluate(() => {
        window.worst = 0
        addEventListener('resize', () => (window.worst = Math.max(window.worst, document.documentElement.scrollWidth - innerWidth)), true)
      })
      for (const width of [390, 1366, 700, 1300, 390]) await p.setViewportSize({ width, height: 800 })
      assert.ok((await p.evaluate(() => window.worst)) <= 1, `${layout} is ${await p.evaluate(() => window.worst)} px too wide for a moment`)
      await p.close()
    }

    // Paper is the same in every layout.
    const paper = {}
    for (const layout of layouts) {
      p = await page(layout, '/hosts/demo-1?part=more')
      await p.waitForLoadState('networkidle')
      await p.emulateMedia({ media: 'print' })
      await p.setViewportSize({ width: 794, height: 1100 })
      await p.waitForTimeout(100)
      const seen = await p.evaluate(() => [...document.querySelectorAll('main h1, main th, main dt, main summary, #rail')].map((e) => [e.id || e.textContent, e.checkVisibility()].join()).join('|'))
      paper.first ??= seen
      assert.equal(seen, paper.first, 'on paper in ' + layout)
      await p.close()
    }
  })

  // The keys never change a decision, except on hosts that somebody ticked, and not when somebody else was faster either.
  if (!only || only === 'keys') await withDemo(4408, false, async (origin, api) => {
    const send = (method, path, body) => fetch(api + '/api/v1/' + path, { method, headers: { 'Content-Type': 'application/json', origin: api }, body: body && JSON.stringify(body) }).then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }))
    assert.equal((await send('PUT', 'me/appearance', { layout: 'workbench' })).status, 200)
    const cve = 'CVE-2021-44228'
    const states = async () => (await send('GET', 'vulnerabilities/' + cve)).body.hosts
    /** A colleague, who does not use this page. */
    const colleague = async (id, severity) => {
      const request = { cve, scope: 'host', value: id, severity, state: 'investigating', owner: (await send('GET', 'summary')).body.owners[0].id, expires: '', reason: 'by a colleague', justification: '', future: false }
      const { fingerprint } = (await send('POST', 'decisions/preview', request)).body
      assert.ok((await send('POST', 'decisions', { ...request, fingerprint })).status < 300)
    }
    const stateOf = async (...hosts) => { const now = await states(); return hosts.map(({ id }) => now.find((h) => h.id === id).state) }
    const p = await browser.newPage({ viewport: { width: 1366, height: 800 } })
    p.setDefaultTimeout(8000)
    p.on('pageerror', (e) => errors.push(e.message))
    const line = () => p.locator('[data-slot=decide-on]').innerText()
    const form = p.locator('#modal')
    const open = async (query = '') => {
      await p.goto(`${origin}/vulnerabilities/${cve}${query}`)
      await ready(p)
      await p.locator('[data-slot=decide-on]').waitFor()
    }
    const all = await states()
    const [a, b, c, d] = all.filter((h) => h.kind === 'host' && h.state === 'needs-review')

    // Some have a decision: the key is for the others, and the preview replaces nothing.
    await colleague(a.id, a.severity)
    const waiting = (await states()).filter((h) => h.state === 'needs-review').length
    await open('?q=' + cve + '&hosts=all')
    assert.match(await line(), new RegExp(`A key decides for the ${waiting} .* that await review\\.`))
    await p.locator('#results tr[data-open] a[data-row]').focus()
    await p.keyboard.press('r')
    await p.keyboard.press('Enter')
    await form.locator('#impact', { hasText: `All ${waiting} ` }).waitFor()
    assert.doesNotMatch(await form.locator('#impact').innerText(), /replaces/)
    await form.locator('[data-action=cancel]').click()

    // A colleague decides before the preview: the page does not know it yet, and the host is left out.
    await p.locator('#results tr[data-open] a[data-row]').focus()
    await p.keyboard.press('r')
    await form.waitFor()
    await colleague(b.id, b.severity)
    await p.keyboard.press('Enter')
    await form.getByRole('alert').filter({ hasText: 'Another person decided on some of them meanwhile. These are left out now.' }).waitFor()
    await form.locator('button[type=submit]').click()
    await form.locator('#impact', { hasText: `All ${waiting - 1} ` }).waitFor()
    assert.doesNotMatch(await form.locator('#impact').innerText(), /replaces/)
    // Another one between the preview and saving: refused, and left out as well.
    await colleague(c.id, c.severity)
    await form.locator('button[type=submit]').click()
    await form.getByRole('alert').filter({ hasText: /meanwhile/ }).waitFor()
    await form.locator('button[type=submit]', { hasText: 'Preview impact' }).click()
    await form.locator('#impact', { hasText: `All ${waiting - 2} ` }).waitFor()
    await form.locator('button[type=submit]', { hasText: 'Save' }).click()
    await form.waitFor({ state: 'detached' })
    assert.deepEqual(await stateOf(a, b, c, d), ['investigating', 'investigating', 'investigating', 'remediation-required'], 'the three decisions of the colleague are as they were')
    assert.equal((await states()).filter((h) => h.state === 'needs-review').length, 0)

    // Without room for the column, the second line of a host says what was decided.
    await open('?q=' + cve + '&hosts=all')
    assert.match(await p.locator(`#drawer tr:has([data-pick="${a.id}"]) [data-slot=host]`).innerText(), /Investigating, /)
    assert.match(await p.locator(`#drawer tr:has([data-pick="${d.id}"]) [data-slot=host]`).innerText(), /Remediation required, /)

    // All have a decision: a key does nothing and says why, and so does the page of a host.
    await open('?q=' + cve + '&hosts=all')
    assert.match(await line(), new RegExp(`^All ${all.length} .* have a decision\\. Tick those that you want to change\\.$`))
    await p.locator('#results tr[data-open] a[data-row]').focus()
    await p.keyboard.press('i')
    await p.locator('#toast', { hasText: 'have a decision. Tick those' }).waitFor()
    assert.equal(await form.count(), 0)
    assert.equal(await p.locator('[data-decide=investigating]').isDisabled(), true)
    await p.goto(`${origin}/hosts/${d.id}?cve=${cve}`)
    await ready(p)
    await p.locator('[data-slot=decide-on]', { hasText: `${d.name} has a decision. Tick it if you want to change it.` }).waitFor()

    // Ticked ones can get another decision, and the preview says how many it replaces.
    await open('?q=' + cve + '&hosts=all')
    for (const h of [a, b]) await p.locator(`#drawer [data-pick="${h.id}"]`).check()
    assert.match(await line(), /A key decides for 2 hosts \(ticked\)\./)
    await p.keyboard.press('r')
    await form.waitFor()
    await p.keyboard.press('Enter')
    await form.locator('#impact', { hasText: 'It replaces 2 earlier decisions.' }).waitFor()
    await p.keyboard.press('Enter')
    await form.waitFor({ state: 'detached' })
    assert.deepEqual(await stateOf(a, b, c), ['remediation-required', 'remediation-required', 'investigating'])
    await p.close()
  }, { APPEARANCE: '' })

  // Overview: blocks move, change their width, go and come, all with the keyboard, and stay with the person.
  if (!only || only === 'overview') await withDemo(4402, false, async (origin, api) => {
    const p = await browser.newPage({ viewport: { width: 1366, height: 900 } })
    p.setDefaultTimeout(8000)
    p.on('pageerror', (e) => errors.push(e.message))
    const order = () => p.locator('[data-block]').evaluateAll((all) => all.map((e) => e.dataset.block).join(' '))
    const saved = () => p.waitForResponse((r) => r.url().endsWith('/me/appearance') && r.request().method() === 'PUT').then((r) => assert.equal(r.status(), 200))
    await p.goto(origin + '/overview')
    await ready(p)
    assert.equal(await order(), 'figures next todo plan hosts trend')
    await p.locator('[data-action=arrange]').focus()
    await p.keyboard.press('Enter')
    await p.locator('[aria-label="Move Needs attention back"]').focus()
    await Promise.all([saved(), p.keyboard.press('Enter')])
    await Promise.all([saved(), p.keyboard.press('Enter')])
    assert.equal(await order(), 'todo figures next plan hosts trend')
    assert.equal(await p.evaluate(() => document.activeElement.getAttribute('aria-label')), 'Move Needs attention back', 'the keyboard goes with the block')
    await p.locator('[data-slot=arrange] [role=status]', { hasText: 'Needs attention is now 1 of 6' }).waitFor({ state: 'attached' })
    await p.keyboard.press('Enter')
    assert.equal(await order(), 'todo figures next plan hosts trend', 'it cannot go further')
    await Promise.all([saved(), p.locator('[data-hide=trend]').press('Enter')])
    assert.equal(await p.evaluate(() => document.activeElement.name), 'add-block')
    for (const name of ['teams', 'ending', 'scanners']) await Promise.all([saved(), p.locator('[name=add-block]').selectOption(name)])
    await Promise.all([saved(), p.getByLabel('Width of Past due by team').selectOption('2')])
    await p.locator('[data-block=teams] [data-slot=tools]').dragTo(p.locator('[data-block=scanners] [data-slot=tools]'), { sourcePosition: { x: 20, y: 12 }, targetPosition: { x: 20, y: 12 } })
    await p.waitForFunction(() => document.querySelector('[data-block]').dataset.block === 'teams')
    await p.locator('[data-action=arrange]').click()
    for (const name of ['plan', 'teams', 'ending', 'scanners']) await p.locator(`[data-block=${name}] tbody tr`).first().waitFor()
    await p.reload()
    await ready(p)
    assert.equal(await p.locator('[data-block]').count(), 8)
    assert.equal(await p.locator('[data-block=trend]').count(), 0)

    // Fifty quick clicks are a few requests, none is refused, and the last state is the one that stays, also when the page is left at once.
    let asked = 0
    const refused = []
    const count = (r) => r.url().endsWith('/me/appearance') && r.request().method() === 'PUT' && (asked++, r.status() !== 200 && refused.push(r.status()))
    p.on('response', count)
    await p.locator('[data-action=arrange]').click()
    for (let i = 0; i < 25; i++) for (const way of ['on', 'back']) await p.locator(`[data-block=figures] [data-move=${way}]`).click()
    await p.locator('[data-block=figures] [data-move=on]').click()
    // The order that is kept; the page itself fills gaps when nobody arranges it.
    const kept = () => p.evaluate(() => document.documentElement.dataset.overview)
    const left = await kept()
    // The page is left before the last one was sent. It still arrives.
    await p.goto('about:blank')
    for (const end = Date.now() + 5000; Date.now() < end; await p.waitForTimeout(200)) if ((await (await fetch(api + '/api/v1/me/appearance')).json()).own.overview === left) break
    await p.goto(origin + '/overview')
    await ready(p)
    assert.equal(await kept(), left)
    assert.deepEqual(refused, [])
    assert.ok(asked <= 25, asked + ' requests')
    p.off('response', count)

    // A saved view is a block, and one that was deleted says so.
    const send = (method, path, body) => fetch(api + '/api/v1/' + path, { method, headers: { 'Content-Type': 'application/json', origin: api }, body: body && JSON.stringify(body) })
    const { id } = await (await send('POST', 'views', { name: 'Critical ones', path: '/vulnerabilities?severity=critical', start: false })).json()
    assert.equal((await send('PUT', 'me/appearance', { overview: `view=${id}:1 figures:3` })).status, 200)
    await p.reload()
    await p.locator('[data-block] h2', { hasText: 'Critical ones' }).waitFor()
    await p.locator('[data-slot=view] tbody tr').nth(5).waitFor() // the list comes after the heading
    assert.equal(await p.locator('[data-slot=view] tbody tr').count(), 6)
    await send('DELETE', 'views/' + id)
    await p.reload()
    await p.getByText('This saved view was deleted.').waitFor()
    await p.locator('[data-action=arrange]').click()
    await Promise.all([saved(), p.locator('[data-action=reset-overview]').click()])
    await p.waitForFunction(() => document.querySelectorAll('[data-block]').length === 6)

    // However narrow the blocks are, the number of a CVE and the title of a block are whole.
    const view = await (await send('POST', 'views', { name: 'Everything that waits', path: '/vulnerabilities?state=needs-review', start: false })).json()
    const cut = () => p.evaluate(cutNow)
    for (const layout of layouts) {
      assert.equal((await send('PUT', 'me/appearance', { layout, overview: `next:1 ending:1 view=${view.id}:1 plan:1 teams:1 scanners:1 hosts:1 todo:1 trend:1` })).status, 200)
      await p.setViewportSize({ width: 1366, height: 900 })
      await p.reload()
      await ready(p)
      for (const name of ['ending', `view=${view.id}`]) await p.locator(`[data-block="${name}"] tbody tr`).first().waitFor()
      for (const arranging of [false, true]) {
        if (arranging) await p.locator('[data-action=arrange]').click()
        for (const width of [1290, 1366, 1440, 1600, 1750, 1760, 1905]) {
          await p.setViewportSize({ width, height: 900 })
          await p.waitForTimeout(60)
          assert.deepEqual(await cut(), [], layout + (arranging ? ', arranging' : ''))
        }
      }
    }
    assert.equal((await send('PUT', 'me/appearance', {})).status, 200)
    await p.reload()
    await ready(p)

    // On a phone they follow each other, and there is nothing to arrange.
    await p.setViewportSize({ width: 390, height: 800 })
    await p.locator('[data-action=arrange]').waitFor({ state: 'detached' })
    assert.equal(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
  }, { APPEARANCE: '' })
  // The same as it is at the start, in every layout.
  if (only !== 'frame') for (const layout of layouts) await withDemo(4402, false, async (origin) => {
    const p = await browser.newPage({ viewport: { width: 1905, height: 900 } })
    await p.goto(origin + '/overview')
    await ready(p)
    for (const width of [1905, 1750, 1501, 1500, 1430, 1366, 1290]) {
      await p.setViewportSize({ width, height: 900 })
      await p.waitForTimeout(60)
      assert.deepEqual(await p.evaluate(cutNow), [], layout + ' at the start')
    }
    await p.close()
  }, { APPEARANCE: JSON.stringify({ layout }) })
  assert.deepEqual(errors, [])
  console.log('Layouts passed')
} finally {
  await browser.close()
}
