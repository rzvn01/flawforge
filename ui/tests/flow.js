// What people do over several pages and what goes wrong on the way: the place on a page, the keyboard after saving,
// a slow or absent server, a second tab, and input that is not saved: node tests/flow.js
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { layout, menu, openMenu, visit, withDemo } from './fixture.js'

await withDemo(4388, false, async (origin) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  const context = await browser.newContext({ viewport: { width: 1905, height: 950 } })
  const errors = []
  async function tab() {
    const p = await context.newPage()
    p.setDefaultTimeout(6000)
    p.on('pageerror', (e) => errors.push(e.message))
    return p
  }
  const p = await tab()
  const ready = async (page = p) => {
    await page.waitForTimeout(60)
    await page.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
  }
  const open = async (address, page = p) => {
    // A panel that was just closed takes its step in the history away a moment later.
    await page.waitForFunction(() => document.querySelector('#drawer') || !/\/CVE-|[?&]cve=/.test(location.pathname + location.search))
    await page.goto('about:blank')
    await page.goto(origin + address)
    await ready(page)
  }
  const main = () => p.evaluate(() => document.querySelector('main').scrollTop)
  const list = () => p.evaluate(() => document.querySelector('#results [data-slot=table-scroll]').scrollTop)
  const focused = (name) => p.evaluate((n) => document.activeElement.getAttribute(n), name)
  const tests = {
    async 'the place on a page comes back with Back, Forward and a reload'() {
      await open('/overview')
      const end = await p.evaluate(() => ((document.querySelector('main').scrollTop = 9999), document.querySelector('main').scrollTop))
      assert.ok(end > 40 || layout === 'dashboard', 'Overview scrolls inside main')
      // The click below would do it too, when the row is out of sight.
      await p.locator('[data-slot=hosts] [data-asset] a[data-row]').nth(2).scrollIntoViewIfNeeded()
      const overview = await main()
      await p.locator('[data-slot=hosts] [data-asset] a[data-row]').nth(2).click()
      await ready()
      assert.equal(await main(), 0, 'another page starts at its top')
      const host = await p.evaluate(() => ((document.querySelector('main').scrollTop = 200), document.querySelector('main').scrollTop))
      assert.ok(host > 100)
      await p.goBack()
      await ready()
      assert.equal(await main(), overview, 'Back')
      await p.goForward()
      await ready()
      assert.equal(await main(), host, 'Forward')
      await p.reload()
      await ready()
      // Here too the font may move what is above by a pixel.
      assert.ok(Math.abs((await main()) - host) < 5, 'a reload')
      await open('/vulnerabilities?state=needs-review')
      const rows = await p.evaluate(() => ((document.querySelector('#results [data-slot=table-scroll]').scrollTop = 90), document.querySelector('#results [data-slot=table-scroll]').scrollTop))
      assert.ok(rows > 40)
      await p.reload()
      await ready()
      // The font may arrive after the rows and move them by a pixel or two.
      assert.ok(Math.abs((await list()) - rows) < 5, 'a reload of a list')
    },
    async 'the keyboard goes on with the next host when a reviewed one leaves the list'() {
      await open('/vulnerabilities?state=needs-review&kev=yes')
      await p.locator('#results tr[data-cve] a[data-row]').first().focus()
      await p.keyboard.press('Enter')
      await p.locator('#drawer [data-review]').first().waitFor()
      const ids = await p.locator('#drawer [data-review]').evaluateAll((all) => all.map((b) => b.dataset.review))
      for (const i of [2, 3]) {
        await p.locator(`#drawer [data-review="${ids[i]}"]`).focus()
        await p.keyboard.press('Enter')
        await p.locator('#modal [name=reason]').focus()
        // Note, Cancel, Save
        await p.keyboard.press('Tab')
        await p.keyboard.press('Tab')
        await p.keyboard.press('Enter')
        await p.locator(`#drawer [data-review="${ids[i]}"]`).waitFor({ state: 'detached' })
        await p.waitForTimeout(100)
        assert.equal(await focused('data-review'), ids[i + 1])
      }
      await p.keyboard.press('Escape')
      await p.locator('#drawer').waitFor({ state: 'detached' })
    },
    async 'the keyboard goes to the heading of another page, and back to the row it came from'() {
      const on = () => p.evaluate(() => document.activeElement.tagName + ' ' + document.activeElement.innerText.trim())
      await open('/hosts')
      const row = p.locator('#results tr[data-asset] a[data-row]').nth(3)
      const name = (await row.innerText()).trim()
      await row.focus()
      await p.keyboard.press('Enter')
      await p.locator('[data-action=hostqueue]').waitFor()
      await ready()
      assert.match(await on(), new RegExp('^H1 .*' + name))
      await p.goBack()
      await p.locator('#results tr[data-asset]').first().waitFor()
      await ready()
      assert.equal(await on(), 'A ' + name)
      // The same with the mouse beside the name, and from another list.
      await visit(p, origin + '/packages')
      await p.locator('#results tr[data-package]').nth(2).locator('td').nth(1).click()
      await p.waitForFunction(() => location.pathname === '/vulnerabilities')
      await ready()
      assert.match(await on(), /^H1 /)
      await p.goBack()
      await p.locator('#results tr[data-package]').first().waitFor()
      await ready()
      assert.equal(await on(), 'A ' + (await p.locator('#results tr[data-package] a[data-row]').nth(2).innerText()))
      // A CVE opens at its heading, and each button says which host it is for.
      await open('/vulnerabilities?state=needs-review')
      await p.locator('#results tr[data-cve] a[data-row]').first().focus()
      await p.keyboard.press('Enter')
      await p.locator('#drawer [data-review]').first().waitFor()
      // Beside the list the keyboard stays in the list, to go on with the next one.
      assert.match(await on(), layout === 'workbench' ? /^A CVE-/ : /^H2 CVE-/)
      const names = await p.locator('#drawer [data-review]').evaluateAll((all) => all.map((b) => b.getAttribute('aria-label')))
      assert.equal(new Set(names).size, names.length)
      await p.keyboard.press('Escape')
      await p.locator('#drawer').waitFor({ state: 'detached' })
      assert.match(await on(), /^A CVE-/)
    },
    async 'the button keeps the keyboard while the server works on the preview'() {
      await open('/vulnerabilities?state=needs-review&kev=yes')
      await p.locator('#results tr[data-cve] a[data-row]').first().click()
      await p.locator('#drawer [data-pick-page]').check()
      await p.locator('#drawer [data-action=bulk]').click()
      let asked = 0
      await p.route('**/api/v1/decisions/preview', async (r) => {
        asked++
        await new Promise((done) => setTimeout(done, 400))
        await r.continue()
      })
      await p.locator('#modal button[type=submit]').focus()
      await p.keyboard.press('Enter')
      await p.waitForTimeout(150)
      await p.keyboard.press('Enter')
      assert.equal(await focused('type'), 'submit')
      assert.equal(await focused('aria-disabled'), 'true')
      await p.locator('#impact').waitFor()
      assert.equal(asked, 1, 'sent once')
      await p.unroute('**/api/v1/decisions/preview')
      await p.keyboard.press('Escape')
      await p.keyboard.press('Escape')
      await p.locator('#drawer').waitFor({ state: 'detached' })
    },
  }
  /** A colleague at another computer, who decides on all hosts of the CVE with the fewest. */
  let colleague
  /** The same colleague decides on everything that one decision is about. */
  async function colleagueDecidesOn(id) {
    await colleagueDecides()
    const status = await colleague.evaluate(async (id) => {
      const ask = async (path, body) => {
        const answer = await fetch('/api/v1' + path, body && { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
        return [answer.status, await answer.json()]
      }
      const [[, { cve }], [, { owners }]] = [await ask('/decisions/' + id), await ask('/summary')]
      const wanted = { cve, scope: 'all', value: '*', severity: 'all', state: 'investigating', owner: owners[0]?.id ?? 'A colleague' }
      const [, { fingerprint }] = await ask('/decisions/preview', wanted)
      return (await ask('/decisions', { ...wanted, fingerprint }))[0]
    }, id)
    assert.equal(status, 201)
  }
  async function colleagueDecides() {
    if (!colleague) {
      colleague = await (await browser.newContext({ viewport: { width: 1440, height: 900 } })).newPage()
      colleague.setDefaultTimeout(6000)
    }
    await open('/vulnerabilities?state=needs-review&sort=hosts&direction=asc', colleague)
    await colleague.locator('#results tr[data-cve] a[data-row]').first().click()
    await colleague.locator('#drawer [data-pick-page]').check()
    await colleague.locator('#drawer [data-action=bulk]').click()
    await colleague.locator('#modal button[type=submit]').click()
    await colleague.locator('#impact, #toast:not([hidden])').first().waitFor()
    if (await colleague.locator('#impact').count()) await colleague.locator('#modal button[type=submit]').click()
    await colleague.locator('#toast:not([hidden])').waitFor()
  }
  const summary = () => fetch(origin + '/api/v1/summary').then((r) => r.json())
  const shown = (n) => n.toLocaleString('en-US')
  const inMenu = () => p.locator('#side a[href^="/vulnerabilities"] [data-slot=menu-count]').innerText()
  const error = () => p.locator('#modal [role=alert]', { hasText: 'Someone saved another decision about the same findings meanwhile.' }).waitFor()
  Object.assign(tests, {
    async 'what a colleague decides reaches the figures without a click, and moves no list'() {
      await open('/vulnerabilities?state=needs-review')
      const before = await inMenu()
      await p.evaluate(() => (document.querySelector('#results [data-slot=table-scroll]').scrollTop = 90))
      const place = await list()
      assert.ok(place > 40)
      const rows = await p.locator('#results tbody').innerText()
      await colleagueDecides()
      await p.waitForTimeout(1000)
      await p.route('**/api/**', async (r) => {
        await new Promise((done) => setTimeout(done, 500))
        await r.continue()
      })
      await p.evaluate(() => {
        window.busy = 0
        new MutationObserver(() => window.busy++).observe(document.querySelector('main'), { attributeFilter: ['aria-busy'] })
        document.dispatchEvent(new Event('visibilitychange', { bubbles: true }))
      })
      await p.waitForFunction((n) => document.querySelector('#side a[href^="/vulnerabilities"] [data-slot=menu-count]').innerText !== n, before)
      await p.waitForTimeout(700)
      assert.equal(await inMenu(), shown((await summary()).pendingCVEs))
      assert.equal(await p.evaluate(() => window.busy), 0, 'the page looked busy')
      assert.equal(await list(), place)
      assert.equal(await p.locator('#results tbody').innerText(), rows)
    },
    async 'another page shows what a colleague decided, in its figures and its lists'() {
      await open('/overview')
      await menu(p, 'a[href^="/vulnerabilities"]')
      await ready()
      await colleagueDecides()
      const now = await summary()
      await menu(p, 'a[href="/overview"]')
      await p.locator('[data-slot=figure]', { hasText: shown(now.totals[0]) }).first().waitFor()
      assert.equal(await inMenu(), shown(now.pendingCVEs))
      await p.locator('[data-slot=figure]').first().click()
      await p.locator('#rowcount', { hasText: `${shown(now.pendingCVEs)} CVEs, ${shown(now.totals[0])} findings` }).waitFor()
    },
    async 'only a decision of a colleague about the same findings stops a form, which keeps its input and can be saved'() {
      await open('/decisions')
      const edited = await p.locator('[data-edit]:enabled').first().getAttribute('data-edit')
      await p.locator('[data-edit]:enabled').first().click()
      await p.locator('#modal [name=reason]').fill('edited here')
      await colleagueDecidesOn(edited)
      await p.locator('#modal button[type=submit]').click()
      await error()
      assert.equal(await p.locator('#modal [name=reason]').inputValue(), 'edited here')
      await p.locator('#modal button[type=submit]').click()
      await p.locator('#toast', { hasText: 'Decision updated' }).waitFor()
      await p.locator('#results', { hasText: 'edited here' }).waitFor()

      await p.locator('[data-revoke]').first().click()
      await p.locator('#modal [name=reason]').fill('no longer needed')
      await colleagueDecides()
      await p.locator('#modal button[type=submit]').click()
      await p.locator('#toast', { hasText: 'Decision revoked' }).waitFor()

      await open('/hosts/demo-17')
      await p.locator('[data-hpick]').nth(1).check()
      await p.locator('[data-hpick]').nth(2).check()
      await p.locator('[data-action=hbulk]').click()
      await p.locator('#modal [name=reason]').fill('both at once')
      await colleagueDecides()
      await p.locator('#modal button[type=submit]').click()
      await p.locator('#impact').waitFor()
      await p.locator('#modal button[type=submit]').click()
      await p.locator('#toast', { hasText: '2 decisions saved' }).waitFor()
      assert.match(await p.locator('#hostbar').innerText(), /Select CVEs to decide/)
    },
    async 'a decision that a colleague revoked cannot be edited, and the list shows that it is gone'() {
      await open('/decisions')
      await colleagueDecides()
      await open('/decisions')
      await open('/decisions', colleague)
      const id = await p.locator('[data-edit]:enabled').first().getAttribute('data-edit')
      await p.locator('[data-edit]:enabled').first().click()
      await p.locator('#modal [name=reason]').fill('too late')
      await colleague.locator(`[data-revoke="${id}"]`).click()
      await colleague.locator('#modal button[type=submit]').click()
      await colleague.locator('#toast', { hasText: 'Decision revoked' }).waitFor()
      for (let i = 0; i < 2; i++) {
        await p.locator('#modal button[type=submit]').click()
        await error()
        assert.equal(await p.locator('#modal [name=reason]').inputValue(), 'too late')
      }
      await p.locator('#modal [data-action=cancel]').click()
      assert.equal(await p.locator(`[data-edit="${id}"]`).count(), 0)
    },
  })
  const settings = async (tab, page = p) => {
    await open('/settings' + (tab ? '/' + tab : ''), page)
    await page.locator('form[data-slot=settings] button[type=submit]').waitFor()
  }
  const saveSettings = (page = p) => page.locator('form[data-slot=settings] button[type=submit]').click()
  Object.assign(tests, {
    async 'a CVE that arrives late does not open over another page'() {
      await open('/vulnerabilities?state=needs-review')
      await p.route('**/api/v1/vulnerabilities/CVE-*', async (r) => {
        await new Promise((done) => setTimeout(done, 700))
        await r.continue()
      })
      await p.locator('#results tr[data-cve] a[data-row]').first().click()
      await menu(p, 'a[href="/hosts"]')
      await p.locator('#results tr[data-asset]').first().waitFor()
      await p.waitForTimeout(900)
      assert.equal(await p.locator('#drawer').count(), 0)
      assert.equal(await p.evaluate(() => location.pathname + location.search), '/hosts')
      // Of two clicks the last one counts.
      await open('/vulnerabilities?state=needs-review')
      const second = p.locator('#results tr[data-cve] td:first-child a[data-row]').nth(4)
      await p.locator('#results tr[data-cve] td:first-child a[data-row]').nth(1).click()
      await second.click()
      await p.locator('#drawer h2', { hasText: await second.innerText() }).waitFor()
      await p.waitForTimeout(300)
      assert.equal(await p.evaluate(() => history.state.over), true)
      await p.keyboard.press('Escape')
      await p.locator('#drawer').waitFor({ state: 'detached' })
    },
    async 'the end of a session can be read and clicked in a form, and signing in elsewhere goes on with it'() {
      await open('/vulnerabilities?state=needs-review')
      await p.locator('#results tr[data-cve] a[data-row]').first().click()
      await p.locator('#drawer [data-pick-page]').check()
      await p.locator('#drawer [data-action=bulk]').click()
      await p.locator('#modal [name=reason]').fill('typed at the end')
      await p.route('**/api/**', (r) => r.fulfill({ status: 401, json: { detail: 'Sign in again' } }))
      await p.locator('#modal button[type=submit]').click()
      await p.locator('[data-action=reload]').click({ trial: true })
      await p.unroute('**/api/**')
      await p.locator('#modal button[type=submit]').click()
      await p.locator('#impact').waitFor()
      assert.equal(await p.locator('[data-action=reload]').count(), 0)
      assert.equal(await p.locator('#modal [name=reason]').inputValue(), 'typed at the end')
      await p.locator('#modal [data-action=cancel]').click()
      await p.keyboard.press('Escape')
      await p.locator('#drawer').waitFor({ state: 'detached' })
    },
    async 'the message names the CVE and does not lie over the next form'() {
      await open('/vulnerabilities?state=needs-review')
      await p.locator('#results tr[data-cve] a[data-row]').first().click()
      const cve = await p.locator('#drawer h2').innerText()
      await p.locator('#drawer [data-review]').first().click()
      await p.locator('#modal button[type=submit]').click()
      await p.locator('#toast', { hasText: `Decision on ${cve} saved` }).waitFor()
      await p.locator('#drawer [data-review]').first().click()
      await p.locator('#modal [name=reason]').waitFor()
      assert.equal(await p.locator('#modal #toast').count(), 0)
      await p.keyboard.press('Escape')
      await p.locator('#toast button').click()
      await p.locator('#toast', { hasText: 'Undone' }).waitFor()
      await p.keyboard.press('Escape')
      await p.locator('#drawer').waitFor({ state: 'detached' })
    },
    async 'the filters of a host come back with Back and a reload'() {
      await open('/hosts/demo-17')
      await p.locator('[name=hstate]').selectOption('needs-review')
      await p.locator('[name=hsev]').selectOption('medium')
      await p.locator('#host-cves input[type=search]').fill('CVE-202')
      await p.waitForFunction(() => location.search.includes('q=CVE-202'))
      // The address changes first, the rows a moment later.
      await p.waitForFunction(() => {
        const all = [...document.querySelectorAll('#results tbody tr')]
        return all.length && all.every((row) => /^\s*CVE-202/.test(row.innerText) && /\bMedium\b/.test(row.innerText))
      })
      const rows = await p.locator('#results tbody').innerText()
      assert.doesNotMatch(rows, /High|Critical|Low/)
      await p.locator('[data-action=hostqueue]').click()
      await p.locator('#rowcount').waitFor()
      assert.equal(await p.evaluate(() => location.pathname + location.search), '/vulnerabilities?host=demo-17', 'they belong to the host page only')
      for (const again of [() => p.goBack(), () => p.reload()]) {
        await again()
        await p.locator('[name=hstate]').waitFor()
        await ready()
        assert.equal(await p.locator('[name=hstate]').inputValue(), 'needs-review')
        assert.equal(await p.locator('[name=hsev]').inputValue(), 'medium')
        assert.equal(await p.locator('#host-cves input[type=search]').inputValue(), 'CVE-202')
        assert.equal(await p.locator('#results tbody').innerText(), rows)
      }
    },
    async 'all that a filter lists is decided on, also at once after it was chosen'() {
      // A slow computer draws the new rows a moment after the filter was chosen.
      const session = await context.newCDPSession(p)
      await open('/hosts/demo-17')
      await session.send('Emulation.setCPUThrottlingRate', { rate: 20 })
      try {
        // Everything before the page can draw.
        await p.evaluate(async () => {
          const filter = document.querySelector('[name=hsev]')
          Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(filter, 'critical')
          filter.dispatchEvent(new Event('change', { bubbles: true }))
          document.querySelector('[data-action=hpickall]').click()
          const drawn = () => new Promise((done) => {
            const { port1, port2 } = new MessageChannel()
            port1.onmessage = done
            port2.postMessage(0)
          })
          while (!document.querySelector('[data-action=hbulk]:enabled')) await drawn()
          document.querySelector('[data-action=hbulk]').click()
        })
        await p.locator('#modal [data-slot=severities]').waitFor({ timeout: 30_000 })
        assert.match(await p.locator('#modal [data-slot=severities]').innerText(), /^\d+ critical$/)
        const n = parseInt(await p.locator('#modal [data-slot=severities]').innerText())
        assert.match(await p.locator('#modal h2').innerText(), new RegExp(`^Decide on ${n} CVEs?$`))
        await p.locator('#hostbar', { hasText: `${n} CVE` }).waitFor({ timeout: 30_000 })
      } finally {
        await session.send('Emulation.setCPUThrottlingRate', { rate: 1 })
        await session.detach()
      }
      await p.locator('#modal [data-action=cancel]').click()
    },
    async 'Settings keep what is typed while they are saved, here or by somebody else'() {
      await settings()
      await p.route('**/api/v1/settings', async (r) => {
        if (r.request().method() === 'PATCH') await new Promise((done) => setTimeout(done, 500))
        await r.continue()
      })
      await p.locator('[name=sla-low]').fill('170')
      await saveSettings()
      await p.locator('[name=notice]').fill('typed while saving')
      await p.locator('[data-slot=saved]', { hasText: 'Saved.' }).waitFor().catch(() => undefined)
      await p.waitForTimeout(700)
      assert.equal(await p.locator('[name=notice]').inputValue(), 'typed while saving')
      assert.equal(await p.locator('[name=sla-low]').inputValue(), '170')
      const other = await tab()
      await settings('', other)
      await other.locator('[name=sla-high]').fill('29')
      await saveSettings(other)
      await other.locator('[data-slot=saved]', { hasText: 'Saved.' }).waitFor()
      await saveSettings()
      await p.locator('form[data-slot=settings] [role=alert]', { hasText: 'Another person saved settings meanwhile.' }).waitFor()
      assert.equal(await p.locator('[name=sla-high]').inputValue(), '29', 'what was saved elsewhere')
      assert.equal(await p.locator('[name=notice]').inputValue(), 'typed while saving', 'what was typed here')
      await saveSettings()
      await p.locator('[data-slot=saved]', { hasText: 'Saved.' }).waitFor()
      const saved = await other.evaluate(() => fetch('/api/v1/settings').then((r) => r.json()))
      assert.equal(saved.values.notice, 'typed while saving')
      assert.equal(saved.values.sla.days.high, 29)
      assert.equal(saved.values.sla.days.low, 170)
      await other.close()
    },
    async 'Settings that are not saved survive Back and a reload that is refused'() {
      await open('/overview')
      await visit(p, origin + '/settings')
      await p.locator('[name=notice]').fill('not saved')
      const steps = await p.evaluate(() => history.length)
      await p.goBack()
      await p.getByRole('dialog', { name: 'Leave Settings?' }).getByRole('button', { name: 'Cancel' }).click()
      await p.waitForFunction(() => location.pathname === '/settings')
      assert.equal(await p.locator('[name=notice]').inputValue(), 'not saved')
      await p.goBack()
      await p.getByRole('button', { name: 'Leave without saving' }).click()
      await p.waitForFunction(() => location.pathname === '/overview')
      assert.equal(await p.evaluate(() => history.length), steps, 'no step was added or replaced')
      await p.goForward()
      await p.locator('[name=notice]').fill('not saved')
      p.once('dialog', (d) => d.dismiss())
      await p.reload({ timeout: 1500 }).catch(() => undefined)
      assert.equal(await p.locator('[name=notice]').inputValue(), 'not saved')
    },
  })
  const active = () => p.evaluate(() => document.activeElement.getAttribute('aria-label') || document.activeElement.innerText.split('\n')[0] || document.activeElement.tagName)
  Object.assign(tests, {
    async 'a double click sends a form once'() {
      const sent = []
      p.on('request', (r) => ['POST', 'PATCH'].includes(r.method()) && sent.push(new URL(r.url()).pathname.replace(/CVE-[^/]*/, 'CVE')))
      await open('/vulnerabilities?state=needs-review')
      await p.locator('#results tr[data-cve] a[data-row]').first().click()
      await p.locator('#comments summary').click()
      await p.locator('#comments textarea').fill('said once')
      await p.getByRole('button', { name: 'Add comment' }).dblclick()
      await p.locator('[data-slot=comment]').first().waitFor()
      await p.waitForTimeout(300)
      assert.equal(await p.locator('[data-slot=comment]').count(), 1)
      await open('/settings/access')
      await p.locator('#tokens [name=name]').fill('double click')
      await p.getByRole('button', { name: 'Create token' }).dblclick()
      // The token is shown once: a second request would be refused and take it off the page.
      await p.locator('[data-slot=shown-once]').waitFor()
      await p.waitForTimeout(300)
      assert.match(await p.locator('[data-slot=shown-once] code').innerText(), /^ff_/)
      await settings()
      await p.locator('[name=sla-medium]').fill('80')
      await p.locator('form[data-slot=settings] button[type=submit]').dblclick()
      await p.locator('[data-slot=saved]', { hasText: 'Saved.' }).waitFor()
      assert.deepEqual(sent, ['/api/v1/vulnerabilities/CVE/comments', '/api/v1/tokens', '/api/v1/settings'])
    },
    async 'what was typed in the CVE panel is not lost with Escape or Close'() {
      await open('/vulnerabilities?state=needs-review')
      await p.locator('#results tr[data-cve] a[data-row]').first().click()
      await p.locator('#comments').evaluate((details) => (details.open = true))
      await p.waitForTimeout(200)
      await p.locator('#comments textarea').fill('half a thought')
      const question = p.getByRole('dialog', { name: 'Leave this CVE?' })
      for (const leave of [() => p.keyboard.press('Escape'), () => p.locator('#drawer [data-action=close]').click()]) {
        await leave()
        await question.getByRole('button', { name: 'Cancel' }).click()
        assert.equal(await p.locator('#comments textarea').inputValue(), 'half a thought')
      }
      await p.locator('#comments textarea').press('Escape')
      await question.getByRole('button', { name: 'Leave without saving' }).click()
      await p.locator('#drawer').waitFor({ state: 'detached' })
      await p.waitForFunction(() => !/\/CVE-|[?&]cve=/.test(location.pathname + location.search))
    },
    async 'the keyboard stays on the page when its button goes away'() {
      await settings('teams')
      await p.locator('[data-slot=rule] [data-remove]').last().focus()
      const left = await p.locator('[data-slot=rule] [data-remove]').count()
      for (let i = left - 1; i > 0; i--) {
        await p.keyboard.press('Enter')
        await p.waitForTimeout(60)
        assert.equal(await active(), 'Remove host group or name ' + i)
      }
      await p.keyboard.press('Enter')
      await p.waitForTimeout(60)
      assert.equal(await active(), 'Add rule')
      p.once('dialog', (d) => d.accept())
      await p.goto('about:blank')
      await open('/hosts')
      await openMenu(p)
      await p.locator('[data-action=saveview]').click()
      await p.keyboard.type('Soon gone')
      await p.keyboard.press('Enter')
      if (layout === 'dashboard') await openMenu(p)
      await p.locator('[data-delview]').focus()
      await p.keyboard.press('Enter')
      await p.getByRole('button', { name: 'Delete view' }).press('Enter')
      await p.locator('[data-delview]').waitFor({ state: 'detached' })
      await p.waitForTimeout(100)
      // A menu over the page closes for the question and gives the keyboard back to its button.
      assert.equal(await p.evaluate(() => (document.activeElement.dataset.action === 'menu' ? 'MAIN' : document.activeElement.tagName)), 'MAIN')
      await p.locator('[data-action=sync]').focus()
      await p.keyboard.press('Enter')
      await p.locator('#toast', { hasText: /New data loaded|Nothing changed/ }).waitFor()
      assert.equal(await active(), 'Sync')
    },
    async 'without a connection the page stays, says so, and goes on afterwards'() {
      const page = await tab()
      await open('/overview', page)
      await context.setOffline(true)
      await menu(page, 'a[href="/reports"]')
      await page.getByText('FlawForge cannot be reached. Check the connection and try again.').waitFor()
      await context.setOffline(false)
      await page.locator('[data-action=retry]').click()
      await page.getByRole('heading', { name: 'Review status' }).waitFor()
      await open('/vulnerabilities?state=needs-review', page)
      await page.locator('#results tr[data-cve] a[data-row]').first().click()
      await page.locator('#drawer [data-review]').first().click()
      await context.setOffline(true)
      await page.locator('#modal button[type=submit]').click()
      await page.locator('#modal [role=alert]', { hasText: 'FlawForge cannot be reached.' }).waitFor()
      await context.setOffline(false)
      await page.close()
    },
    async 'a page whose file is gone after an update is loaded again once'() {
      const page = await tab()
      await open('/overview', page)
      await page.route('**/assets/Settings-*.js', (r) => r.fulfill({ status: 404, body: '' }))
      // Only the new version answers, whose start script has another name. After it was loaded again, it waits ten seconds more.
      await page.route(origin + '/', (r) => (r.request().resourceType() === 'fetch' ? r.fulfill({ contentType: 'text/html', body: '<script type="module" src="/assets/index-NEW.js"></script>' }) : r.continue()))
      let loads = 0
      page.on('load', () => loads++)
      await visit(page, origin + '/settings')
      await page.getByText('a file of this page is missing on the server.').waitFor({ timeout: 30_000 })
      assert.equal(loads, 1)
      await page.unrouteAll()
      await page.locator('[data-action=retry]').click()
      await page.locator('form[data-slot=settings]').waitFor()
      assert.equal(loads, 1)
      await page.close()
    },
    async 'names are readable on a laptop, and a phone shows where one is'() {
      await open('/hosts')
      for (const width of [1290, 1366, 1440, 1536]) {
        await p.setViewportSize({ width, height: 768 })
        assert.deepEqual(await p.locator('#results tr[data-asset] a[data-row]').evaluateAll((all) => all.filter((b) => b.scrollWidth > b.clientWidth).map((b) => b.innerText)), [], 'cut at ' + width)
      }
      await p.setViewportSize({ width: 390, height: 844 })
      const inside = (selector) => p.locator(selector).evaluate((e) => e.getBoundingClientRect().left >= 0 && e.getBoundingClientRect().right <= innerWidth)
      await open('/settings/history')
      assert.ok(await inside('[role=tab][aria-selected=true]'))
      await open('/decisions/expiring')
      assert.match(await p.locator('#results tbody tr').first().innerText(), /Ends \d+ \w{3} \d{4}/)
      await p.setViewportSize({ width: 1905, height: 950 })
    },
  })
  Object.assign(tests, {
    async 'Escape asks before a form loses what was filled in, like Back'() {
      await open('/decisions')
      await p.locator('[data-edit]:enabled').first().click()
      // Nothing filled in, nothing to ask.
      await p.keyboard.press('Escape')
      await p.locator('#modal').waitFor({ state: 'detached' })
      await p.locator('[data-edit]:enabled').first().click()
      await p.locator('#modal [name=reason]').fill('a reason')
      await p.keyboard.press('Escape')
      const question = p.getByRole('dialog', { name: 'Close this form?' })
      await question.waitFor()
      await p.keyboard.press('Enter')
      await question.waitFor({ state: 'detached' })
      assert.equal(await p.locator('#modal [name=reason]').inputValue(), 'a reason')
      await p.keyboard.press('Escape')
      await question.getByRole('button', { name: 'Close without saving' }).click()
      await p.locator('#modal').waitFor({ state: 'detached' })
    },
    async 'an error stays until it is closed, or long enough to be read'() {
      await open('/overview')
      await p.route('**/api/v1/vulnerabilities/CVE-*', (r) => r.fulfill({ status: 500, json: { detail: 'Something failed' } }))
      await p.locator('main tr[data-cve] a[data-row]').first().click()
      await p.locator('#toast', { hasText: 'Something failed' }).waitFor()
      await p.waitForTimeout(10_000)
      assert.equal(await p.locator('#toast:not([hidden])').count(), 1)
      await p.getByRole('button', { name: 'Close this message' }).click()
      assert.equal(await p.locator('#toast:not([hidden])').count(), 0)
    },
    async 'the browser tab names the host'() {
      await open('/hosts/demo-19')
      const name = (await p.locator('main h1').innerText()).split('/').at(-1).trim()
      assert.equal(await p.title(), name + ' - FlawForge')
      await p.locator('[name=hsev]').selectOption('high')
      assert.equal(await p.title(), name + ' - FlawForge')
      await menu(p, 'a[href="/hosts"]')
      await ready()
      assert.equal(await p.title(), 'Hosts - FlawForge')
      await p.goBack()
      await ready()
      assert.equal(await p.title(), name + ' - FlawForge')
    },
    async 'a filter that does not exist any more is dropped, the others stay'() {
      for (const [asked, left] of [
        ['/vulnerabilities?state=whatever&group=Gone&kev=yes&team=g-gone', 'kev=yes'],
        ['/vulnerabilities?state=open&severity=worst&sort=zzz', 'state=open'],
        ['/hosts?group=Kiosks&agent=xx', 'group=Kiosks'],
        ['/packages?sort=zzz', ''],
        ['/decisions/expiring?days=11', ''],
        ['/plan?group=Gone&team=g-gone&window=Never&first=critical', 'first=critical'],
        ['/hosts/demo-19?severity=huge', ''],
      ]) {
        await open(asked)
        await p.waitForTimeout(150)
        await ready()
        assert.equal(await p.evaluate(() => location.search.slice(1)), left, asked)
        assert.deepEqual(await p.locator('main select').evaluateAll((all) => all.filter((s) => s.selectedIndex < 0).map((s) => s.name)), [], asked)
        assert.ok(await p.locator('main tbody tr').count(), asked)
      }
    },
    async 'times are those of the reader'() {
      const page = await (await browser.newContext({ timezoneId: 'Asia/Tokyo', viewport: { width: 1905, height: 950 } })).newPage()
      await open('/decisions', page)
      const [first] = (await page.evaluate(() => fetch('/api/v1/decisions?limit=1').then((r) => r.json()))).items
      const clock = new Date(first.at).toLocaleTimeString('en-GB', { timeZone: 'Asia/Tokyo', hour: '2-digit', minute: '2-digit' })
      assert.ok((await page.locator('#results tbody tr').first().innerText()).includes(clock))
      await page.context().close()
    },
    async 'the choice of images stays on the way through the menu'() {
      await open('/vulnerabilities?state=needs-review&kind=image')
      const to = async (name, address) => {
        if (layout === 'dashboard') await openMenu(p)
        await p.locator('#side').getByRole('link', { name: new RegExp('^' + name) }).first().click()
        await ready()
        assert.equal(await p.evaluate(() => location.pathname + location.search), address)
      }
      await to('Packages', '/packages?kind=image')
      await to('All updates', '/plan?kind=image')
      await to('Hosts', '/hosts?kind=image')
      await p.goBack()
      await ready()
      assert.equal(await p.locator('[name=kind]').inputValue(), 'image')
      await p.goForward()
      await ready()
      await p.locator('#results tr[data-asset] a').first().click()
      await ready()
      await to('Packages', '/packages?kind=image')
      await p.getByRole('button', { name: /^(Show all kinds|Remove the filter Kind)$/ }).click()
      await ready()
      assert.equal(await p.evaluate(() => location.pathname + location.search), '/packages')
      await to('Vulnerabilities', '/vulnerabilities?state=needs-review')
    },
    async 'a step of the plan and its link count the same'() {
      const number = (text) => Number(text.replace(/\D/g, ''))
      for (const address of ['/plan?kind=image', '/plan?kind=host&critical=yes', '/plan?kind=host&first=critical&take=3']) {
        await open(address)
        const row = p.locator('tr[data-step]').nth(1)
        const [hosts, findings] = [number(await row.locator('td').nth(4).innerText()), number(await row.locator('td').nth(5).innerText())]
        await row.locator('button').first().click()
        await p.locator('#step-details').getByRole('link', { name: 'Show CVEs' }).click()
        await p.waitForURL(/\/vulnerabilities\?/)
        await ready()
        assert.equal(number((await p.locator('#rowcount').innerText()).split(',').at(-1)), findings, address)
        assert.ok(hosts > 0)
        // The panel begins with the hosts that its row counts.
        const line = p.locator('#results tr[data-cve]').first()
        const counted = number((await line.locator('[data-slot=host-count]').innerText()).split(/\s+of\s+/)[0])
        await line.locator('a[data-row]').click()
        await p.locator('[data-slot=hostbar]').waitFor()
        assert.equal(number((await p.locator('[data-slot=hostbar] > span').first().innerText()).split(' ')[0]), counted, address)
      }
    },
    // The last one: the server takes only so many changes a minute, and the tests before it made most of them.
    async 'the second click on Undo does not open the row under the message'() {
      await open('/hosts/demo-19')
      await p.locator('[data-hpick]').first().check()
      await p.locator('[data-action=hbulk]').click()
      await p.locator('#modal button[type=submit]').click()
      await p.locator('#impact').waitFor()
      await p.locator('#modal button[type=submit]').click()
      const undone = []
      p.on('request', (r) => r.url().endsWith('/api/v1/decisions/undo') && undone.push(r.url()))
      await p.locator('#toast button', { hasText: 'Undo' }).dblclick()
      await p.locator('#toast', { hasText: 'Undone' }).waitFor()
      await p.waitForTimeout(500)
      assert.equal(await p.locator('#drawer').count(), 0)
      assert.equal(undone.length, 1)
    },
  })
  const wanted = process.argv.slice(2)
  let failed = 0
  try {
    for (const [name, test] of Object.entries(tests)) {
      if (wanted.length && !wanted.some((w) => name.includes(w))) continue
      try {
        await test()
      } catch (e) {
        failed++
        console.log(`FAILED ${name}\n  ${e.message.split('\n').slice(0, 6).join('\n  ')}`)
      } finally {
        await p.unrouteAll({ behavior: 'ignoreErrors' })
      }
    }
    assert.deepEqual(errors, [])
    assert.equal(failed, 0, failed + ' failed')
    console.log('Flow passed')
  } finally {
    await browser.close()
  }
})
