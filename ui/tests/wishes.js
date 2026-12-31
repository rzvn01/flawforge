// Small things that many people asked for: what an update fixes, why a host has a CVE, decisions that cover nothing any
// more, and "I take this one". In every layout and on a phone.
//   FLAWFORGE_BIN=<program> node tests/wishes.js
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { withDemo } from './fixture.js'

const layouts = ['classic', 'dashboard', 'workbench']
await withDemo(4466, false, async (origin) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, permissions: ['clipboard-read', 'clipboard-write'] })
    const p = await context.newPage()
    p.setDefaultTimeout(8000)
    const errors = []
    p.on('pageerror', (e) => errors.push(e.message))
    const settled = () => p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
    const open = async (address) => {
      await p.goto(origin + address)
      await settled()
    }
    const get = async (path) => (await p.request.get(origin + '/api/v1/' + path)).json()
    const change = async (method, path, data) => {
      const r = await p.request.fetch(origin + '/api/v1/' + path, { method, data, headers: { Origin: origin } })
      assert.ok(r.ok(), `${method} ${path}: ${r.status()} ${await r.text()}`)
      return r.status() === 204 ? null : r.json()
    }
    /** Nothing is wider than its place. With OUT, the pictures are kept there. */
    const look = async (name) => {
      for (const width of [1440, 390]) {
        await p.setViewportSize({ width, height: width < 500 ? 844 : 900 })
        await p.waitForTimeout(200)
        assert.ok(await p.evaluate(() => document.documentElement.scrollWidth - innerWidth <= 1), `${name} is wider than ${width}`)
        if (process.env.OUT) await p.screenshot({ path: `${process.env.OUT}/${name}-${width < 500 ? 'phone' : 'desktop'}.png` })
      }
      await p.setViewportSize({ width: 1440, height: 900 })
    }
    const number = (text) => Number(text.replace(/\D/g, ''))

    // What an update fixes, and from Overview to what none fixes.
    await open('/vulnerabilities?state=open')
    const box = p.locator('[data-facet=fix]')
    const promised = number(await box.locator('b').innerText())
    await box.click()
    await p.waitForURL(/fix=yes/)
    await settled()
    assert.equal(number((await p.locator('#rowcount').innerText()).split(', ')[1]), promised)
    await look('1-an-update-fixes-it')
    await open('/overview')
    await p.locator('[data-slot=work] a').click()
    await p.waitForURL(/fix=no/)
    await settled()
    await p.locator('[data-facet=fix-no][aria-pressed=true]').waitFor()
    await look('1-what-no-update-fixes')

    // Why a host has it.
    for (const [name, address] of [['host', '/vulnerabilities/CVE-2021-44228'], ['image', '/vulnerabilities/CVE-2021-44228?kind=image']]) {
      await open(address)
      const why = p.locator('#drawer [data-versions]:visible').first()
      await why.focus()
      await p.keyboard.press('Enter')
      const box = p.locator('#drawer [data-slot=installed]')
      await box.locator('[data-action=copywhy]').click()
      const text = (await p.evaluate(() => navigator.clipboard.readText())).replaceAll('\r\n', '\n')
      for (const part of [/^Why .+ has CVE-2021-44228\n/, /\nPackage: Log4j Core\n/, /\nInstalled: 2\.1\d\.\d\n/, /\nFixed in: 2\.15\.0, says .+\n/, /\nWhere: .+\n/, /\nFirst seen: /, /\nLast look: (Wazuh|Trivy) \d/, /\nWhat closes it:\n- (Install|Build the image with) Log4j Core 2\.15\.0 or later\.\n/, /\/vulnerabilities\/CVE-2021-44228$/]) assert.match(text, part)
      if (name === 'host') assert.match(text, /No scanner says where on the host it is/)
      await box.scrollIntoViewIfNeeded()
      await look('2-why-this-' + name)
    }

    // I take this one: in the list and in the panel, on the hosts that are shown.
    const figures = async () => {
      const s = await get('summary')
      return JSON.stringify([s.byStatus, s.overdue, s.revision, s.pendingCVEs, s.waiting])
    }
    const before = await figures()
    await open('/vulnerabilities?state=needs-review&group=Database+servers')
    const row = p.locator('tr[data-cve="CVE-2021-44228"]')
    const shown = number(await row.locator('[data-slot=host-count]').innerText().then((t) => t.split(/\s+of /)[0]))
    await row.locator('[data-take]:visible').click()
    await row.locator('[data-take][aria-pressed=true]:visible').waitFor()
    const held = async () => (await get('vulnerabilities/CVE-2021-44228')).hosts.filter((h) => h.taken)
    assert.equal((await held()).length, shown, 'only on the hosts of the list')
    assert.ok((await held()).every((h) => h.group === 'Database servers'))
    assert.equal(await p.locator('#drawer').count(), 0, 'the click does not open the CVE')
    assert.equal(await figures(), before, 'no figure changes')
    assert.equal(number(await p.locator('[data-facet=taken] b').first().innerText()), shown)
    await look('4-taken-in-the-list')
    await p.locator('[data-facet=taken]').first().click()
    await p.waitForURL(/taken=me/)
    await settled()
    assert.equal(await p.locator('main tr[data-cve]').count(), 1)
    await open('/vulnerabilities/CVE-2021-44228?state=needs-review')
    await p.locator('[data-slot=takebar]', { hasText: `You on ${shown}` }).waitFor()
    await look('4-taken-in-the-panel')
    await p.locator('[data-action=take]').dblclick()
    await p.locator('[data-action=take]:disabled').waitFor()
    assert.ok((await held()).length > shown)
    // Undo gives back what this click took, and not what was there before.
    await p.getByRole('button', { name: 'Undo' }).click()
    await p.locator('[data-slot=takebar]', { hasText: new RegExp(`You on ${shown}$|You on ${shown}\\D`) }).waitFor()
    assert.equal((await held()).length, shown)
    await p.locator('[data-action=giveback]').click()
    await p.locator('[data-action=giveback]:disabled').waitFor()
    assert.equal((await held()).length, 0)
    // The button covers neither the CVE nor the mark for known exploited, however wide the window is.
    await open('/vulnerabilities?state=needs-review')
    for (let width = 360; width <= 1920; width += 40) {
      await p.setViewportSize({ width, height: 900 })
      const covered = await p.evaluate(() => [...document.querySelectorAll('main tr[data-cve]')].filter((row) => {
        const button = row.querySelector('[data-take]').getBoundingClientRect()
        return [...row.querySelectorAll('a[data-row], [data-slot=kev]')].some((el) => {
          const box = el.getBoundingClientRect()
          return box.right > button.left && box.bottom > button.top + 3 && box.top < button.bottom - 3
        })
      }).map((row) => row.dataset.cve))
      assert.deepEqual(covered, [], 'covered at ' + width)
    }
    await p.setViewportSize({ width: 1440, height: 900 })
    // A double click in the list is one click, also with a slow answer.
    await open('/vulnerabilities?state=needs-review')
    for (const slow of [0, 400]) {
      await p.route('**/taken', async (r) => {
        await new Promise((done) => setTimeout(done, slow))
        await r.continue()
      })
      await row.locator('[data-take]:visible').dblclick()
      await row.locator('[data-take][aria-pressed=true]:visible').waitFor()
      await p.waitForTimeout(slow + 500)
      assert.ok((await held()).length > 0, 'the second click has undone the first one')
      await row.locator('[data-take]:visible').click()
      await row.locator('[data-take][aria-pressed=false]:visible').waitFor()
      await p.unroute('**/taken')
    }
    // What fails is said.
    await p.route('**/taken', (r) => r.fulfill({ status: 503, contentType: 'application/problem+json', body: '{"detail":"The database cannot be reached right now."}' }))
    await row.locator('[data-take]:visible').click()
    await p.getByText('The database cannot be reached right now.').waitFor()
    assert.equal(await row.locator('[data-take]:visible').getAttribute('aria-pressed'), 'false')
    await p.unroute('**/taken')

    // A decision about an image that is gone covers nothing. It says so and stays.
    const image = (await get('hosts?kind=image&limit=500')).items.find((h) => h.total)
    const cve = (await get('hosts/' + encodeURIComponent(image.id))).cves[0].id
    const wanted = { cve, scope: 'host', value: image.id, severity: 'all', state: 'false-positive', owner: 'g-ot', reason: 'Only in the tests of the image' }
    const { fingerprint } = await change('POST', 'decisions/preview', wanted)
    const made = await change('POST', 'decisions', { ...wanted, fingerprint })
    const assets = (await get('assets?limit=500')).items.filter((a) => a.host === image.id)
    assert.ok(assets.length, 'the report about the image')
    await change('DELETE', 'assets', { ids: assets.map((a) => a.id) })
    await open('/decisions')
    await p.locator('[name=covers]').selectOption('nothing')
    await p.waitForURL(/covers=nothing/)
    await settled()
    await p.locator('[data-slot=empty]', { hasText: /no longer in the inventory|replaced by another version/ }).waitFor()
    assert.equal((await get('decisions/' + made.id)).active, true, 'nothing goes by itself')
    await look('3-decisions-that-cover-nothing')

    // The same in every layout.
    for (const layout of layouts) {
      await change('PUT', 'me/appearance', { layout })
      await open('/vulnerabilities?state=open&taken=nobody')
      if (layout === 'dashboard') assert.equal(await p.locator('[name=taken]:visible').inputValue(), 'nobody')
      assert.equal(await p.locator('main tr[data-cve]').first().locator('[data-take]:visible').count(), 1, 'one button in a row')
      await p.locator('main tr[data-cve] [data-take]:visible').first().click()
      await p.getByRole('button', { name: 'Undo' }).click()
      await p.getByText(/no longer assigned to you on/).waitFor()
      await look('5-' + layout + '-list')
      await open('/vulnerabilities/CVE-2021-44228')
      await p.locator('#drawer [data-versions]:visible').first().click()
      await p.locator('[data-action=copywhy]').waitFor()
      await look('5-' + layout + '-why')
    }
    assert.deepEqual(errors, [])
  } finally {
    await browser.close()
  }
})
console.log('Small wishes passed')
