// Addresses: each page has one, links are real links, and the server knows which addresses are pages: node tests/addresses.js
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { menu, visit, withDemo } from './fixture.js'

await withDemo(4388, false, async (origin, own) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } })
  const errors = []
  const tab = async () => {
    const p = await context.newPage()
    p.setDefaultTimeout(6000)
    p.on('pageerror', (e) => errors.push(e.message))
    return p
  }
  const p = await tab()
  const at = (page = p) => page.evaluate(() => location.pathname + location.search + location.hash)
  const ready = (page = p) => page.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
  try {
    // A CVE over the list.
    await p.goto(origin + '/vulnerabilities/CVE-2021-44228?state=needs-review&level=critical')
    await p.locator('#drawer h2', { hasText: 'CVE-2021-44228' }).waitFor()
    assert.equal(await at(), '/vulnerabilities/CVE-2021-44228?state=needs-review&level=critical')
    await p.keyboard.press('Escape')
    await p.waitForFunction(() => location.pathname === '/vulnerabilities')

    // Links are links: the address is in them, another tab opens it, and a click does not load everything again.
    await visit(p, origin + '/vulnerabilities?state=needs-review')
    await p.locator('#results tr[data-cve]').first().waitFor()
    await p.evaluate(() => (window.same = true))
    const row = p.locator('#results tr[data-cve] a[data-row]').first()
    const id = await row.innerText()
    assert.equal(await row.getAttribute('href'), '/vulnerabilities/' + id)
    const [other] = await Promise.all([context.waitForEvent('page'), row.click({ modifiers: ['Control'] })])
    await other.locator('#drawer h2', { hasText: id }).waitFor()
    assert.equal(await p.locator('#drawer').count(), 0, 'the page itself stays')
    await other.close()
    const [middle] = await Promise.all([context.waitForEvent('page'), menu(p, 'a[href="/hosts"]', { button: 'middle' })])
    await middle.locator('#results tr[data-asset]').first().waitFor()
    await middle.close()
    await row.click()
    await p.locator('#drawer h2', { hasText: id }).waitFor()
    assert.equal(await at(), `/vulnerabilities/${id}?state=needs-review`, 'over the list as it is')
    await p.keyboard.press('Escape')
    for (const page of ['/hosts', '/packages', '/teams', '/plan', '/decisions', '/reports', '/overview']) {
      await visit(p, origin + page)
      await ready()
      const wrong = await p.locator('main tbody tr.cursor-pointer:not([data-step], [data-window], [data-sca])').evaluateAll((all) => all.filter((r) => !r.querySelector('a[href^="/"]')).length)
      assert.equal(wrong, 0, page + ': a row that opens a page has its address')
    }
    assert.equal(await p.evaluate(() => window.same), true, 'the document was never loaded again')

    // An image has slashes in its ID.
    await visit(p, origin + '/hosts?kind=image')
    await p.locator('#results tr[data-asset^="image:"] a[data-row]').first().click()
    await p.locator('#host-cves').waitFor()
    assert.match(await at(), /^\/hosts\/image:[^/]*~1[^/]*$/)
    const image = await p.locator('main h1').innerText()
    await p.reload()
    await p.locator('#host-cves').waitFor()
    assert.equal(await p.locator('main h1').innerText(), image)
    await p.goto(origin + '/hosts/' + encodeURIComponent((await at()).slice(7).replaceAll('~1', '/')))
    await p.locator('#host-cves').waitFor()
    assert.equal(await p.locator('main h1').innerText(), image, 'encoded as usual')

    // Several values of one filter.
    await visit(p, origin + '/vulnerabilities?state=needs-review&severity=critical,high')
    await p.getByRole('heading', { name: 'Critical and High' }).waitFor()
    assert.equal(await p.locator('select[name=severity]').inputValue(), 'critical,high')
    await p.locator('main [data-facet=severity][aria-pressed=true]').first().click()
    await p.waitForFunction(() => location.search === '?state=needs-review&severity=high')

    // The server: pages with 200, everything else with 404, and nothing but pages.
    const status = (path) => fetch(own + path, { redirect: 'manual' }).then(async (r) => [r.status, r.headers.get('content-type'), await r.text()])
    for (const path of ['/', '/overview', '/vulnerabilities/CVE-2021-44228?state=open', '/hosts/image:a~1b:1', '/settings/access']) assert.deepEqual((await status(path)).slice(0, 2), [200, 'text/html'], path)
    for (const path of ['/nothing', '/hosts/a/b', '/Hosts', '/settings/nothing', '/index.html']) {
      const [code, type, text] = await status(path)
      assert.deepEqual([code, type], [404, 'text/html'], path)
      assert.match(text, /<h1>Page not found<\/h1>/)
    }
    assert.equal((await status('/api/v1/nothing'))[1], 'application/problem+json')
    if (process.env.PAGES === 'server') {
      await p.goto(origin + '/nothing')
      if (process.env.OUT) await p.screenshot({ path: process.env.OUT + '/not-found.png' })
      await p.getByRole('link', { name: 'Open FlawForge' }).click()
      await p.getByRole('heading', { name: 'Overview' }).waitFor()
    }
    assert.deepEqual(errors, [])
    console.log('Addresses passed')
  } finally {
    await browser.close()
  }
})
