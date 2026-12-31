// Hosts on which the findings and the list of programs do not fit together: what Overview, the list of hosts and the page
// of a host say then.
//   FLAWFORGE_BIN=<program> node tests/misfit.js
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { withDemo } from './fixture.js'

await withDemo(4461, false, async (origin) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  try {
    const p = await browser.newPage({ viewport: { width: 1366, height: 850 } })
    p.setDefaultTimeout(8000)
    const errors = []
    p.on('pageerror', (e) => errors.push(e.message))
    const notJudged = { programs: 13, name: 'example-library-with-a-very-long-name-that-no-line-has-room-for:amd64', version: '7.81.0-1ubuntu1.16+esm2', with: 40, of: 42 }
    const reportedOld = { programs: 200, more: true, name: 'openssl', version: '3.0.2-0ubuntu1.10', now: '3.0.2-0ubuntu1.18' }
    // The demo has no such host, so its answers get the fields.
    const change = (address, how) => p.route(address, async (route) => {
      const response = await route.fetch(), body = await response.json()
      how(body)
      await route.fulfill({ response, json: body })
    })
    await change('**/api/v1/summary*', (body) => Object.assign(body.agents, { notJudged: 60, reportedOld: 1, kernelGap: 3 }))
    await change('**/api/v1/hosts?*', (body) => body.items && Object.assign(body.items[0], { notJudged, kernelGap: true }))
    await change('**/api/v1/hosts/*', (body) => Object.assign(body.host ?? body, { notJudged, reportedOld, kernelGap: true }))
    const open = async (address) => {
      await p.goto(origin + address)
      await p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
    }
    /** Nothing is wider than its place on a laptop and on a phone. With OUT, the pictures are kept there. */
    const look = async (name) => {
      for (const width of [1366, 390]) {
        await p.setViewportSize({ width, height: 850 })
        assert.ok(await p.evaluate(() => document.documentElement.scrollWidth - innerWidth <= 1), `${name} is wider than ${width}`)
        if (process.env.OUT) await p.screenshot({ path: `${process.env.OUT}/${name}-${width}.png` })
      }
      await p.setViewportSize({ width: 1366, height: 850 })
    }

    await open('/')
    const line = p.locator('[data-slot=todo-line]', { hasText: 'may look cleaner than they are' })
    assert.equal(await line.getAttribute('href'), '/hosts?agent=not-judged')
    assert.equal(await p.locator('[data-slot=todo-line]', { hasText: 'host has findings of replaced versions' }).getAttribute('href'), '/hosts?agent=findings-old')
    assert.equal(await p.locator('[data-slot=todo-line]', { hasText: 'hosts can lack kernel flaws' }).getAttribute('href'), '/hosts?agent=kernel-gap')
    await line.scrollIntoViewIfNeeded()
    await look('overview')

    await open('/hosts')
    const options = await p.locator('[name=agent] option').allTextContents()
    assert.ok(options.includes('May look cleaner than it is') && options.includes('Findings of versions not installed') && options.includes('Kernel flaws can be missing'), options.join())
    assert.equal(await p.locator('[data-slot=host-marks] [aria-label^="This host may look cleaner"]').count(), 1)
    await look('hosts')

    await open('/hosts/demo-17')
    const said = await p.locator('[data-slot=host-misfit]').allTextContents()
    assert.match(await p.locator('[data-slot=host-kernel-gap]').innerText(), /^Kernel flaws can be missing on this host.*issue 41593/)
    assert.equal(said.length, 2)
    assert.match(said[0], /nothing here for 13 programs.*40 of 42/)
    assert.match(said[1], /at least 200 programs.*3\.0\.2-0ubuntu1\.18.*stay open/)
    await look('host')
    assert.deepEqual(errors, [])
    console.log('misfit: passed')
  } finally {
    await browser.close()
  }
})
