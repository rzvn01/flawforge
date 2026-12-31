// On a PC only the inner parts scroll: the page itself is never higher or wider than the window.
//   FLAWFORGE_BIN=<program> node tests/frame.js
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { withDemo } from './fixture.js'

const pages = ['/', '/vulnerabilities', '/vulnerabilities/CVE-2021-44228', '/packages', '/hosts', '/configuration', '/scanners', '/plan', '/decisions', '/decisions/my-teams', '/decisions/expiring', '/reports', '/reports/summary', '/reports/fixes', '/teams', '/settings', '/settings/access', '/about']

await withDemo(4402, false, async (origin) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  const wrong = []
  try {
    const context = await browser.newContext()
    const host = async (query) => (await (await fetch(origin + '/api/v1/hosts?limit=1&' + query)).json()).items[0].id.replaceAll('/', '~1')
    const all = [...pages, '/hosts/' + encodeURIComponent(await host('kind=host')), '/hosts/' + encodeURIComponent(await host('kind=image'))]
    for (const [width, height] of [[1366, 768], [1600, 900], [1920, 1000]]) {
      const p = await context.newPage()
      await p.setViewportSize({ width, height })
      for (const name of all) {
        const answer = await p.goto(origin + name)
        assert.equal(answer.status(), 200, name)
        await p.locator('#boot').waitFor({ state: 'detached' })
        await p.locator('main h1').waitFor()
        await p.waitForLoadState('networkidle')
        const over = await p.evaluate(() => [document.documentElement.scrollHeight - innerHeight, document.documentElement.scrollWidth - innerWidth])
        if (over.some((n) => n > 0)) wrong.push(`${name.slice(0, 50)} at ${width}: ${over[0]} px too high, ${over[1]} px too wide`)
      }
      await p.close()
    }
  } finally {
    await browser.close()
  }
  assert.deepEqual(wrong, [])
  console.log('Frame passed')
})
