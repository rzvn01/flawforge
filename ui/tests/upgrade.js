// During an update the old and the new version answer side by side. Here every request goes to one of two versions by
// chance, and each knows only its own files, as if the database could not give those of the other one. The page starts all the same, soon and without being loaded over and over.
//   FLAWFORGE_BIN=<program> node tests/upgrade.js
// Safari asks for every file again when it loads a page anew, so there the database has to help.
import assert from 'node:assert/strict'
import { createServer, request } from 'node:http'
import { chromium, firefox } from 'playwright-core'
import { menu, offset, withDemo } from './fixture.js'

/** The other version has the same files under other names. The mark has a dot, because the names end with any letter. */
const renamed = (text) => text.replace(/\b((?:[A-Za-z]+-)+[\w-]{8})\.(js|css)\b/g, '$1.B.$2')
await withDemo(4396, false, async (_, own) => {
  let versions = ['A', 'B'] // those that answer
  let seen = []
  const front = createServer((req, res) => {
    const version = versions[Math.floor(Math.random() * versions.length)]
    const asked = /^\/assets\/.*\.(js|css)$/.test(req.url)
    const other = /\.B\.(js|css)$/.test(req.url)
    if (req.url === '/overview') seen.push(version)
    if (asked && other !== (version === 'B')) return res.writeHead(404, { 'Content-Type': 'text/plain' }).end('404')
    const up = request(own + (other ? req.url.replace(/\.B\.(js|css)$/, '.$1') : req.url), { method: req.method, headers: { ...req.headers, host: new URL(own).host, 'accept-encoding': 'identity' } }, (answer) => {
      const parts = []
      answer.on('data', (part) => parts.push(part))
      answer.on('end', () => {
        let body = Buffer.concat(parts)
        if (version === 'B' && /html|javascript/.test(answer.headers['content-type'])) body = Buffer.from(renamed(body.toString()))
        const headers = { ...answer.headers }
        delete headers['content-length']
        delete headers['transfer-encoding']
        res.writeHead(answer.statusCode, headers).end(body)
      })
    })
    up.on('error', () => res.destroy())
    req.pipe(up)
  })
  const port = 4397 + offset
  await new Promise((ready) => front.listen(port, '127.0.0.1', ready))
  const origin = 'http://127.0.0.1:' + port
  try {
    for (const type of process.env.BROWSERS === 'all' ? [chromium, firefox] : [chromium]) {
      const browser = await type.launch({ headless: true, ...(type === chromium && { channel: process.env.BROWSER_CHANNEL || 'msedge', args: ['--no-proxy-server'] }) })
      try {
        const times = []
        for (let round = 0; round < 8; round++) {
          versions = ['A', 'B']
          seen = []
          const p = await (await browser.newContext({ viewport: { width: 1400, height: 800 } })).newPage()
          const began = Date.now()
          await p.goto(origin + '/overview')
          await p.locator('main h1').waitFor({ timeout: 15_000 })
          times.push(Date.now() - began)
          assert.ok(seen.length <= 5, `loaded ${seen.length} times`)
          // The style can come a moment later than the script.
          await p.waitForFunction(() => getComputedStyle(document.querySelector('#rail')).display !== 'block', null, { timeout: 6000 })
          // A part of the page that comes later, while both answer, does not load the page again.
          await p.evaluate(() => (window.same = true))
          if (round < 4) {
            await menu(p, 'a[href="/reports"]')
            await p.locator('main h1', { hasText: 'Reports' }).waitFor()
          } else {
            // A tab that was open for days: its version is gone.
            const mine = await p.evaluate(() => (/\.B\.js$/.test(document.querySelector('script[src*=assets]').src) ? 'B' : 'A'))
            versions = [mine === 'A' ? 'B' : 'A']
            seen = []
            await menu(p, 'a[href="/reports"]')
            await p.locator('main h1', { hasText: 'Reports' }).waitFor({ timeout: 15_000 })
            assert.equal(await p.evaluate(() => window.same), undefined, 'the new version is loaded')
          }
          await p.context().close()
        }
        console.log(type.name(), 'started after', times.join(', '), 'ms')
      } finally {
        await browser.close()
      }
    }
    // A file that never comes: a clear text, and no storm of requests.
    const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
    const p = await browser.newPage()
    let loads = 0
    p.on('request', (r) => r.isNavigationRequest() && loads++)
    await p.route('**/assets/tabs-*', (route) => route.fulfill({ status: 404 }))
    await p.goto(origin + '/overview')
    await p.getByText('FlawForge is being updated.').waitFor()
    await p.waitForTimeout(9000)
    assert.ok(loads <= 3, loads + ' loads in nine seconds')
    await browser.close()
  } finally {
    front.closeAllConnections()
    front.close()
  }
  console.log('Upgrade passed')
})
