// The first start with a mistake in the settings for Wazuh, in front of a real server: the page says what is wrong and
// what to do, an administrator tries again, and the findings appear by themselves when the mistake is corrected.
// It starts like scanners.js: FLAWFORGE_PAGES=<file> node tests/first.js
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { chromium } from 'playwright-core'
import { offset } from './fixture.js'
import { serve } from './serve.js'

if (!process.env.FLAWFORGE_PAGES) throw Error('Set FLAWFORGE_PAGES to the path of the test program')
const axe = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8')
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })

/** Runs `check` in front of a server that makes this mistake. */
async function start(mistake, port, check) {
  const own = 'http://127.0.0.1:' + port
  const server = spawn(process.env.FLAWFORGE_PAGES, ['-test.run', '^TestServePages$'], { env: { ...process.env, PAGES_PORT: String(port), PAGES_MISTAKE: mistake }, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] })
  const ended = once(server, 'exit')
  for (let log = ''; !log.includes('ready'); ) log += (await Promise.race([once(server.stdout, 'data'), ended.then(() => { throw Error('The server did not start: ' + log) })]))[0]
  server.stdout.resume()
  const pages = await serve(port + 1, own)
  const errors = []
  async function person(name) {
    const context = await browser.newContext({ viewport: { width: 1366, height: 768 } })
    assert.equal((await context.request.post(own + '/login', { headers: { origin: 'https://flawforge.example.org' }, form: { username: name, password: 'a passphrase for tests' }, maxRedirects: 0 })).status(), 302)
    const p = await context.newPage()
    p.setDefaultTimeout(12_000)
    p.on('pageerror', (e) => errors.push(e.message))
    await p.goto(pages.origin + '/overview')
    return p
  }
  let p
  try {
    await check(person, async (at, name) => {
      p = at
      for (const [width, height] of [[1366, 768], [390, 844]]) {
        await p.setViewportSize({ width, height })
        const wide = await p.evaluate(() => document.documentElement.scrollWidth - innerWidth)
        assert.ok(wide <= 1, `${name} at ${width}: wider than its place by ${wide}`)
        if (process.env.OUT) await p.screenshot({ path: `${process.env.OUT}/first-${name}-${width}.png` })
      }
      await p.setViewportSize({ width: 1366, height: 768 })
      await p.evaluate(axe)
      const found = await p.evaluate(() => globalThis.axe.run(document, { resultTypes: ['violations'] }).then((r) => r.violations.filter((v) => ['serious', 'critical'].includes(v.impact)).map((v) => v.id + ': ' + v.nodes[0].html.slice(0, 200))))
      assert.deepEqual(found, [], name)
    })
    assert.deepEqual(errors, [])
  } catch (e) {
    if (p) console.log('---', p.url(), (await p.locator('body').innerText().catch(() => '')).slice(0, 2000))
    throw e
  } finally {
    pages.close()
    server.stdin.end()
    await ended
  }
}

try {
  await start('password', offset + 4440, async (person, look) => {
    const p = await person('admin')
    const bar = p.locator('[data-slot=without-wazuh]')
    await bar.getByText('Wazuh refused the user name or the password (401).').waitFor()
    assert.match(await bar.innerText(), /Check INDEXER_USERNAME and INDEXER_PASSWORD\./)
    assert.equal(await p.getByText('Awaiting review').count(), 0, 'zeros are no good news')
    await look(p, 'password')
    // Everything that is no finding can be used: to correct something, to let others in, to connect another scanner.
    for (const [address, what] of [['/settings', 'Settings'], ['/settings/access', 'Accounts'], ['/scanners', 'Scanners'], ['/about', 'About'], ['/profile/password', 'Password']]) {
      await p.goto(new URL(address, p.url()).href)
      await p.locator('main h1').waitFor()
      assert.equal(await p.getByText('could not be loaded').count(), 0, what)
      assert.equal(await bar.count(), 1, what)
    }
    await p.goto(new URL('/overview', p.url()).href)
    await bar.waitFor()
    // Others learn that it is so, and no more.
    const reader = await person('reader')
    await reader.getByText('Wazuh cannot be read. Ask your administrator.').waitFor()
    assert.equal(await reader.locator('[data-action=try-wazuh]:enabled').count(), 0)
    assert.equal(await reader.getByText('INDEXER_').count(), 0)
    await look(reader, 'reader')
    // Still wrong, then corrected.
    await p.locator('[data-action=try-wazuh]').click()
    await p.locator('#toast', { hasText: 'Wazuh still cannot be read' }).waitFor()
    await p.locator('[data-action=try-wazuh]').click()
    await bar.waitFor({ state: 'detached' })
    await p.locator('[data-slot=figure], [data-slot=todo]').first().waitFor()
    assert.match(await p.locator('main').innerText(), /CVE-2026-0001/)
  })
  await start('reports', offset + 4442, async (person, look) => {
    const p = await person('admin')
    await p.getByText('You see only what other scanners report.').waitFor()
    assert.match(await p.locator('main').innerText(), /CVE-2026-0005/)
    await look(p, 'reports')
  })
  await start('update', offset + 4444, async (person, look) => {
    const at = () => 'http://127.0.0.1:' + (offset + 4444)
    const p = await person('admin')
    await p.getByRole('heading', { name: 'Wazuh cannot be read' }).waitFor()
    assert.equal((await fetch(new URL('/ready', at()))).status, 503, 'it does not take the place of one that works')
    await p.getByText('Check INDEXER_USERNAME and INDEXER_PASSWORD.').waitFor()
    await look(p, 'update')
    await p.getByRole('button', { name: 'Try now' }).click()
    await p.locator('#toast', { hasText: 'Wazuh still cannot be read' }).waitFor()
    await p.getByRole('button', { name: 'Try now' }).click()
    await p.locator('[data-slot=todo]').waitFor()
  })
  console.log('First start passed')
} finally {
  await browser.close()
}
