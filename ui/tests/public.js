// The public demo with two visitors in one browser, each with their own cookies, and a restart in between. The pages come
// from the program itself: FLAWFORGE_BIN=<program> node tests/public.js
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { chromium } from 'playwright-core'
import { offset } from './fixture.js'

const port = 4386 + offset
const origin = 'http://127.0.0.1:' + port
async function start() {
  const server = spawn(process.env.FLAWFORGE_BIN, {
    env: { ...process.env, MODE: 'demo', DEMO_ORIGIN: origin, PORT: String(port), METRICS_PORT: '0', DEMO_DB: '', BENCHMARK: '' },
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  let log = ''
  server.stdout.on('data', (d) => (log += d))
  while (!log.includes('FlawForge public demo')) await Promise.race([once(server.stdout, 'data'), once(server, 'exit').then(() => { throw Error('The demo did not start: ' + log) })])
  return { log: () => log, stop: () => (server.kill(), once(server, 'exit')) }
}

let demo = await start()
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
try {
  const errors = []
  async function visitor() {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } })
    const p = await context.newPage()
    p.setDefaultTimeout(8000)
    p.on('pageerror', (e) => errors.push(e.message))
    await p.goto(origin)
    await p.getByRole('heading', { name: 'Overview' }).waitFor()
    return p
  }
  const ready = (p) => p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
  async function open(p, address) {
    await p.goto('about:blank')
    await p.goto(origin + address)
    await ready(p)
  }
  const ann = await visitor()
  const bob = await visitor()

  // The line says what this is, on every page.
  assert.match(await ann.locator('[data-slot=demo]').innerText(), /Demo with made-up data\. Only you see your changes; they are deleted after an hour\.\s*Reset demo\s*flawforge\.org/)
  await ann.locator('[data-action=startover]').click()
  await ann.locator('#toast', { hasText: 'not changed anything yet' }).waitFor()

  // Ann decides on a host, writes a comment with a script in it, and puts up a notice.
  const cve = 'CVE-2021-44228'
  const evil = '<img src=x onerror="window.hacked=1"><script>window.hacked=1</script>'
  await open(ann, '/vulnerabilities/' + cve + '?state=needs-review')
  await ann.locator('#drawer [data-review]').first().click()
  await ann.locator('#modal [name=reason]').fill(evil)
  await ann.locator('#modal button[type=submit]').click()
  await ann.locator('#impact').waitFor()
  await ann.locator('#modal button[type=submit]').click()
  await ann.locator('#modal').waitFor({ state: 'detached' })
  await ann.locator('#toast', { hasText: /saved/i }).waitFor()
  const said = await ann.evaluate(async ({ cve, evil }) => {
    const send = (method, path, body) => fetch('/api/v1/' + path, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then((r) => r.status)
    return [await send('POST', 'vulnerabilities/' + cve + '/comments', { text: evil }), await send('PATCH', 'settings', { revision: 0, values: { owners: { 'g-ot': 'OT engineering', 'g-platform': 'Platform team', 'g-secops': 'Security operations', 'g-x': evil.replace(/[<>]/g, '') } } })]
  }, { cve, evil })
  assert.deepEqual(said, [201, 200])
  await open(ann, '/settings')
  await ann.locator('[name=notice]').fill('Only Ann reads this')
  await ann.getByRole('button', { name: 'Save settings' }).click()
  await ann.locator('[data-slot=notice]', { hasText: 'Only Ann reads this' }).waitFor()

  // A message is shown instead of sent.
  await ann.locator('[data-tabto=notifications]').click()
  await ann.locator('[data-test-mail=digest]').click()
  await ann.locator('[data-slot=ask] [name=email]').fill('ann@example.org')
  await ann.locator('[data-slot=ask] button[type=submit]').click()
  await ann.getByRole('heading', { name: 'Not sent: this is a demo' }).waitFor()
  assert.match(await ann.locator('[data-slot=ask]').innerText(), /would go to ann@example\.org/)
  await ann.locator('[data-slot=ask] button[type=submit]').click()
  await ann.locator('[data-tabto=access]').click()
  await ann.getByText('API tokens and accounts are off in this demo.').waitFor()

  // Scripts stay text, wherever Ann looks at them.
  await open(ann, '/vulnerabilities/' + cve)
  await ann.locator('#drawer').getByText('window.hacked=1', { exact: false }).first().waitFor({ state: 'attached' })
  assert.equal(await ann.evaluate(() => window.hacked), undefined)

  // Bob sees nothing of it, neither before nor after a change of his own.
  const seen = async (p) => {
    const found = []
    for (const path of ['summary', 'settings', 'views', 'vulnerabilities/' + cve + '/comments', 'vulnerabilities/' + cve, 'decisions?history=true', 'exports/audit-trail.csv', 'vulnerabilities/' + cve + '/tickets']) {
      const text = await p.evaluate((q) => fetch('/api/v1/' + q).then((r) => r.text()), path)
      if (/hacked|Only Ann/.test(text)) found.push(path)
    }
    return found
  }
  assert.ok((await seen(ann)).length >= 5, 'Ann sees her changes')
  assert.deepEqual(await seen(bob), [])
  await open(bob, '/vulnerabilities/' + cve + '?state=needs-review')
  await bob.locator('#tickets summary').click()
  await bob.locator('[data-slot=ticket-form] button[type=submit]').click()
  await bob.locator('#toast', { hasText: 'DEMO-1' }).waitFor()
  assert.deepEqual(await seen(bob), [])
  assert.equal(await bob.locator('[data-slot=notice]').count(), 0)
  assert.equal(await ann.evaluate(() => document.cookie), '', 'scripts cannot read the cookie')

  // Two tabs of Ann share her copy, and Reset demo in one of them reaches the other.
  const second = await ann.context().newPage()
  second.setDefaultTimeout(8000)
  await second.goto(origin + '/settings')
  await second.locator('[data-slot=notice]', { hasText: 'Only Ann reads this' }).waitFor()
  await ann.locator('#drawer').waitFor()
  await ann.keyboard.press('Escape')
  await ann.locator('#drawer').waitFor({ state: 'detached' })
  await ann.locator('[data-action=startover]').click()
  await ann.locator('[data-slot=ask] button[type=submit]').click()
  await ann.locator('#toast', { hasText: 'The demo has been reset.' }).waitFor()
  assert.equal(await ann.locator('[data-slot=notice]').count(), 0)
  assert.deepEqual(await seen(ann), [])
  await second.locator('[name=notice]').fill('Too late')
  await second.getByRole('button', { name: 'Save settings' }).click()
  await second.getByText('Your copy of the demo is gone', { exact: false }).first().waitFor()
  await second.locator('[data-slot=notice]').waitFor({ state: 'detached' })
  await second.getByRole('button', { name: 'Save settings' }).click()
  await second.locator('[data-slot=notice]', { hasText: 'Too late' }).waitFor()
  await second.close()

  // The demo is restarted while Bob has a page open: it says so and goes on.
  const log = demo.log()
  await demo.stop()
  demo = await start()
  // The page looks once a minute and when somebody comes back to it, but not twice within a second.
  const told = bob.locator('#toast', { hasText: 'This demo started fresh' })
  for (let i = 0; i < 20 && !(await told.isVisible()); i++) {
    await bob.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
    await bob.waitForTimeout(300)
  }
  assert.ok(await told.isVisible(), 'the page says that the demo started fresh')
  await bob.keyboard.press('Escape')
  await open(bob, '/tickets')
  await bob.getByText('No tickets yet').waitFor()
  await open(bob, '/settings')
  await bob.locator('[name=notice]').fill('Bob again')
  await bob.getByRole('button', { name: 'Save settings' }).click()
  await bob.locator('[data-slot=notice]', { hasText: 'Bob again' }).waitFor()

  // On a phone the line does not push anything off the page.
  await bob.setViewportSize({ width: 375, height: 700 })
  await open(bob, '/overview')
  assert.ok(await bob.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'no sideways scrolling')

  assert.ok(!/hacked|Only Ann|ann@example|DEMO-1|44228/.test(log), 'the log holds what a visitor typed or did')
  assert.deepEqual(errors, [])
  console.log('Public demo passed')
} finally {
  await browser.close()
  await demo.stop()
}
