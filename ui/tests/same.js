// Hosts that may be the same machine: what the pages ask when something contradicts, and what an administrator answers.
//   go test -c -o <file> ./internal/server, then FLAWFORGE_PAGES=<file> node tests/same.js
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { chromium } from 'playwright-core'
import { offset } from './fixture.js'
import { serve } from './serve.js'

if (!process.env.FLAWFORGE_PAGES) throw Error('Set FLAWFORGE_PAGES to the path of the test program')
const port = offset + 4595
const own = 'http://127.0.0.1:' + port
const server = spawn(process.env.FLAWFORGE_PAGES, ['-test.run', '^TestServePages$'], { env: { ...process.env, PAGES_PORT: String(port) }, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] })
const ended = once(server, 'exit')
for (let log = ''; !log.includes('ready'); ) log += (await Promise.race([once(server.stdout, 'data'), ended.then(() => { throw Error('The server did not start: ' + log) })]))[0]
server.stdout.resume()
const pages = await serve(port + 1, own)
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
const errors = [], origin = 'https://flawforge.example.org'
const report = (file) => readFileSync(new URL('../../internal/report/testdata/' + file, import.meta.url), 'utf8')
async function signedIn(role) {
  const context = await browser.newContext({ viewport: { width: 1366, height: 850 } })
  await context.request.post(own + '/login', { headers: { origin }, form: { username: role, password: 'a passphrase for tests' }, maxRedirects: 0 })
  const p = await context.newPage()
  p.setDefaultTimeout(8000)
  p.on('pageerror', (e) => errors.push(e.message))
  return p
}
async function open(p, address) {
  await p.goto('about:blank')
  await p.goto(pages.origin + address)
  await p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
}
async function look(p, name) {
  for (const width of [1366, 390]) {
    await p.setViewportSize({ width, height: 850 })
    assert.ok(await p.evaluate(() => document.documentElement.scrollWidth - innerWidth <= 1), `${name} is wider than ${width}`)
    if (process.env.OUT) await p.screenshot({ path: `${process.env.OUT}/${name}-${width}.png` })
  }
  await p.setViewportSize({ width: 1366, height: 850 })
}
const question = (p) => p.locator('[data-slot=perhaps-the-same]')

try {
  const admin = await signedIn('admin'), reader = await signedIn('reader')
  const hand = async (name, text) => {
    await open(admin, '/scanners/hand-in')
    await admin.locator('#reportfile').setInputFiles([{ name, mimeType: 'application/octet-stream', buffer: Buffer.from(text) }])
    await admin.locator('[data-slot=file][data-state=done]').waitFor()
  }
  await hand('scan.nessus', report('scan.nessus')) // web-01.example.org at 192.0.2.10
  await hand('greenbone.xml', report('greenbone.xml').replaceAll('192.0.2.10', '192.0.2.77').replaceAll('web-01.example.org', 'web-01'))

  await open(admin, '/scanners/reports')
  await admin.locator('[data-action=perhaps]').click()
  await admin.waitForURL(/perhaps=yes/)
  await admin.locator('[data-report][data-name=web-01]').waitFor()
  await admin.waitForFunction(() => document.querySelectorAll('[data-report]').length === 1) // the list without the filter is there until the new one comes
  await look(admin, 'reports')

  // Both hosts say it, and somebody who may only read can use no button.
  for (const [name, mine, other] of [['web-01', 77, 10], ['web-01.example.org', 10, 77]]) {
    await open(reader, '/hosts/host:' + name)
    assert.match(await question(reader).innerText(), new RegExp(`may be the same machine as web-01.*this one has the address 192.0.2.${mine} and the other 192.0.2.${other}\\.`))
    assert.equal(await question(reader).getByRole('button', { disabled: false }).count(), 0)
  }
  await open(admin, '/hosts/host:web-01')
  await look(admin, 'host')

  // With the keyboard, one press joins them and leads to the host that stays.
  await question(admin).getByRole('button', { name: 'Join them' }).focus()
  await admin.keyboard.press('Enter')
  await admin.waitForURL(/web-01\.example\.org/)
  await question(admin).waitFor({ state: 'detached' })
  assert.equal(await admin.locator('#reports [data-report]').count(), 2)
  await look(admin, 'host-joined')
  await open(admin, '/scanners/reports')
  assert.equal(await admin.locator('[data-action=perhaps]').innerText(), 'Possible duplicate host (0)')
  assert.equal(await admin.locator('[data-action=perhaps]').isDisabled(), true)
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
  pages.close()
  server.stdin.end()
  server.kill()
}
console.log('Hosts that may be the same passed')
