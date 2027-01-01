// Several Wazuh servers: their rows on Scanners, what the page of a host says about them, and what removing one means.
// It starts like connections.js: FLAWFORGE_PAGES=<file> node tests/servers.js
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { chromium } from 'playwright-core'
import { offset } from './fixture.js'
import { serve } from './serve.js'

const axe = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8')
const port = offset + 4461
const own = 'http://127.0.0.1:' + port
if (!process.env.FLAWFORGE_PAGES) throw Error('Set FLAWFORGE_PAGES to the path of the test program')
const server = spawn(process.env.FLAWFORGE_PAGES, ['-test.run', '^TestServePages$'], { env: { ...process.env, PAGES_PORT: String(port), PAGES_SERVERS: '1' }, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] })
const ended = once(server, 'exit')
for (let log = ''; !log.includes('ready'); ) log += (await Promise.race([once(server.stdout, 'data'), ended.then(() => { throw Error('The server did not start: ' + log) })]))[0]
server.stdout.resume()
const pages = await serve(port + 1, own)
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
const errors = []
const shot = (p, name) => process.env.OUT && p.screenshot({ path: `${process.env.OUT}/${name}.png`, fullPage: true })
async function signedIn(role, width = 1440, height = 900, theme = 'light') {
  const context = await browser.newContext({ viewport: { width, height }, colorScheme: theme })
  const r = await context.request.post(own + '/login', { headers: { origin: 'https://flawforge.example.org' }, form: { username: role, password: 'a passphrase for tests' }, maxRedirects: 0 })
  assert.equal(r.status(), 302, role + ' signs in')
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
async function accessible(p, what) {
  await p.evaluate(axe)
  const found = await p.evaluate(() => globalThis.axe.run(document, { resultTypes: ['violations'] }))
  assert.deepEqual(found.violations.filter((v) => ['serious', 'critical'].includes(v.impact)).map((v) => v.id + ' ' + v.nodes.map((n) => n.target).join(' ')), [], what)
}
const wide = (p) => p.evaluate(() => Math.max(document.documentElement.scrollWidth - innerWidth, ...[...document.querySelectorAll('dialog[open], [data-slot=table-scroll]')].map((e) => e.scrollWidth - e.clientWidth)))

try {
  const admin = await signedIn('admin')
  await open(admin, '/scanners')
  const row = (name) => admin.locator(`[data-connection="${name}"]`)
  const notes = (name) => admin.locator(`[data-notes="${name}"]`)
  await row('Old plant').waitFor()
  assert.equal(await admin.locator('[data-connection]').count(), 3)
  // Each has its own numbers and its own state.
  for (const [name, state, hosts] of [['wazuh', 'ok', '3'], ['Branch office', 'ok', '3'], ['Old plant', 'problem', '2']]) {
    assert.equal(await row(name).getAttribute('data-state'), state, name)
    assert.equal((await row(name).locator('td').nth(-2).innerText()).trim(), hosts, name)
  }
  assert.match(await notes('Old plant').innerText(), /Nothing answers at .+Its findings stay as they were read last/s)
  // Each says which Wazuh it is, and version 5 how far it was tried.
  assert.match(await notes('wazuh').innerText(), /^Wazuh 4\.$/m)
  assert.match(await notes('Branch office').innerText(), /^Wazuh 5, agents up to 5\.0\.0\.$[^]*tested only with a simulator/m)
  // The first one stands in the configuration only; the others are connections like the rest.
  assert.equal(await notes('wazuh').getByRole('button', { name: /Change|Check/ }).count(), 0)
  assert.equal(await notes('Branch office').getByRole('button', { name: 'Change Branch office' }).count(), 1)
  await accessible(admin, 'the list')
  await shot(admin, 'scanners-1440')

  // Another one: the form says that it is one more.
  await admin.locator('[data-action=addconnection]').click()
  const dialog = admin.locator('#modal')
  await dialog.locator('[name=kind]').selectOption('wazuh')
  await dialog.getByText('Reads a Wazuh server').waitFor()
  await dialog.locator('[name=name]').fill('Harbour')
  await dialog.locator('[name=address]').fill('https://wazuh.example.org:9200')
  await dialog.locator('[name=username]').fill('reader')
  await dialog.locator('[name=password]').fill('typed-in-the-browser')
  await shot(admin, 'add-server-1440')
  await dialog.getByRole('button', { name: 'Add', exact: true }).click()
  await dialog.getByText('this is the first server, which is read already').waitFor()
  await accessible(admin, 'the form')
  // The Wazuh API is a second part with an account of its own.
  await dialog.locator('[name=address]').fill('https://harbour.example.org:9200')
  await dialog.locator('#connection-more > summary').click()
  await dialog.locator('[name=dashboard]').fill('https://wazuh.example.org')
  await dialog.locator('[name=apiAddress]').fill('https://manager.example.org:55000')
  await dialog.locator('[name=apiUsername]').fill('checks')
  await dialog.getByRole('button', { name: 'Add', exact: true }).click()
  await dialog.getByText('Password of the Wazuh API is needed.').waitFor()
  assert.equal(await admin.evaluate(() => document.activeElement.name), 'apiPassword')
  await accessible(admin, 'the form with the second part')
  await shot(admin, 'add-server-api-1440')
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()

  // The host with two agents is there once. The pages of hosts name the servers, and say when one is away.
  await open(admin, '/hosts?q=laptop')
  assert.equal(await admin.locator('main tbody tr:has(a[href*="/hosts/"])').count(), 1, 'one machine')
  const list = await (await admin.context().request.get(own + '/api/v1/hosts?limit=50')).json()
  const id = (name) => list.items.find((h) => h.name === name).id
  const fact = async (name) => (await open(admin, '/hosts/' + encodeURIComponent(id(name))), admin.locator('[data-slot=facts]').innerText())
  assert.match(await fact('laptop-of-both'), /Wazuh servers\s+Wazuh and Branch office/)
  await shot(admin, 'host-of-two-1440')
  assert.match(await fact('press-0001'), /Wazuh server\s+Old plant\s+Agent ID\s+\d{3}\s/)
  await admin.getByText('The Wazuh server Old plant cannot be read').first().waitFor()
  await shot(admin, 'host-of-one-that-is-away-1440')
  assert.match(await fact('web-01'), /Wazuh server\s+Wazuh\s/)

  // On a phone, dark, and for somebody who cannot change anything.
  const phone = await signedIn('reader', 390, 844, 'dark')
  await open(phone, '/scanners')
  await phone.locator('[data-connection="Old plant"]').waitFor()
  assert.equal(await wide(phone), 0, 'nothing is wider than the phone')
  assert.doesNotMatch(await phone.locator('main').innerText(), /wazuh-plant|wazuh-branch/, 'no addresses for readers')
  await accessible(phone, 'the list on a phone')
  await shot(phone, 'scanners-390-dark')
  await open(phone, '/hosts/' + encodeURIComponent(id('laptop-of-both')))
  assert.equal(await wide(phone), 0)
  await shot(phone, 'host-of-two-390-dark')
  assert.deepEqual(errors, [])
  console.log('Several Wazuh servers passed')
} finally {
  await browser.close()
  pages.close()
  server.stdin.end()
  await ended
}
