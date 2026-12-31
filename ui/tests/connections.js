// The connections to scanners, in front of a real server without Wazuh: an administrator adds, checks, changes, pauses
// and removes them, overrules one of the configuration, and nobody ever sees a password again. The server is the same
// test program as in scanners.js, with sources that are made up.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { chromium } from 'playwright-core'
import { offset } from './fixture.js'
import { serve } from './serve.js'

const axe = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8')
const port = offset + 4397
const own = 'http://127.0.0.1:' + port
const configured = [{ name: 'Main cluster', kind: 'toy-images', address: 'pages-main.example.org', passwordEnv: 'CONNECTION_PAGES', minutes: 30 }]
if (!process.env.FLAWFORGE_PAGES) throw Error('Set FLAWFORGE_PAGES to the path of the test program')
const server = spawn(process.env.FLAWFORGE_PAGES, ['-test.run', '^TestServePages$'], { env: { ...process.env, PAGES_PORT: String(port), PAGES_CONNECTIONS: JSON.stringify(configured) }, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] })
const ended = once(server, 'exit')
for (let log = ''; !log.includes('ready'); ) log += (await Promise.race([once(server.stdout, 'data'), ended.then(() => { throw Error('The server did not start: ' + log) })]))[0]
server.stdout.resume()
const pages = await serve(port + 1, own)
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
const errors = []
const answers = []
const shot = (p, name) => process.env.OUT && p.screenshot({ path: `${process.env.OUT}/${name}.png` })
async function signedIn(role, width = 1440, height = 900, theme = 'light') {
  const context = await browser.newContext({ viewport: { width, height }, colorScheme: theme })
  const r = await context.request.post(own + '/login', { headers: { origin: 'https://flawforge.example.org' }, form: { username: role, password: 'a passphrase for tests' }, maxRedirects: 0 })
  assert.equal(r.status(), 302, role + ' signs in')
  const p = await context.newPage()
  p.setDefaultTimeout(8000)
  p.on('pageerror', (e) => errors.push(e.message))
  p.on('response', async (r) => r.url().includes('/api/') && answers.push(await r.text().catch(() => '')))
  return p
}
const ready = (p) => p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
async function open(p, address) {
  await p.goto('about:blank')
  await p.goto(pages.origin + address)
  await ready(p)
}
async function accessible(p, what) {
  await p.evaluate(axe)
  const found = await p.evaluate(() => globalThis.axe.run(document, { resultTypes: ['violations'] }))
  assert.deepEqual(found.violations.filter((v) => ['serious', 'critical'].includes(v.impact)).map((v) => v.id + ' ' + v.nodes.map((n) => n.target).join(' ')), [], what)
}
const wide = (p) => p.evaluate(() => Math.max(document.documentElement.scrollWidth - innerWidth, ...[...document.querySelectorAll('dialog[open], [data-slot=table-scroll]')].map((e) => e.scrollWidth - e.clientWidth)))
const secret = 'typed-in-the-browser'

try {
  const admin = await signedIn('admin')
  const row = (name) => admin.locator('[data-connection]', { hasText: name })
  const notes = async (name) => admin.locator(`[data-notes="${await row(name).getAttribute('data-connection')}"]`)
  const dialog = admin.locator('#modal')
  const told = (what) => admin.locator('#toast', { hasText: what }).waitFor()
  const press = (what) => dialog.getByRole('button', { name: what, exact: true }).click()
  await open(admin, '/scanners')
  await admin.locator('[data-connection][data-state=ok]', { hasText: 'Main cluster' }).waitFor()
  assert.match(await (await notes('Main cluster')).innerText(), /Fetch now/)
  assert.match(await admin.locator('[data-slot=source]').innerText(), /^Synced \d\d:\d\d$/)
  assert.equal(await admin.locator('[data-action=sync]').count(), 1, 'Sync is there without Wazuh')
  assert.doesNotMatch(await admin.locator('main').innerText(), /Greenbone|not connected|How to connect/, 'only what is connected')
  await accessible(admin, 'the list')

  // A new one: what is wrong comes before anything is saved.
  await admin.locator('[data-action=addconnection]').click()
  // What else there is stands here: a sentence and the way to its instructions.
  await dialog.locator('[name=kind]').selectOption('greenbone')
  assert.match(await dialog.getByRole('link', { name: 'How to prepare Greenbone' }).getAttribute('href'), /#greenbone$/)
  // Those that nobody has tried on the real product say so.
  for (const kind of ['defender', 'insightvm', 'qualys', 'fleet', 'crowdstrike']) {
    await dialog.locator('[name=kind]').selectOption(kind)
    await dialog.getByText('It was tried against a stand-in made after the documentation, and not against the real product yet.').waitFor()
    await accessible(admin, kind)
    await shot(admin, `connection-${kind}-1440`)
  }
  await dialog.locator('[name=kind]').selectOption('toy-images')
  await dialog.locator('[name=name]').fill('Second cluster')
  await dialog.locator('[name=address]').fill('http://pages-broken.example.org')
  await dialog.locator('[name=password]').fill(secret)
  await press('Check the connection')
  await dialog.getByText(/Address: must begin with https/).waitFor()
  await dialog.locator('[name=address]').fill('pages-broken.example.org')
  await press('Check the connection')
  await dialog.locator('[data-slot=checked][data-works=false]', { hasText: 'is not trusted. Under More, fill in "Own CA"' }).waitFor()
  await shot(admin, 'connection-add-1440')
  await dialog.locator('#connection-more summary').click()
  await accessible(admin, 'the form')
  await dialog.locator('[name=address]').fill('pages-second.example.org')
  await press('Check the connection')
  await dialog.locator('[data-slot=checked][data-works=true]').waitFor()
  await press('Add')
  await told('Connection added')
  await admin.locator('[data-connection][data-state=ok]', { hasText: 'Second cluster' }).waitFor()
  assert.equal(await admin.locator('[data-connection]').count(), 2)

  // The stored password is not in the form, and goes nowhere else.
  await admin.locator('[data-edit]', { hasText: 'Change' }).nth(1).click()
  await dialog.getByText(/^Set on .* by The admin\. It cannot be shown\./).waitFor()
  assert.equal(await dialog.locator('[name=password]').inputValue(), '')
  await dialog.locator('[name=address]').fill('pages-other.example.org')
  await dialog.getByText('You changed where it goes.').waitFor()
  await press('Check the connection')
  await dialog.getByText('Type the password again').waitFor()
  await dialog.locator('[name=password]').fill(secret)
  await dialog.locator('[name=address]').fill('pages-broken.example.org')
  await press('Save')
  await told('Connection changed')
  await admin.locator('[data-connection][data-state=problem]', { hasText: 'Second cluster' }).waitFor()
  assert.match(await (await notes('Second cluster')).innerText(), /not trusted\. Under More, fill in "Own CA"/)
  await admin.locator('[data-slot=source]', { hasText: 'Second cluster could not be read since' }).waitFor()
  await shot(admin, 'connections-problem-1440')
  await open(admin, '/overview')
  await admin.locator('[data-slot=todo-line]', { hasText: 'Second cluster could not be read' }).click()
  await ready(admin)
  assert.match(admin.url(), /\/scanners$/)

  // One of the configuration: a change counts here only, and there is a way back.
  const change = () => admin.locator('[data-edit="Main cluster"]').click()
  await change()
  await dialog.locator('[data-slot=configured]').waitFor()
  assert.equal(await dialog.locator('[data-action=remove], [name=name]').count(), 0)
  await dialog.locator('[name=minutes]').fill('45')
  await dialog.locator('[data-slot=overruled]', { hasText: 'the configuration says 30' }).waitFor()
  await press('Save')
  await told('Connection changed')
  await admin.getByText('with 1 change from this page').waitFor()
  await change()
  await dialog.locator('[data-slot=overruled]', { hasText: /Changed here on .* by The admin; the configuration says 30/ }).waitFor()
  await shot(admin, 'connection-overruled-1440')
  await accessible(admin, 'an overruled one')
  await press('Everything back to the configuration')
  await told('Back to the configuration')
  await change()
  assert.equal(await dialog.locator('[name=minutes]').inputValue(), '30')
  await press('Pause')
  await told('Paused')
  await admin.locator('[data-connection="Main cluster"][data-state=paused]').waitFor()
  assert.equal(await admin.locator('[data-fetch="Main cluster"]:enabled').count(), 0)
  await change()
  await press('Go on')
  await told('Goes on')

  // Removing asks what happens with the findings.
  await admin.locator('[data-edit]', { hasText: 'Change' }).nth(1).click()
  await press('Remove')
  await press('Remove')
  await dialog.getByText('Choose what happens with its findings.').waitFor()
  await dialog.locator('[value=forget]').check()
  await press('Remove')
  await told('Connection removed')
  await admin.waitForFunction(() => document.querySelectorAll('[data-connection]').length === 1)

  // On a phone, in the dark, and for people who only read.
  const phone = await signedIn('admin', 390, 844, 'dark')
  await open(phone, '/scanners')
  assert.ok((await wide(phone)) <= 2, 'the list fits on a phone')
  await phone.locator('[data-edit="Main cluster"]').click()
  await phone.locator('#modal [name=minutes]').waitFor()
  assert.ok((await wide(phone)) <= 2, 'the form fits on a phone')
  await accessible(phone, 'the form in the dark')
  await shot(phone, 'connection-390-dark')
  await phone.goto('about:blank')
  await open(phone, '/scanners')
  await phone.locator('[data-action=addconnection]').click()
  await phone.locator('#modal [name=kind]').selectOption('defender')
  await phone.locator('#modal [name=tenant]').waitFor()
  assert.ok((await wide(phone)) <= 2, 'the form of Defender fits on a phone')
  await accessible(phone, 'the form of Defender in the dark')
  await shot(phone, 'connection-defender-390-dark')
  for (const role of ['analyst', 'reader']) {
    const p = await signedIn(role)
    await open(p, '/scanners')
    await p.locator('[data-connection="Main cluster"]').waitFor()
    assert.equal(await p.locator('[data-edit]:enabled, [data-fetch]:enabled, [data-check]:enabled, [data-action=addconnection]:enabled').count(), 0, role)
    assert.doesNotMatch(await p.locator('main').innerText(), /Greenbone|not connected|How to connect/, role)
    assert.doesNotMatch(await p.locator('main').innerText(), /pages-main/, 'the address is for administrators')
    const refused = await p.evaluate(async () => {
      const send = (method, path) => fetch('/api/v1/connections' + path, { method, headers: { 'Content-Type': 'application/json' }, body: method === 'GET' ? undefined : '{}' }).then((r) => r.status)
      return [await send('GET', '/Main%20cluster'), await send('POST', ''), await send('PATCH', '/Main%20cluster'), await send('DELETE', '/Main%20cluster'), await send('POST', '/check'), await send('POST', '/Main%20cluster/fetch')]
    })
    assert.deepEqual(refused, [403, 403, 403, 403, 403, 403], role)
  }
  assert.ok(answers.length > 20)
  assert.ok(!answers.some((a) => a.includes(secret) || a.includes('of-the-configuration')), 'no answer has a password')
  assert.deepEqual(errors, [])
  console.log('Connections passed')
} catch (e) {
  for (const context of browser.contexts()) for (const p of context.pages()) console.log('---', p.url(), (await p.locator('dialog[open], body').last().innerText().catch(() => '')).slice(0, 1800))
  throw e
} finally {
  await browser.close()
  pages.close()
  server.stdin.end()
  await ended
}
