// Ticket systems and tickets, in front of a real server without Wazuh and a stand-in for GitLab: an administrator sets a
// system up, an analyst makes tickets for a CVE and for a step of the plan, and the pages say what became of them. The
// server is the same test program as in connections.js.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import { chromium } from 'playwright-core'
import { offset } from './fixture.js'
import { serve } from './serve.js'

const axe = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8')
const port = offset + 4402
const own = 'http://127.0.0.1:' + port
const issues = []
const lab = createServer(async (req, res) => {
  let body = ''
  for await (const part of req) body += part
  const say = (status, value) => res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(value))
  if (req.headers['private-token'] !== 'token-of-the-configuration') return say(401, {})
  if (req.url === '/api/v4/projects/shop%2Fweb') return say(200, { id: 1, archived: false, issues_access_level: 'enabled' })
  if (req.method === 'POST') {
    issues.push(JSON.parse(body))
    return say(201, { iid: issues.length, web_url: `http://127.0.0.1:${port + 2}/shop/web/-/issues/${issues.length}` })
  }
  say(200, [])
}).listen(port + 2, '127.0.0.1')
await once(lab, 'listening')
const configured = [{ name: 'Lab', kind: 'gitlab', address: 'http://127.0.0.1:' + (port + 2), allowHTTP: true, project: 'shop/web', passwordEnv: 'TICKET_PAGES' }]
const scanners = [{ name: 'Main cluster', kind: 'toy-images', address: 'pages-main.example.org', passwordEnv: 'CONNECTION_PAGES', minutes: 30 }]
if (!process.env.FLAWFORGE_PAGES) throw Error('Set FLAWFORGE_PAGES to the path of the test program')
const server = spawn(process.env.FLAWFORGE_PAGES, ['-test.run', '^TestServePages$'], { env: { ...process.env, PAGES_PORT: String(port), PAGES_CONNECTIONS: JSON.stringify(scanners), PAGES_TICKETS: JSON.stringify(configured), PAGES_TEAMS: JSON.stringify({ 'g-web': 'Web team', 'g-ot': 'OT engineering' }) }, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] })
const ended = once(server, 'exit')
for (let log = ''; !log.includes('ready'); ) log += (await Promise.race([once(server.stdout, 'data'), ended.then(() => { throw Error('The server did not start: ' + log) })]))[0]
server.stdout.resume()
const pages = await serve(port + 1, own)
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
const errors = []
const answers = []
const shot = (p, name) => process.env.OUT && p.screenshot({ path: `${process.env.OUT}/${name}.png` })
async function signedIn(role, width = 1366, height = 900, theme = 'light') {
  const context = await browser.newContext({ viewport: { width, height }, colorScheme: theme })
  const r = await context.request.post(own + '/login', { headers: { origin: 'https://flawforge.example.org' }, form: { username: role, password: 'a passphrase for tests' }, maxRedirects: 0 })
  assert.equal(r.status(), 302, role + ' signs in')
  const p = await context.newPage()
  p.setDefaultTimeout(8000)
  p.on('pageerror', (e) => errors.push(e.message))
  p.on('response', async (r) => r.url().includes('/api/') && answers.push(await r.text().catch(() => '')))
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
const secret = 'typed-in-the-browser'

try {
  const admin = await signedIn('admin')
  const dialog = admin.locator('#modal')
  const told = (p, what) => p.locator('#toast', { hasText: what }).waitFor()
  const press = (what) => dialog.getByRole('button', { name: what, exact: true }).click()
  await open(admin, '/settings')
  await admin.locator('[data-tabto=ticket-systems]').click()
  assert.match(admin.url(), /\/settings\/ticket-systems$/)
  await admin.locator('[data-system=Lab][data-state=ok]').waitFor()
  await admin.locator('[data-check=Lab]').click()
  await admin.locator('[data-notes=Lab] [data-works=true]', { hasText: 'can read the issues of shop/web' }).waitFor()
  await accessible(admin, 'the list')
  await shot(admin, 'systems-1366')

  // A new one, with its fields: only what fits to the kind is asked.
  await admin.locator('[data-action=addsystem]').click()
  await dialog.locator('[name=kind]').selectOption('jira')
  assert.match(await dialog.getByRole('link', { name: 'How to prepare Jira Data Center' }).getAttribute('href'), /settings\.md#ticket-systems$/)
  assert.equal(await dialog.locator('[name=username], [name=minutes], [name=group]').count(), 0)
  await shot(admin, 'system-add-1366')
  await accessible(admin, 'the form')
  await dialog.locator('[name=name]').fill('Operations')
  await dialog.locator('[name=address]').fill('jira.nowhere.invalid')
  await dialog.locator('[name=password]').fill(secret)
  await dialog.locator('[name=project]').fill('OPS 1')
  await dialog.locator('[name=issueType]').fill('Task')
  await dialog.locator('[name=teams][value=g-web]').check()
  await press('Check the connection')
  await dialog.getByText('Project: must be the key of a project').waitFor()
  await dialog.locator('[name=project]').fill('OPS')
  await dialog.locator('[name=priorities]').fill('Critical: Highest\nHigh: High')
  await press('Check the connection')
  await dialog.locator('[data-slot=checked][data-works=false]').waitFor()
  await press('Add')
  await told(admin, 'Ticket system added')
  const row = admin.locator('[data-system]', { hasText: 'Operations' })
  await row.waitFor()
  assert.match(await row.innerText(), /Web team/)
  await admin.locator('[data-edit]', { hasText: 'Change' }).nth(1).click()
  assert.equal(await dialog.locator('[name=teams][value=g-web]').isChecked(), true)
  assert.equal(await dialog.locator('[name=password]').inputValue(), '')
  await press('Cancel')

  // One of the configuration follows it field by field.
  await admin.locator('[data-edit=Lab]').click()
  await dialog.locator('[data-slot=configured]').waitFor()
  await dialog.locator('[name=labels]').fill('security')
  await dialog.locator('[data-slot=overruled]', { hasText: 'the configuration says nothing' }).waitFor()
  await press('Save')
  await told(admin, 'Ticket system changed')
  await admin.getByText('with 1 change from this page').waitFor()

  // A ticket for a CVE. With two systems, there is a choice.
  const analyst = await signedIn('analyst')
  await open(analyst, '/vulnerabilities/CVE-2026-1001')
  await analyst.locator('#tickets summary').click()
  const form = analyst.locator('[data-slot=ticket-form]')
  await form.waitFor()
  assert.deepEqual(await form.locator('[name=system] option').allInnerTexts(), ['Lab', 'Operations'])
  assert.equal(await form.locator('[name=system]').inputValue(), 'Lab', 'the one for all teams')
  await form.locator('[name=title]').fill('Patch the shop')
  await form.locator('[type=submit]').click()
  await told(analyst, 'Ticket #1 created')
  await analyst.locator('#tickets summary', { hasText: 'Tickets (1)' }).waitFor()
  assert.equal(await analyst.locator('#tickets [data-slot=ticket-state]').innerText(), 'Open')
  assert.equal(issues[0].labels, 'security')
  await shot(analyst, 'cve-1366')

  // A ticket for a step: it leaves out what has one.
  await open(analyst, '/plan')
  await analyst.locator('tr[data-step]', { hasText: 'CVE-2026-1002' }).getByRole('button').first().click()
  await analyst.locator('[data-action=ticket]').click()
  const step = analyst.locator('#modal')
  await step.locator('[data-slot=step-ticket] [name=title]').waitFor()
  await accessible(analyst, 'the ticket for a step')
  await shot(analyst, 'step-1366')
  await step.locator('[name=system]').selectOption('Lab')
  await step.locator('[type=submit]').click()
  await told(analyst, 'Ticket #2 created for 1 image')
  assert.match(issues[1].description, /^Update `/)
  assert.match(issues[1].description, /This removes 1 finding/)
  await analyst.locator('[data-action=ticket]').click()
  await step.getByText('#2').waitFor()
  await step.locator('[name=system]').selectOption('Lab')
  await step.locator('[type=submit]').click()
  await step.getByText(/^Ticket #2 (was created for these hosts|is about this already)/).waitFor()
  await step.locator('[data-action=cancel]').click()
  await analyst.getByRole('button', { name: 'Close without saving' }).click().catch(() => undefined)

  // What became of them. Closed is not fixed.
  const ticket = (id, more) => ({ id, cve: 'CVE-2026-1001', pkg: 'nginx', system: 'jira', in: 'Jira', number: 'OPS-' + id, url: 'https://jira.example.org/browse/OPS-' + id, title: 'Patch the shop', team: 'all', teamName: 'All teams', actor: 'ana', name: 'Ana', at: '2026-12-21T10:00:00Z', count: 5, left: 3, ...more })
  const all = [
    ticket(1, { state: 'closed', word: 'Done' }), ticket(2, { state: 'open', word: 'In progress' }), ticket(3, { state: 'open', word: 'In review', left: 0, proven: 'no' }), ticket(4, { state: 'closed', word: 'Done', left: 0, proven: 'yes' }),
    ticket(5, { cve: '', update: 'nginx', findings: 12, state: 'gone' }), ticket(6, { state: 'unsure', number: '', url: undefined }), ticket(7, { state: 'lost', number: '', url: undefined }), ticket(8, { state: undefined, in: 'osTicket', number: '4711' }),
  ]
  const stub = (p) => p.route(/\/api\/v1\/(vulnerabilities\/[^/]+\/)?tickets(\?|$)/, (route) => (route.request().method() === 'GET' ? route.fulfill({ json: { items: all, total: all.length } }) : route.continue()))
  await stub(analyst)
  await open(analyst, '/tickets')
  const list = await analyst.locator('main').innerText()
  for (const text of ['Closed in Jira, still found on 3 hosts', 'In progress', 'None, not proven', 'All 5 done', 'Not in Jira any more, still found on 3 hosts', 'Not known yet whether Jira has it', 'Did not arrive in Jira', 'Update, 12 CVEs']) assert.ok(list.includes(text), text)
  assert.equal(await analyst.getByRole('link', { name: 'nginx', exact: true }).getAttribute('href'), '/plan?step=nginx')
  await accessible(analyst, 'the tickets')
  await shot(analyst, 'tickets-1366')
  await open(analyst, '/vulnerabilities/CVE-2026-1001')
  await analyst.locator('#tickets summary').click()
  await analyst.locator('#tickets').getByText('Closed in Jira, still found on 3 hosts').first().waitFor()
  await analyst.locator('#tickets').getByText('FlawForge cannot see whether 4711 is still open.').waitFor()
  assert.match(await form.locator('[type=submit]').innerText(), /Create a new ticket/)
  await shot(analyst, 'cve-closed-1366')

  // Removing one does not touch its tickets.
  await admin.locator('[data-edit]', { hasText: 'Change' }).nth(1).click()
  await press('Remove')
  await dialog.getByText('Its tickets stay there').waitFor()
  await press('Remove')
  await told(admin, 'Ticket system removed')
  await admin.waitForFunction(() => document.querySelectorAll('[data-system]').length === 1)

  // On a phone, in the dark, and for people who only read.
  const phone = await signedIn('admin', 390, 844, 'dark')
  await stub(phone)
  for (const [address, name] of [['/settings/ticket-systems', 'systems'], ['/tickets', 'tickets']]) {
    await open(phone, address)
    assert.ok((await wide(phone)) <= 2, name + ' fit on a phone')
    await accessible(phone, name + ' in the dark')
    await shot(phone, name + '-390-dark')
  }
  await open(phone, '/settings/ticket-systems')
  await phone.locator('[data-edit=Lab]').click()
  await phone.locator('#modal [name=labels]').waitFor()
  assert.ok((await wide(phone)) <= 2, 'the form fits on a phone')
  await shot(phone, 'system-390-dark')
  await open(phone, '/vulnerabilities/CVE-2026-1001')
  await phone.locator('#tickets summary').click()
  await phone.locator('#tickets').scrollIntoViewIfNeeded()
  await shot(phone, 'cve-390-dark')
  for (const role of ['analyst', 'reader']) {
    const p = await signedIn(role)
    const refused = await p.context().request.get(own + '/api/v1/ticket-systems').then((r) => r.status())
    assert.equal(refused, 403, role)
  }
  const reader = await signedIn('reader')
  await open(reader, '/plan')
  await reader.locator('tr[data-step] button').first().click()
  await reader.locator('[data-action=copystep]').waitFor()
  assert.equal(await reader.locator('[data-action=ticket]:enabled').count(), 0)
  assert.ok(!answers.some((a) => a.includes(secret) || a.includes('token-of-the-configuration')), 'no answer has a token')
  assert.deepEqual(errors, [])
  console.log('Tickets passed')
} catch (e) {
  for (const context of browser.contexts()) for (const p of context.pages()) console.log('---', p.url(), (await p.locator('dialog[open], body').last().innerText().catch(() => '')).slice(0, 1800))
  throw e
} finally {
  await browser.close()
  pages.close()
  lab.close()
  server.stdin.end()
  await ended
}
