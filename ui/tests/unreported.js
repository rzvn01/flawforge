// What nobody reports any more without a proof: its number on the overview, the lists, the question on the page of an
// image, one decision for many of them, undo, and what happens when it is reported again.
// It starts like scanners.js: FLAWFORGE_PAGES=<file> node tests/unreported.js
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
const web = 'registry.example.org/shop/web:1', api = 'registry.example.org/shop/a-service-with-a-name-that-is-long/backend:1'
const daysAgo = (n) => new Date(Date.now() - n * 86_400_000).toISOString()
/** A report of Trivy about a build that was made and scanned so many days ago. */
const trivy = (name, days, cves, id = name + days) => ({
  name: name.replace(/\W/g, '-') + '.json',
  mimeType: 'application/octet-stream',
  buffer: Buffer.from(
    JSON.stringify({
      Trivy: { Version: '0.77.0' },
      CreatedAt: daysAgo(days),
      ArtifactName: name,
      ArtifactType: 'container_image',
      Metadata: { OS: { Family: 'debian', Name: '12.8' }, RepoTags: [name], ImageID: 'sha256:' + Buffer.from(id).toString('hex'), ImageConfig: { created: days ? daysAgo(days + 0.1) : new Date(Date.now() + 1000).toISOString() } },
      Results: [{ Target: name, Class: 'os-pkgs', Type: 'debian', Vulnerabilities: cves.map((VulnerabilityID) => ({ VulnerabilityID, PkgName: 'package-' + VulnerabilityID.slice(-2), InstalledVersion: '3.0.1', FixedVersion: '3.0.9', Severity: 'HIGH' })) }],
    }),
  ),
})

async function start(port, env) {
  const own = 'http://127.0.0.1:' + port
  const server = spawn(process.env.FLAWFORGE_PAGES, ['-test.run', '^TestServePages$'], { env: { ...process.env, ...env, PAGES_PORT: String(port) }, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] })
  const ended = once(server, 'exit')
  for (let log = ''; !log.includes('ready'); ) log += (await Promise.race([once(server.stdout, 'data'), ended.then(() => { throw Error('The server did not start: ' + log) })]))[0]
  server.stdout.resume()
  const pages = await serve(port + 1, own)
  const signIn = async (context) => assert.equal((await context.request.post(own + '/login', { headers: { origin: 'https://flawforge.example.org' }, form: { username: 'admin', password: 'a passphrase for tests' }, maxRedirects: 0 })).status(), 302)
  return { own, pages, signIn, end: async () => (pages.close(), server.stdin.end(), await ended) }
}
let site = await start(offset + 4438)
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
const errors = []
const context = await browser.newContext({ viewport: { width: 1366, height: 850 } })
await site.signIn(context)
const p = await context.newPage()
p.setDefaultTimeout(8000)
p.on('pageerror', (e) => errors.push(e.message))
const ready = () => p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
async function open(address) {
  await p.goto('about:blank')
  await p.goto(site.pages.origin + address)
  await ready()
}
const shot = (name) => process.env.OUT && p.screenshot({ path: `${process.env.OUT}/${name}.png` })
/** Nothing is wider than its place on a laptop, a tablet and a phone, and axe finds nothing serious in both themes. */
async function look(name) {
  for (const [width, height] of [[1366, 850], [950, 800], [390, 844]]) {
    await p.setViewportSize({ width, height })
    await p.waitForTimeout(200) // the columns get their new widths right after the window
    const wide = await p.evaluate(() => Math.max(document.documentElement.scrollWidth - innerWidth, ...[...document.querySelectorAll('[data-slot=table-scroll], #modal')].filter((e) => e.getClientRects().length).map((e) => e.scrollWidth - e.clientWidth)))
    assert.ok(wide <= 2, `${name} at ${width}: wider than its place by ${wide}`)
    await shot(`unreported-${name}-${width}`)
  }
  await p.setViewportSize({ width: 1366, height: 850 })
  await p.evaluate(axe)
  for (const theme of ['light', 'dark']) {
    await p.evaluate((name) => (document.documentElement.dataset.theme = name), theme)
    const found = await p.evaluate(() => globalThis.axe.run(document, { resultTypes: ['violations'] }).then((r) => r.violations.filter((v) => ['serious', 'critical'].includes(v.impact)).map((v) => v.id + ': ' + v.nodes[0].html.slice(0, 200))))
    assert.deepEqual(found, [], `${name}, ${theme}`)
  }
  await p.evaluate(() => (document.documentElement.dataset.theme = 'light'))
}
async function hand(...files) {
  await open('/scanners/hand-in')
  await p.locator('#reportfile').setInputFiles(files)
  await p.waitForFunction((n) => document.querySelectorAll('[data-slot=file][data-state=done]').length === n, files.length)
}
const modal = p.locator('#modal')
const submit = (text) => modal.locator('button[type=submit]', { hasText: text }).click()
const told = (what) => p.locator('#toast', { hasText: what }).waitFor()

const cve = (n) => 'CVE-2026-' + String(n).padStart(4, '0')
const cves = (...all) => all.map(cve)
const shown = () => p.locator('#results tr[data-cve]').evaluateAll((all) => all.map((r) => r.dataset.cve).sort())

try {
  // Nearly everything is gone from one image. Of the other, two are gone although it is the same build.
  await hand(trivy(web, 50, cves(1, 2, 3, 4, 5, 6, 7, 8)), trivy(api, 20, cves(1, 9, 10)))
  await open('/overview')
  assert.equal(await p.getByText('no longer reported').count(), 0, 'nothing is said while there is nothing')
  await hand(trivy(web, 1, cves(8)), trivy(api, 2, cves(1), api + 20))

  await open('/overview')
  const line = p.locator('[data-slot=todo-line]', { hasText: 'no longer reported' })
  assert.match(await line.innerText(), /^9\s+findings no longer reported$/)
  await look('overview')
  await line.click()
  await p.waitForURL(/unreported=yes/)
  await ready()
  assert.deepEqual(await shown(), cves(1, 2, 3, 4, 5, 6, 7, 9, 10))
  assert.match(await p.locator('#rowcount').innerText(), /9 CVEs, 9 findings/)
  await look('list')

  await open('/hosts?unreported=yes')
  assert.equal(await p.locator('#results tr[data-asset]').count(), 2)
  await look('hosts')

  // The page of the image asks whether what is gone all at once is really gone.
  await p.locator(`#results tr[data-name="${web}"] a[data-row]`).click()
  await p.locator('[data-action=confirm-gone]').waitFor()
  assert.match(await p.locator('[data-slot=unreported]').innerText(), /7 open findings on this image are no longer reported, but nothing proves a fix\. So much was gone at once that Trivy may have left it out\./)
  // The day is what counts, so all of it is there on a laptop.
  const cell = p.locator('#results tr[data-cve="CVE-2026-0001"] [data-slot=decision]')
  assert.match(await cell.innerText(), /^Not in Trivy since \d+ \w{3} \d{4}$/)
  assert.ok(await cell.evaluate((e) => e.scrollWidth <= e.clientWidth), 'the day is cut')
  await look('image')
  await p.locator('[data-action=confirm-gone]').click()
  await modal.waitFor()
  await modal.locator('[name=reason]').fill('The packages were removed')
  await submit('Preview impact')
  await modal.getByText('7 findings of 7 CVEs will be closed. This does not count as fixed.').waitFor()
  await look('confirm')
  await submit('Save 7 decisions')
  await told('7 decisions saved')
  await p.locator('[data-slot=unreported]').waitFor({ state: 'detached' })
  assert.equal(await p.locator('#results tr', { hasText: 'Verified as removed' }).count(), 7)
  await look('confirmed')
  await p.locator('#toast button', { hasText: 'Undo' }).click()
  await p.locator('[data-action=confirm-gone]').waitFor()

  // All that is left, from the list. Then one is reported again.
  await open('/vulnerabilities?state=open&unreported=yes')
  await p.locator('[data-action=check-lost]').click()
  await submit('Preview impact')
  await submit('Save 9 decisions')
  await told('9 decisions saved')
  await p.getByText('No matching records').waitFor()
  await hand(trivy(web, 0, cves(2, 8)))
  await open('/vulnerabilities/' + cve(2))
  await p.locator('#hosts [data-review]').first().waitFor()
  assert.match(await p.locator('#hosts').innerText(), /Awaiting review/)
  await open('/vulnerabilities/' + cve(9))
  await p.locator('#hosts [data-review]').first().click()
  await modal.locator('[name=state]').waitFor()
  assert.equal(await modal.locator('[name=state]').inputValue(), 'no-longer-reported')
  await p.keyboard.press('Escape')
  await open('/vulnerabilities/' + cve(8))
  await p.locator('#hosts [data-review]').first().click()
  assert.equal(await modal.locator('[name=state] option[value=no-longer-reported]').count(), 0, 'not for what is reported')
  await p.keyboard.press('Escape')
  await open('/decisions')
  await look('decisions')

  // Programs that are missing in the lists of Windows hosts: they are found by this reason, and closed in one step.
  await site.end()
  site = await start(offset + 4438, { PAGES_WINDOWS: '1' })
  await context.clearCookies()
  await site.signIn(context)
  const programs = async (what) => assert.equal((await context.request.get(site.own + '/test/look?programs=' + what)).status(), 200)
  const reason = p.locator('[data-facet=why]')
  await open('/vulnerabilities?state=open')
  assert.match(await reason.innerText(), /^Program not in the list\s+0$/, 'nothing is missing')
  assert.equal(await reason.isDisabled(), true)
  await programs('gone')
  await open('/vulnerabilities?state=open')
  assert.match(await reason.innerText(), /^Program not in the list\s+4$/)
  await reason.click()
  await p.waitForURL(/why=only-while-signed-in/)
  await ready()
  assert.deepEqual(await shown(), cves(1, 2))
  assert.match(await p.locator('#rowcount').innerText(), /2 CVEs, 4 findings/)
  assert.match(await p.locator('main h1').innerText(), /Program not in the list/)
  assert.match(await p.locator('[data-drop=why]').innerText(), /^Program not in the list/)
  assert.match(await p.locator('[data-slot=unreported]').innerText(), /^These programs are no longer in the lists of their hosts, but that does not show that they were removed: Wazuh can lose a part of a list/)
  await look('missing')
  // The page of a CVE names the hosts, the program and the day.
  await open('/vulnerabilities/' + cve(1))
  const missing = p.locator('#hosts [data-slot=decision][title*="Example Reader has not been in the list of programs since"]')
  await missing.first().waitFor()
  assert.equal(await missing.count(), 2)
  await open('/vulnerabilities?state=open&why=only-while-signed-in')
  await p.locator('[data-action=check-lost]').click()
  await submit('Preview impact')
  await modal.getByText('4 findings of 2 CVEs will be closed. This does not count as fixed.').waitFor()
  await submit('Save 2 decisions')
  await told('2 decisions saved')
  await reason.locator('b', { hasText: /^0$/ }).waitFor()
  // On the first of the two hosts, somebody signs in, and the program is there as it was.
  await programs('there&host=1')
  await open('/vulnerabilities?state=open&unreported=yes')
  assert.deepEqual(await shown(), cves(1, 2))
  assert.match(await p.locator('#rowcount').innerText(), /2 CVEs, 2 findings/)
  await open('/vulnerabilities/' + cve(1))
  const states = p.locator('#hosts [data-slot=decision]')
  await states.first().waitFor()
  assert.deepEqual((await states.allInnerTexts()).map((t) => /^(Awaiting review|Verified as removed|Not in Wazuh)/.exec(t)[0]).sort(), ['Awaiting review', 'Not in Wazuh', 'Verified as removed'])

  assert.deepEqual(errors, [])
  console.log('Unreported passed')
} catch (e) {
  console.log('---', p.url(), (await p.locator('body').innerText().catch(() => '')).slice(0, 2500))
  throw e
} finally {
  await browser.close()
  await site.end()
}
