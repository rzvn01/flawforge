// An image across its versions, in front of a real server without Wazuh: a build every few days with the same flaw, a
// decision for any version, the filter for the newest ones, and what the pages say about figures that count twice.
// It starts like scanners.js: FLAWFORGE_PAGES=<file> node tests/versions.js
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { chromium } from 'playwright-core'
import { filter, offset, part } from './fixture.js'
import { serve } from './serve.js'

if (!process.env.FLAWFORGE_PAGES) throw Error('Set FLAWFORGE_PAGES to the path of the test program')
const axe = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8')
const web = 'registry.example.org/shop/web', api = 'registry.example.org/shop/a-service-with-a-name-that-is-long/backend'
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
      // Each flaw has a package of its own, and the list of packages shows when it is gone.
      Results: [{ Target: name, Class: 'os-pkgs', Type: 'debian', Packages: [{ Name: 'base', Version: '1' }, ...cves.map((id) => ({ Name: 'lib-' + id, Version: '3.0.1' }))], Vulnerabilities: cves.map((VulnerabilityID) => ({ VulnerabilityID, PkgName: 'lib-' + VulnerabilityID, InstalledVersion: '3.0.1', FixedVersion: '3.0.9', Severity: 'HIGH' })) }],
    }),
  ),
})

const port = offset + 4435
const own = 'http://127.0.0.1:' + port
const server = spawn(process.env.FLAWFORGE_PAGES, ['-test.run', '^TestServePages$'], { env: { ...process.env, PAGES_PORT: String(port) }, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] })
const ended = once(server, 'exit')
for (let log = ''; !log.includes('ready'); ) log += (await Promise.race([once(server.stdout, 'data'), ended.then(() => { throw Error('The server did not start: ' + log) })]))[0]
server.stdout.resume()
const pages = await serve(port + 1, own)
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
const errors = []
const context = await browser.newContext({ viewport: { width: 1366, height: 850 } })
assert.equal((await context.request.post(own + '/login', { headers: { origin: 'https://flawforge.example.org' }, form: { username: 'admin', password: 'a passphrase for tests' }, maxRedirects: 0 })).status(), 302)
const p = await context.newPage()
p.setDefaultTimeout(8000)
p.on('pageerror', (e) => errors.push(e.message))
const ready = () => p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
async function open(address) {
  await p.goto('about:blank')
  await p.goto(pages.origin + address)
  await ready()
}
const shot = (name) => process.env.OUT && p.screenshot({ path: `${process.env.OUT}/${name}.png` })
/** Nothing is wider than its place on a laptop, a tablet and a phone, and axe finds nothing serious in both themes. */
async function look(name) {
  for (const [width, height] of [[1366, 850], [950, 800], [390, 844]]) {
    await p.setViewportSize({ width, height })
    // The columns are fitted when the window is drawn again.
    await p.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(done)))))
    const wide = await p.evaluate(() => Math.max(document.documentElement.scrollWidth - innerWidth, ...[...document.querySelectorAll('[data-slot=table-scroll], #modal')].filter((e) => e.getClientRects().length).map((e) => e.scrollWidth - e.clientWidth)))
    assert.ok(wide <= 2, `${name} at ${width}: wider than its place by ${wide}`)
    await shot(`versions-${name}-${width}`)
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
const names = () => p.locator('#results tr[data-asset]').evaluateAll((all) => all.map((r) => r.dataset.name).sort())
const modal = p.locator('#modal')
const submit = (text) => modal.locator('button[type=submit]', { hasText: text }).click()
const told = (what) => p.locator('#toast', { hasText: what }).waitFor()

try {
  await hand(trivy(web + ':1.4.1', 50, ['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003']))
  await hand(trivy(web + ':1.4.2', 40, ['CVE-2026-0001', 'CVE-2026-0003', 'CVE-2026-0004']))
  await hand(trivy(web + ':latest', 40, ['CVE-2026-0001', 'CVE-2026-0003', 'CVE-2026-0004'], web + ':1.4.240'), trivy(api + ':1', 3, ['CVE-2026-0001']))

  // The figures say what they count twice, and the link shows the rest.
  await open('/overview')
  assert.match(await p.locator('[data-slot=repeats]').innerText(), /^Each version of an image counts\. 6 open findings, 6 past due, are on older versions or on other tags of the same build \(2 images\)\./)
  await look('overview')
  await p.locator('[data-slot=repeats] a').click()
  await p.waitForURL(/versions=newest/)
  await ready()
  assert.equal(await p.locator('[name=versions]').inputValue(), 'newest')
  assert.deepEqual(await p.locator('#results tr[data-cve]').evaluateAll((all) => all.map((r) => r.dataset.cve).sort()), ['CVE-2026-0001', 'CVE-2026-0003', 'CVE-2026-0004'])
  // The panel starts with the same images as the row.
  await p.locator('#results tr[data-cve="CVE-2026-0001"] a[data-row]').click()
  await p.locator('#hosts tr[data-asset], #hosts [data-review]').first().waitFor()
  assert.equal(await p.locator('#hosts [data-review]').count(), 2)

  await open('/hosts')
  assert.deepEqual(await names(), [api + ':1', web + ':1.4.1', web + ':1.4.2', web + ':latest'])
  await look('hosts')
  await filter(p, 'versions', 'newest')
  await p.waitForFunction(() => document.querySelectorAll('#results tr[data-asset]').length === 2)
  assert.deepEqual(await names(), [api + ':1', web + ':1.4.2'])

  // The page of an image has all of its versions, and what was fixed on the way.
  await p.locator(`#results tr[data-name="${web}:1.4.2"] a[data-row]`).click()
  await part(p, 'more')
  await p.locator('#versions [data-version]').first().waitFor()
  assert.equal(await p.locator('#versions [data-version]').count(), 3)
  assert.match(await p.locator(`#versions [data-version="image:${web}:1.4.1"]`).innerText(), /1\.4\.1\s+Older/)
  assert.match(await p.locator(`#versions [data-version="image:${web}:latest"]`).innerText(), /latest\s+Newest, same build/)
  await part(p, 'more')
  // What was gone before FlawForge knew the image has left with the new version. That is no fix.
  assert.match(await p.locator('#hostchanges summary').innerText(), /\(1\)/)
  if (!(await p.locator('#hostchanges').evaluate((x) => x.open))) await p.locator('#hostchanges summary').click()
  const left = await p.locator('#hostchanges').innerText()
  assert.match(left, /Gone with the new version/)
  assert.doesNotMatch(left.replace(/^Fixed and reopened.*$/m, ''), /Fixed/)
  await look('image')

  // One finding, for any version. It is chosen from the start, but a fix is in one build.
  await open('/vulnerabilities/CVE-2026-0001')
  await p.locator(`#hosts [data-review="image:${web}:1.4.2"]`).click()
  const applies = modal.locator('[name=versions]')
  await applies.waitFor()
  assert.equal(await applies.inputValue(), 'any')
  await modal.locator('[name=state]').selectOption('fixed')
  assert.equal(await applies.inputValue(), 'this')
  assert.equal(await applies.locator('option[value=any]').isDisabled(), true)
  await modal.locator('[name=state]').selectOption('not-affected')
  assert.equal(await applies.inputValue(), 'any')
  assert.match(await modal.locator('[name=expires]').inputValue(), /^\d{4}-/, 'it ends one day, unless somebody clears it')
  await submit('Preview impact')
  await modal.getByText('All 3 images will receive this decision, and every version that comes later.').waitFor()
  await look('review')
  await submit('Save decision')
  await told('Decision on CVE-2026-0001 saved')
  await hand(trivy(web + ':1.4.3', 0, ['CVE-2026-0001', 'CVE-2026-0003']), trivy(web + ':latest', 0, ['CVE-2026-0001', 'CVE-2026-0003'], web + ':1.4.30'))
  await open('/vulnerabilities/CVE-2026-0001')
  assert.equal(await p.locator('#hosts tr', { hasText: 'Not affected' }).count(), 4, 'the next version has it too')
  // The one of the other image is still open, and its name can be long.
  await p.locator(`#hosts [data-review="image:${api}:1"]`).click()
  await applies.waitFor()
  await look('review-long')
  await p.keyboard.press('Escape')

  // What the new build does not have any more is fixed once, for the image, and its page says so.
  await open(`/hosts/image:${web.replaceAll('/', '~1')}`)
  assert.match(await p.locator('h1').innerText(), /shop\/web:1\.4\.3$/)
  await part(p, 'more')
  assert.match(await p.locator('#hostchanges summary').innerText(), /\(2\)/)
  if (!(await p.locator('#hostchanges').evaluate((x) => x.open))) await p.locator('#hostchanges summary').click()
  const changes = (await p.locator('#hostchanges').innerText()).split('\n').slice(1).join(' ')
  assert.equal(changes.match(/Fixed/g)?.length, 1, 'one fix')
  assert.equal(changes.match(/Gone with the new version/g)?.length, 1, 'and what was gone before anybody knew the image')

  // It is a rule, with its image, and stays one when it is edited.
  await open('/decisions/rules')
  assert.match(await p.locator('#results tr[data-decision], #results tbody tr').first().innerText(), new RegExp(web.replaceAll('.', '\\.') + ', any version'))

  // Several findings of one version.
  await open(`/hosts/image:${web.replaceAll('/', '~1')}:1.4.3`)
  await p.locator('tr[data-cve="CVE-2026-0003"] input[type=checkbox]').check()
  await p.locator('[data-action=hbulk]').first().click()
  await applies.waitFor()
  assert.equal(await applies.inputValue(), 'any')
  await submit('Preview impact')
  await modal.getByText(`1 decision will be saved for any version of ${web}.`).waitFor()
  await look('several')
  await submit('Save 1 decision')
  await told('1 decision saved')
  await open('/vulnerabilities/CVE-2026-0003')
  assert.equal(await p.locator('#hosts tr', { hasText: 'Investigating' }).count(), 4)

  // The report for management says it too.
  await open('/reports/summary')
  assert.match(await p.locator('[data-slot=repeats]').innerText(), /Each version of an image counts\. .* \(3 images\)/)
  await look('report')

  assert.deepEqual(errors, [])
  console.log('Versions passed')
} catch (e) {
  console.log('---', p.url(), (await p.locator('body').innerText().catch(() => '')).slice(0, 2500))
  throw e
} finally {
  await browser.close()
  pages.close()
  server.stdin.end()
  await ended
}
