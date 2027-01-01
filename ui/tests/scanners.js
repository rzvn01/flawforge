// Several scanners, in front of a real server without Wazuh and with a real sign-in: the first page of an empty
// installation, reports by hand and with a token, and what an administrator, an analyst and a reader can do.
// The server is a test of the Go program: go test -c -o <file> ./internal/server, then
// FLAWFORGE_PAGES=<file> node tests/scanners.js
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { gzipSync } from 'node:zlib'
import { chromium } from 'playwright-core'
import { filter, menu, offset, part } from './fixture.js'
import { serve } from './serve.js'

const image = 'registry.example.org/team/product/service:2026.12.23-build4711'
const minutesAgo = (n) => new Date(Date.now() - n * 60_000).toISOString()
const packageOf = (id) => (id.endsWith('-1003') ? 'curl' : id.startsWith('CVE-2026-20') ? 'zlib' : 'openssl')
const versionOf = (id) => '3.0.' + Number(id.slice(-1))
/**
 * A report of Trivy about an image, or about the files of a machine. A finding that is missing in the next one was only
 * repaired when the build is another one and the list shows that its package is gone. Without a list nobody can tell.
 */
function trivy(name, cves, at = 0, change = {}, { build = 0, list = true } = {}) {
  const found = (id, i) => ({ VulnerabilityID: id, PkgName: packageOf(id), InstalledVersion: versionOf(id), FixedVersion: '3.0.9, 3.1.1', Severity: id.startsWith('CVE-2026-20') ? 'LOW' : i ? 'HIGH' : 'CRITICAL', PkgPath: 'usr/lib/libssl.so.3', Title: 'A flaw', Description: 'A flaw in openssl.' })
  return JSON.stringify({
    SchemaVersion: 2,
    Trivy: { Version: '0.77.0' },
    CreatedAt: minutesAgo(at),
    ArtifactName: name,
    ArtifactType: 'container_image',
    Metadata: { OS: { Family: 'debian', Name: '12.8' }, RepoTags: [name], ...(build && { ImageID: 'sha256:' + String(build).repeat(64) }) },
    Results: [{ Target: name, Class: 'os-pkgs', Type: 'debian', ...(list && { Packages: cves.map((id) => ({ ID: `${packageOf(id)}@${versionOf(id)}`, Name: packageOf(id), Version: versionOf(id) })) }), Vulnerabilities: cves.map(found) }],
    ...change,
  })
}
const machine = (name, cves, at) => trivy(name, cves, at, { ArtifactType: 'filesystem', Metadata: { OS: { Family: 'debian', Name: '12.8' } } })
/** Of five days ago: a scan that is 30 days old is out of date. */
const greenbone = readFileSync(new URL('../../internal/report/testdata/greenbone.xml', import.meta.url), 'utf8').replaceAll('2026-12-01', minutesAgo(5 * 24 * 60).slice(0, 10))
const file = (name, text) => ({ name, mimeType: 'application/octet-stream', buffer: Buffer.from(text) })

if (!process.env.FLAWFORGE_PAGES) throw Error('Set FLAWFORGE_PAGES to the path of the test program')
const port = offset + 4395
const own = 'http://127.0.0.1:' + port
const server = spawn(process.env.FLAWFORGE_PAGES, ['-test.run', '^TestServePages$'], { env: { ...process.env, PAGES_PORT: String(port) }, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] })
const ended = once(server, 'exit')
for (let log = ''; !log.includes('ready'); ) log += (await Promise.race([once(server.stdout, 'data'), ended.then(() => { throw Error('The server did not start: ' + log) })]))[0]
server.stdout.resume()
const pages = await serve(port + 1, own)
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
const errors = []
const shot = (p, name) => process.env.OUT && p.screenshot({ path: `${process.env.OUT}/${name}.png` })
async function signedIn(role, width = 1440, height = 900, theme = 'light') {
  const context = await browser.newContext({ viewport: { width, height }, colorScheme: theme })
  const r = await context.request.post(own + '/login', { headers: { origin: 'https://flawforge.example.org' }, form: { username: role, password: 'a passphrase for tests' }, maxRedirects: 0 })
  assert.equal(r.status(), 302, role + ' signs in')
  const p = await context.newPage()
  p.setDefaultTimeout(8000)
  p.on('pageerror', (e) => errors.push(e.message))
  return p
}
const ready = (p) => p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
async function open(p, address) {
  // A panel that was just closed takes its step in the history away a moment later.
  await p.waitForFunction(() => document.querySelector('#drawer') || !/CVE-/.test(location.pathname + location.search))
  await p.goto('about:blank')
  await p.goto(pages.origin + address)
  await ready(p)
}
const text = (p) => p.locator('main').innerText()
const result = (p) => p.locator('[data-slot=results] [role=status]').innerText()
/** Hands files in with the button and waits until all are done. */
async function hand(p, ...files) {
  await p.locator('#reportfile').setInputFiles(files)
  await p.waitForFunction((n) => {
    const rows = [...document.querySelectorAll('[data-slot=file]')]
    return rows.length === n && rows.every((r) => ['done', 'failed'].includes(r.dataset.state))
  }, files.length)
  await ready(p)
}
const cells = (row) => row.locator('td').allInnerTexts()

try {
  // An empty installation: what to do, and Wazuh is only one of the scanners that can be connected.
  const admin = await signedIn('admin', 1366, 850)
  const reader = await signedIn('reader')
  await open(admin, '/overview')
  assert.equal(await admin.locator('h1').innerText(), 'Welcome to FlawForge')
  await shot(admin, 'first-page-without-wazuh-1366')
  assert.equal(await admin.locator('[data-action=sync]:enabled').count(), 0, 'nothing to sync')
  assert.equal(await admin.locator('#side a[href="/configuration"]').count(), 0)
  assert.match(await admin.locator('[data-slot=source]').innerText(), /No reports yet/)
  assert.doesNotMatch(await admin.locator('#rail').innerText(), /Wazuh/)
  assert.match(await admin.locator('[data-slot=first-steps]').innerText(), /Wazuh/)
  assert.doesNotMatch(await text(admin), /INDEXER_URL/)
  assert.match(await admin.locator('[data-slot=first-steps]').innerText(), /you can connect .*Greenbone/)
  assert.match(await admin.locator('[data-slot=command] code').first().innerText(), new RegExp(`^curl .*"${own}/api/v1/reports"$`))
  for (const page of ['/vulnerabilities', '/packages', '/hosts', '/teams', '/reports']) {
    await open(admin, page)
    await admin.locator('[data-slot=nothing-yet] a', { hasText: 'Upload a report' }).waitFor()
    assert.equal(await admin.locator('main table').count(), 0, page + ' has no empty table')
  }
  // Scanners is where the first connection is made.
  await open(admin, '/scanners')
  assert.match(await text(admin), /reads no scanner by itself yet/)
  assert.equal(await admin.locator('[data-action=addconnection]').count(), 1)
  assert.equal(await admin.locator('[data-slot=sources], [data-slot=reports]').count(), 0, 'no reports, no lists of them')
  assert.doesNotMatch(await text(admin), /not connected|Greenbone/)
  await open(reader, '/overview')
  assert.match(await text(reader), /not upload reports\. Ask an analyst/)
  assert.doesNotMatch(await reader.locator('[data-slot=first-steps]').innerText(), /can connect/)
  assert.equal(await reader.locator('#reportfile').count(), 0)
  assert.match(await reader.locator('#rail').textContent(), /Read only/)

  // The first report, from the first page. Its result stays when that page goes away.
  await open(admin, '/overview')
  await hand(admin, file('web.json', trivy(image, ['CVE-2026-1001', 'CVE-2026-1002', 'CVE-2026-1003'], 60, {}, { build: 1 })))
  assert.match(admin.url(), /\/scanners\/hand-in$/)
  assert.equal(await result(admin), '1 report imported.')
  assert.deepEqual((await cells(admin.locator('[data-slot=taken]'))).slice(1), ['Trivy', '3', '3', '0', '0'])

  // With one scanner and one kind the lists have nothing new.
  for (const page of ['/vulnerabilities', '/packages', '/hosts']) {
    await open(admin, page)
    assert.equal(await admin.locator('[name=scanner]:enabled, [name=kind]:enabled, [data-slot=found-by]').count(), 0, page)
  }
  assert.equal(await admin.locator('#results [data-slot=kind]').innerText(), 'Image')
  assert.doesNotMatch(await text(admin), /Wazuh/)

  // A newer report, an older one, one that is not complete, files that are no reports, and the end of all.
  await open(admin, '/scanners')
  await admin.locator('[data-action=handin]').click()
  await admin.locator('#reportfile').waitFor({ state: 'attached' })
  assert.match(admin.url(), /\/scanners\/hand-in$/)
  await hand(admin, file('newer.json.gz', gzipSync(trivy(image, ['CVE-2026-1001', 'CVE-2026-1002', 'CVE-2026-1004'], 30, {}, { build: 2 }))), file('older.json', trivy(image, ['CVE-2026-1001'], 90)), file('hosts.xml', greenbone), file('notes.txt', 'hello'))
  await shot(admin, 'upload-result-1366-light')
  assert.equal(await result(admin), '4 reports imported, 2 files not imported.')
  assert.deepEqual((await cells(admin.locator('[data-slot=taken]').first())).slice(1), ['Trivy', '3', '1', '1', '0'])
  assert.match(await admin.locator('[data-slot=file]', { hasText: 'older.json' }).innerText(), /Not imported\s+This report is from .* is newer/)
  assert.equal(await admin.getByRole('button', { name: 'Try again with older.json' }).count(), 0, 'sending it again changes nothing')
  assert.match(await admin.locator('[data-slot=why]', { hasText: 'could not sign in' }).innerText(), /^Greenbone could not sign in to this host with SMB, so it saw only/)
  // Files with several assets, of which one is refused.
  const two = greenbone.replace('08:20:00Z</end>', '08:50:00Z</end>').replace('08:21:00Z</end>', '07:21:00Z</end>')
  await hand(admin, file('again.xml', two))
  await admin.locator('[data-slot=file]', { hasText: 'Partly imported' }).waitFor()
  assert.equal(await admin.locator('[data-slot=why]', { hasText: 'Refused: This report is from' }).count(), 1)
  // Dropped beside the box, and with a name.
  await admin.locator('[name=name]').fill('db-main')
  await admin.locator('[name=group]').fill('Databases')
  await admin.evaluate((content) => {
    const data = new DataTransfer()
    data.items.add(new File([content], 'dropped.json'))
    for (const kind of ['dragover', 'drop']) document.querySelector('h1').dispatchEvent(new DragEvent(kind, { bubbles: true, cancelable: true, dataTransfer: data }))
  }, machine('/', ['CVE-2024-1003', 'CVE-2026-1009'], 20))
  await admin.locator('[data-slot=taken][data-name="db-main"]').waitFor()
  // A name fits one file only.
  await admin.locator('[name=name]').fill('x')
  await admin.locator('#reportfile').setInputFiles([file('a.json', '{}'), file('b.json', '{}')])
  await admin.getByText('A name fits one file only.').waitFor()
  // An upload that breaks off can be tried again, and one minute of rest is not an error.
  await admin.locator('[name=name]').fill('')
  await admin.route('**/api/v1/reports*', (r) => r.abort())
  await hand(admin, file('cut.json', trivy('registry.example.org/tools/git:1', ['CVE-2026-1001'], 10)))
  await admin.locator('[data-slot=why]', { hasText: 'interrupted' }).waitFor()
  await admin.unroute('**/api/v1/reports*')
  await admin.getByRole('button', { name: 'Try again with cut.json' }).click()
  await admin.locator('[data-slot=taken][data-name="registry.example.org/tools/git:1"]').waitFor()

  // Scanners: every source, every asset, search and filters.
  await open(admin, '/scanners')
  assert.deepEqual(await admin.locator('[data-scanner]').evaluateAll((all) => all.map((r) => r.dataset.scanner)), ['Greenbone', 'Trivy'])
  await admin.locator('[data-slot=tabs] a', { hasText: 'Reports' }).click()
  await admin.locator('[data-report]').first().waitFor()
  assert.match(admin.url(), /\/scanners\/reports$/)
  const rows = admin.locator('[data-report]')
  assert.equal(await rows.count(), 6)
  await filter(admin, 'scanner', 'Trivy')
  await admin.waitForFunction(() => document.querySelectorAll('[data-report]').length === 3)
  await admin.locator('[data-slot=search] input').fill('service')
  await admin.waitForFunction(() => document.querySelectorAll('[data-report]').length === 1)
  await admin.locator('[data-action=clear]').click()
  await admin.waitForFunction(() => document.querySelectorAll('[data-report]').length === 6)

  // The same machine under two names: join it, look at it, separate it.
  const change = (name) => admin.locator(`[data-report][data-name="${name}"] [data-change]`).click()
  const dialog = admin.locator('#modal')
  const told = (what) => admin.locator('#toast', { hasText: what }).waitFor()
  await change('db-main')
  assert.equal(await dialog.locator('[value=separate]').count(), 0, 'nothing to separate')
  await dialog.locator('button[type=submit]').click()
  await dialog.getByText('Choose what to do.').waitFor()
  await dialog.locator('[value=join]').check()
  await dialog.locator('[data-slot=targets] input[type=search]').fill('db-01')
  await dialog.locator('[data-slot=targets] label', { hasText: 'db-01.example.org' }).click()
  await shot(admin, 'join-1366')
  await dialog.locator('button[type=submit]', { hasText: 'Join' }).click()
  await told('Joined')
  const joined = admin.locator('[data-report][data-name="db-main"]')
  await joined.locator('td[title="db-01.example.org, also Greenbone"]').waitFor()
  await joined.locator('a[data-row]').click()
  await part(admin, 'more')
  await admin.locator('#reports').waitFor()
  await ready(admin)
  assert.equal(await admin.locator('#reports li[data-report]').count(), 2)
  assert.match(await admin.locator('[data-slot=facts]').innerText(), /Found by\s+Trivy and Greenbone|Found by\s+Greenbone and Trivy/)
  assert.doesNotMatch(await admin.locator('[data-slot=facts]').innerText(), /Agent/)
  assert.equal(await admin.locator('[data-slot=host-stale]').count(), 0, 'a scan without sign-in is no warning')
  assert.match(await admin.locator('#reports').innerText(), /could not sign in to this host with SMB, so it saw only/)
  // Who found it, the version there and the one that fixes it.
  await part(admin, 'cves')
  await admin.locator('tr[data-cve="CVE-2024-1003"] a[data-row]').first().click()
  await admin.locator('#drawer [data-versions]:visible').first().click()
  await admin.locator('#drawer [data-slot=installed] [data-action=copywhy]').waitFor()
  const versions = await admin.locator('#drawer [data-slot=installed]').innerText()
  for (const part of [/Found by\s*Trivy/, /Found by\s*Greenbone/, /Installed\s*3\.0\.3/, /Fixed in\s*3\.0\.9/, /Where\s*.*libssl/]) assert.match(versions, part)
  await admin.keyboard.press('Escape')
  await admin.locator('#drawer').waitFor({ state: 'detached' })
  await open(admin, '/scanners/reports')
  await change('db-main')
  await dialog.locator('[value=separate]').check()
  await dialog.locator('button[type=submit]', { hasText: 'Separate' }).click()
  await told('Separated')
  assert.equal(await joined.locator('td[title*="also Greenbone"]').count(), 0)
  // Remove, from the page of the host, which goes away with it.
  await admin.locator('[data-report][data-name="db-main"] a[data-row]').click()
  await part(admin, 'more')
  await admin.locator('#reports [data-change]').click()
  await dialog.locator('[value=remove]').check()
  await dialog.locator('button[type=submit]', { hasText: 'Remove' }).click()
  await told('Removed')
  assert.match(admin.url(), /\/scanners\/reports$/)
  assert.equal(await admin.locator('[data-report][data-name="db-main"]').count(), 0)

  // The filters of the lists, and what they lead to.
  await open(admin, '/vulnerabilities')
  await filter(admin, 'scanner', 'Greenbone')
  await admin.getByRole('heading', { name: 'Found by Greenbone' }).waitFor()
  const count = await admin.locator('#results tr[data-cve]').count()
  assert.equal(count, 4)
  await filter(admin, 'scanner', '')
  await filter(admin, 'kind', 'image')
  await admin.getByRole('heading', { name: 'Images' }).waitFor()
  await admin.locator('tr[data-cve="CVE-2026-1001"] a[data-row]').first().click()
  await admin.locator('#drawer', { hasText: 'on 2 images' }).waitFor()
  await admin.keyboard.press('Escape')
  await admin.locator('#drawer').waitFor({ state: 'detached' })
  await open(admin, '/hosts')
  assert.match(await text(admin), /3 hosts and 2 images from reports of/)
  await filter(admin, 'kind', 'image')
  await admin.waitForFunction(() => document.querySelectorAll('#results tr[data-asset]').length === 2)
  assert.deepEqual(await admin.locator('#results [data-slot=kind]').allInnerTexts(), ['Image', 'Image'])

  // A token for a script: it hands in reports and reads nothing.
  await open(admin, '/scanners/hand-in')
  await admin.getByRole('link', { name: 'Create an API token' }).click()
  await admin.locator('#tokens').waitFor()
  assert.equal(await admin.locator('[name=tokenkind]').inputValue(), 'reports')
  await admin.locator('#tokens [name=name]').fill('pipeline')
  await admin.getByRole('button', { name: 'Create token' }).click()
  const token = await admin.locator('[data-slot=shown-once] code').innerText()
  await admin.locator('#tokens tbody tr', { hasText: 'pipeline' }).locator('td', { hasText: 'Upload reports' }).last().waitFor()
  const script = { authorization: 'Bearer ' + token }
  const sent = await fetch(own + '/api/v1/reports', { method: 'POST', headers: script, body: trivy('registry.example.org/shop/api:2', ['CVE-2026-1001'], 5) })
  assert.equal(sent.status, 200)
  assert.equal((await fetch(own + '/api/v1/summary', { headers: script })).status, 403)
  await admin.waitForTimeout(1100)
  await open(admin, '/scanners/reports')
  assert.equal(await admin.locator('[data-report][data-name="registry.example.org/shop/api:2"]').count(), 1)

  // A reader sees everything and changes nothing. The server refuses it too.
  await open(reader, '/scanners/reports')
  assert.equal(await reader.locator('[data-report]').count(), 6)
  assert.equal(await reader.locator('[data-change]:enabled, [data-action=removeold]:enabled').count(), 0)
  await reader.locator('[data-action=handin]', { hasText: 'How to upload a report' }).click()
  await reader.getByText('Ask an administrator for an API token').waitFor()
  assert.equal(await reader.locator('#reportfile').count(), 0)
  const refused = await reader.evaluate(async () => {
    const send = (method, path, type, body) => fetch('/api/v1/' + path, { method, headers: { 'Content-Type': type }, body }).then((r) => r.status)
    return [await send('POST', 'reports', 'application/octet-stream', '{}'), await send('DELETE', 'assets', 'application/json', '{"ids":["1"]}')]
  })
  assert.deepEqual(refused, [403, 403])
  // An analyst hands in, and does not join or remove.
  const analyst = await signedIn('analyst')
  await open(analyst, '/scanners/hand-in')
  await hand(analyst, file('job.json', trivy('registry.example.org/shop/job:1', ['CVE-2026-1002'], 5)))
  assert.equal(await result(analyst), '1 report imported.')
  await menu(analyst, 'a[href="/scanners"]')
  await analyst.locator('[data-scanner=Trivy] a').first().click()
  await analyst.locator('[data-report]').first().waitFor()
  assert.match(analyst.url(), /scanner=Trivy&handed=yes$/)
  assert.equal(await analyst.locator('[data-change]:enabled').count(), 0)
  // The result is still there when somebody comes back to it.
  await analyst.locator('[data-action=handin]').click()
  await analyst.locator('[data-slot=taken]').waitFor()

  // The keyboard alone: from the list to a removed asset and back to the list.
  await open(admin, '/scanners/reports')
  await admin.locator('[data-report][data-name="registry.example.org/shop/job:1"] [data-change]').focus()
  await admin.keyboard.press('Enter')
  await dialog.locator('[value=join]').focus()
  await admin.keyboard.press('ArrowDown')
  assert.equal(await dialog.locator('[value=remove]').isChecked(), true)
  await admin.keyboard.press('Enter')
  await told('Removed')
  assert.equal(await admin.evaluate(() => document.activeElement.hasAttribute('data-change')), true, 'the keyboard is on the next row')

  // A report without a name: the same file goes again with one, and is not chosen anew.
  await open(admin, '/scanners/hand-in')
  await hand(admin, file('folder.json', machine('/', ['CVE-2026-1003'], 5)))
  assert.match(await admin.locator('[data-slot=file]').innerText(), /The report only says that the folder \/ was scanned\./)
  assert.doesNotMatch(await admin.locator('[data-slot=file]').innerText(), /\?name=/)
  await admin.locator('[name=again-name]').fill('build-host')
  await admin.locator('[name=again-group]').fill('Builders')
  await admin.locator('[data-slot=name-form] button[type=submit]').click()
  await admin.locator('[data-slot=taken][data-name="build-host"]').waitFor()
  await admin.getByText('1 report imported.').waitFor()

  // A report that looks filtered keeps what it leaves out, until the person says that it is really gone.
  const few = ['CVE-2026-1001', 'CVE-2026-1002', 'CVE-2026-1003', 'CVE-2026-1004', 'CVE-2026-1005']
  const small = Array.from({ length: 30 }, (_, i) => 'CVE-2026-20' + String(i).padStart(2, '0'))
  const shop = 'registry.example.org/shop/all:1'
  await hand(admin, file('all.json', trivy(shop, [...few, ...small], 4, {}, { build: 1, list: false })))
  await admin.locator('[data-slot=taken][data-name="' + shop + '"]').waitFor()
  await hand(admin, file('high.json', trivy(shop, few, 3, {}, { build: 2, list: false })))
  await admin.locator('[data-slot=why]', { hasText: '30 findings of the last report are not in it' }).waitFor()
  assert.doesNotMatch(await admin.locator('[data-slot=results]').innerText(), /\?complete/)
  await shot(admin, 'send-again-as-complete-1366')
  await admin.locator('[data-slot=taken] a').click()
  await admin.locator('[data-slot=host-stale]', { hasText: 'not complete' }).waitFor()
  assert.doesNotMatch(await text(admin), /\?complete/)
  await open(admin, '/scanners')
  await admin.locator('[data-action=handin]').click()
  await hand(admin, file('high.json', trivy(shop, few, 3, {}, { build: 2, list: false })))
  await admin.locator('[data-action=complete]').click()
  await admin.locator('[data-action=complete]').waitFor({ state: 'detached' })
  await admin.locator('[data-slot=file][data-state=done]').waitFor()
  assert.equal((await cells(admin.locator('[data-slot=taken]')))[4], '30', 'gone now')

  assert.deepEqual(errors, [])
  console.log('Scanners passed')
} catch (e) {
  // What the page showed when it went wrong.
  for (const context of browser.contexts()) for (const p of context.pages()) console.log('---', p.url(), (await p.locator('body').innerText().catch(() => '')).slice(0, 1500))
  throw e
} finally {
  await browser.close()
  pages.close()
  server.stdin.end()
  await ended
}
