// The package of evidence for an auditor: the page says what is in it for the chosen days, and the file has the numbers
// of the page. FLAWFORGE_BIN=<file> node tests/evidence.js
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { inflateRawSync } from 'node:zlib'
import { chromium } from 'playwright-core'
import { part, withDemo } from './fixture.js'

/** The files of a zip by their name, read from its directory at the end. */
function unzip(data) {
  const files = {}
  let at = data.readUInt32LE(data.lastIndexOf('PK\x05\x06', undefined, 'latin1') + 16)
  while (data.readUInt32LE(at) === 0x02014b50) {
    const [size, name, extra, comment, start] = [data.readUInt32LE(at + 20), data.readUInt16LE(at + 28), data.readUInt16LE(at + 30), data.readUInt16LE(at + 32), data.readUInt32LE(at + 42)]
    const from = start + 30 + data.readUInt16LE(start + 26) + data.readUInt16LE(start + 28)
    files[data.toString('utf8', at + 46, at + 46 + name).split('/')[1]] = inflateRawSync(data.subarray(from, from + size)).toString('utf8')
    at += 46 + name + extra + comment
  }
  return files
}

await withDemo(4436, false, async (origin) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  try {
    // Two reports about one host: the second one has the program repaired.
    const hand = async (version, cves) => {
      const found = cves.map((id) => ({ VulnerabilityID: id, PkgName: 'openssl', InstalledVersion: version, FixedVersion: '9', Severity: 'HIGH' }))
      const report = { SchemaVersion: 2, ArtifactName: 'training/shop:1', ArtifactType: 'container_image', Metadata: { OS: { Family: 'debian', Name: '12' }, ImageID: 'sha256:' + version }, Results: [{ Target: 'shop', Class: 'os-pkgs', Type: 'debian', Packages: [{ Name: 'openssl', Version: version }], Vulnerabilities: found }] }
      const r = await fetch(origin + '/api/v1/reports', { method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/octet-stream' }, body: JSON.stringify(report) })
      assert.equal(r.status, 200, await r.clone().text())
      return (await r.json()).assets[0].host
    }
    await hand('1', ['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003'])
    const host = await hand('9', ['CVE-2026-0004'])
    assert.equal((await (await fetch(origin + '/api/v1/hosts/' + encodeURIComponent(host) + '/report-changes')).json()).total, 2)
    const p = await (await browser.newContext({ viewport: { width: 1366, height: 768 }, acceptDownloads: true })).newPage()
    p.setDefaultTimeout(10_000)
    await p.goto(origin + '/hosts/' + encodeURIComponent(host))
    const brought = p.locator('#reportchanges')
    await p.locator('main h1').waitFor()
    await part(p, 'more')
    await brought.waitFor()
    if (!(await brought.evaluate((e) => e.open))) await brought.locator('summary').click() // open already behind a tab
    assert.match(await brought.innerText(), /1 new finding of Trivy\. 3 findings gone from the reports of Trivy[\s\S]*brought by Demo analyst[\s\S]*3 new findings of Trivy/)
    if (process.env.OUT) await brought.screenshot({ path: process.env.OUT + '/host-reports.png' })
    await p.goto(origin + '/reports')
    await p.getByRole('navigation', { name: 'Reports' }).getByRole('link', { name: 'Evidence' }).click()
    const about = p.locator('[data-slot=evidence]')
    await about.waitFor()
    await p.locator('[name=period]').selectOption('month')
    await p.waitForURL(/period=month/)
    await p.waitForFunction(() => !document.querySelector('main[aria-busy]'))
    const fixed = Number(/([\d,]+) were fixed/.exec(await about.innerText())[1].replace(',', ''))
    for (const [width, height] of [[1366, 768], [390, 844]]) {
      await p.setViewportSize({ width, height })
      assert.ok((await p.evaluate(() => document.documentElement.scrollWidth - innerWidth)) <= 1, 'wider than ' + width)
      if (process.env.OUT) await p.screenshot({ path: `${process.env.OUT}/evidence-${width}.png` })
    }
    const [file] = await Promise.all([p.waitForEvent('download'), p.locator('[data-action=evidence]').click()])
    assert.match(file.suggestedFilename(), /^flawforge-evidence-\d{4}-\d\d-01-to-\d{4}-\d\d-\d\d\.zip$/)
    const files = unzip(readFileSync(await file.path()))
    assert.deepEqual(Object.keys(files).sort(), ['SHA256SUMS.txt', 'access.csv', 'audit-trail.csv', 'decision-hosts.csv', 'decisions.csv', 'findings-closed.csv', 'findings-now.csv', 'index.html', 'rules.csv', 'scans.csv'])
    assert.equal(files['findings-closed.csv'].split('\r\n').filter((line) => /,Fixed,\d{4}-\d\d-\d\d,yes,/.test(line)).length, fixed, 'the page and the file count the same')
    const trail = await (await fetch(origin + '/api/v1/exports/audit-trail.csv')).text()
    assert.equal(trail.split('\r\n').filter((line) => line.includes(',Report changed findings,Demo analyst,')).length, 2)
    // The page in the file needs nothing else, on a screen, a phone and on paper.
    // It is opened apart, as from a disk: here it would be under the rules of our own pages.
    const errors = [], alone = await browser.newPage({ viewport: { width: 390, height: 844 } })
    alone.on('console', (m) => m.type() === 'error' && errors.push(m.text()))
    await alone.setContent(files['index.html'])
    assert.equal(await alone.getByRole('heading', { name: 'Evidence about vulnerabilities' }).count(), 1)
    assert.ok((await alone.evaluate(() => document.documentElement.scrollWidth - innerWidth)) <= 1, 'the page in the file is too wide for a phone')
    if (process.env.OUT) await alone.screenshot({ path: process.env.OUT + '/file-390.png' })
    assert.deepEqual(errors, [])
    console.log('Evidence passed')
  } finally {
    await browser.close()
  }
})
