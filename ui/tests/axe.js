// Accessibility of every page and dialog in every look, light and dark, checked with axe-core: no serious or critical
// finding, and in high contrast 7 to 1 for every text. LOOKS=quiet,blue chooses some of the looks.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { chromium } from 'playwright-core'
import { wazuhAlone } from './answers.js'
import { withDemo } from './fixture.js'

const axe = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8')
const cve = async (p) => {
  await p.locator('#results tr[data-cve] a[data-row]').first().click()
  await p.locator('[data-slot=cve-info]').waitFor()
}
const looks = (process.env.LOOKS || 'flawforge,blue,contrast,quiet').split(',')
const pages = {
  Overview: '/overview',
  Vulnerabilities: '/vulnerabilities?state=needs-review',
  'CVE panel': ['/vulnerabilities?state=needs-review', cve],
  'decision form': ['/vulnerabilities?state=needs-review', async (p) => (await cve(p), p.locator('#hosts [data-review]').first().click())],
  'rule form': ['/vulnerabilities?state=needs-review', async (p) => (await cve(p), p.locator('[data-action=rule]').click())],
  Packages: '/packages',
  'Patch plan': '/plan',
  'Patch plan, open': ['/plan?step=Chromium', (p) => p.locator('#step-details tr[data-asset]').first().waitFor()],
  'Patch plan, decide': ['/plan?step=Chromium', (p) => p.locator('[data-action=mark]').click()],
  Hosts: '/hosts',
  Host: '/hosts/demo-19',
  Image: '/hosts/image:registry.example.org~1shop~1web:3.4.1',
  Scanners: '/scanners',
  'Scanners, reports': '/scanners/reports',
  'Scanners, Wazuh alone': ['/scanners', (p) => p.locator('[data-connection]').waitFor(), wazuhAlone],
  'Add a connection': ['/scanners', (p) => p.locator('[data-action=addconnection]').click().then(() => p.locator('#modal [name=kind]').waitFor()), wazuhAlone],
  'change an asset': ['/scanners/reports', (p) => p.locator('[data-change]').first().click().then(() => p.locator('#modal [value=join]').check())],
  'hand in a report': ['/scanners/hand-in', (p) => p.locator('#make-report summary').click()],
  'installed versions': ['/vulnerabilities?state=needs-review', async (p) => (await cve(p), await p.locator('#drawer [data-versions]:visible').first().click(), p.locator('[data-action=copywhy]').waitFor())],
  Configuration: '/configuration',
  OtherResults: '/other-results',
  check: ['/configuration', (p) => p.locator('tr[data-sca] button').first().click()],
  Decisions: '/decisions',
  'export menu': ['/decisions', (p) => p.getByText('More exports').click()],
  revoke: ['/decisions', (p) => p.locator('[data-revoke]').first().click()],
  Rules: '/decisions/rules',
  Expiring: '/decisions/expiring',
  Approvals: '/decisions/approvals',
  'My teams': '/decisions/my-teams',
  Tickets: '/tickets',
  Reports: '/reports',
  Fixes: '/reports/fixes?change=fixed',
  Evidence: '/reports/evidence',
  Summary: '/reports/summary',
  Teams: '/teams',
  Team: '/teams/g-ot',
  ...Object.fromEntries(['', '/teams', '/host-facts', '/notifications', '/appearance', '/access', '/history'].map((tab) => ['Settings' + tab, '/settings' + tab])),
  Profile: '/profile',
  Appearance: '/profile/appearance',
  Password: '/profile/password',
  About: '/about',
  'user menu': ['/overview', (p) => p.locator('[data-slot=user-button]').click()],
}

await withDemo(4388, false, async (origin, server) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  const serious = [],
    smaller = new Map()
  try {
    for (const [look, theme] of looks.flatMap((look) => [[look, 'dark'], [look, 'light']])) {
      await fetch(server + '/api/v1/me/appearance', { method: 'PUT', headers: { 'Content-Type': 'application/json', origin: server }, body: JSON.stringify({ look, mode: theme }) }).then((r) => assert.equal(r.status, 200))
      for (const [name, page] of Object.entries(pages)) {
        const [address, act, before] = [page].flat()
        const p = await browser.newPage({ viewport: { width: 1905, height: 950 } })
        p.setDefaultTimeout(8000)
        await before?.(p)
        await p.goto(origin + address)
        await p.locator('#boot').waitFor({ state: 'detached' })
        await p.locator('main h1').waitFor()
        await p.waitForLoadState('networkidle')
        await act?.(p)
        await p.waitForTimeout(250)
        await p.evaluate(axe)
        const { violations } = await p.evaluate((enhanced) => window.axe.run(document, { resultTypes: ['violations'], rules: { 'color-contrast-enhanced': { enabled: enhanced } } }), look === 'contrast')
        for (const { id, impact, help, nodes } of violations)
          if (['serious', 'critical'].includes(impact)) serious.push(`${name}, ${look}, ${theme}: ${id}, ${help}, ${nodes.length} times: ${nodes[0].html.slice(0, 160)} ${nodes[0].any[0]?.message ?? ''}`)
          else smaller.set(id, `${impact}: ${id}, ${help} (${name}) ${nodes[0].html.slice(0, 100)}`)
        await p.close()
      }
    }
  } finally {
    await browser.close()
  }
  for (const line of smaller.values()) console.log(line)
  assert.deepEqual(serious, [])
  console.log(`Accessibility passed: ${Object.keys(pages).length} pages and dialogs in ${looks.length} looks, light and dark`)
})
