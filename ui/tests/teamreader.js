// Somebody who sees only the hosts of the own team: the pages that are there show nothing of others and ask for nothing
// that is refused, the others say why they are not there, and administrators see which rule gives a host to a team.
//   FLAWFORGE_BIN=<program> node tests/teamreader.js
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { chromium } from 'playwright-core'
import { withDemo } from './fixture.js'

const axe = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8')
/** No serious or critical finding for people with a screen reader or a keyboard. */
async function checkAxe(p, name) {
  await p.evaluate(axe)
  const found = await p.evaluate(async () => (await window.axe.run(document)).violations.filter((v) => ['serious', 'critical'].includes(v.impact)).map((v) => v.id + ' ' + v.nodes[0].html))
  assert.deepEqual(found, [], name)
}
const open = ['/overview', '/vulnerabilities', '/packages', '/hosts', '/configuration', '/plan', '/decisions', '/decisions/rules', '/decisions/expiring', '/decisions/approvals', '/decisions/my-teams', '/teams', '/about', '/profile', '/profile/appearance']
const closed = ['/scanners', '/scanners/reports', '/scanners/hand-in', '/tickets', '/reports', '/reports/summary', '/reports/fixes', '/reports/evidence', '/settings', '/settings/teams']

async function browse(port, extra, fn) {
  await withDemo(port, false, async (origin) => {
    const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
    try {
      const p = await browser.newPage({ viewport: { width: 1366, height: 850 } })
      p.setDefaultTimeout(8000)
      const wrong = []
      p.on('pageerror', (e) => wrong.push(e.message))
      // A list is asked for at once, before the page knows who asks.
      p.on('response', (r) => r.status() >= 400 && !r.url().includes('/api/v1/tickets?') && wrong.push(`${r.status()} ${r.url()}`))
      const go = async (address) => {
        await p.goto(origin + address)
        await p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
      }
      /** Nothing is wider than its place on a laptop and on a phone. With OUT, the pictures are kept there. */
      const look = async (name, part) => {
        for (const width of [1366, 390]) {
          await p.setViewportSize({ width, height: 850 })
          if (part) await p.locator(part).first().scrollIntoViewIfNeeded()
          assert.ok(await p.evaluate(() => document.documentElement.scrollWidth - innerWidth <= 1), `${name} is wider than ${width}`)
          if (process.env.OUT) await p.screenshot({ path: `${process.env.OUT}/${name}-${width}.png` })
        }
        await p.setViewportSize({ width: 1366, height: 850 })
      }
      await fn({ p, go, look, origin, get: async (at) => (await p.request.get(`${origin}/api/v1/${at}`)).json() })
      assert.deepEqual(wrong, [], 'errors and refused questions')
    } finally {
      await browser.close()
    }
  }, extra)
}

let others = []
await browse(4471, {}, async ({ p, go, look, get }) => {
  others = (await get('hosts?limit=500')).items.filter((h) => h.team !== 'Platform team').map((h) => h.name)
  await go('/settings/teams')
  const check = p.locator('[data-slot=team-check]')
  await check.locator('[data-rule]').first().waitFor()
  const { rules, without } = await get('settings/teams')
  assert.equal(await check.locator('[data-rule]').count(), rules.length + 1)
  assert.ok(await check.getByRole('link', { name: String(without), exact: true }).count(), 'the hosts without a team have a link')
  const word = await p.evaluate(async () => (await (await fetch('/api/v1/settings')).json()).values.teamReaderNotes)
  assert.equal(word, undefined, 'notes are hidden from team readers by default')
  await p.locator('[name=teamReaderNotes]').selectOption('shown')
  await p.getByRole('button', { name: 'Save settings' }).click()
  await p.waitForFunction(async () => (await (await fetch('/api/v1/settings')).json()).values.teamReaderNotes === 'shown')
  await look('settings-teams', '[data-slot=team-check]')
  await checkAxe(p, 'settings, teams')
})
assert.ok(others.length > 3, 'the demo has hosts of others')

await browse(4472, { DEMO_TEAM_READER: '1' }, async ({ p, go, look, get }) => {
  const { items } = await get('hosts?limit=500')
  assert.ok(items.length > 3 && !items.some((h) => others.includes(h.name)), 'the own hosts, and no others')
  const seen = async (at) => {
    const text = await p.locator('body').innerText()
    const found = others.find((name) => text.includes(name))
    assert.ok(!found, `${at} names ${found}`)
  }
  for (const at of open) {
    await go(at)
    await seen(at)
    assert.equal(await p.getByText('This page is not for your role.').count(), 0, at)
  }
  for (const at of closed) {
    await go(at)
    await p.getByText('This page is not for your role.').waitFor()
  }
  await look('not-for-role')
  await checkAxe(p, 'a page that is not for the role')
  await go('/overview')
  for (const name of ['Scanners', 'Tickets', 'Reports']) assert.equal(await p.locator('#side').getByRole('link', { name, exact: true }).count(), 0, name + ' is in the menu')
  assert.equal(await p.locator('[data-block=trend], [data-block=scanners]').count(), 0)
  await look('overview')
  await checkAxe(p, 'overview')
  await go('/hosts/' + encodeURIComponent(items.find((h) => h.total).id))
  await seen('the page of a host')
  await look('host')
  const [{ id }] = (await get('vulnerabilities')).items
  await go('/vulnerabilities/' + id)
  await p.locator('[data-slot=cve-panel] [data-slot=not-for-role]').waitFor()
  await seen('the panel of a CVE')
  await look('cve')
  await checkAxe(p, 'the panel of a CVE')
  for (const layout of ['dashboard', 'workbench']) {
    await p.request.put(new URL('/api/v1/me/appearance', p.url()).href, { data: { layout }, headers: { Origin: new URL(p.url()).origin } })
    await go('/overview')
    await seen(layout)
    assert.equal(await p.locator('[data-block=trend]').count(), 0, layout)
  }
})
console.log('Team readers passed')
