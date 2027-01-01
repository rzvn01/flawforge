// Every page at every width of a window, with the long names and large numbers of a real installation (see answers.js):
// no table is wider than its place, no number, no severity and no mark for known exploited is ever cut, the address at the end of a host name stays
// in sight, and other text that is cut has its full text in a title. Names of pages as arguments choose some of them.
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { large, largeWhy, wazuhAlone } from './answers.js'
import { offset, withDemo } from './fixture.js'
import { serve } from './serve.js'

const cve = (p) => p.locator('#results tr[data-cve] a[data-row]').first().click().then(() => p.locator('#drawer [data-slot=cve-info]').waitFor())
const versions = (p) => cve(p).then(() => p.locator('#drawer [data-versions]:visible').first().click()).then(() => p.locator('[data-action=copywhy]').waitFor())
const pages = {
  Overview: '/overview',
  Vulnerabilities: '/vulnerabilities?state=needs-review',
  'CVE panel': ['/vulnerabilities?state=needs-review', cve],
  'Installed versions': ['/vulnerabilities?state=needs-review', versions, largeWhy],
  Packages: '/packages',
  'Patch plan': '/plan?take=20',
  'Patch plan, open': ['/plan?step=Chromium', (p) => p.locator('#step-details tr[data-asset]').first().waitFor()],
  Hosts: '/hosts',
  Host: '/hosts/demo-17',
  Image: '/hosts/image:registry.example.org~1shop~1web:3.4.1',
  Scanners: '/scanners',
  'Scanners, reports': '/scanners/reports',
  'Scanners, Wazuh alone': ['/scanners', (p) => p.locator('[data-connection]').waitFor(), wazuhAlone],
  'Add a connection': ['/scanners', (p) => p.locator('[data-action=addconnection]').click().then(() => p.locator('#modal [name=kind]').waitFor()), wazuhAlone],
  'Change an asset': ['/scanners/reports', (p) => p.locator('[data-change]').first().click().then(() => p.locator('#modal [value=join]').check())],
  'Hand in': ['/scanners/hand-in', (p) => p.locator('#make-report summary').click()],
  Configuration: '/configuration',
  OtherResults: '/other-results',
  Check: ['/configuration', (p) => p.locator('#results tbody tr button').first().click().then(() => p.locator('[data-slot=check]').waitFor())],
  Decisions: '/decisions',
  Expiring: '/decisions/expiring',
  Approvals: '/decisions/approvals',
  'My teams': '/decisions/my-teams',
  Tickets: '/tickets',
  Reports: '/reports',
  Fixes: '/reports/fixes',
  Evidence: '/reports/evidence?period=dates&from=2026-11-01&to=2026-12-01',
  Summary: '/reports/summary',
  'Summary of two dates': '/reports/summary?period=dates&from=' + new Date(Date.now() - 9 * 86400000).toISOString().slice(0, 10) + '&to=' + new Date().toISOString().slice(0, 10),
  Teams: '/teams',
  Team: '/teams/g-ot',
  Settings: '/settings',
  Access: '/settings/access',
  'Appearance for all': '/settings/appearance',
  Appearance: '/profile/appearance',
  About: '/about',
}
const wanted = process.argv.slice(2)

function look() {
  const severities = ['Critical', 'High', 'Medium', 'Low', 'Unknown']
  const root = [...document.querySelectorAll('dialog[open]')].at(-1) ?? document.body
  const found = []
  const wide = Math.max(document.documentElement.scrollWidth - innerWidth, ...[...root.querySelectorAll('[data-slot=table-scroll]')].filter((e) => e.getClientRects().length).map((e) => e.scrollWidth - e.clientWidth))
  if (wide > 2) found.push('wider than its place by ' + wide)
  // The bar of keys in the Workbench has its place at the edge of the window.
  for (const e of root.querySelectorAll('[data-slot=decide] button')) if (e.getClientRects().length && e.getBoundingClientRect().right > innerWidth) found.push('outside of the window: ' + (e.innerText.trim() || e.dataset.action))
  const texts = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
  const range = document.createRange()
  while (texts.nextNode()) {
    const text = texts.currentNode.data.trim()
    const el = texts.currentNode.parentElement
    if (!text || !el.getClientRects().length || el.closest('.sr-only, select, script, details:not([open])')) continue
    range.selectNodeContents(texts.currentNode)
    const end = range.getBoundingClientRect()
    if (!end.width || getComputedStyle(el).position === 'absolute') continue
    // The text ends where something around it hides the rest. Only places that hide count, not those that scroll.
    let limit = Infinity
    let low = Infinity
    let dots = 0
    for (let box = el; box && box !== root; box = box.parentElement) {
      if (getComputedStyle(box).overflowX !== 'hidden') continue
      const place = box.getBoundingClientRect()
      // With "…" the text ends before the space at the edge, and the "…" takes the place of the last characters.
      const style = getComputedStyle(box)
      limit = Math.min(limit, place.right - (style.textOverflow === 'ellipsis' ? parseFloat(style.paddingRight) : 0))
      if (style.textOverflow === 'ellipsis' && box.scrollWidth > box.clientWidth + 1) dots = 14
      low = Math.min(low, place.bottom)
    }
    // Wrapped out of sight on purpose, like the group behind a long host name.
    if (end.top >= low) continue
    const never = /^CVE-\d{4}-\d+$/.test(text) ? 'a CVE' : /^\d{1,3}(,\d{3})*(\.\d+)?%?( days?)?$/.test(text) ? 'a number' : severities.includes(text) ? 'a severity' : /^[-_ ]\d+(\.\d+){3}$/.test(text) ? 'an address' : el.closest('[data-slot=kev]') ? 'the mark KEV' : innerWidth >= 390 && el.closest('[data-slot=kind], th') && 'a mark or a head' // short words that are always the same
    if (end.right <= limit + 1 - (never ? dots : 0)) continue
    if (never) found.push(never + ' is cut: ' + text)
    else if (!el.closest('[title]')) found.push('cut without a title: ' + text.slice(0, 40))
  }
  return [...new Set(found)].slice(0, 4)
}

/** A table measures its columns when the browser draws the page in its new width, so a look before that sees the old ones. */
const drawn = () => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => done())))

await withDemo(4388, false, async (_, server) => {
  const { origin, close } = await serve(offset + 4390, server, { change: large })
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  const problems = []
  try {
    for (const [name, page] of Object.entries(pages)) {
      if (wanted.length && !wanted.includes(name)) continue
      const [address, act, before] = [page].flat()
      const p = await browser.newPage({ viewport: { width: 1440, height: 800 } })
      p.setDefaultTimeout(8000)
      await before?.(p)
      await p.goto(origin + address)
      await p.locator('#boot').waitFor({ state: 'detached' })
      await p.locator('main h1').waitFor()
      await act?.(p)
      await p.evaluate(() => document.fonts.ready)
      await p.waitForTimeout(200)
      const seen = new Map()
      for (let width = 360; width <= 2000; width += 20) {
        await p.setViewportSize({ width, height: 800 })
        await p.evaluate(drawn)
        // On a busy machine the columns can come one frame later. What counts is what stays.
        let faults = await p.evaluate(look)
        if (faults.length) faults = await p.waitForTimeout(250).then(() => p.evaluate(look))
        for (const fault of faults) seen.set(fault, [...(seen.get(fault) ?? []), width])
      }
      for (const [fault, at] of seen) problems.push(`${name}: ${fault} (${at.length > 1 ? at[0] + ' to ' + at.at(-1) : at[0]} px)`)
      await p.close()
    }
  } finally {
    await browser.close()
    close()
  }
  assert.deepEqual(problems, [], problems.join('\n'))
  console.log('Widths passed')
}, { APPROVAL: 'analyst' })
