// Every look in every layout, light and dark, at three widths: a look changes colours and never where something is, so
// each page has to stand as in the default look; nothing leaves its place, and every text can be read (axe).
//   FLAWFORGE_BIN=<program> node tests/together.js [layout] [width] [pages]    OUT=<folder> takes pictures
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { chromium } from 'playwright-core'
import { large } from './answers.js'
import { offset, withDemo } from './fixture.js'
import { serve } from './serve.js'

const axe = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8')
const [oneLayout, oneWidth, ...wanted] = process.argv.slice(2)
const layouts = oneLayout ? [oneLayout] : ['classic', 'dashboard', 'workbench']
const widths = oneWidth ? [Number(oneWidth)] : [1905, 1366, 390]
const looks = ['flawforge', 'blue', 'contrast', 'quiet'].flatMap((look) => [[look, 'light'], [look, 'dark']])
const cve = (p) => p.locator('#results tr[data-cve] a[data-row]').first().click().then(() => p.locator('#drawer [data-slot=cve-info]').waitFor())
/** Who brought the reports of a host, which is behind a tab in the dashboard layout. */
async function brought(p) {
  const tab = p.locator('#tab-more')
  if (await tab.count()) await tab.click()
  const lines = p.locator('#reportchanges')
  if (!(await lines.evaluate((e) => e.open))) await lines.locator('summary').click()
}
const pages = {
  Overview: '/overview',
  Vulnerabilities: '/vulnerabilities?state=needs-review',
  CVE: ['/vulnerabilities?state=needs-review', cve],
  Decide: ['/vulnerabilities?state=needs-review', (p) => cve(p).then(() => p.locator('#hosts [data-review]').first().click()).then(() => p.locator('#modal').waitFor())],
  Packages: '/packages',
  Hosts: '/hosts',
  Host: '/hosts/demo-17',
  'Reports of a host': ['/hosts/demo-17', brought],
  Configuration: '/configuration',
  Scanners: '/scanners',
  Plan: ['/plan?step=Chromium', (p) => p.locator('#step-details tr[data-asset]').first().waitFor()],
  Decisions: '/decisions',
  Tickets: '/tickets',
  Reports: '/reports',
  Summary: '/reports/summary',
  Evidence: '/reports/evidence',
  Teams: '/teams',
  Settings: '/settings',
  'Host facts': ['/settings/host-facts', (p) => p.getByRole('button', { name: 'Add hosts' }).last().click()],
  Appearance: '/profile/appearance',
  Menu: ['/overview', (p) => p.locator('[data-slot=user-button]').click()],
}
/** What only one layout has, in a window that is wide enough for it. */
const arrange = { Arrange: ['/overview', (p) => p.locator('[data-action=arrange]').click()] }
const own = {
  classic: {},
  dashboard: {
    'Main menu': ['/overview', (p) => p.locator('[data-action=menu]').click().then(() => p.locator('#side').waitFor())],
    Matrix: ['/vulnerabilities?part=matrix', (p) => p.locator('#part-matrix table').waitFor()],
  },
  workbench: {
    Keys: ['/vulnerabilities?state=needs-review', (p) => cve(p).then(() => p.locator('[data-slot=decide] [data-action=keys]').click())],
    'Beside a host': ['/hosts/demo-1', (p) => p.locator('tr[data-cve] a[data-row]').first().click().then(() => p.locator('#drawer').waitFor())],
  },
}

/** What is wrong by itself, and where everything stands. */
function stand() {
  const top = [...document.querySelectorAll('dialog[open]')].at(-1) ?? document.body
  const visible = (e) => e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden'
  const wrong = []
  const over = document.documentElement.scrollWidth - innerWidth
  if (over > 1) wrong.push(`the page is ${over} px too wide`)
  for (const t of top.querySelectorAll('[data-slot=table-scroll]')) if (visible(t) && t.scrollWidth - t.clientWidth > 2) wrong.push(`a table is ${t.scrollWidth - t.clientWidth} px too wide`)
  const main = document.querySelector('main').getBoundingClientRect()
  const dock = document.querySelector('#drawer[data-beside]')?.getBoundingClientRect()
  if (dock && main.right > dock.left + 1) wrong.push(`the finding lies ${Math.round(main.right - dock.left)} px over the page`)
  // How far the letters of an element reach out of its box. A heading may lose the room of its small signs, never a letter.
  const past = (e) => {
    const box = e.getBoundingClientRect(), range = document.createRange(), texts = document.createTreeWalker(e, NodeFilter.SHOW_TEXT)
    let most = 0
    for (let n; (n = texts.nextNode()); ) {
      if (!n.data.trim() || n.parentElement.closest('.sr-only')) continue
      range.selectNodeContents(n)
      for (const r of range.getClientRects()) most = Math.max(most, r.right - box.right, box.left - r.left)
    }
    return most
  }
  for (const e of top.querySelectorAll('td, th, [data-slot=kev], [data-slot=menu-count], button, [data-button]')) {
    if (!visible(e) || e.closest('.sr-only')) continue
    const text = e.innerText.trim()
    if (/^(\d{1,3}(,\d{3})*%?|Critical|High|Medium|Low|Unknown|KEV)$/.test(text) && past(e) > 1 && getComputedStyle(e).overflowX === 'hidden') wrong.push('cut: ' + text)
  }
  // Words of neighbours that touch each other read as one.
  const inkOf = (e) => { const r = document.createRange(); r.selectNodeContents(e); return r.getClientRects() }
  for (const e of top.querySelectorAll('dt, dd, [data-slot=todo-line] > *')) {
    const next = e.nextElementSibling
    if (!next || !visible(e) || !visible(next) || !e.innerText?.trim() || !next.innerText?.trim()) continue // an icon has none
    for (const a of inkOf(e)) for (const b of inkOf(next)) if (a.width && b.width && Math.abs(a.top - b.top) < 6 && b.left > a.left && b.left - a.right < 7) wrong.push(`${e.innerText.trim().slice(0, 30)} touches ${next.innerText.trim().slice(0, 20)}`)
  }
  const places = [...top.querySelectorAll('h1, h2, h3, th, tr, section, button, select, input, nav a, header, [data-slot=figure], [role=tab], label')].filter(visible).map((e) => {
    const { x, y, width, height } = e.getBoundingClientRect()
    return [e.tagName.toLowerCase() + ' ' + (e.innerText || e.getAttribute('aria-label') || e.name || '').trim().slice(0, 24).replaceAll('\n', ' '), x, y, width, height]
  })
  return { wrong, places }
}
/** The first things that stand somewhere else than in the default look. Bold text may move its neighbours a little. */
function moved(before, now) {
  if (before.length !== now.length) return [`${now.length} things instead of ${before.length}`]
  return now.flatMap(([name, ...at], i) => {
    const most = Math.max(...at.map((n, k) => Math.abs(n - before[i][k + 1])))
    return most > 8 ? [`${name} by ${Math.round(most)} px`] : []
  }).slice(0, 3)
}

const problems = new Map()
await withDemo(4406, false, async (_, api) => {
  const { origin, close } = await serve(offset + 4408, api, { change: large })
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  try {
    for (const layout of layouts) {
      await fetch(api + '/api/v1/me/appearance', { method: 'PUT', headers: { 'Content-Type': 'application/json', origin: api }, body: JSON.stringify({ layout, look: 'flawforge', mode: 'light' }) }).then((r) => assert.equal(r.status, 200))
      for (const width of widths)
        for (const [name, page] of Object.entries({ ...pages, ...(width > 1280 && { ...arrange, ...own[layout] }) })) {
          if (wanted.length && !wanted.includes(name)) continue
          const [address, act] = [page].flat()
          const context = await browser.newContext({ viewport: { width, height: width < 500 ? 844 : 900 }, reducedMotion: 'reduce' })
          const p = await context.newPage()
          p.setDefaultTimeout(10_000)
          const note = (what, look) => {
            const key = `${layout}, ${width}, ${name}: ${what}`
            problems.set(key, [...(problems.get(key) ?? []), look])
          }
          try {
            await p.goto(origin + address)
            await p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
            await p.waitForLoadState('networkidle')
            await act?.(p)
            await p.evaluate(() => document.fonts.ready)
            await p.waitForTimeout(150)
            await p.evaluate(axe)
            let before
            for (const [look, mode] of looks) {
              const { wrong, places } = await p.evaluate(`(${stand})()`.replace('(', `(Object.assign(document.documentElement.dataset, { look: '${look}', mode: '${mode}', chosen: 'look mode layout' }), applyLook(), `) )
              before ??= places
              for (const what of new Set([...wrong, ...moved(before, places)])) note(what, look + ' ' + mode)
              const { violations } = await p.evaluate((all) => window.axe.run(document, { runOnly: all }), look === 'contrast' ? ['color-contrast', 'color-contrast-enhanced'] : ['color-contrast'])
              for (const { nodes } of violations) for (const n of nodes.slice(0, 2)) note(`contrast ${n.any[0]?.data?.contrastRatio} of ${n.html.replace(/ class="[^"]*"/g, '').slice(0, 90)}`, look + ' ' + mode)
              if (process.env.OUT && /^(Overview|Vulnerabilities|CVE|Decide|Plan|Keys|Matrix|Filters|Main menu|Arrange)$/.test(name)) await p.screenshot({ path: `${process.env.OUT}/t-${layout}-${width}-${name}-${look}-${mode}.png` })
            }
          } catch (e) {
            note(e.message.split('\n')[0], 'at all')
          } finally {
            await context.close()
          }
        }
    }
  } finally {
    await browser.close()
    close()
  }
}, { APPROVAL: 'analyst' })
const lines = [...problems].map(([what, at]) => `${what} (${at.length === looks.length ? 'every look' : at.join(', ')})`)
assert.deepEqual(lines, [], lines.join('\n'))
console.log(`Looks and layouts passed: ${layouts.length} layouts, ${looks.length / 2} looks, light and dark, ${widths.length} widths, ${Object.keys(pages).length} pages`)
