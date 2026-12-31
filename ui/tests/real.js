// The pages with answers as real installations give them (see answers.js), at three window sizes:
// nothing scrolls sideways, rows keep one line and numbers are never cut. The columns are as wide as their texts need, so
// they are not in the same place with other data or on another page of a list.
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { empty, large, old, onlyWazuh } from './answers.js'
import { layout, offset, withDemo } from './fixture.js'
import { serve } from './serve.js'

const sizes = [
  [1905, 950],
  [1440, 900],
  [800, 900],
  [390, 844],
]
const cve = async (p) => {
  await p.locator('#results tr[data-cve] a[data-row]').first().click()
  await p.locator('[data-slot=cve-info]').waitFor()
}
const pages = {
  Overview: '/overview',
  Vulnerabilities: '/vulnerabilities?state=needs-review',
  'CVE panel': ['/vulnerabilities?state=needs-review', cve],
  Packages: '/packages',
  'Patch plan': '/plan',
  Hosts: '/hosts',
  Host: '/hosts/demo-19',
  Image: '/hosts/image:registry.example.org~1shop~1web:3.4.1',
  Scanners: '/scanners',
  'Scanners, reports': '/scanners/reports',
  Decisions: '/decisions',
  Expiring: '/decisions/expiring',
  'My teams': '/decisions/my-teams',
  Configuration: '/configuration',
  Tickets: '/tickets',
  Reports: '/reports',
  Teams: '/teams',
  Team: '/teams/g-ot',
  Settings: '/settings',
  'Settings, teams': '/settings/teams',
  About: '/about',
}
const wanted = process.argv.slice(2)

/** What a person would notice: sideways scrolling, cut numbers, rows of two lines, long names without their full text. */
const look = () => {
  const visible = (el) => el.getClientRects().length > 0 && !el.closest('details:not([open])')
  const cells = [...document.querySelectorAll('td, th')].filter(visible)
  const cut = (el) => el.scrollWidth > el.clientWidth + 1
  const text = (el) => el.innerText.slice(0, 40)
  const top = document.querySelector('dialog[open]') ?? document.querySelector('main')
  return {
    sideways: document.documentElement.scrollWidth > innerWidth,
    clipped: [...document.querySelectorAll('[data-slot=table-scroll]')].filter((el) => visible(el) && cut(el)).length,
    tall: [...document.querySelectorAll('tbody tr:not([data-notes])')].filter((tr) => visible(tr) && tr.getBoundingClientRect().height > (innerWidth > 760 && !tr.closest('[data-layout=workbench] :is(main[data-beside], #drawer, [data-slot=vulnerabilities])') ? parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--row')) + 1 : 50)).length,
    cutNumbers: cells.filter((el) => el.classList.contains('text-right') && cut(el)).map(text),
    unnamed: cells.filter((el) => cut(el) && el.tagName === 'TD' && !el.title && !el.querySelector('[title]')).map(text),
    outside: [...top.querySelectorAll('button, a, select, input, h1, h2, p, b')].filter((el) => visible(el) && !el.closest('nav, [role=tablist], [data-slot=table-scroll]') && el.getBoundingClientRect().right > innerWidth + 1).map(text),
    // The last column a window shows ends on the edge of the page, as the first one begins on it.
    offEdge: [...top.querySelectorAll('thead tr')].filter(visible).flatMap((tr) => {
      const heads = [...tr.cells].filter(visible)
      return getComputedStyle(heads.at(-1)).paddingRight === getComputedStyle(heads[0]).paddingLeft ? [] : [text(heads.at(-1))]
    }),
    columns: [...top.querySelectorAll('th')].filter(visible).map((th) => Math.round(th.getBoundingClientRect().left)),
  }
}

await withDemo(4388, false, async (_, server) => {
  const problems = []
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  async function visit(origin, [width, height], name, check) {
    const p = await browser.newPage({ viewport: { width, height }, colorScheme: 'dark' })
    p.setDefaultTimeout(process.env.CI ? 25_000 : 8000)
    p.on('pageerror', (e) => problems.push(`${name} at ${width}: ${e.message}`))
    const [address, act] = [pages[name]].flat()
    try {
      await p.goto(origin + address)
      await p.locator('#boot').waitFor({ state: 'detached' })
      await p.locator('main h1').waitFor()
      // While a read is running the page asks all the time.
      await p.waitForLoadState('networkidle', { timeout: 3000 }).catch(() => {})
      await act?.(p)
      await p.waitForTimeout(150)
      return await check(p)
    } catch (e) {
      const shown = await p.evaluate(() => document.body.innerText.replace(/\s+/g, ' ').slice(0, 200)).catch(() => 'nothing')
      problems.push(`${name} at ${width}: ${e.message.split('\n')[0]} The page shows: ${shown}`)
    } finally {
      await p.close()
    }
  }
  const shot = (p, kind, name, width) => process.env.OUT && p.screenshot({ path: `${process.env.OUT}/${kind}-${name.replace(/\W+/g, '-')}-${width}.png` })
  const plain = await serve(offset + 4390, server)
  const big = await serve(offset + 4391, server, { change: large })
  const bare = await serve(offset + 4392, server, { change: empty })
  const paused = await serve(offset + 4393, server, { change: old(false) })
  const reading = await serve(offset + 4394, server, { change: old(true) })
  const alone = await serve(offset + 4395, server, { change: onlyWazuh })
  try {
    for (const size of sizes)
      for (const name of Object.keys(pages)) {
        if (wanted.length && !wanted.includes(name)) continue
        const where = `${name} at ${size[0]}`
        const got = await visit(big.origin, size, name, async (p) => (await shot(p, 'large', name, size[0]), p.evaluate(look)))
        if (!got) continue
        for (const [what, found] of Object.entries(got)) if (what !== 'columns' && (found === true || found > 0 || found.length)) problems.push(`${where}, large: ${what} ${JSON.stringify(found)}`)
        if (name !== 'CVE panel') {
          const none = await visit(bare.origin, size, name, async (p) => (await shot(p, 'empty', name, size[0]), p.evaluate(look)))
          if (none && (none.sideways || none.clipped || none.outside.length)) problems.push(`${where}, empty: ${JSON.stringify(none)}`)
        }
      }
    if (!wanted.length) {
      // The second page of the list has the same columns.
      await visit(big.origin, sizes[0], 'Vulnerabilities', async (p) => {
        const before = await p.evaluate(look)
        assert.match(await p.locator('#side').textContent(), /39k/)
        if (layout !== 'workbench') assert.ok(before.columns.length >= 11, 'the severity Unknown has a column')
        assert.equal(await p.locator('[data-slot=strip] button').count(), 5)
        await p.getByRole('button', { name: 'Page 2' }).click()
        await p.waitForFunction(() => location.search.includes('page=2') && !document.querySelector('main[aria-busy]'))
        assert.equal((await p.evaluate(look)).columns.length, before.columns.length)
        // The keyboard shows the full text of what is cut.
        await p.locator('#results tr[data-cve] a[data-row]').first().focus()
        await p.keyboard.press('Tab')
        await p.locator('[data-slot=cut-text]').waitFor()
        assert.match(await p.locator('[data-slot=cut-text]').innerText(), /\d/)
      })
      // The button for newer data has room everywhere, also in the collapsed menu.
      for (const size of [...sizes, 'collapsed'])
        await visit(plain.origin, size === 'collapsed' ? sizes[1] : size, 'Hosts', async (p) => {
          if (size === 'collapsed' && layout === 'classic') await p.locator('[data-action=nav]').click()
          const top = () => p.locator('main').evaluate((e) => e.getBoundingClientRect().top)
          const before = await top()
          // The summary is asked for at the same time and arrives last. It does not know the newer data and must not hide it.
          let told
          const first = new Promise((r) => (told = r))
          await p.route('**/api/v1/sync', async (r) => {
            const answer = await r.fetch()
            await r.fulfill({ response: answer, json: { ...(await answer.json()), updated: '2099-01-01T00:00:00.000Z' } })
            told()
          })
          await p.route('**/api/v1/summary', async (r) => {
            const answer = await r.fetch()
            await first
            await r.fulfill({ response: answer })
          })
          await p.evaluate(() => document.dispatchEvent(new Event('visibilitychange', { bubbles: true })))
          const button = p.getByRole('button', { name: 'Newer data · Show' })
          await button.waitFor()
          await p.waitForTimeout(250)
          assert.equal(await button.evaluate((e) => e.scrollWidth > e.clientWidth || e.getBoundingClientRect().right > innerWidth || document.documentElement.scrollWidth > innerWidth), false)
          assert.equal(await top(), before, 'the page does not move')
          await shot(p, 'newer', 'Hosts', size === 'collapsed' ? size : size[0])
        })
      // With Wazuh as the only scanner the lists are as they were before there were others.
      const heads = {
        Vulnerabilities: 'CVE ID, Package, Severity, CVSS, Hosts, Critical, High, Medium, Low, EPSS, Due',
        Packages: 'Package, Install at least, Severity, CVEs, Hosts, Awaiting review, Critical awaiting review, KEV CVEs, Past due, Earliest due, Actions',
        Hosts: ', Host, Group, Operating system, Owner team, Wazuh agent, Last seen, CVEs, Critical awaiting review, Awaiting review, Past due',
        'CVE panel': ', Host, Severity, Installed, First seen, Due, Decision, Review',
      }
      for (const [name, head] of Object.entries(heads))
        await visit(alone.origin, sizes[0], name, async (p) => {
          const top = p.locator(name === 'CVE panel' ? '#drawer' : 'main')
          // Behind a tab there is another table.
          assert.equal((await top.locator(layout === 'dashboard' && name === 'Vulnerabilities' ? '#part-cves th' : 'th').allInnerTexts()).map((t) => t.trim()).join(', '), head)
          assert.equal(await p.locator('[name=scanner]:enabled, [name=kind]:enabled, [data-slot=found-by], [data-slot=kind]').count(), 0, name)
        })
      await visit(alone.origin, sizes[0], 'Overview', async (p) => assert.match(await p.locator('main').innerText(), /confirmed fixes/))
      await visit(alone.origin, sizes[0], 'Scanners', async (p) => assert.equal(await p.locator('[data-slot=sources], [data-slot=reports], [data-connection]:not([data-connection=wazuh])').count(), 0))
      // Old data: decisions are paused, and the text says whether a read is running.
      await visit(paused.origin, sizes[0], 'Vulnerabilities', async (p) => {
        assert.match(await p.locator('[data-slot=paused]').innerText(), /older than expected.*Decisions are paused until it finishes, and this page then updates by itself\./)
        assert.match(await p.locator('[data-slot=source]').innerText(), /, out of date$/)
        await cve(p)
        assert.equal(await p.locator('[data-review]:enabled, [data-pick]:enabled, [data-action=rule]:enabled').count(), 0, 'no decisions while they are paused')
        await shot(p, 'paused', 'Vulnerabilities', 1905)
      })
      await visit(reading.origin, sizes[0], 'Overview', async (p) => {
        assert.match(await p.locator('[data-slot=source]').innerText(), /, new read running$/)
        assert.equal(await p.locator('[data-action=sync]').innerText(), 'Syncing')
        assert.ok(await p.locator('[data-action=sync]').isDisabled())
        await shot(p, 'reading', 'Overview', 1905)
      })
    }
    assert.deepEqual(problems, [])
    console.log('Real data passed')
  } finally {
    await browser.close()
    for (const s of [plain, big, bare, paused, reading, alone]) s.close()
  }
})
