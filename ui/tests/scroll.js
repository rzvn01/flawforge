// Swiping and the mouse wheel over a table move the page when the table has nothing to scroll itself.
//   FLAWFORGE_BIN=<program> node tests/scroll.js
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { withDemo } from './fixture.js'

const pages = ['/overview', '/vulnerabilities', '/packages', '/hosts', '/plan', '/decisions', '/scanners', '/scanners/reports', '/reports', '/reports/summary', '/reports/fixes', '/teams']
/** How far everything has scrolled that is not a table: the page on a phone, its main part on a PC. */
const moved = (p) => p.evaluate(() => scrollY + (document.querySelector('main')?.scrollTop ?? 0) + [...document.querySelectorAll('[data-slot=table-scroll]')].reduce((n, e) => n + e.scrollTop, 0))
/** The way in which the table or something around it can still go: -1 is up, 1 is down, 0 when all of it is on screen. */
const way = (table) => table.evaluate((e) => {
  for (; e; e = e.parentElement) {
    const more = e.scrollHeight - e.clientHeight
    if (more > 40 && (e === document.scrollingElement || /auto|scroll/.test(getComputedStyle(e).overflowY))) return e.scrollTop >= more / 2 ? -1 : 1
  }
  return 0
})
/** Waits until nothing scrolls any more, also what the wheel over the table before began, and nothing changes its height. */
const still = (p) => p.evaluate(async () => {
  const now = () => [document.documentElement, ...document.querySelectorAll('main, [data-slot=table-scroll]')].map((e) => e.scrollTop + ' ' + e.scrollHeight).join()
  for (let before = '', same = 0; same < 6; ) {
    await new Promise(requestAnimationFrame)
    const next = now()
    same = next === before ? same + 1 : 0
    before = next
  }
})

/** A finger that moves over the glass. */
async function swipe(cdp, { x, y }, way) {
  const send = (type, touchPoints) => cdp.send('Input.dispatchTouchEvent', { type, touchPoints })
  await send('touchStart', [{ x, y }])
  for (let part = 1; part <= 10; part++) await send('touchMove', [{ x, y: y + (way * part) / 10 }])
  await send('touchEnd', [])
}

await withDemo(4396, false, async (origin) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  const dead = []
  let tried = 0
  try {
    for (const [device, options] of Object.entries({ phone: { viewport: { width: 390, height: 760 }, hasTouch: true, isMobile: true }, pc: { viewport: { width: 1366, height: 768 } } })) {
      const context = await browser.newContext(options)
      for (const name of pages) {
        const p = await context.newPage()
        await p.goto(origin + name)
        await p.locator('#boot').waitFor({ state: 'detached' })
        await p.locator('main h1').waitFor()
        await p.locator('main tbody tr').first().waitFor({ timeout: 4000 }).catch(() => {})
        // To see that this test finds the fault: OLD_RULE=1 holds the scrolling back in the tables again.
        if (process.env.OLD_RULE) await p.evaluate(() => document.querySelectorAll('[data-slot=table-scroll]').forEach((e) => (e.style.overscrollBehavior = 'contain')))
        const cdp = await context.newCDPSession(p)
        const rows = p.locator('[data-slot=table-scroll]')
        for (let i = 0; i < (await rows.count()); i++) {
          const row = rows.nth(i).locator('tbody tr').first()
          if (!(await row.isVisible().catch(() => false))) continue
          await row.evaluate((e) => e.scrollIntoView({ block: 'center' }))
          await still(p)
          const to = await way(rows.nth(i))
          if (!to) continue
          const box = await row.boundingBox()
          const at = { x: Math.round(box.x + 30), y: Math.round(box.y + box.height / 2) }
          const before = await moved(p)
          // Once, in the way that has room. A second one in the other way would take back the first when that comes late,
          // and then nothing seems to move. A slow machine may take its time.
          if (device === 'phone') await swipe(cdp, at, to * -150)
          else {
            await p.mouse.move(at.x, at.y)
            await p.mouse.wheel(0, to * 150)
          }
          let far = 0
          for (const end = Date.now() + 10_000; far < 20 && Date.now() < end; ) {
            await p.waitForTimeout(50)
            far = Math.abs((await moved(p)) - before)
          }
          tried++
          if (far < 20) dead.push(`${device}: ${name}, table ${i + 1}`)
        }
        await p.close()
      }
      await context.close()
    }
  } finally {
    await browser.close()
  }
  assert.deepEqual(dead, [])
  assert.ok(tried > 12, `only ${tried} tables tried`)
  console.log(`Scrolling passed: ${tried} tables`)
})
