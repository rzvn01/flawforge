// The tour of the public demo: it runs by itself over the whole program, saves nothing and puts back what it switched. A
// site that is not the public demo has neither the button nor the tour. The pages come from the program itself:
// FLAWFORGE_BIN=<program> node tests/tour.js
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { chromium } from 'playwright-core'
import { offset, withDemo } from './fixture.js'

const port = 4388 + offset
const origin = 'http://127.0.0.1:' + port
const server = spawn(process.env.FLAWFORGE_BIN, {
  env: { ...process.env, MODE: 'demo', DEMO_ORIGIN: origin, PORT: String(port), METRICS_PORT: '0', DEMO_DB: '', BENCHMARK: '' },
  windowsHide: true,
  stdio: ['ignore', 'pipe', 'inherit'],
})
let log = ''
server.stdout.on('data', (d) => (log += d))
while (!log.includes('FlawForge public demo')) await Promise.race([once(server.stdout, 'data'), once(server, 'exit').then(() => { throw Error('The demo did not start: ' + log) })])

const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
const errors = []
const saved = []
/** A visitor of the demo; `pace` is how long a step stays, as a share of the usual time. */
async function visitor(pace, options = {}) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, ...options })
  const p = await context.newPage()
  p.setDefaultTimeout(8000)
  p.on('pageerror', (e) => errors.push(e.message))
  p.on('console', (m) => m.type() === 'error' && errors.push(m.text()))
  p.on('request', (r) => r.method() !== 'GET' && saved.push(r.method() + ' ' + r.url()))
  await p.addInitScript((n) => (window.tourPace = n), pace)
  return p
}
const card = (p) => p.locator('[data-slot=tour]')
const at = (p, step) => p.locator(`[data-slot=tour][data-ready][data-step="${step}"]`).waitFor({ timeout: 15_000 })
const press = (p, name) => p.locator(`[data-tour=${name}]`).click()
const next = async (p, to) => {
  for (let n = Number(await card(p).getAttribute('data-step')) + 1; n <= to; n++) {
    await press(p, 'next')
    await at(p, n)
  }
}
const looks = (p) => p.evaluate(() => ['look', 'layout', 'theme', 'mode'].map((name) => document.documentElement.dataset[name]).join())
const clean = async (p) => assert.equal(await p.locator('#modal, #drawer, [data-slot=tour], [data-slot=tour-mark], [data-slot=tour-pointer], [data-slot=tour-dim]').count(), 0, 'something of the tour is left')
/** The marked part is on screen, the mark is around it, and the card does not cover most of it. */
async function marked(p, step) {
  // The page scrolls to it smoothly, and what it shows may still be on its way.
  await p.waitForTimeout(150)
  await p.locator('[data-slot=tour-mark][data-there]').waitFor({ state: 'attached', timeout: 3000 }).catch(() => undefined)
  const seen = await p.evaluate(() => {
    const box = (selector) => document.querySelector(selector)?.getBoundingClientRect()
    const mark = document.querySelector('[data-slot=tour-mark][data-shown]')
    const m = mark && mark.getBoundingClientRect()
    const c = box('[data-slot=tour]')
    if (!m || !c) return null
    const hidden = Math.max(0, Math.min(m.right, c.right) - Math.max(m.left, c.left)) * Math.max(0, Math.min(m.bottom, c.bottom) - Math.max(m.top, c.top))
    return { width: m.width, height: m.height, left: m.left, top: m.top, right: m.right, bottom: m.bottom, w: innerWidth, h: innerHeight, hidden: hidden / (m.width * m.height), card: [c.left, c.top, c.right, c.bottom], wide: document.documentElement.scrollWidth }
  })
  assert.ok(seen, `step ${step}: nothing is marked`)
  assert.ok(seen.width > 40 && seen.height > 20 && seen.top >= 0 && seen.left >= 0 && seen.right <= seen.w && seen.bottom <= seen.h, `step ${step}: the mark is not on screen ${JSON.stringify(seen)}`)
  assert.ok(seen.hidden < 0.25, `step ${step}: the card covers the marked part ${JSON.stringify(seen)}`)
  assert.ok(seen.card[0] >= 0 && seen.card[1] >= 0 && seen.card[2] <= seen.w && seen.card[3] <= seen.h && seen.wide <= seen.w, `step ${step}: the card or the page is wider than the window`)
}
const steps = 15
const axe = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8')
/** No serious fault in the card, as axe-core sees it. */
async function accessible(p) {
  await p.waitForTimeout(400) // the text has faded in
  await p.evaluate(axe)
  const { violations } = await p.evaluate(() => window.axe.run('[data-slot=tour]', { resultTypes: ['violations'] }))
  assert.deepEqual(violations.filter((v) => ['serious', 'critical'].includes(v.impact)).map((v) => v.id), [])
}

try {
  // The whole tour by itself, from the button.
  let p = await visitor(0.35)
  await p.goto(origin)
  await p.locator('[data-action=tour]').click()
  const before = await looks(p)
  const switched = new Set()
  for (let step = 1; step <= steps; step++) {
    await at(p, step)
    if (step === 1) assert.ok(await card(p).evaluate((el) => el.contains(document.activeElement)), 'the keyboard is on the card')
    await marked(p, step)
    if (step === 1) await accessible(p)
    await p.locator('[data-slot=tour] [role=status]', { hasText: `Step ${step} of ${steps}.` }).waitFor({ state: 'attached' })
    // The page stays in sight on the way to the next part.
    const cover = await p.locator('[data-slot=tour-dim]').evaluate((el) => getComputedStyle(el).backgroundColor)
    assert.match(cover, /^rgba\(0, 0, 0, 0\.[1-4]\d*\)$/, 'the page is hidden between two parts')
  }
  for (let i = 0; i < 40 && (await card(p).getAttribute('data-step')) !== 'end'; i++) {
    switched.add(await looks(p))
    await p.waitForTimeout(40)
  }
  await at(p, 'end')
  assert.ok(switched.size > 1, 'no look was switched')
  assert.equal(await looks(p), before, 'the look is not as before')
  await press(p, 'explore')
  await p.waitForURL(origin + '/overview')
  await clean(p)
  await p.waitForFunction(() => document.activeElement?.getAttribute('data-action') === 'tour')
  await p.context().close()

  // The pointer goes to what it opens, and to the next part.
  p = await visitor(100)
  await p.goto(origin + '/?tour=1')
  await at(p, 1)
  await next(p, 6)
  await p.evaluate(() => {
    window.way = []
    window.pressed = {}
    const look = () => {
      const pulse = document.querySelector('[data-slot=tour-pointer] [data-pulse]'), step = document.querySelector('[data-slot=tour]')?.dataset.step
      if (pulse && Number(getComputedStyle(pulse).opacity) > 0.3) window.pressed[step] = true
      const mark = document.querySelector('[data-slot=tour-mark]')?.getBoundingClientRect(), arrow = document.querySelector('[data-slot=tour-pointer]')?.getBoundingClientRect()
      window.way.push([location.pathname, mark?.width ?? 0, mark?.left ?? 0, arrow?.left ?? 0, arrow?.top ?? 0, (mark?.top ?? 0) + (mark?.height ?? 0) / 2, document.querySelector('#tour-title')?.textContent])
      requestAnimationFrame(look)
    }
    look()
  })
  await next(p, 8)
  await p.locator('[data-slot=tour-mark][data-there]').waitFor({ state: 'attached' })
  const way = await p.evaluate(() => window.way)
  // The words change once the pointer has arrived, and never while it moves.
  const moves = (i) => Math.hypot(way[i][3] - way[i - 1][3], way[i][4] - way[i - 1][4])
  assert.ok(way.every((_, i) => !i || way[i][6] === way[i - 1][6] || moves(i) < 8), 'the words change before the pointer arrives')
  assert.ok(new Set(way.map(([, , , x, y]) => Math.round(x) + ' ' + Math.round(y))).size > 12, 'the pointer does not move')
  // No page changes by itself: the pointer has pressed what leads there.
  await next(p, steps)
  const pressed = await p.evaluate(() => Object.keys(window.pressed).map(Number))
  assert.deepEqual([7, 8, 9, 10, 11, 12, 13, 14, 15].filter((step) => !pressed.includes(step)), [], 'a page opens without a press')
  await p.context().close()

  // The address starts it once. Buttons and keys, and a click in the page.
  p = await visitor(100)
  await p.goto(origin + '/?tour=1')
  await at(p, 1)
  assert.ok(!p.url().includes('tour'), 'the address still asks for the tour')
  await p.reload()
  await p.getByRole('heading', { name: 'Overview' }).waitFor()
  await p.waitForTimeout(500)
  assert.equal(await card(p).count(), 0, 'a reload began again')

  await p.locator('[data-action=tour]').click()
  await at(p, 1)
  await p.keyboard.press('ArrowRight')
  await at(p, 2)
  await p.keyboard.press('ArrowLeft')
  await at(p, 1)
  await card(p).focus()
  await p.keyboard.press('Space')
  assert.equal(await card(p).getAttribute('data-paused'), 'true')
  await p.keyboard.press('Space')
  assert.equal(await card(p).getAttribute('data-paused'), null)
  await next(p, 3)
  await press(p, 'back')
  await at(p, 2)
  await p.locator('main h1').click()
  assert.equal(await card(p).getAttribute('data-paused'), 'true', 'a click in the page does not pause')
  assert.equal(await p.locator('[data-slot=tour-mark]').count(), 0)
  await press(p, 'pause')
  await at(p, 2)
  await marked(p, 2)
  // Stop while the dialog of a decision is open: it goes, and the visitor is where they began.
  await next(p, 6)
  await p.locator('#modal').waitFor()
  await press(p, 'stop')
  await p.waitForURL(origin + '/overview')
  await p.locator('#modal').waitFor({ state: 'detached' })
  await clean(p)

  // Something typed in the dialog is not thrown away: the page asks, and the tour waits for the answer.
  await p.locator('[data-action=tour]').click()
  await at(p, 1)
  await next(p, 6)
  await p.locator('#modal [name=reason]').fill('Mine')
  await press(p, 'next')
  await p.locator('[data-slot=ask]').waitFor()
  await p.waitForTimeout(6000)
  assert.equal(await card(p).getAttribute('data-step'), '7', 'the tour went on over the question')
  await p.locator('[data-slot=ask]').getByRole('button', { name: 'Cancel' }).click()
  await p.locator('[data-slot=ask]').waitFor({ state: 'detached' })
  assert.equal(await p.locator('#modal [name=reason]').inputValue(), 'Mine')
  await press(p, 'stop')
  await p.locator('#modal [name=reason]').waitFor()
  await p.goto(origin + '/overview')
  await p.getByRole('dialog').waitFor({ state: 'detached' })

  // Escape in the middle of the switching of looks.
  await p.evaluate(() => (window.tourPace = 0.6))
  await p.locator('[data-action=tour]').click()
  await at(p, 1)
  await press(p, 'pause')
  await next(p, steps)
  const own = await looks(p)
  await press(p, 'pause')
  await p.waitForFunction(() => document.documentElement.dataset.look === 'blue')
  // While it waits, no further look comes, and a click in the page puts their look back.
  await press(p, 'pause')
  await p.waitForTimeout(1500)
  assert.equal(await p.evaluate(() => document.documentElement.dataset.layout), 'classic')
  await p.locator('main h1').click()
  assert.equal(await looks(p), own, 'a click did not put the look back')
  await press(p, 'pause')
  await p.waitForFunction(() => document.documentElement.dataset.look === 'blue')
  await p.keyboard.press('Escape')
  await p.waitForURL(origin + '/overview')
  assert.equal(await looks(p), own, 'Escape did not put the look back')
  await clean(p)
  await p.context().close()

  // With reduced motion nothing runs by itself.
  p = await visitor(0.05, { reducedMotion: 'reduce' })
  await p.goto(origin + '/?tour=1')
  await at(p, 1)
  await p.waitForTimeout(1200)
  assert.equal(await card(p).getAttribute('data-step'), '1')
  assert.equal(await p.locator('[data-tour=pause]').count(), 0)
  await next(p, 2)
  await p.context().close()

  // A phone: the card at the bottom, and every marked part above it.
  p = await visitor(100, { viewport: { width: 375, height: 700 }, colorScheme: 'dark' })
  await p.goto(origin + '/?tour=1')
  for (let step = 1; step <= steps; step++) {
    await at(p, step)
    await p.waitForTimeout(500)
    await marked(p, step)
    await press(p, 'next')
  }
  await at(p, 'end')
  await accessible(p)
  await p.context().close()

  assert.deepEqual(saved, [], 'the tour saved something')
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
  server.kill()
}

// Not the public demo: no button, and the address does nothing.
await withDemo(4390, false, async (site) => {
  const other = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  try {
    const p = await other.newPage()
    await p.goto(site + '/?tour=1')
    await p.getByRole('heading', { name: 'Overview' }).waitFor()
    await p.waitForTimeout(1000)
    assert.equal(await p.locator('[data-action=tour], [data-slot=tour]').count(), 0)
  } finally {
    await other.close()
  }
})
console.log('Tour of the demo passed')
