// On a slow computer: the processor of the browser works 8 times slower, so what usually follows at once takes its time.
//   FLAWFORGE_BIN=<program> node tests/slow.js [place|unsaved]
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { visit, withDemo } from './fixture.js'

const tries = Number(process.env.TRIES || 4)
await withDemo(4410, false, async (origin) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  const wrong = []
  const slowly = async (test) => {
    if (process.argv[2] && process.argv[2] !== test.name) return
    for (let i = 0; i < tries; i++) {
      const p = await browser.newPage({ viewport: { width: 1905, height: 950 } })
      p.setDefaultTimeout(60_000)
      p.on('pageerror', (e) => wrong.push(e.message))
      await (await p.context().newCDPSession(p)).send('Emulation.setCPUThrottlingRate', { rate: 8 })
      const ready = async () => {
        await p.waitForTimeout(60)
        await p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
      }
      await test(p, ready).catch((e) => wrong.push(`${test.name}, try ${i + 1}: ${e.message.split('\n').slice(0, 5).join(' ')}`))
      await p.close({ runBeforeUnload: false })
    }
  }
  try {
    // A long page is where it was after a reload, also when it gets its height later.
    await slowly(async function place(p, ready) {
      const at = () => p.evaluate(() => Math.round(document.querySelector('main').scrollTop))
      await p.goto(origin + '/hosts/demo-19')
      await ready()
      await p.waitForLoadState('networkidle')
      await p.evaluate(() => document.querySelector('main').scrollTo(0, 200))
      assert.equal(await at(), 200)
      await p.waitForTimeout(500)
      await p.reload()
      await ready()
      await p.waitForTimeout(3000)
      assert.equal(await at(), 200, 'the place after a reload')
    })
    // What was thrown away with "Leave without saving" does not come back, and what is typed after it is asked about before it is lost.
    await slowly(async function unsaved(p, ready) {
      const notice = p.locator('[name=notice]')
      await p.goto(origin + '/overview')
      await ready()
      await visit(p, origin + '/settings')
      await notice.fill('thrown away')
      await p.goBack()
      await p.getByRole('button', { name: 'Leave without saving' }).click()
      await p.waitForFunction(() => location.pathname === '/overview')
      await p.goForward()
      // Somebody types as soon as there is a field, and goes on until the page stands still.
      for (let i = 0; i < 6; i++) {
        await notice.focus({ timeout: 3000 }).catch(() => undefined)
        await p.keyboard.type('x')
        await p.waitForTimeout(150)
      }
      await ready()
      await p.waitForTimeout(1500)
      const typed = await notice.inputValue()
      if (process.env.SHOW) console.log('in the field:', JSON.stringify(typed))
      assert.match(typed, /^x*$/, 'what was thrown away is back')
      if (!typed) {
        await notice.focus()
        await p.keyboard.type('x')
      }
      let asked = 0
      p.on('dialog', (d) => (asked++, d.dismiss()))
      await p.reload({ timeout: 2500 }).catch(() => undefined)
      assert.equal(asked, 1, `a reload takes "${typed || 'x'}" away without asking`)
    })
  } finally {
    await browser.close()
  }
  assert.deepEqual(wrong, [], wrong.join('\n'))
  console.log('Slow computer passed')
})
