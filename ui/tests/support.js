// End of support: what an administrator says about it in the settings, and what the lists, the plan, the report and the
// page of a host say then.
//   FLAWFORGE_BIN=<program> node tests/support.js
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { withDemo } from './fixture.js'

const inYears = (n) => new Date(Date.UTC(new Date().getUTCFullYear() + n, 5, 15)).toISOString().slice(0, 10)

await withDemo(4458, false, async (origin) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  try {
    const p = await browser.newPage({ viewport: { width: 1366, height: 850 } })
    p.setDefaultTimeout(8000)
    const errors = []
    p.on('pageerror', (e) => errors.push(e.message))
    const open = async (address) => {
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
    const hosts = async (state) => (await (await p.request.get(`${origin}/api/v1/hosts?support=${state}&kind=host&limit=500`)).json()).items

    const [one, two, three] = await hosts('ended')
    assert.ok(three, 'the demo has systems whose support has ended')
    await open('/settings/host-facts')
    const add = async (host, until, paid, reason) => {
      await p.getByRole('button', { name: 'Add hosts' }).last().click()
      await p.locator('[name=support-match]').last().fill(host)
      await p.locator('[name=support-until]').last().fill(until)
      if (paid) await p.locator('[name=support-paid]').last().check()
      if (reason) await p.locator('[name=support-reason]').last().fill(reason)
    }
    await add(one.name, inYears(3), true)
    await add(two.name, inYears(4), false, 'The machine needs it')
    await look('settings', '[name=support-match]')
    await p.locator('main').getByRole('button', { name: /^Save/ }).click()
    await p.waitForFunction(async () => (await (await fetch('/api/v1/settings')).json()).values.support?.length === 2)

    for (const [host, text] of [[one, /Paid support until 15 Jun/], [two, /stays without support until 15 Jun.*: The machine needs it/], [three, /Support ended on 14 Oct 2025/]]) {
      await open('/hosts/' + host.id)
      await p.getByText(text).first().waitFor()
      await look('host-' + ['paid', 'stays', 'ended'][[one, two, three].indexOf(host)])
    }
    const [unknown] = await hosts('unknown').then(async (list) => list.length ? list : (await (await p.request.get(origin + '/api/v1/hosts?support=unknown&kind=image&limit=1')).json()).items)
    await open('/hosts/' + encodeURIComponent(unknown.id))
    await p.getByText('Not known', { exact: true }).waitFor()
    await look('host-not-known')

    await open('/hosts?support=paid')
    await p.getByRole('link', { name: one.name }).first().waitFor()
    assert.equal(await p.getByRole('link', { name: three.name, exact: true }).count(), 0)
    await look('hosts')
    await open('/updates/end-of-life')
    for (const state of ['ended', 'paid', 'stays']) await p.locator(`[data-support=${state}]`).first().waitFor()
    await look('plan', '[data-support]')
    await open('/reports/summary')
    await p.locator('[data-support=ended]').first().waitFor()
    await look('report', '[data-support]')
    await open('/settings')
    await look('settings-general', '[name=supportMonths]')
    assert.deepEqual(errors, [])
  } finally {
    await browser.close()
  }
})
console.log('End of support passed')
