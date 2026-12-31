// The menu of a narrow window and of a phone: a button opens it over the page.
//   FLAWFORGE_BIN=<program> node tests/menu.js
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { layout, openMenu, withDemo } from './fixture.js'

await withDemo(4398, false, async (origin) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  try {
    for (const width of [1280, 950, 390]) {
      const p = await browser.newPage({ viewport: { width, height: 700 } })
      p.setDefaultTimeout(8000)
      await p.goto(origin + '/overview')
      await p.locator('main h1').waitFor()
      const menu = p.locator('#side')
      const button = p.locator('[data-action=menu]')
      const gone = () => menu.waitFor({ state: 'hidden' })
      assert.equal(await menu.isVisible(), false)
      await button.click()
      await menu.waitFor()
      assert.equal(await menu.evaluate((e) => e.scrollWidth > e.clientWidth), false)
      assert.equal(await menu.evaluate((e) => getComputedStyle(e, '::backdrop').backgroundColor), 'rgba(8, 12, 16, 0.5)')
      await p.keyboard.press('Escape')
      await gone()
      assert.equal(await p.evaluate(() => document.activeElement.dataset.action), 'menu')
      // A tap beside the menu closes it and presses nothing else, and the page behind it stays where it is.
      await p.evaluate(() => {
        window.pressed = 0
        document.querySelector('main').addEventListener('click', () => window.pressed++)
      })
      await button.click()
      await p.mouse.move(width - 8, 400)
      await p.mouse.wheel(0, 500)
      await p.waitForTimeout(200)
      assert.equal(await p.evaluate(() => scrollY), 0)
      await p.mouse.click(width - 8, 400)
      await gone()
      assert.equal(await p.evaluate(() => window.pressed), 0)
      await p.mouse.click(width - 8, 400)
      assert.equal(await p.evaluate(() => window.pressed), 1, 'the next one reaches the page')
      if (!p.url().endsWith('/overview')) await p.goto(origin + '/overview')
      await button.click()
      await p.locator('[data-action=closemenu]').click()
      await gone()
      assert.equal(await p.evaluate(() => document.activeElement.dataset.action), 'menu')
      // The entry of the page that is open closes it too.
      for (const name of ['Hosts', 'Hosts', 'All updates']) {
        await button.click()
        await menu.locator('a', { hasText: name }).click()
        await gone()
        await p.locator('main h1', { hasText: name }).waitFor()
      }
      // With more room the menu stands beside the page, but not in the dashboard layout.
      await p.setViewportSize({ width: 1300, height: 700 })
      if (layout === 'dashboard') await p.locator('[data-action=find]').filter({ visible: true }).waitFor()
      else await menu.waitFor()
      assert.equal(await button.isVisible(), layout === 'dashboard')
      await p.close()
    }
    const phone = await browser.newContext({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true })
    const p = await phone.newPage()
    // The dialog closes the menu that it was opened from. The keyboard goes back to the button of the menu.
    await p.goto(origin + '/vulnerabilities')
    await p.locator('[data-action=menu]').tap()
    await p.locator('[data-action=saveview]').tap()
    await p.locator('[data-slot=ask]').waitFor()
    await p.keyboard.press('Escape')
    await p.waitForFunction(() => document.activeElement.dataset.action === 'menu')
    // Safari on an iPhone zooms in on a field with smaller text.
    assert.equal(await p.locator('main input[type=search]').evaluate((e) => getComputedStyle(e).fontSize), '16px')
    await p.goto(origin + '/reports/summary')
    await p.locator('main table').first().waitFor()
    const edges = await p.locator('main tbody tr:first-child').evaluateAll((rows) => rows.map((r) => getComputedStyle([...r.cells].findLast((c) => getComputedStyle(c).display !== 'none')).paddingRight))
    assert.deepEqual([...new Set(edges)], ['14px'])

    // The days of a fix are in sight on a laptop, and an open CVE is printed on as many pages as it needs.
    const laptop = await browser.newPage({ viewport: { width: 1366, height: 768 } })
    await laptop.goto(origin + '/vulnerabilities/CVE-2021-44228')
    await laptop.locator('#cvechanges summary').click()
    await laptop.locator('#cvechanges li').first().waitFor()
    assert.equal(await laptop.locator('#cvechanges > div').evaluate((e) => e.scrollWidth > e.clientWidth), false)
    const pages = (pdf) => pdf.toString('latin1').match(/\/Type\s*\/Page\b/g).length
    assert.ok(pages(await laptop.pdf({ preferCSSPageSize: true })) > 1)
    await laptop.emulateMedia({ media: 'print' })
    await laptop.setViewportSize({ width: 703, height: 1000 })
    assert.deepEqual(await laptop.locator('#hosts [data-slot=host] strong').evaluateAll((all) => all.filter((e) => e.scrollWidth > e.clientWidth + 1).map((e) => e.innerText)), [])
    assert.equal(await laptop.locator('main').isVisible(), false)
    await laptop.locator('#drawer [data-action=close]').waitFor({ state: 'hidden' })
    await laptop.goto(origin + '/reports/fixes')
    await laptop.locator('#remediation [data-slot=figure]').first().waitFor()
    assert.equal(await laptop.locator('#remediation [data-slot=figure]').first().evaluate((e) => getComputedStyle(e).breakInside), 'avoid')

    // A laptop is not high enough for the whole menu. Its scroll bar takes room, and must not bring a second one with it.
    const bars = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'], ignoreDefaultArgs: ['--hide-scrollbars'] })
    try {
      const p = await bars.newPage({ viewport: { width: 1366, height: 640 } })
      await p.goto(origin + '/vulnerabilities')
      if (layout !== 'classic') await openMenu(p)
      await p.locator('#side [data-slot=menu-count]').first().waitFor()
      const [high, wide] = await p.locator('#side').evaluate((e) => [e.scrollHeight > e.clientHeight, e.scrollWidth - e.clientWidth])
      assert.equal(high || layout === 'dashboard', true)
      assert.equal(wide, 0, 'the menu scrolls sideways')
    } finally {
      await bars.close()
    }
  } finally {
    await browser.close()
  }
  console.log('Menu passed')
})
