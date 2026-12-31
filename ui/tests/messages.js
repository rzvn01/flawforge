// What no update fixes, messages about new findings, the report by mail each month, and the list of the EU.
//   FLAWFORGE_BIN=<program> node tests/messages.js
import assert from 'node:assert/strict'
import { createServer } from 'node:net'
import { chromium } from 'playwright-core'
import { withDemo } from './fixture.js'

// A mail server that takes everything and keeps the last mail.
let mail = ''
const post = createServer((socket) => {
  let data = false, text = ''
  socket.on('error', () => {})
  socket.write('220 test\r\n')
  socket.on('data', (raw) => {
    text += raw
    for (let end; (end = text.indexOf(data ? '\r\n.\r\n' : '\r\n')) >= 0; ) {
      const line = text.slice(0, end)
      text = text.slice(end + (data ? 5 : 2))
      if (data) mail = line
      const starts = !data && line === 'DATA'
      socket.write(data ? '250 taken\r\n' : starts ? '354 go on\r\n' : line === 'QUIT' ? '221 bye\r\n' : '250 ok\r\n')
      data = starts
    }
  })
})
await new Promise((ready) => post.listen(0, '127.0.0.1', ready))
const mailServer = { SMTP_URL: `smtp://127.0.0.1:${post.address().port}?ignoreTLS=true`, SMTP_FROM: 'FlawForge <flawforge@example.org>' }

await withDemo(4478, false, async (origin) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  try {
    const p = await browser.newPage({ viewport: { width: 1366, height: 850 } })
    p.setDefaultTimeout(10_000)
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
        const at = part && p.locator(part).first()
        if (at && (await at.isVisible())) await at.scrollIntoViewIfNeeded()
        assert.ok(await p.evaluate(() => document.documentElement.scrollWidth - innerWidth <= 1), `${name} is wider than ${width}`)
        if (process.env.OUT) await p.screenshot({ path: `${process.env.OUT}/${name}-${width}.png` })
      }
      await p.setViewportSize({ width: 1366, height: 850 })
    }
    const ask = async (path) => (await p.request.get(origin + '/api/v1/' + path)).json()

    // The boxes count what the list shows, and the reasons add up to the box above them.
    await open('/vulnerabilities')
    const box = (id) => p.locator(`[data-slot=fixes] [data-facet="${id}"]`)
    const count = async (id) => Number((await box(id).locator('b').innerText()).replaceAll(',', ''))
    const [yes, no] = [await count('fix'), await count('fix-no')]
    assert.ok(yes > 0 && no > 0)
    assert.equal(yes + no, (await ask('vulnerabilities?limit=1')).findings)
    await box('fix-no').focus()
    await p.keyboard.press('Space')
    await p.waitForURL(/fix=no/)
    await box('fix-will-not-fix').waitFor()
    assert.equal((await ask('vulnerabilities?limit=1&fix=no')).findings, no)
    let sum = 0
    for (const reason of ['unexplained', 'not-yet', 'under-investigation', 'deferred', 'end-of-support', 'will-not-fix']) if (await box('fix-' + reason).count()) sum += await count('fix-' + reason)
    assert.equal(sum, no)
    await look('no-update')
    await box('fix-will-not-fix').click()
    await p.waitForURL(/fix=will-not-fix/)
    await p.waitForFunction(() => !document.querySelector('main[aria-busy]'))
    assert.equal(await box('fix-will-not-fix').getAttribute('aria-pressed'), 'true')
    await open('/')
    const work = p.locator('[data-slot=work]')
    await work.waitFor()
    assert.match(await work.innerText(), /^Updates can remove [\d,]+ of [\d,]+ open findings \(\d+%\)\. No update removes the other [\d,]+, among them .*will not fix\. Show them$/)
    await look('overview', '[data-slot=work]')
    await open('/plan')
    await look('plan', '[data-slot=beside]')

    // What is chosen in the settings is there after a new start of the page.
    await open('/settings/notifications')
    await p.locator('[name=n-new]').selectOption('critical')
    await p.getByRole('button', { name: 'Add recipients' }).click()
    await p.locator('[name=mail-to]').last().fill('board@example.org')
    await p.locator('[name=mail-only]').last().selectOption('monthly')
    const nothing = p.getByText('Off, so those who get only this report get nothing')
    await nothing.waitFor()
    await p.locator('[name=n-month]').selectOption('2')
    await nothing.waitFor({ state: 'detached' })
    await look('notifications', '[name=n-month]')
    await p.locator('main').getByRole('button', { name: /^Save/ }).click()
    await p.waitForFunction(async () => (await (await fetch('/api/v1/settings')).json()).values.notify.monthDay === 2)
    const { notify } = (await ask('settings')).values
    assert.deepEqual([notify.newFindings, notify.monthlyRecipients, notify.recipients.filter((r) => r.only === 'monthly')], ['critical', [{ team: 'all', emails: ['board@example.org'] }], []])
    await open('/settings/notifications')
    assert.equal(await p.locator('[name=mail-only]').last().inputValue(), 'monthly')

    // The mail has the sentence of the page and the file, and can be read on a phone.
    const said = await p.request.post(origin + '/api/v1/settings/test-message', { headers: { Origin: origin }, data: { email: 'board@example.org', kind: 'monthly' } })
    assert.equal(said.status(), 200, await said.text())
    const html = mail.slice(mail.indexOf('<div', mail.search(/Content-Type: text\/html/i)))
    const page = Buffer.from(html.slice(0, html.indexOf('\r\n--')).replace(/\r\n\.\./g, '\r\n.').replace(/=\r\n/g, '').replace(/=([0-9A-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16))), 'latin1').toString('utf8')
    const sentence = (await ask('comparison?period=month')).sentence
    const alone = await browser.newPage({ viewport: { width: 390, height: 844 } })
    await alone.setContent(page)
    const text = await alone.locator('body').innerText()
    assert.ok(text.includes(sentence), sentence + '\n' + text)
    assert.match(mail, /filename="?vulnerability-report-\d{4}-\d\d\.csv"?/)
    for (const [width, height] of [[390, 844], [800, 1000]]) {
      await alone.setViewportSize({ width, height })
      if (process.env.OUT) await alone.screenshot({ path: `${process.env.OUT}/mail-${width}.png`, fullPage: true })
    }
    await alone.setViewportSize({ width: 390, height: 844 })
    assert.ok((await alone.evaluate(() => document.documentElement.scrollWidth - innerWidth)) <= 1, 'the mail is too wide for a phone')
    await alone.close()

    // The list of the EU counts everywhere as soon as it is chosen.
    const before = new Set((await ask('vulnerabilities?kev=true&limit=500')).items.map((v) => v.id))
    await open('/settings')
    await p.locator('[name=exploitedLists]').selectOption('both')
    await look('lists', '[name=exploitedLists]')
    await p.locator('main').getByRole('button', { name: /^Save/ }).click()
    await p.waitForFunction(async () => (await (await fetch('/api/v1/settings')).json()).values.sla.exploitedLists === 'both')
    const more = (await ask('vulnerabilities?kev=true&limit=500')).items.map((v) => v.id).filter((id) => !before.has(id))
    assert.ok(more.length > 0, 'the EU has some that CISA has not')
    await open('/vulnerabilities/' + more[0])
    await p.getByText(/^EU list since /).waitFor()
    await look('eu', 'text=/^EU list since /')
    await open('/about')
    await look('about', 'text=EU')
    assert.deepEqual(errors, [])
    console.log('Messages passed')
  } finally {
    await browser.close()
  }
}, mailServer)
post.close()
