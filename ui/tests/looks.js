// How the pages look: what a person chooses follows them to another browser, the administrator sets it for everybody
// and for the sign-in page, nothing flashes, and no look changes the width of a column.
//   FLAWFORGE_BIN=<program> FLAWFORGE_PAGES=<test program of internal/server> node tests/looks.js
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { chromium } from 'playwright-core'
import { offset, withDemo } from './fixture.js'

const looks = ['flawforge', 'blue', 'contrast', 'quiet']
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
const errors = []
const shot = (p, name) => process.env.OUT && p.screenshot({ path: `${process.env.OUT}/${name}.png` })
const ready = (p) => p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]'))
const shown = (p) => p.evaluate(() => { const { look, theme, density } = document.documentElement.dataset; return [look, theme, density].join(' ') })

async function people() {
  const own = 'http://127.0.0.1:' + (offset + 4392)
  // Without a look of the environment, because this test sets it for everybody itself.
  const server = spawn(process.env.FLAWFORGE_PAGES, ['-test.run', '^TestServePages$'], { env: { ...process.env, APPEARANCE: '', PAGES_PORT: String(offset + 4392) }, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] })
  const ended = once(server, 'exit')
  for (let log = ''; !log.includes('ready'); ) log += (await Promise.race([once(server.stdout, 'data'), ended.then(() => { throw Error('The server did not start: ' + log) })]))[0]
  server.stdout.resume()
  async function visitor(role) {
    const context = await browser.newContext({ viewport: { width: 1366, height: 850 } })
    if (role) {
      const r = await context.request.post(own + '/login', { headers: { origin: 'https://flawforge.example.org' }, form: { username: role, password: 'a passphrase for tests' }, maxRedirects: 0 })
      assert.equal(r.status(), 302, role + ' signs in')
    }
    const p = await context.newPage()
    p.setDefaultTimeout(8000)
    p.on('pageerror', (e) => errors.push(e.message))
    return p
  }
  const open = async (p, address) => (await p.goto(own + address), ready(p))
  const saved = (p) => p.waitForResponse((r) => r.url().endsWith('/me/appearance') && r.request().method() === 'PUT').then((r) => assert.equal(r.status(), 200))
  try {
    // A person chooses, and sees it at once.
    const reader = await visitor('reader')
    await open(reader, '/about')
    assert.equal(await shown(reader), 'flawforge light compact')
    await reader.locator('[data-slot=user-button]').click()
    await Promise.all([saved(reader), reader.locator('[role=menuitemradio]', { hasText: 'Dark' }).click()])
    assert.equal(await shown(reader), 'flawforge dark compact')
    assert.ok(await reader.locator('[role=menu]').isVisible(), 'the menu stays open')
    await reader.locator('[role=menu] a[href="/profile/appearance"]').click()
    await reader.getByRole('heading', { name: 'Appearance' }).waitFor()
    await Promise.all([saved(reader), reader.getByRole('radio', { name: 'High contrast' }).check()])
    await Promise.all([saved(reader), reader.getByRole('radio', { name: 'Comfortable' }).check()])
    assert.equal(await shown(reader), 'contrast dark comfortable')
    await shot(reader, 'appearance')

    // It is there after signing out, and in another browser, from the first moment on: the loading page has it already.
    await reader.context().request.post(own + '/logout', { headers: { origin: 'https://flawforge.example.org' }, maxRedirects: 0 })
    await reader.goto(own + '/about')
    await reader.locator('[name=username]').waitFor()
    assert.equal(await shown(reader), 'flawforge light compact', 'the sign-in page is as for everybody')
    const elsewhere = await visitor('reader')
    let go
    const held = new Promise((resolve) => (go = resolve))
    await elsewhere.route('**/assets/*.js', async (r) => (await held, r.continue()))
    const loading = elsewhere.goto(own + '/about')
    loading.catch(() => undefined) // what is wrong with the loading page says more
    await elsewhere.locator('#boot .boot-card').waitFor()
    assert.equal(await shown(elsewhere), 'contrast dark comfortable')
    assert.equal(await elsewhere.locator('.boot').evaluate((e) => getComputedStyle(e).backgroundColor), 'rgb(0, 0, 0)')
    assert.equal(await elsewhere.locator('.boot-bar i').evaluate((e) => getComputedStyle(e).backgroundImage), 'none', 'nothing shines')
    go()
    await loading
    await ready(elsewhere)
    assert.equal(await shown(elsewhere), 'contrast dark comfortable')

    // A page follows the system until the person chooses.
    const analyst = await visitor('analyst')
    await analyst.emulateMedia({ colorScheme: 'dark' })
    await open(analyst, '/profile/appearance')
    assert.equal(await shown(analyst), 'flawforge dark compact')

    // The administrator sets it for everybody. A colour that nobody can read is refused, and so is a logo that can run something.
    const admin = await visitor('admin')
    await open(admin, '/settings/appearance')
    await admin.locator('main [name=look]').selectOption('blue')
    await admin.locator('[name=organization]').fill('Example & <Sons>')
    await admin.locator('[name=accent]').fill('#ffcc00')
    await admin.getByText('Contrast 1.5 to 1: too light').waitFor()
    await admin.getByRole('button', { name: 'Save settings' }).click()
    await admin.getByRole('alert').filter({ hasText: 'without < and >' }).or(admin.getByRole('alert').filter({ hasText: 'too light to read' })).waitFor()
    await admin.locator('[name=organization]').fill('Example & Sons')
    await admin.getByRole('button', { name: 'Save settings' }).click()
    await admin.getByRole('alert').filter({ hasText: 'too light to read' }).waitFor()
    await admin.locator('[name=accent]').fill('#7A3DB8')
    await admin.getByRole('button', { name: 'Save settings' }).click()
    await admin.locator('[data-slot=saved]', { hasText: 'Saved.' }).waitFor()
    assert.equal(await shown(admin), 'blue light compact')
    await admin.locator('[data-slot=organization]', { hasText: 'Example & Sons' }).waitFor()
    assert.equal(await admin.getByRole('button', { name: 'Save settings' }).evaluate((e) => getComputedStyle(e).backgroundColor), 'rgb(122, 61, 184)')
    const svg = (inside) => ({ name: 'logo.svg', mimeType: 'image/svg+xml', buffer: Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 16"><path d="M0 0h40v16H0z" fill="#234"/>${inside}</svg>`) })
    const file = admin.locator('[data-slot=logo] input[type=file]')
    await file.setInputFiles(svg('<script>parent.hacked=1</script>'))
    await admin.getByText('more than a drawing in it (script)').waitFor()
    await file.setInputFiles({ name: 'logo.png', mimeType: 'image/png', buffer: Buffer.alloc(100_001) })
    await admin.getByText('The logo can have up to 100 KB.').waitFor()
    await file.setInputFiles(svg(''))
    await admin.locator('#rail [data-slot=organization] img').waitFor()
    assert.ok(await admin.locator('#rail [data-slot=organization] img').evaluate((e) => e.decode().then(() => e.naturalWidth > 0)))
    await shot(admin, 'settings-appearance')

    const stranger = await visitor()
    await stranger.goto(own + '/')
    assert.equal(await shown(stranger), 'blue light compact')
    assert.equal(await stranger.locator('.organization').innerText(), 'Example & Sons')
    assert.ok(await stranger.locator('.organization img').evaluate((e) => e.decode().then(() => e.naturalWidth > 0)))
    await shot(stranger, 'signin-blue')
    await open(analyst, '/about')
    assert.equal(await shown(analyst), 'blue dark compact')
    await open(elsewhere, '/profile/appearance')
    assert.equal(await shown(elsewhere), 'contrast dark comfortable', 'what somebody chose stays')
    await Promise.all([saved(elsewhere), elsewhere.locator('[data-action=resetlook]').click()])
    await elsewhere.waitForFunction(() => document.documentElement.dataset.look === 'blue')
    assert.equal(await shown(elsewhere), 'blue light compact')
    assert.equal(await elsewhere.locator('[data-action=resetlook]:enabled').count(), 0)

    // Readers have no such form, and the server refuses it too.
    await open(elsewhere, '/settings/appearance')
    assert.equal(await elsewhere.locator('main [name=look], [data-slot=logo]').count(), 0)
    const refused = await elsewhere.evaluate(() => Promise.all([['PATCH', '', '{"values":{"appearance":{"look":"quiet"}},"revision":0}', 'application/json'], ['PUT', '/logo', 'x', 'application/octet-stream'], ['DELETE', '/logo', null, 'application/json']].map(([method, at, body, type]) => fetch('/api/v1/settings' + at, { method, body, headers: { 'Content-Type': type } }).then((r) => r.status))))
    assert.deepEqual(refused, [403, 403, 403])
    for (const look of looks)
      for (const mode of ['light', 'dark']) {
        const status = await admin.evaluate(async ([look, mode]) => {
          const { revision } = await fetch('/api/v1/settings').then((r) => r.json())
          return fetch('/api/v1/settings', { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ revision, values: { appearance: { look, mode, organization: 'Example & Sons' } } }) }).then((r) => r.status)
        }, [look, mode])
        assert.equal(status, 200)
        await stranger.goto(own + '/')
        assert.equal(await shown(stranger), `${look} ${mode} compact`)
        await shot(stranger, `signin-${look}-${mode}`)
      }
  } finally {
    server.stdin.end()
    await ended
  }
}

const lists = ['/overview', '/vulnerabilities', '/packages', '/hosts', '/hosts/demo-19', '/configuration', '/scanners', '/plan', '/decisions', '/decisions/my-teams', '/tickets', '/reports', '/teams', '/settings/access']
async function widths(origin, api) {
  const wrong = []
  const choose = (look, mode, density) => fetch(api + '/api/v1/me/appearance', { method: 'PUT', headers: { 'Content-Type': 'application/json', origin: api }, body: JSON.stringify({ look, mode, density }) }).then((r) => assert.equal(r.status, 200))
  const context = await browser.newContext()
  const p = await context.newPage()
  p.setDefaultTimeout(8000)
  p.on('pageerror', (e) => errors.push(e.message))
  const before = new Map()
  for (const [look, density] of [...looks.map((look) => [look, 'compact']), ['flawforge', 'comfortable']]) {
    await choose(look, 'light', density)
    for (const width of [1366, 1905, 390]) {
      await p.setViewportSize({ width, height: 850 })
      for (const address of lists) {
        await p.goto(origin + address)
        await ready(p)
        await p.waitForLoadState('networkidle') // some tables come after the page
        await p.evaluate(() => document.fonts.ready)
        const now = await p.evaluate(() => ({
          over: Math.max(document.documentElement.scrollWidth - innerWidth, ...[...document.querySelectorAll('[data-slot=table-scroll]')].map((e) => e.scrollWidth - e.clientWidth)),
          columns: [...document.querySelectorAll('main th')].filter((e) => e.getClientRects().length).map((e) => { const { width, height } = e.getBoundingClientRect(); return Math.round(width) + 'x' + Math.round(height) }).join(' '),
          rows: [...document.querySelectorAll('main #results tbody tr')].slice(0, 5).map((e) => Math.round(e.getBoundingClientRect().height)).join(' '),
        }))
        const at = `${address} at ${width}`
        if (now.over > 2) wrong.push(`${at}, ${look}, ${density}: ${now.over} px too wide`)
        const same = now.columns + '|' + now.rows
        if (look === 'flawforge' && density === 'compact') before.set(at, same)
        // Two densities are for the desk; a phone shows the same in both.
        else if ((density === 'compact' || width === 390) && before.get(at) !== same) wrong.push(`${at}, ${look}: ${same} instead of ${before.get(at)}`)
      }
    }
  }
  assert.deepEqual(wrong, [], wrong.join('\n'))

  // With a look of one's own a row still opens, and the button inside of it does its own work.
  await choose('blue', 'light', 'compact')
  await p.setViewportSize({ width: 1366, height: 850 })
  await p.goto(origin + '/vulnerabilities')
  await ready(p)
  await p.locator('#results tr[data-cve] td:nth-child(2)').first().click()
  await p.locator('#drawer').waitFor()

  // The sign before a day that is past is for the eye only: a screen reader says it in words.
  await choose('contrast', 'light', 'compact')
  await p.goto(origin + '/vulnerabilities')
  await ready(p)
  const past = p.locator('#results td[data-slot=due]:has([data-late])').first()
  assert.match(await past.ariaSnapshot(), /past due/i)
  assert.doesNotMatch(await past.ariaSnapshot(), /!/)
  await choose('blue', 'light', 'compact')

  // A day that is past says so, and another one does not get a sign that it is not.
  await p.setViewportSize({ width: 390, height: 850 })
  await p.goto(origin + '/overview')
  await ready(p)
  const days = await p.locator('main tr[data-cve] td:first-child').allInnerTexts()
  assert.ok(days.some((text) => /Past due/.test(text)) && days.every((text) => !/(^|\D)0\d+ \w+ \d{4}/.test(text)), days.join())

  // Paper is white in every look, and the severities keep their colours and get textures where colours are not enough.
  await choose('quiet', 'dark', 'comfortable')
  await p.setViewportSize({ width: 1366, height: 850 })
  await p.goto(origin + '/reports')
  await ready(p)
  const colours = () => p.evaluate(() => [getComputedStyle(document.body).backgroundColor, getComputedStyle(document.querySelector('[data-slot=plot] .fill-critical')).fill])
  await p.emulateMedia({ media: 'print' })
  assert.deepEqual(await colours(), ['rgb(255, 255, 255)', 'rgb(142, 12, 20)'])
  await p.emulateMedia({ media: 'screen', forcedColors: 'active' })
  assert.notEqual(await p.locator('[data-slot=plot] [data-slot=texture]').first().evaluate((e) => getComputedStyle(e).display), 'none')
  await context.close()
}

try {
  // Either part alone: node tests/looks.js people, or widths.
  if (process.argv[2] !== 'widths') await people()
  if (process.argv[2] !== 'people') await withDemo(4394, false, widths)
  assert.deepEqual(errors, [])
  console.log('Looks passed')
} finally {
  await browser.close()
}
