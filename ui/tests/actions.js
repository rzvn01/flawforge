// What the demo has no data for: approvals, tickets, FlawForge accounts, tokens and a temporary password.
// The answers are changed on the way, and every change the pages ask for is caught and compared: node tests/actions.js
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { menu, withDemo } from './fixture.js'

await withDemo(4388, false, async (origin) => {
  const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  const p = await browser.newPage({ viewport: { width: 1440, height: 940 } })
  p.setDefaultTimeout(6000)
  const errors = []
  p.on('pageerror', (e) => errors.push(e.message))
  let summary = {}
  await p.route('**/api/v1/summary', async (route) => {
    const r = await route.fetch()
    const a = await r.json()
    await route.fulfill({ response: r, json: { ...a, ...summary, user: { ...a.user, ...summary.user } } })
  })
  /** Answers for one address and what is below it; what was sent there is collected: method, the rest of the path, body. */
  async function stand(path, read, saved = () => undefined) {
    const sent = []
    await p.route(new RegExp('/api/v1/' + path + '(/[^?]*)?(\\?|$)'), async (route) => {
      const method = route.request().method()
      if (method === 'GET') return route.fulfill({ json: read(sent) })
      const below = new URL(route.request().url()).pathname.split('/api/v1/' + path)[1]
      const body = route.request().postDataJSON()
      sent.push([method + below, ...(body ? [body] : [])])
      const answer = saved(method + below)
      await route.fulfill(answer ? { json: answer } : { status: 204 })
    })
    return sent
  }
  const open = async (address) => {
    await p.goto('about:blank')
    await p.goto(origin + address)
    await p.locator('main h1').waitFor()
  }
  const told = (text) => p.locator('#toast', { hasText: text }).waitFor()
  try {
    // Sign out reaches the server, although the menu closes at the click.
    summary = { live: true }
    let left = ''
    await p.route('**/logout', async (route) => {
      left = route.request().method()
      await route.fulfill({ contentType: 'text/html', body: '<p>signed out</p>' })
    })
    await open('/overview')
    await p.locator('[data-slot=user-button]').click()
    await p.getByRole('menuitem', { name: 'Sign out' }).click()
    await p.getByText('signed out').waitFor()
    assert.equal(left, 'POST')
    summary = {}

    // A temporary password: whatever page is asked for, only the one to change it is shown.
    summary = { signIn: { local: true, sso: false }, user: { local: true, username: 'ada', mustChange: true } }
    const passwords = await stand('me/password', () => ({}))
    await open('/hosts')
    await p.getByText('Your password is temporary. Choose your own before you continue.').waitFor()
    assert.match(p.url(), /\/profile\/password$/)
    await menu(p, 'a[href^="/vulnerabilities"]')
    await p.waitForTimeout(300)
    assert.match(p.url(), /\/profile\/password$/)
    assert.equal(await p.locator('#results').count(), 0, 'no other page behind it')
    const fill = async (...values) => {
      for (const [i, name] of ['current', 'next', 'again'].entries()) await p.locator(`[name=${name}]`).fill(values[i])
    }
    await fill('temporary', 'four words make one', 'four words make two')
    await p.locator('#pwform button[type=submit]').click()
    await p.getByText('The new passwords are not the same.').waitFor()
    assert.equal(passwords.length, 0)
    await fill('temporary', 'four words make one', 'four words make one')
    await p.locator('#pwform button[type=submit]').click()
    await p.getByRole('heading', { name: 'Password changed' }).waitFor()
    assert.deepEqual(passwords, [['PUT', { current: 'temporary', next: 'four words make one' }]])

    // Accounts and tokens
    summary = { signIn: { local: true, sso: true, tokenMakerDays: 90 } }
    const users = await stand('users', () => ({ items: [{ username: 'ada', name: 'Ada', role: 'analyst', groups: ['g-ot'] }, { username: 'bob', name: 'Bob', role: 'reader', groups: [], locked: true }] }), (what) => (what.startsWith('POST') ? { password: 'shown-once-1' } : what.startsWith('PATCH') ? { username: 'ada', name: 'Ada', role: 'analyst', groups: [] } : undefined))
    const tokens = await stand('tokens', () => ({ items: [{ id: 't1', name: 'grafana', kind: 'read', by: 'ada', created: '2026-12-01T10:00:00Z', expires: '2027-12-01T10:00:00Z', used: null, ended: false }, { id: 't2', name: 'stopped', kind: 'read', by: 'Kim', created: '2026-12-01T10:00:00Z', expires: '2027-12-01T10:00:00Z', used: null, ended: true }, { id: 't3', name: 'weekly', kind: 'read', by: 'Lee', created: '2026-06-01T10:00:00Z', expires: '2099-12-01T10:00:00Z', used: null, ended: false, makerSignIn: { last: '2026-06-02T10:00:00Z', suspends: '2026-08-31T10:00:00Z', suspended: true } }] }), (what) => (what === 'POST' ? { token: 'secret-token-1' } : undefined))
    await open('/settings/access')
    const ada = p.locator('tr[data-user=ada]')
    const bob = p.locator('tr[data-user=bob]')
    await ada.locator('[name=role]').selectOption('admin')
    await p.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click()
    assert.equal(users.length, 0, 'nobody becomes an administrator without a question')
    await ada.locator('[name=role]').selectOption('admin')
    await p.getByRole('dialog').getByRole('button', { name: 'Make administrator' }).click()
    await told('Role changed')
    await bob.locator('[data-user-act=unlock]').click()
    await told('User unlocked')
    await bob.locator('[data-user-act=disable]').click()
    await p.getByRole('dialog').getByRole('button', { name: 'Disable user' }).click()
    await told('User disabled')
    assert.equal(await p.locator('[data-slot=shown-once]').count(), 0, 'no change of an account shows a password')
    await ada.locator('[data-user-act=reset]').click()
    await p.getByRole('dialog').getByRole('button', { name: 'Reset password' }).click()
    await p.locator('[data-slot=shown-once]', { hasText: 'shown-once-1' }).waitFor()
    await bob.locator('[data-user-act=delete]').click()
    await p.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click()
    await bob.locator('[data-user-act=delete]').click()
    await p.getByRole('dialog').getByRole('button', { name: 'Delete user' }).click()
    await told('User deleted')
    await p.locator('#adduser [name=username]').fill('eve')
    await p.locator('#adduser [name=name]').fill('Eve')
    await p.locator('#adduser [name=role]').selectOption('analyst')
    await p.locator('#adduser [name=groups]').selectOption(['g-ot'])
    await p.locator('#adduser button[type=submit]').click()
    await p.waitForFunction(() => document.querySelector('[data-slot=shown-once]')?.textContent.includes('eve'))
    assert.deepEqual(users, [
      ['PATCH/ada', { role: 'admin' }],
      ['PATCH/bob', { locked: false }],
      ['PATCH/bob', { disabled: true }],
      ['POST/ada/password'],
      ['DELETE/bob'],
      ['POST', { username: 'eve', name: 'Eve', role: 'analyst', groups: ['g-ot'] }],
    ])
    // Text that was not sent: leaving asks, staying keeps it, and after sending nobody asks.
    await p.locator('[placeholder=grafana]').pressSequentially('backup')
    await menu(p, 'a[href="/packages"]')
    await p.getByRole('dialog', { name: 'Leave Settings?' }).getByRole('button', { name: 'Cancel' }).click()
    assert.equal(await p.locator('[placeholder=grafana]').inputValue(), 'backup')
    await p.locator('[name=days]').fill('30')
    await p.locator('[name=days]').press('Enter')
    await p.locator('[data-slot=shown-once]', { hasText: 'secret-token-1' }).waitFor()
    const line = (name) => p.locator('#tokens tbody tr', { hasText: name })
    await line('grafana').getByText('ada', { exact: true }).waitFor()
    await line('stopped').getByText('Ended', { exact: true }).waitFor()
    await line('weekly').locator('td', { hasText: /^Suspended/ }).waitFor()
    await line('weekly').getByText('No sign-in since 2 Jun 2026', { exact: true }).waitFor()
    await line('weekly').getByText('Expires 1 Dec 2099', { exact: true }).waitFor()
    await line('weekly').locator('td').nth(2).getByText('Last sign-in 2 Jun 2026', { exact: true }).waitFor()
    await p.locator('#tokens p', { hasText: 'it is suspended when that person has not signed in for 90 days' }).waitFor()
    await p.locator('[data-deltoken=t1]').click()
    await p.getByRole('dialog').getByRole('button', { name: 'Delete token' }).click()
    await told('Token deleted')
    assert.deepEqual(tokens, [['POST', { name: 'backup', days: 30, kind: 'read' }], ['DELETE/t1']])
    await menu(p, 'a[href="/packages"]')
    await p.waitForURL('**/packages')

    // Approvals: one, and all that are shown; one that is out of date cannot be approved.
    summary = { approval: 'all', waiting: 3, toApprove: 2 }
    const row = (id, more) => ({ id, cve: 'CVE-2021-44228', scope: 'all', value: '*', label: 'All hosts', state: 'risk-accepted', actor: 'bob', at: '2026-12-21T10:00:00Z', active: false, waiting: true, editWaiting: false, covered: 3, overdue: 0, unconfirmed: 0, confirmed: false, mayApprove: true, ...more })
    await p.route(/\/api\/v1\/decisions\?.*list=approvals/, (route) => route.fulfill({ json: { items: [row('1'), row('2'), row('3', { outdated: true })], total: 3 } }))
    const approved = await stand('decisions/approve', () => ({}))
    await open('/decisions/approvals')
    const link = p.locator('#side a[href="/decisions/approvals?approvable=yes"]')
    assert.equal((await link.textContent()).trim(), '2', 'the number opens what it counts')
    await p.locator('[data-approve="1"]').click()
    await p.getByRole('dialog').getByRole('button', { name: 'Approve' }).click()
    await told('Approved')
    assert.ok(await p.locator('[data-approve="3"]').isDisabled(), 'it stays in sight and cannot be used')
    await p.locator('[data-action=approveall]').click()
    await p.getByRole('dialog', { name: 'Approve 2 decisions?' }).getByRole('button', { name: 'Approve' }).click()
    await told('2 decisions approved')
    assert.deepEqual(approved, [['POST', { ids: ['1'] }], ['POST', { ids: ['1', '2'] }]])

    // A ticket for the hosts of one team, from the panel of a CVE
    summary = { tickets: 'webhook' }
    const ticket = { id: 'k1', cve: 'CVE-2021-44228', pkg: 'Log4j Core', number: '4711', url: 'https://tickets.example.org/4711', title: 'Update', team: 'g-platform', teamName: 'Platform team', actor: 'ada', at: '2026-12-21T10:00:00Z', count: 12, left: 12 }
    const asked = await stand('vulnerabilities/CVE-2021-44228/tickets', (sent) => ({ items: sent.length ? [ticket] : [], total: sent.length }), () => ticket)
    await open('/vulnerabilities?state=needs-review')
    assert.equal(await p.locator('#side a[href="/tickets"]').count(), 1, 'in the menu when tickets are set up')
    await p.locator('#results tr[data-cve] a[data-row]').first().click()
    await p.locator('#tickets summary', { hasText: 'Tickets (0)' }).click()
    await p.locator('#tickets [name=team]').selectOption('g-platform')
    await p.locator('#tickets [name=title]').fill('Update')
    await p.locator('#tickets [name=note]').fill('Before Friday')
    await p.locator('#tickets button[type=submit]').click()
    await told('Ticket 4711 created for 12 hosts')
    await p.locator('#tickets summary', { hasText: 'Tickets (1)' }).waitFor()
    assert.deepEqual(asked, [['POST', { team: 'g-platform', title: 'Update', note: 'Before Friday' }]])
    assert.match(await p.locator('#tickets [name=team] option[value=g-platform]').innerText(), /has ticket 4711/)
    assert.equal(await p.locator('#tickets a[target=_blank]').getAttribute('href'), ticket.url)

    // All updates, with one decision for all that an update removes. It is here because a person can make only so many
    // changes in a minute, and the other tests with this server make few.
    summary = {}
    const ready = () => p.waitForTimeout(60).then(() => p.waitForFunction(() => document.querySelector('main h1') && !document.querySelector('#boot, main[aria-busy]')))
    await p.context().grantPermissions(['clipboard-read', 'clipboard-write'])
    const copied = () => p.evaluate(() => navigator.clipboard.readText()).then((text) => text.replaceAll('\r', ''))
    await open('/plan')
    assert.ok(await p.locator('tr[data-step]').count() > 5, 'all of them, and not only the first ones')
    const gone = (n) => p.locator('[data-slot=figure] b').nth(n).innerText()
    await p.locator('[name=first]').selectOption('critical')
    await p.locator('[name=take]').selectOption('75%')
    await ready()
    assert.ok(parseInt(await gone(1)) >= 75)
    assert.equal(await p.locator('tr[data-step] td:last-child').last().innerText(), await gone(1))
    // The commands of all of them at once.
    await p.locator('[data-action=allcommands]').click()
    await p.locator('[data-slot=step-commands] pre').first().waitFor()
    // One window at a time: a click on it makes the plan for its hosts. Which window comes first depends on the day.
    await open('/updates/maintenance')
    await p.locator('tr[data-window]', { hasText: 'last Friday' }).locator('a').click()
    await p.locator('main h1', { hasText: 'All updates' }).waitFor()
    await ready()
    assert.equal(await p.locator('[name=scope]').inputValue(), 'window:last Friday')
    await p.locator('[data-action=copyplan]').click()
    // Each step names its first hosts, and the end says where all of them are.
    assert.match(await copied(), /^Updates for the hosts with the window last Friday, [\s\S]*\n\d+\. Log4j Core on 16 hosts\n {3}Install version 2\.17\.1 or newer\n {3}Removes .*\n {3}Hosts: (KIOSK-\d+, ){7}KIOSK-\d+ and 8 more\n[\s\S]*\nAll hosts of each step: http:\S+\/plan\?\S*window=last\+Friday/)
    // A step opens with the keyboard, and the address keeps it.
    const step = p.locator('tr[data-step="Log4j Core"]')
    await step.locator('button').focus()
    await p.keyboard.press('Enter')
    await p.locator('#step-details tr[data-asset]').nth(15).waitFor()
    assert.equal(await step.locator('button').getAttribute('aria-expanded'), 'true')
    await p.locator('[data-action=copystep]').click()
    await p.waitForTimeout(100)
    assert.equal((await copied()).split('\n').filter((line) => /^- KIOSK-\d+ \(window: last Friday, next /.test(line)).length, 16)
    const [file] = await Promise.all([p.waitForEvent('download'), p.locator('#step-details [data-export="csv"]').click()])
    assert.match(file.suggestedFilename(), /^flawforge-plan-.*\.csv$/)
    await p.reload()
    await p.locator('[data-action=mark]').click()
    await p.locator('#modal [name=owner]').selectOption('g-ot')
    await p.locator('#modal button[type=submit]').click()
    await p.locator('#impact', { hasText: '64 findings awaiting review will get this decision: one decision for each of 4 CVEs.' }).waitFor()
    await p.locator('#modal button[type=submit]').click()
    await p.locator('#toast', { hasText: '4 decisions saved for Log4j Core' }).waitFor()
    // The findings are still open, so the plan stays; there is nothing left to decide.
    assert.equal(await step.locator('td').nth(5).innerText(), '64')
    // Once it is installed, one more decision says so for all of it.
    await p.locator('[data-action=mark]').click()
    assert.equal(await p.locator('#modal [name=state]').inputValue(), 'fixed')
    assert.ok(await p.locator('#modal [name=state] option[value=remediation-required]').isDisabled(), 'nothing awaits review any more')
    await p.locator('#modal button[type=submit]').click()
    await p.locator('#impact', { hasText: '64 open findings will get this decision' }).waitFor()
    await p.locator('#modal button[type=submit]').click()
    await p.locator('#toast', { hasText: '4 decisions saved for Log4j Core' }).waitFor()
    await step.waitFor({ state: 'detached' })
    await p.locator('#toast button', { hasText: 'Undo' }).click()
    await step.waitFor()

    assert.deepEqual(errors, [])
    console.log('Actions passed')
  } finally {
    await p.unrouteAll({ behavior: 'ignoreErrors' })
    await browser.close()
  }
})
