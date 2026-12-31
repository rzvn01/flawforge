// Load on the public demo: 200 made-up visitors that click around and change things, then the same visitors filling
// their copies as far as they can, then many who start over. It prints answer times and memory.
//   FLAWFORGE_BIN=<program> node tests/load.js
// The program gets one processor. Every visitor has an address of its own, as if a proxy had added it.
import { execFileSync, spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { Agent, request } from 'node:http'

const port = (Number(process.env.TEST_PORT) || 4401) + (4390 % 40), origin = 'http://127.0.0.1:' + port, people = 200
const server = spawn(process.env.FLAWFORGE_BIN, {
  env: { ...process.env, MODE: 'demo', DEMO_ORIGIN: origin, PORT: String(port), METRICS_PORT: String(port + 1), TRUST_PROXY: '1', GOMAXPROCS: '1' },
  windowsHide: true, stdio: ['ignore', 'pipe', 'inherit'],
})
const agent = new Agent({ keepAlive: true, maxSockets: 100 })
const times = [], answers = {}
const send = (v, method, path, body) =>
  new Promise((done, fail) => {
    const began = performance.now()
    const headers = { 'X-Forwarded-For': v.address, ...(v.cookie && { Cookie: v.cookie }), ...(method !== 'GET' && { Origin: origin }), ...(body && { 'Content-Type': 'application/json' }) }
    const r = request({ agent, host: '127.0.0.1', port, method, path, headers }, (res) => {
      const cookie = res.headers['set-cookie']?.[0]
      if (cookie) v.cookie = cookie.split(';')[0]
      const parts = []
      res.on('data', (d) => parts.push(d))
      res.on('end', () => {
        times.push(performance.now() - began)
        answers[res.statusCode] = (answers[res.statusCode] || 0) + 1
        const text = Buffer.concat(parts).toString()
        done({ status: res.statusCode, text, json: () => JSON.parse(text) })
      })
    })
    r.on('error', fail)
    r.end(body && JSON.stringify(body))
  })
const get = (v, path) => send(v, 'GET', '/api/v1/' + path)
const change = (v, method, path, body) => send(v, method, '/api/v1/' + path, body)
const pause = (ms) => new Promise((r) => setTimeout(r, ms))
const pick = (a) => a[Math.floor(Math.random() * a.length)]
function memory() {
  if (process.platform !== 'win32') return Math.round(Number(readFileSync(`/proc/${server.pid}/status`, 'utf8').match(/VmRSS:\s+(\d+)/)[1]) / 1024) + ' MB'
  const [set, peak, cpu] = execFileSync('powershell', ['-NoProfile', '-Command', `$p = Get-Process -Id ${server.pid}; '{0:0} {1:0} {2:0.0}' -f ($p.WorkingSet64/1MB), ($p.PeakWorkingSet64/1MB), $p.CPU`]).toString().trim().split(' ')
  return `${set} MB, highest ${peak} MB, ${cpu} s of CPU so far`
}
async function report(what, began) {
  const sorted = times.splice(0).sort((a, b) => a - b), at = (p) => sorted[Math.floor(sorted.length * p)]?.toFixed(0)
  const copies = (await fetch(`http://127.0.0.1:${port + 1}/metrics`).then((r) => r.text())).match(/^flawforge_demo_copies (\d+)/m)[1]
  console.log(`${what}: ${sorted.length} requests in ${((Date.now() - began) / 1000).toFixed(0)} s, half within ${at(0.5)} ms, 95% within ${at(0.95)} ms, slowest ${at(0.9999)} ms; ${copies} copies; ${memory()}; answers ${JSON.stringify(answers)}`)
  for (const k in answers) delete answers[k]
}

try {
  await once(server.stdout, 'data')
  server.stdout.resume()
  console.log('started: ' + memory())
  const visitors = Array.from({ length: people }, (_, i) => ({ address: `198.18.${i >> 8}.${i & 255}` }))
  const cves = (await get(visitors[0], 'vulnerabilities?limit=500')).json().items.map((c) => c.id)
  const hosts = (await get(visitors[0], 'hosts?limit=500')).json().items.map((h) => encodeURIComponent(h.id))

  // People: a page asks several things at once, then somebody reads for some seconds.
  let began = Date.now()
  await Promise.all(visitors.map(async (v) => {
    await pause(Math.random() * 5000)
    await send(v, 'GET', '/')
    while (Date.now() - began < 45000) {
      const cve = pick(cves)
      await Promise.all(pick([
        ['summary', 'vulnerabilities?state=needs-review', 'views'], ['summary', 'hosts'], ['vulnerabilities/' + cve, `vulnerabilities/${cve}/comments`, `vulnerabilities/${cve}/details`, `vulnerabilities/${cve}/changes`],
        ['hosts/' + pick(hosts)], ['teams', 'remediation?days=90'], ['packages'], ['decisions?history=true'], ['exports/' + pick(['vulnerabilities.csv', 'openvex.json', 'audit-trail.csv'])],
      ]).map((p) => get(v, p)))
      if (Math.random() < 0.4) {
        const input = { cve, scope: 'all', value: '*', severity: 'all', state: 'duplicate', owner: 'g-ot', reason: 'Checked' }
        const p = await change(v, 'POST', 'decisions/preview', input)
        if (p.status === 200) await change(v, 'POST', 'decisions', { ...input, fingerprint: p.json().fingerprint })
        await change(v, 'POST', `vulnerabilities/${cve}/comments`, { text: 'Looks fine to me' })
      }
      await pause(2000 + Math.random() * 4000)
    }
  }))
  await report('people', began)

  // The worst: everybody fills their copy, has long lists of teams and rules, and searches for something new each time.
  began = Date.now()
  const long = '€'.repeat(1000)
  await Promise.all(visitors.map(async (v, i) => {
    const revision = (await get(v, 'settings')).json().revision
    const owners = { 'g-ot': 'OT engineering', 'g-platform': 'Platform team', 'g-secops': 'Security operations', ...Object.fromEntries(Array.from({ length: 190 }, (_, n) => ['team-' + n, 'Team ' + n + 'x'.repeat(60)])) }
    const settings = await change(v, 'PATCH', 'settings', { revision, values: { owners, hostContext: Array.from({ length: 300 }, (_, n) => ({ match: `*${n}*a*b*`, control: 'y'.repeat(60) })) } })
    if (settings.status !== 200) console.log('settings', settings.status, settings.text)
    // Decisions on many CVEs of a host at once are what fills a copy fastest, then single ones for the rest of the room.
    const host = hosts[i % 140], open = (await get(v, 'hosts/' + host)).json().cves.map((c) => c.id)
    for (let n = 0, some = 40; some >= 1 && n < 28; n++) {
      const r = await change(v, 'POST', `hosts/${host}/decisions`, { cves: open.slice(0, some), state: 'duplicate', owner: 'g-ot', reason: long, revision: (await get(v, 'summary')).json().revision })
      if (r.status === 507) some = Math.floor(some / 2)
      else if (r.status !== 201) console.log('bulk', r.status, r.text)
      await get(v, 'vulnerabilities?state=open&limit=500&q=' + n + 'z'.repeat(1500))
      await get(v, 'vulnerabilities?limit=500')
    }
    // Every patch plan that is kept has a line for each host and step.
    for (let take = 39; take <= 50; take++) await get(v, 'plan?take=' + take)
  }))
  await report('full copies', began)

  // Coming and going: nothing may be left of those who went.
  began = Date.now()
  for (let round = 0; round < 8; round++) {
    await Promise.all(visitors.map(async (v, i) => {
      await change(v, 'DELETE', 'demo/copy')
      v.address = `198.19.${round}.${i & 255}`
      const input = { cve: pick(cves), scope: 'all', value: '*', severity: 'all', state: 'duplicate', owner: 'g-ot', reason: long }
      const p = await change(v, 'POST', 'decisions/preview', input)
      if (p.status === 200) await change(v, 'POST', 'decisions', { ...input, fingerprint: p.json().fingerprint })
      await get(v, 'summary')
    }))
  }
  await report('1,600 who start over', began)
  await Promise.all(visitors.map((v) => change(v, 'DELETE', 'demo/copy')))
  await pause(3000)
  await report('everybody left', Date.now())
} finally {
  agent.destroy()
  server.kill()
  await once(server, 'exit')
}
