// Starts the program under test for the tests that work over HTTP:
//   FLAWFORGE_BIN=<path of the program> node --test tests/app.test.js
// Run one file at a time: every file uses the same forty ports.
import { spawn } from 'node:child_process'
import { once } from 'node:events'
export const program = process.env.FLAWFORGE_BIN
if (!program) throw Error('Set FLAWFORGE_BIN to the path of the program')
// The numbers in the tests name a port; the ports in use are 4401 to 4440, or the forty from TEST_PORT on.
export const portOf = (n) => (Number(process.env.TEST_PORT) || 4401) + (n % 40)
export const metricsUrl = (port, path = '/metrics') => 'http://127.0.0.1:' + portOf(port) + path
/** Asks and changes things like our own pages do. The answer to a change has its status. */
export const client = (base, headers = {}) => ({
  get: (path) => fetch(base + '/api/v1/' + path, { headers }).then((r) => r.json()),
  async send(method, path, body) {
    const r = await fetch(base + '/api/v1/' + path, { method, headers: { Origin: base, ...(body && { 'Content-Type': 'application/json' }), ...headers }, ...(body && { body: JSON.stringify(body) }) })
    return { ...(r.status === 204 ? {} : await r.json()), status: r.status }
  },
})
/** Previews a decision and saves it. */
export async function decide({ send }, decision) {
  const { fingerprint } = await send('POST', 'decisions/preview', decision)
  return send('POST', 'decisions', { ...decision, fingerprint })
}
export async function withDemo(port, benchmark, fn, extra = {}) {
  if (extra.METRICS_PORT) extra = { ...extra, METRICS_PORT: String(portOf(Number(extra.METRICS_PORT))) }
  const origin = 'http://127.0.0.1:' + portOf(port)
  const server = spawn(program, {
    env: {
      ...process.env,
      PORT: String(portOf(port)),
      MODE: 'demo',
      DEMO_DB: ':memory:',
      BENCHMARK: benchmark ? '1' : '0',
      ...extra,
    },
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  const ended = once(server, 'exit')
  try {
    await Promise.race([
      once(server.stdout, 'data'),
      ended.then(() => {
        throw Error('Demo failed to start')
      }),
    ])
    server.stdout.resume()
    await fn(origin)
  } finally {
    server.kill()
    await ended
  }
}
