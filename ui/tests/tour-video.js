// Records the whole tour of the public demo as a video of 1440 x 900, without a mouse pointer. Not a test.
//   FLAWFORGE_BIN=<program with its pages built in> node tests/tour-video.js <folder>
// It needs Edge (or BROWSER_CHANNEL=chrome) and the small video program of Playwright: npx playwright-core install ffmpeg
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { chromium } from 'playwright-core'
import { offset } from './fixture.js'

const folder = process.argv[2]
if (!folder || !process.env.FLAWFORGE_BIN) throw Error('Usage: FLAWFORGE_BIN=<program> node tests/tour-video.js <folder>')
const port = 4392 + offset
const origin = 'http://127.0.0.1:' + port
const server = spawn(process.env.FLAWFORGE_BIN, {
  env: { ...process.env, MODE: 'demo', DEMO_ORIGIN: origin, PORT: String(port), METRICS_PORT: '0', DEMO_DB: '', BENCHMARK: '' },
  windowsHide: true,
  stdio: ['ignore', 'pipe', 'inherit'],
})
let log = ''
server.stdout.on('data', (d) => (log += d))
while (!log.includes('FlawForge public demo')) await Promise.race([once(server.stdout, 'data'), once(server, 'exit').then(() => { throw Error('The demo did not start: ' + log) })])
let browser
try {
  browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL || 'msedge', headless: true, args: ['--no-proxy-server'] })
  const size = { width: 1440, height: 900 }
  const context = await browser.newContext({ viewport: size, recordVideo: { dir: folder, size } })
  const page = await context.newPage()
  await page.goto(origin + '/?tour=1')
  await page.locator('[data-slot=tour][data-step=end][data-ready]').waitFor({ timeout: 300_000 })
  await page.waitForTimeout(5000)
  const video = page.video()
  await context.close()
  console.log('Recorded ' + (await video.path()))
} finally {
  await browser?.close()
  server.kill()
}
