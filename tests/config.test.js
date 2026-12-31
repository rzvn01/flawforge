import test from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { portOf, program, withDemo, metricsUrl } from './fixture.js'

const live = {
  MODE: 'live',
  PUBLIC_ORIGIN: 'https://flawforge.example.com',
  DATABASE_URL: 'postgresql://ff:secret@127.0.0.1:1/flawforge',
  INDEXER_URL: 'https://127.0.0.1:9',
  INDEXER_USERNAME: 'reader',
  INDEXER_PASSWORD: 'secret',
  AUTH: 'local',
}

function run(env, until) {
  const child = spawn(program, { env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, ...env }, windowsHide: true })
  let out = '',
    err = ''
  child.stdout.on('data', (d) => (out += d))
  child.stderr.on('data', (d) => (err += d))
  return { child, output: () => out, errors: () => err }
}

test('a live start with bad settings stops with one JSON line listing every problem', async () => {
  const p = run({ ...live, PORT: String(portOf(4470)), REFRESH_MINUTES: '1', ASSET_GROUPS: '{oops' })
  const [code] = await once(p.child, 'exit')
  assert.equal(code, 1)
  const line = JSON.parse(p.output().trim().split('\n').at(-1))
  assert.equal(line.level, 'fatal')
  assert.equal(line.msg, 'Invalid configuration')
  assert.equal(line.problems.length, 2)
  assert.ok(!p.output().includes('secret'), 'no passwords in the log')
  assert.equal(p.errors(), '', 'no stack trace')
})

test('a live start waits for PostgreSQL with backoff instead of crashing', async () => {
  const p = run({ ...live, PORT: String(portOf(4471)), METRICS_PORT: '0' })
  try {
    const deadline = Date.now() + 15000
    while (!p.output().includes('PostgreSQL not available yet') && Date.now() < deadline && p.child.exitCode === null)
      await new Promise((r) => setTimeout(r, 100))
    assert.equal(p.child.exitCode, null, 'still running: ' + p.output() + p.errors())
    const line = JSON.parse(p.output().trim().split('\n')[0])
    assert.equal(line.level, 'warn')
    assert.equal(line.code, 'ECONNREFUSED')
    assert.ok(!p.output().includes('secret'), 'no passwords in the log')
  } finally {
    p.child.kill()
  }
})

test('metrics carry HELP and TYPE for each series, an inventory timestamp and bounded labels', async () => {
  await withDemo(
    4472,
    false,
    async (base) => {
      await fetch(base + '/api/v1/summary')
      const text = await (await fetch(metricsUrl(4473))).text()
      const names = new Set([...text.matchAll(/^(flawforge_\w+)(?:\{[^}]*\})? /gm)].map((m) => m[1]))
      for (const name of names) {
        assert.match(text, new RegExp('^# HELP ' + name + ' \\S', 'm'), name)
        assert.match(text, new RegExp('^# TYPE ' + name + ' (gauge|counter)$', 'm'), name)
        if (name.endsWith('_total')) assert.match(text, new RegExp('^# TYPE ' + name + ' counter$', 'm'), name)
      }
      const updated = Number(text.match(/^flawforge_inventory_updated_timestamp_seconds (\d+)$/m)?.[1])
      assert.ok(Math.abs(updated - Date.now() / 1000) < 86400 * 2, 'inventory timestamp is recent: ' + updated)
      for (const [, labels] of text.matchAll(/^flawforge_http_requests_total\{([^}]*)\}/gm))
        assert.match(labels, /^route="(\/api\/[\w{}.\/-]+|static|other)",status="\d{3}"$/)
    },
    { METRICS_PORT: '4473' },
  )
})
