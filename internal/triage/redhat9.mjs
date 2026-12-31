// Makes redhat9.txt: which version of the kernel of Red Hat Enterprise Linux 9 repairs which CVE, from the public
// security data of Red Hat (CSAF VEX). Run it before a release: node internal/triage/redhat9.mjs
// It reads an archive of about 500 MB and what has changed since, needs Node.js 24 and keeps nothing on the disk.
import { writeFileSync } from 'node:fs'
import { Readable } from 'node:stream'
import { createZstdDecompress } from 'node:zlib'

const from = 'https://security.access.redhat.com/data/csaf/v2/vex/'
const firstYear = 2024
// The line that every host has, not those with longer support: 9.4.0.GA, 9.5.0.Z.MAIN, 9.6.0.Z.MAIN.EUS, but not 9.4.0.Z.EUS.
const main = /^BaseOS-9\.\d+\.0\.(?:GA|Z\.MAIN(?:\.EUS)?):kernel-core-(?:0:)?(5\.14\.0-[\d.]+\.el9(?:_\d+)?)\.x86_64$/

async function get(path) {
  for (let left = 4; ; left--) {
    try {
      const answer = await fetch(from + path)
      if (answer.ok) return answer
      throw new Error(`${path}: ${answer.status}`)
    } catch (error) {
      if (!left) throw error
      await new Promise((done) => setTimeout(done, 5000))
    }
  }
}

const numbers = (version) => version.match(/\d+/g).map(Number)
// As rpm does: 687.el9_8 is older than 687.5.1.el9_8.
function compare(a, b) {
  const [x, y] = [a, b].map((v) => v.split(".el9").map((part) => part.match(/\d+/g)?.map(Number) ?? []))
  for (const n of [0, 1]) for (let i = 0; i < Math.max(x[n].length, y[n].length); i++) if ((x[n][i] ?? -1) !== (y[n][i] ?? -1)) return (x[n][i] ?? -1) - (y[n][i] ?? -1)
  return 0
}

const limits = new Map()
function take(text) {
  const file = JSON.parse(text)
  const cve = file.document.tracking.id
  const found = new Set()
  for (const flaw of file.vulnerabilities ?? []) for (const id of flaw.product_status?.fixed ?? []) if (main.test(id)) found.add(id.match(main)[1])
  if (!found.size) return limits.delete(cve)
  const list = [...found].sort(compare)
  limits.set(cve, list.length > 1 ? [list.at(-1), list[0]] : list)
}

const wanted = (path) => {
  const m = path.match(/(\d{4})\/cve-\d{4}-\d+\.json$/)
  return m && Number(m[1]) >= firstYear
}

/** The files of a tar archive that are wanted, one after the other. */
async function* files(stream) {
  let buffer = Buffer.alloc(0), name = '', left = 0, pad = 0, parts = null, long = ''
  for await (const piece of stream) {
    buffer = buffer.length ? Buffer.concat([buffer, piece]) : piece
    for (;;) {
      if (left) {
        const part = buffer.subarray(0, left)
        if (parts) parts.push(Buffer.from(part))
        left -= part.length
        buffer = buffer.subarray(part.length)
        if (left) break
        if (parts) yield [name, Buffer.concat(parts).toString()]
        parts = null
      }
      if (pad) {
        const part = Math.min(pad, buffer.length)
        buffer = buffer.subarray(part)
        if ((pad -= part)) break
      }
      if (buffer.length < 512) break
      const head = buffer.subarray(0, 512)
      buffer = buffer.subarray(512)
      if (!head[0]) continue
      const text = (at, size) => head.toString('utf8', at, at + size).replace(/\0.*$/s, '')
      left = parseInt(text(124, 12).trim() || '0', 8)
      pad = (512 - (left % 512)) % 512
      name = (text(345, 155) ? text(345, 155) + '/' : '') + text(0, 100)
      if (wanted(name) && (head[156] === 48 || !head[156])) parts = []
    }
  }
  if (left) throw new Error('the archive ends in the middle')
}

const archive = (await (await get('archive_latest.txt')).text()).trim()
if (!/^csaf_vex_\d{4}-\d\d-\d\d\.tar\.zst$/.test(archive)) throw new Error('unknown archive ' + archive)
let read = 0
for await (const [, text] of files(Readable.fromWeb((await get(archive)).body).pipe(createZstdDecompress()))) {
  read++
  if (text.includes('kernel-core-')) take(text)
}
// Red Hat lists all files. The archive lacks only those of the last days.
const listed = (await (await get("index.txt")).text()).split("\n").filter(wanted).length
if (read < listed * 0.9) throw new Error(`only ${read} of ${listed} files are in the archive`)

// The archive is some days old. A file that has changed since its day is read again.
const day = archive.match(/\d{4}-\d\d-\d\d/)[0]
const rows = async (name) => (await (await get(name)).text()).split('\n').map((l) => l.replaceAll('"', '').trim().split(',')).filter((l) => l.length === 2)
const changed = (await rows('changes.csv')).filter(([path, at]) => wanted(path) && at >= day).map(([path]) => path)
for (let i = 0; i < changed.length; i += 10) for (const text of await Promise.all(changed.slice(i, i + 10).map(async (path) => (await get(path)).text()))) take(text)
for (const [path] of await rows('deletions.csv')) limits.delete(path.match(/cve-\d{4}-\d+/)?.[0].toUpperCase())
if (limits.size < 2000) throw new Error(`only ${limits.size} CVEs`)

const list = [...limits].sort(([a], [b]) => (numbers(a)[0] - numbers(b)[0]) || (numbers(a)[1] - numbers(b)[1]))
writeFileSync(new URL('redhat9.txt', import.meta.url), `# The version of the package kernel-core that repairs a CVE in Red Hat Enterprise Linux 9, CVEs of ${firstYear} and later.
# Source: Red Hat CSAF VEX, ${from}, ${archive} and its changes until ${new Date().toISOString().slice(0, 10)}.
# (c) Red Hat, Inc., licensed under CC BY 4.0, https://creativecommons.org/licenses/by/4.0/. Changed: only the versions of this
# package are here, those of the main line. Made with redhat9.mjs.
# Columns: CVE, the version, and when the repair came in several minor releases, the lowest one.
${list.map(([cve, versions]) => [cve, ...versions].join(' ')).join('\n')}
`)
console.log(`${read} files, ${changed.length} changed since ${day}, ${limits.size} CVEs`)
