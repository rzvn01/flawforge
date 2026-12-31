// A small server for the built pages: files from web/public, everything under /api from a FlawForge server.
// It sends a stricter Content-Security-Policy than FlawForge does, so the pages are safe under both.
import { readFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { createServer, request } from 'node:http'
import { extname, join, normalize } from 'node:path'
import { fileURLToPath } from 'node:url'

const types = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8' }
const dist = fileURLToPath(new URL('../../web/public', import.meta.url))

/** With `change` an answer is changed on the way: it gets the path, the query and the answer, and gives the new one. */
export async function serve(port, api, { change, folder = dist } = {}) {
  const server = createServer(async (req, res) => {
    const { pathname } = new URL(req.url, api)
    if (pathname.startsWith('/api/') || pathname === '/logout') {
      // FlawForge only accepts changes from its own address.
      const headers = { ...req.headers, host: new URL(api).host, ...(req.headers.origin && { origin: api }) }
      const up = request(api + req.url, { method: req.method, headers }, (answer) => {
        if (!change || req.method !== 'GET' || answer.statusCode !== 200 || !answer.headers['content-type']?.includes('json')) {
          res.writeHead(answer.statusCode, answer.headers)
          return answer.pipe(res)
        }
        const parts = []
        answer.on('data', (part) => parts.push(part))
        answer.on('end', () => {
          const { pathname: path, searchParams } = new URL(req.url, api)
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify(change(path, searchParams, JSON.parse(Buffer.concat(parts)))))
        })
      })
      up.on('error', () => res.destroy())
      req.on('error', () => up.destroy())
      return req.pipe(up)
    }
    // Every page is the same file. The server of FlawForge knows them all and answers 404 for others.
    const isPage = req.method === 'GET' && !extname(pathname) || /^\/(hosts|vulnerabilities)\//.test(pathname)
    const file = isPage ? '/index.html' : normalize(pathname)
    let data = await readFile(join(folder, file)).catch(() => null)
    if (isPage && data) {
      // How it looks stands in the first tag, which the server of FlawForge writes for the person who asks.
      const own = await fetch(api + '/overview', { headers: { cookie: req.headers.cookie ?? '' } }).then((r) => r.text()).catch(() => '')
      const tag = /<html [^>]*>/.exec(own)?.[0]
      if (tag && !tag.includes('signin')) data = data.toString().replace(/<html [^>]*>/, () => tag)
    }
    const script = file === '/index.html' && /<script>([\s\S]*?)<\/script>/.exec(String(data))
    const hash = script ? ` 'sha256-${createHash('sha256').update(script[1]).digest('base64')}'` : ''
    res.writeHead(data ? 200 : 404, { 'Content-Type': types[extname(file)] ?? 'text/plain', 'Cache-Control': 'no-cache', 'Content-Security-Policy': `default-src 'self'; script-src 'self'${hash}; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'` })
    res.end(data)
  })
  await new Promise((ready) => server.listen(port, '127.0.0.1', ready))
  return { origin: 'http://127.0.0.1:' + port, close: () => (server.closeAllConnections(), server.close()) }
}
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { origin } = await serve(Number(process.env.PORT || 4442), process.env.FLAWFORGE || 'http://127.0.0.1:4317')
  console.log(origin)
}
