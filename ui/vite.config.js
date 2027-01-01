import { fileURLToPath } from 'node:url'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'
import { readFileSync } from 'node:fs'
import { licenses } from './licenses.js'

/** What starts the page is part of it: during an update a file of its own could come from a replica of another version. */
const startInside = {
  name: 'start-inside',
  apply: 'build',
  transformIndexHtml: (html) => html.replace('<script src="/theme.js"></script>', () => `<script>${readFileSync(new URL('./public/theme.js', import.meta.url), 'utf8')}</script>`),
}

// src/start.ts loads the program only after the language. The page names its files all the same: the browser gets them
// at once, and during an update public/theme.js waits for all of them together and not for one after the other.
const programAhead = {
  name: 'program-ahead',
  apply: 'build',
  transformIndexHtml: {
    order: 'post',
    handler(html, { bundle }) {
      const main = Object.values(bundle).find((file) => file.facadeModuleId?.endsWith('/src/main.tsx'))
      if (!main) throw Error('src/main.tsx is not a file of its own any more')
      const files = new Set([main.fileName])
      for (const name of files) bundle[name].imports.forEach((other) => files.add(other))
      return [...files].filter((name) => !html.includes(name)).map((name) => ({ tag: 'link', attrs: { rel: 'modulepreload', crossorigin: true, href: '/' + name }, injectTo: 'head' }))
    },
  },
}

// The FlawForge server that answers /api during development. It only accepts changes from its own address.
const api = process.env.FLAWFORGE || 'http://127.0.0.1:4317'

export default defineConfig({
  plugins: [react(), tailwindcss(), licenses(), startInside, programAhead],
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  server: {
    host: '127.0.0.1',
    port: 4443,
    strictPort: true,
    proxy: Object.fromEntries(['/api', '/logout'].map((path) => [path, { target: api, changeOrigin: true, headers: { origin: api } }])),
  },
  build: {
    // The Go program embeds this folder.
    outDir: '../web/public',
    emptyOutDir: true,
    target: 'es2023',
    // The oldest browsers that Tailwind works in. They know every notation of colors, so none is converted: the numbers of a
    // conversion are not the same on every system, and neither are the built pages then.
    cssTarget: ['chrome111', 'edge111', 'firefox128', 'safari16.4'],
    // Fonts and pictures stay files: the server's Content-Security-Policy does not allow data: addresses.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
  },
  test: { environment: 'jsdom', css: { include: /public.looks\.css/ }, setupFiles: './src/test/setup.ts', restoreMocks: true, testTimeout: 30_000 },
})
