// Starts a FlawForge server with made-up data in memory and puts the built pages in front of it.
// FLAWFORGE_BIN is the path of the program.
// With PAGES=server the pages come from the server itself, for a program that has them built in.
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { serve } from './serve.js'

/**
 * Goes to an address like somebody who follows a link on the page: nothing is loaded again. On a page that is not there
 * yet it is opened as usual.
 */
export async function visit(p, address) {
  const inside = await p.evaluate((to) => {
    if (new URL(to).origin !== location.origin || !document.documentElement.dataset.started) return false
    const link = document.createElement('a')
    link.href = to
    document.body.append(link)
    link.click()
    link.remove()
    return true
  }, address)
  if (!inside) await p.goto(address)
}

export const offset = Number(process.env.TEST_PORT_OFFSET || 60)
export async function withDemo(port, benchmark, fn, extra = {}) {
  port += offset
  const program = process.env.FLAWFORGE_BIN
  if (!program) throw Error('Set FLAWFORGE_BIN to the path of the program')
  const server = spawn(program, {
    env: { ...process.env, PORT: String(port), MODE: 'demo', DEMO_DB: ':memory:', BENCHMARK: benchmark ? '1' : '0', ...extra },
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  // A test that ends on an error outside of this call must not leave the server behind.
  process.once('exit', () => server.kill())
  let pages
  try {
    await Promise.race([
      once(server.stdout, 'data'),
      once(server, 'exit').then(() => {
        throw Error('Demo failed to start')
      }),
    ])
    server.stdout.resume()
    const own = 'http://127.0.0.1:' + port
    if (process.env.PAGES !== 'server') pages = await serve(port + 1, own)
    await fn(pages?.origin ?? own, own)
  } finally {
    pages?.close()
    server.kill()
  }
}

/** The layout for everybody in this run, such as APPEARANCE='{"layout":"workbench"}'. */
export const layout = JSON.parse(process.env.APPEARANCE || '{}').layout ?? 'classic'
/** The menu with its texts: the dashboard layout has it behind a button, and the workbench begins with icons only. */
export async function openMenu(p) {
  if (layout === 'dashboard') await p.locator('[data-action=menu]').click()
  if (layout === 'workbench') await p.locator('[data-action=nav][aria-expanded=false]').click()
}
/** A click in the menu. */
export async function menu(p, selector, options) {
  if (layout === 'dashboard') await openMenu(p)
  await p.locator('#side ' + selector).click(options)
  // Another button opens another tab, and the menu stays open here.
  if (layout === 'dashboard' && options?.button) await p.keyboard.press('Escape')
}
/** Opens a part of a page, which is a tab in the dashboard layout. */
export const part = async (p, name) => layout === 'dashboard' && p.locator('#tab-' + name).click()
/** Chooses a filter. */
export async function filter(p, name, value) {
  await p.locator(`main [data-slot=filters] select[name=${name}]`).selectOption(value)
}
