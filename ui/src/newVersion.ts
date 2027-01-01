import { tr } from '@/lang'
import { unreachable } from './api'

const pause = (time: number) => new Promise((done) => setTimeout(done, time))

/** The start script of the version that is on screen. Its name changes with every version. */
const ownScript = () => document.querySelector('script[type=module][src]')?.getAttribute('src')

/**
 * Loads a page that is a file of its own. During an update the old and the new version answer side by side, and each has
 * only its own files, so the file is asked for again as long as the version on screen still answers now and then. When
 * only another one does, everything is loaded again, but not over and over. Without a server the page on screen stays,
 * because loading it again would leave only the message of the browser.
 */
export async function pageFile<T>(load: () => Promise<T>, wait = pause): Promise<T> {
  const own = ownScript()
  const mayReload = () => Date.now() - Number(sessionStorage.getItem('reloaded')) >= 30_000
  // `others` counts the answers of other versions since the last one of our own.
  for (let tries = 0, others = 0; tries < 20 && !(others >= 5 && mayReload()); tries++) {
    try {
      return await load()
    } catch {
      const start = await fetch('/', { cache: 'no-store' }).then((r) => (r.ok ? r.text() : unreachable()), unreachable)
      others = own && start.includes(own) ? 0 : others + 1
      await wait(500)
    }
  }
  if (!mayReload()) throw Error(tr('FlawForge is being updated and a file of this page is missing on the server. Try again in a moment.'))
  sessionStorage.setItem('reloaded', String(Date.now()))
  location.reload()
  // Still here: something typed is not saved, the browser asked, and the person stayed.
  await wait(15_000)
  throw Error(tr('FlawForge was updated. Save what you typed, then load this page again.'))
}
