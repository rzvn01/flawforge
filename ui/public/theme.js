// How the page looks, set before anything is drawn, so that no wrong look flashes. The server writes the choice of the
// person, or the one of the administrator, into <html>; the app calls applyLook again when somebody chooses.

const channels = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16))
/** The contrast of two colours as WCAG counts it, 1 to 21. */
function contrast(a, b) {
  const [light, dark] = [a, b]
    .map((hex) => {
      const [red, green, blue] = channels(hex).map((n) => (n / 255 <= 0.04045 ? n / 255 / 12.92 : ((n / 255 + 0.055) / 1.055) ** 2.4))
      return 0.2126 * red + 0.7152 * green + 0.0722 * blue
    })
    .sort((x, y) => y - x)
  return (light + 0.05) / (dark + 0.05)
}
/** A share of the first colour, and the rest of the second. */
function mix(a, b, share) {
  const other = channels(b)
  return '#' + channels(a).map((n, i) => Math.round(n * share + other[i] * (1 - share)).toString(16).padStart(2, '0')).join('')
}
/**
 * The accent colour as text and lines need it: a little darker on the greys of light pages, and much lighter on dark
 * ones. The surfaces are the most difficult ones of public/looks.css.
 */
function accentOf(accent) {
  const shade = (towards, hover, pane, soft) => {
    for (let share = 1; share > 0; share -= 0.02) {
      const colour = mix(accent, towards, share)
      if (contrast(colour, hover) >= 4.5 && contrast(colour, mix(colour, pane, soft)) >= 4.5) return colour
    }
    return towards
  }
  return { light: shade('#000000', '#e3e7e9', '#f7f8f8', 0.08), dark: shade('#ffffff', '#2f3335', '#202223', 0.12) }
}
// The page
const systemDark = matchMedia('(prefers-color-scheme: dark)')
function applyLook() {
  const root = document.documentElement
  const { accent, mode = 'system' } = root.dataset
  root.dataset.theme = mode === 'dark' || (mode === 'system' && systemDark.matches) ? 'dark' : 'light'
  root.dataset.look ||= 'flawforge'
  root.dataset.density ||= 'compact'
  root.dataset.layout ||= 'classic'
  const shades = accent && accentOf(accent)
  root.style.setProperty('--accent-light', shades ? shades.light : '')
  root.style.setProperty('--accent-dark', shades ? shades.dark : '')
}
applyLook()
systemDark.addEventListener('change', applyLook)
// During an update the old and the new version answer side by side, and each has only its own files. One that is missing
// is asked for until it has come. The browser keeps it, so that the page then starts with whichever version answers.
let repairing = false
function say(text) {
  const line = document.querySelector('.boot-line')
  if (line) line.textContent = text
}
const pause = (time) => new Promise((done) => setTimeout(done, time))
async function arrives(file, end = Date.now() + 5000) {
  while (!(await fetch(file).then((r) => r.ok, () => false))) {
    if (Date.now() > end) return false
    await pause(300)
  }
  return true
}
/** How often this happened in the last minutes. Without a memory it counts as often. */
function countRepairs() {
  try {
    const [n, at] = (sessionStorage.getItem('repaired') || '0 0').split(' ').map(Number)
    const tries = Date.now() - at < 120000 ? n : 0
    sessionStorage.setItem('repaired', tries + 1 + ' ' + Date.now())
    return tries
  } catch {
    return 3
  }
}
async function repair() {
  if (repairing) return
  repairing = true
  if (document.readyState === 'loading') await new Promise((done) => addEventListener('DOMContentLoaded', done, { once: true }))
  say('FlawForge is being updated. This page continues by itself in a moment.')
  await Promise.all([...document.querySelectorAll('script[src*="/assets/"], link[href*="/assets/"]')].map((el) => arrives(el.src || el.href)))
  // Usually once or twice is enough. When something else is wrong, the page asks less and less often.
  const tries = countRepairs()
  if (tries >= 3) say('A file of this page is missing on the server. The page tries again by itself; if this goes on, tell your administrator.')
  await pause(tries < 3 ? 0 : Math.min(60000, 5000 * 2 ** (tries - 3)))
  // A reload would make Safari ask for every file again. With a # in the address there is no other way.
  if (location.hash) location.reload()
  else location.replace(location.href)
}
async function repairStyle(link) {
  if (!(await arrives(link.href))) return repair()
  link.replaceWith(link.cloneNode())
}
addEventListener(
  'error',
  ({ target }) => {
    if (target instanceof HTMLScriptElement && target.src.includes('/assets/')) void repair()
    if (target instanceof HTMLLinkElement && target.rel === 'stylesheet') void repairStyle(target)
  },
  true,
)
addEventListener('file-missing', () => void repair()) // from src/start.ts
// If the app has not started after 15 s (a script failed while the server restarted), say so and reload.
setTimeout(() => {
  if (repairing || document.documentElement.dataset.started || !document.querySelector('main .boot')) return
  say('Still loading. The server may be restarting; this page reloads by itself.')
  setTimeout(() => location.reload(), 10000)
}, 15000)
