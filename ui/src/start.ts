// The first file of the pages. It reads the pack of the language before anything that has texts.
import { type Pack, ofBrowser, speak } from './lang'

const packs = import.meta.glob<{ default: Pack }>('./lang/*.json')
const there = ['en', ...Object.keys(packs).map((file) => file.slice(7, -5))]
const asked = document.documentElement.dataset.language
const language = asked && there.includes(asked) ? asked : ofBrowser(navigator.languages, there)
document.documentElement.lang = language
/** During an update the other version can answer, which does not have the file. public/theme.js loads the page again then. */
const missing = (e: unknown) => {
  // Every browser has its own words for it, and all speak of a module. Anything else is a fault of the program.
  if (!(e instanceof TypeError && /module/i.test(e.message))) throw e
  dispatchEvent(new Event('file-missing'))
}
if (language !== 'en')
  await packs[`./lang/${language}.json`]?.().then(({ default: pack }) => speak(language, pack), missing)
await import('./main').catch(missing)
