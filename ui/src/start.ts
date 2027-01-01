// The first file of the pages. It reads the pack of the language before anything that has texts.
import { type Pack, ofBrowser, speak } from './lang'

const packs = import.meta.glob<{ default: Pack }>('./lang/*.json')
const there = ['en', ...Object.keys(packs).map((file) => file.slice(7, -5))]
const asked = document.documentElement.dataset.language
const language = asked && there.includes(asked) ? asked : ofBrowser(navigator.languages, there)
document.documentElement.lang = language
if (language !== 'en')
  // Without it, for example after an update, the pages are in English.
  await packs[`./lang/${language}.json`]?.().then(({ default: pack }) => speak(language, pack), () => undefined)
await import('./main')
