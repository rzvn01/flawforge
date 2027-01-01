// The language of the pages. The English text in the code is the key: a pack (src/lang/<code>.json) says what it is in another
// language, and what a pack does not have stays English. A pack is read before the first component, so tr() works everywhere,
// also in constants. Another choice loads the page again.
export type Forms = Partial<Record<Intl.LDMLPluralRule, string>>
export type Pack = Record<string, string | Forms>
type Values = Record<string, string | number | null | undefined>

/** What there is, each in its own words. The codes are those of config.Languages. */
export const languages: Readonly<Record<string, string>> = {
  en: 'English', de: 'Deutsch', ro: 'Română', fr: 'Français', es: 'Español', it: 'Italiano', 'pt-BR': 'Português (Brasil)', nl: 'Nederlands', pl: 'Polski', cs: 'Čeština', hu: 'Magyar', tr: 'Türkçe', ja: '日本語', ko: '한국어', zh: '简体中文',
}

/** Those that a speaker of the language has read through. The others are marked where people choose. */
export const checked: readonly string[] = ['en']

let pack: Pack = {}
let code = 'en'
let rules = new Intl.PluralRules('en')
export const language = () => code
/** For dates and numbers. English keeps the day before the month. */
export const locale = () => (code === 'en' ? 'en-GB' : code)
export const numberLocale = () => (code === 'en' ? 'en-US' : code)

export function speak(to: string, words: Pack) {
  code = to
  pack = words
  rules = new Intl.PluralRules(to)
}

const fill = (text: string, values?: Values) => (values ? text.replace(/\{(\w+)\}/g, (whole, name: string) => (name in values ? String(values[name] ?? '') : whole)) : text)

/** A text in the language of the reader. {name} stands for a value. A word that English has for two things says at its end which one
 * is meant, for whoever translates it: 'Open#verb' is a button, and 'Open' a state. English shows it without that. */
export function tr(text: string, values?: Values) {
  const own = pack[text]
  return fill(typeof own === 'string' && own ? own : text.replace(/#[a-z]+$/, ''), values)
}

/** A text that depends on a number. Languages have up to six forms of it; a pack keys them by the English text for many. */
export function many(n: number, one: string, other: string, values?: Values) {
  const own = pack[other]
  const text = typeof own === 'object' ? (own[rules.select(n)] ?? own.other) : own
  return fill(text || (n === 1 ? one : other), { n: n.toLocaleString(numberLocale()), ...values })
}

/** The name of a field or a state inside a sentence. German keeps its capitals, and so does an abbreviation. */
export const inside = (name: string) => (code === 'de' || /^\p{Lu}{2}/u.test(name) ? name : name.slice(0, 1).toLocaleLowerCase(locale()) + name.slice(1))

/** The best language for somebody who has not chosen one: the first of the browser that there is. */
export const ofBrowser = (wanted: readonly string[], there: readonly string[]) =>
  wanted.map((w) => there.find((l) => l.toLowerCase() === w.toLowerCase()) ?? there.find((l) => l.split('-')[0] === w.split('-')[0]?.toLowerCase())).find(Boolean) ?? 'en'

/** Between two sentences. Japanese and Chinese have their own full stop, without a space. */
export const stop = () => (/^(ja|zh)/.test(code) ? '。' : '. ')

/** With a large first letter. Turkish has one of its own for i. */
export const capital = (text: string) => text.slice(0, 1).toLocaleUpperCase(locale()) + text.slice(1)
