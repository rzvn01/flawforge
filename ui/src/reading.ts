// Reads back what words.ts writes: days and numbers in the language of the page. It learns from the same formatters what a
// month is called, in which order a day stands, and what separates thousands.
import { locale, numberLocale } from './lang'

const plain = (text: string) => text.replace(/[\u00a0\u202f\s]+/g, ' ').trim().toLowerCase()
const exact = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const once = <Made,>(make: () => Made) => {
  let made: { of: string; is: Made } | undefined
  return () => (made?.of === locale() ? made : (made = { of: locale(), is: make() })).is
}

const days = once(() => {
  const format = new Intl.DateTimeFormat(locale(), { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' })
  const parts = (month: number) => format.formatToParts(Date.UTC(2027, month, 2))
  const months = Array.from({ length: 12 }, (_, m) => plain(parts(m).find((p) => p.type === 'month')?.value ?? ''))
  // "Sept" in newer browsers, see words.ts.
  if (locale() === 'en-GB') months[8] = 'sep'
  const names = months.toSorted((a, b) => b.length - a.length).map(exact).join('|')
  const order = parts(0).map((p) => p.type).filter((type) => type !== 'literal')
  const text = parts(0).map((p) => (p.type === 'day' ? '(\\d{1,2})' : p.type === 'month' ? `(${names})` : p.type === 'year' ? '(\\d{4})' : p.value.trim() ? `\\s*${exact(plain(p.value))}\\s*` : '\\s*')).join('')
  return { months, order, pattern: new RegExp('^' + text) }
})
/** The start of a day at the beginning of a text, or null. */
export function readDay(text: string) {
  const { months, order, pattern } = days()
  const found = pattern.exec(plain(text))
  if (!found) return null
  const part = (type: string) => found[order.indexOf(type as (typeof order)[number]) + 1] ?? ''
  return Date.UTC(Number(part('year')), months.indexOf(part('month')), Number(part('day')))
}

const signs = once(() => {
  const parts = new Intl.NumberFormat(numberLocale()).formatToParts(1234567.5)
  const sign = (type: string) => plain(parts.find((p) => p.type === type)?.value ?? '') || ' '
  return { group: sign('group'), decimal: sign('decimal') }
})
/** The number at the beginning of a text when nothing but a percent sign or a space follows, or null. A version such as 2.17 is none. */
export function readNumber(text: string) {
  const { group, decimal } = signs()
  const n = new RegExp(`^(-?\\d{1,3}(?:${exact(group)}\\d{3})+|-?\\d+)(?:[${exact(decimal)}.](\\d))?(?=$|%|\\s)`).exec(plain(text))
  return n ? Number(`${(n[1] ?? '').replaceAll(group, '')}.${n[2] ?? 0}`) : null
}
