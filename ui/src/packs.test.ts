import ts from 'typescript'
import { describe, expect, it } from 'vitest'
import { languages, many, type Pack, speak, tr, inside } from './lang'
import words from './words.json'

/** Every text of the pages, as the code has it, and for those that depend on a number the one for 1. */
function textsOfPages() {
  const texts = new Set<string>(words)
  const forms = new Map<string, string>()
  const files = import.meta.glob<string>(['./**/*.{ts,tsx}', '!./**/*.test.*'], { query: '?raw', import: 'default', eager: true })
  for (const [file, content] of Object.entries(files)) {
    const source = ts.createSourceFile(file, content, ts.ScriptTarget.Latest, true, file.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
    // A condition can choose between texts: tr(one ? 'a' : 'b').
    const choices = (n?: ts.Node): (ts.Node | undefined)[] => (n && ts.isConditionalExpression(n) ? [...choices(n.whenTrue), ...choices(n.whenFalse)] : [n])
    const text = (n?: ts.Node) => (n && ts.isStringLiteralLike(n) ? n.text : undefined)
    const look = (n: ts.Node) => {
      if (ts.isCallExpression(n)) {
        const [a, b, c] = n.arguments
        const name = n.expression.getText()
        const one = name === 'plural' ? text(b) : undefined
        if (name === 'tr' || name === 'rich') for (const one of choices(a)) if (text(one) != null) texts.add(text(one) ?? '')
        if ((name === 'many' || name === 'richMany') && text(c) != null) forms.set(text(c) ?? '', text(b) ?? '')
        if (one) forms.set(`{n} ${one}s`, `{n} ${one}`)
      }
      ts.forEachChild(n, look)
    }
    look(source)
  }
  return { texts, forms }
}
const { texts, forms } = textsOfPages()
const marks = (text: string) => [...text.matchAll(/\{\w+\}|<\/?\w+>/g)].map((m) => m[0]).sort().join(' ')
const packs = Object.entries(import.meta.glob<Pack>('./lang/*.json', { import: 'default', eager: true })).map(([file, pack]) => ({ code: file.slice(7, -5), pack }))

describe.each(packs)('the pack $code', ({ code, pack }) => {
  it('is a language that can be chosen', () => expect(Object.keys(languages)).toContain(code))
  it('has only texts that there are, with all their marks', () => {
    const wrong: string[] = []
    for (const [key, own] of Object.entries(pack)) {
      if (!texts.has(key) && !forms.has(key)) wrong.push(`no such text: ${key}`)
      for (const one of typeof own === 'string' ? [own] : Object.values(own)) {
        // A form for one thing can say it in a word, and 'on this {kind}' can be 'here'.
        const needed = marks(key.replace(/\{(kinds?|one)\}/g, (mark) => (one.includes(mark) ? mark : '')))
        const same = marks(one) === needed || (typeof own !== 'string' && marks(one) === needed.replace('{n}', '').trim())
        if (!same || !one.trim()) wrong.push(`${key} -> ${one}`)
      }
    }
    expect(wrong).toEqual([])
  })
  it('has every form of what depends on a number', () => {
    const needed = new Intl.PluralRules(code).resolvedOptions().pluralCategories
    expect(Object.entries(pack).filter(([key, own]) => forms.has(key) && (typeof own === 'string' || needed.some((form) => !own[form])))).toEqual([])
  })
  it('is complete', () => expect([...texts, ...forms.keys()].filter((text) => !(text in pack))).toEqual([]))
})

describe('speaking', () => {
  it('writes a name inside a sentence as the language does', () => {
    speak('de', {})
    expect(inside('Passwort')).toBe('Passwort')
    speak('tr', {})
    expect(inside('İsim')).toBe('isim')
    speak('en', {})
    expect([inside('Password'), inside('API token')]).toEqual(['password', 'API token'])
  })
  it('falls back to English, and fills in values', () => {
    speak('pl', { 'Hosts of {name}': 'Hosty {name}', '{n} hosts': { one: '{n} host', few: '{n} hosty', many: '{n} hostów', other: '{n} hosta' } })
    expect([tr('Hosts of {name}', { name: 'x' }), tr('Nobody translated {name}', { name: 'y' })]).toEqual(['Hosty x', 'Nobody translated y'])
    expect([1, 3, 5].map((n) => many(n, '{n} host', '{n} hosts'))).toEqual(['1 host', '3 hosty', '5 hostów'])
    speak('en', {})
    expect([1, 2000].map((n) => many(n, '{n} host', '{n} hosts'))).toEqual(['1 host', '2,000 hosts'])
  })
})
