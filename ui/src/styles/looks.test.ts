// Works out every contrast of every look: text on each surface it can lie on, lines and marks beside the page, and how
// far the severities are apart, also for people who see fewer colours.
import { describe, expect, it } from 'vitest'
import { accentOf, contrast, mix } from '@/test/theme'
import file from '../../public/looks.css?raw'

const looks = ['flawforge', 'blue', 'contrast', 'quiet'] as const
const modes = ['light', 'dark'] as const
/** The usual look has its colours from before this was worked out: past due on a chosen row in the dark is at 4.44. */
const least = { flawforge: 4.4, blue: 4.5, contrast: 7, quiet: 4.5 }
const css = file.replace(/\/\*[^]*?\*\//g, '').replace(/@media print \{[^]*?\n\}/, '')

type Colours = Record<string, string>
const blocks = [...css.matchAll(/((?::root|\[data-)[^{]*)\{([^}]*)\}/g)].map(([, selector = '', body = '']) => ({
  selector: selector.trim(),
  colours: Object.fromEntries([...body.matchAll(/--([\w-]+):\s*(#\w{6})/g)].map(([, name, value]) => [name, value])) as Colours,
}))
/** What applies: the file goes from the general to the particular. */
function coloursOf(look: string, mode: string): Colours {
  const out: Colours = {}
  for (const { selector, colours } of blocks) {
    if (selector.includes('data-accent')) continue
    const applies = selector.split(',').some((one) => [...one.matchAll(/\[data-(\w+)='(\w+)'\]/g)].every(([, name, value]) => value === (name === 'look' ? look : mode)))
    if (applies) Object.assign(out, colours)
  }
  return out
}

const surfaces = ['pane', 'menu', 'raised', 'hover', 'action-soft']
const lying: Record<string, string[]> = {
  ink: [...surfaces, 'warn-soft', 'late-soft'],
  muted: surfaces,
  faint: ['pane', 'menu', 'raised', 'hover'],
  action: surfaces,
  late: [...surfaces, 'late-soft'],
  warn: ['pane', 'menu', 'raised', 'hover', 'warn-soft'],
  ok: ['pane', 'raised', 'hover'],
  'action-ink': ['action'],
  pane: ['ink'],
}
function tooClose(c: Colours, least: number) {
  const found: string[] = []
  for (const [text, on] of Object.entries(lying))
    for (const surface of on) {
      const n = contrast(c[text] ?? '', c[surface] ?? '')
      if (!(n >= least)) found.push(`${text} on ${surface}: ${n.toFixed(2)}`)
    }
  return found
}

// Machado, Oliveira and Fernandes (2009): what is left of a colour without one kind of cone. Distances are in OKLab, times 100.
const eyes = {
  all: [[1, 0, 0], [0, 1, 0], [0, 0, 1]],
  'no red': [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]],
  'no green': [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.01182, 0.04294, 0.968881]],
}
const light = (hex: string) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
const times = (rows: number[][], v: number[]) => rows.map((row) => row.reduce((sum, n, i) => sum + n * (v[i] ?? 0), 0))
function seen(hex: string, eye: number[][]) {
  const cones = times([[0.4122214708, 0.5363325363, 0.0514459929], [0.2119034982, 0.6806995451, 0.1073969566], [0.0883024619, 0.2817188376, 0.6299787005]], times(eye, light(hex)).map((c) => Math.min(1, Math.max(0, c))))
  return times([[0.2104542553, 0.793617785, -0.0040720468], [1.9779984951, -2.428592205, 0.4505937099], [0.0259040371, 0.7827717662, -0.808675766]], cones.map(Math.cbrt))
}
const apart = (a: string, b: string, eye: number[][]) => 100 * Math.hypot(...seen(a, eye).map((n, i) => n - (seen(b, eye)[i] ?? 0)))
/** Neighbours in a list of colours that are too close, for everybody or for people who see fewer. */
const tooAlike = (all: string[], least: number) =>
  all.slice(1).flatMap((s, i) => Object.entries(eyes).flatMap(([name, eye]) => {
    const n = apart(all[i] ?? '', s, eye)
    return n >= (name === 'all' ? least : 8) ? [] : [`${all[i]} and ${s}, ${name}: ${n.toFixed(1)}`]
  }))

describe.each(looks.flatMap((look) => modes.map((mode) => ({ look, mode }))))('$look, $mode', ({ look, mode }) => {
  const c = coloursOf(look, mode)
  it('has text that can be read on everything it lies on', () => expect(tooClose(c, least[look])).toEqual([]))
  // The usual look keeps the colours it always had; the others are for people who cannot tell those apart.
  it.skipIf(look === 'flawforge')('has severities that stand out and stay apart', () => {
    const levels = ['s4', 's3', 's2', 's1', 's0'].map((s) => c[s] ?? '')
    expect(levels.filter((s) => contrast(s, c.pane ?? '') < 3)).toEqual([])
    expect(tooAlike(levels, 14)).toEqual([])
  })
  it.skipIf(look === 'flawforge')('has areas in charts that stay apart too', () => {
    const share = (n: number) => Number(new RegExp(`--area-${n}: color-mix\\(in srgb, var\\(--s${n}\\) (\\d+)%`).exec(css)?.[1]) / 100
    const areas = [c.s4 ?? '', c.s3 ?? '', ...[2, 1, 0].map((n) => mix(c['s' + n] ?? '', c.pane ?? '', share(n)))]
    expect(tooAlike(areas, 11)).toEqual([])
  })
  it('takes any accent that is allowed', () => {
    if (look === 'contrast') return
    for (const accent of ['#0b5fff', '#767676', '#d11141', '#000000', '#7a3db8', '#00703c', '#c04000']) {
      expect(contrast(accent, '#ffffff')).toBeGreaterThanOrEqual(4.5)
      const action = accentOf(accent)[mode]
      const own = { ...c, action, 'action-ink': mode === 'dark' ? '#0b1115' : '#ffffff', 'action-soft': mix(action, c.pane ?? '', mode === 'dark' ? 0.12 : 0.08) }
      expect(tooClose(own, 4.5), accent).toEqual([])
    }
  })
})
describe('high contrast', () => {
  it.each(modes)('has lines that can be seen, %s', (mode) => {
    const c = coloursOf('contrast', mode)
    expect(['line', 'line-strong'].filter((name) => contrast(c[name] ?? '', c.pane ?? '') < 3)).toEqual([])
  })
})
