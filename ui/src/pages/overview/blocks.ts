// The blocks of Overview: which there are, how wide each is, and in which order they stand. An arrangement is kept with
// the account as a line such as "figures:3 next:2"; internal/config/appearance.go checks the same words.
import { tr } from '@/lang'
export const names = {
  figures: tr('Figures'),
  next: tr('CVEs to review first'),
  todo: tr('Needs attention'),
  hosts: tr('Hosts with most past-due findings'),
  trend: tr('Findings, last 30 days'),
  plan: tr('Updates to install first'),
  teams: tr('Past due by team'),
  ending: tr('My decisions that end soon'),
  scanners: tr('State of the scanners'),
  scanned: tr('Hosts scanned lately'),
  restart: tr('Restart needed'),
} as const
export type Own = keyof typeof names
/** One of them, or a saved view as "view=<ID>". */
export type Name = Own | `view=${string}`
export type Width = 1 | 2 | 3
export interface Block {
  name: Name
  /** In thirds of the page. */
  width: Width
}
export const usual = 'figures:3 next:2 todo:1 plan:2 hosts:1 trend:3'
/** The width that a block comes with. */
export const usualWidth = (name: Name): Width => ({ figures: 3, next: 2, plan: 2, trend: 3 } as Partial<Record<Name, Width>>)[name] ?? 1

const isName = (name: string): name is Name => name in names || /^view=[\w-]+$/.test(name)
export const viewOf = (name: Name) => (name.startsWith('view=') ? name.slice(5) : undefined)
/** Empty is the usual arrangement, a dash is an empty page. What this version does not know is left out. */
export function toBlocks(text: string): Block[] {
  if (text === '-') return []
  const blocks = text.split(' ').flatMap((one): Block[] => {
    const [name = '', width = ''] = one.split(':')
    return isName(name) && /^[123]$/.test(width) ? [{ name, width: Number(width) as Width }] : []
  })
  return blocks.length ? blocks : toBlocks(usual)
}
export const toText = (blocks: Block[]) => blocks.map(({ name, width }) => `${name}:${width}`).join(' ') || '-'

export function moved(blocks: Block[], from: number, to: number) {
  const next = [...blocks]
  const [block] = next.splice(from, 1)
  if (block) next.splice(to, 0, block)
  return next
}

/**
 * The order in which the blocks fill rows of so many columns: one that has no room in a row lets a narrower one from
 * further down go first. The page is written in this order, so the keyboard and a screen reader follow what is seen.
 */
export function packed<Spanned extends { span: number }>(blocks: Spanned[], columns: number) {
  const rest = [...blocks]
  const out: Spanned[] = []
  let room = columns
  while (rest.length) {
    const at = rest.findIndex(({ span }) => span <= room)
    if (at < 0) room = columns
    else {
      const [block] = rest.splice(at, 1)
      if (!block) break
      out.push(block)
      room -= block.span
      if (!room) room = columns
    }
  }
  return out
}
