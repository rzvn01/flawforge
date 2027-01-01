import { stop, tr } from '@/lang'
import { UserPlus } from 'lucide-react'
import { useState } from 'react'
import { cn } from '@/lib/cn'
import { report } from '@/messages'
import { useShown } from '@/navigation'
import { keepKeyboard, useData } from '@/queries'
import { whyNoTake } from './whyOff'
import { heldText, initials, turnRow } from '@/taken'
import type { CveRow } from '@/types'

const circle = 'grid size-6 shrink-0 place-items-center rounded-full font-text text-[10px] leading-none font-semibold'
const tone = (mine: boolean) => (mine ? 'bg-action text-action-ink' : 'border border-line-strong bg-pane text-ink')

/** Who has a finding, as two letters. The name is in the title and for screen readers. */
export const Holder = ({ name, mine, text }: { name: string; mine: boolean; text: string }) => (
  <span data-slot="holder" data-mine={mine || undefined} role="img" aria-label={text} title={text} className={cn(circle, 'inline-grid size-5 text-[9px]', tone(mine))}>
    {initials(name)}
  </span>
)

/** One click in a row of the list: "I take this one", or give it back. Who may not do that still sees who has it. */
export function TakeButton({ row, className }: { row: CveRow; className?: string }) {
  const data = useData()
  const at = useShown()
  const [busy, setBusy] = useState(false)
  const { taken } = row
  const mine = !!taken?.mine
  const name = mine ? data.user.name : (taken?.names[0] ?? '')
  const letters = taken && initials(name) + (!mine && taken.names.length > 1 ? '+' : '')
  const off = whyNoTake(data)
  const what = off ?? (mine ? tr('Unassign me from {id}', { id: row.id }) : tr('Assign {id} to me', { id: row.id }))
  const text = taken ? `${heldText(taken)}${stop()}${what}` : what
  async function turn(clicks: number) {
    // The second click of a double click would give it back at once.
    if (busy || clicks > 1) return
    setBusy(true)
    await keepKeyboard(() => turnRow(row, at, data)).catch(report)
    setBusy(false)
  }
  return (
    <button type="button" data-own data-take={row.id} disabled={!!off} aria-pressed={mine} aria-busy={busy} aria-label={text} title={text} onClick={(e) => void turn(e.detail)} className={cn(circle, taken ? tone(mine) : 'text-faint enabled:hover:bg-pane enabled:hover:text-action', off && 'cursor-default', off && !taken && 'opacity-45', busy && 'opacity-50', className)}>
      {letters ?? <UserPlus className="size-4" strokeWidth={1.8} />}
    </button>
  )
}
