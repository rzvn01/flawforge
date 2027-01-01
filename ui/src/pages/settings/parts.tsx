import { rich } from '@/rich'
import { inside, tr } from '@/lang'
import { Plus } from 'lucide-react'
import { useEffect, useRef, type ReactNode } from 'react'
import { Button } from '@/parts/ui/button'
import { Field, Input } from '@/parts/ui/form'
import type { SettingKey, Settings } from '@/types'
import { settingNames, withKey } from './draft'

interface SectionProps {
  title: string
  about: string
  /** The settings this section changes, to tell where their values come from. */
  keys: SettingKey[]
  settings: Settings
  onReset: (key: SettingKey) => void
  children: ReactNode
}
/** One group of settings. A value set in the app can go back to the one from the Helm chart. */
export function Section({ title, about, keys, settings, onReset, children }: SectionProps) {
  const own = keys.filter((key) => settings.overrides.includes(key))
  return (
    <section className="min-w-0 border-t px-(--edge) py-4">
      <div className="flex flex-wrap items-baseline gap-x-4">
        <h2 className="text-base font-semibold">{title}</h2>
        {own.length > 0 && <span className="text-[13px] text-action">{tr('Changed in the app')}</span>}
        {own.map((key) => (
          <Button key={key} variant="link" className="text-[13px]" data-reset={key} onClick={() => onReset(key)}>{rich('Reset{x1} to the configured value', { x1: keys.length > 1 && ' ' + inside(settingNames[key]) })}</Button>
        ))}
      </div>
      <p className="mt-0.5 mb-3 max-w-[110ch] text-muted">{about}</p>
      {children}
    </section>
  )
}

interface NumberProps {
  name: string
  label: string
  value: string
  onChange: (value: string) => void
  /** The value now in force and the one of the Helm chart; the second is named where they differ. */
  saved: number
  helm: number
  min?: number
  max?: number
  unit?: string
  title?: string
}
export function NumberField({ name, label, value, onChange, saved, helm, min = 1, max = 3650, unit = tr('days'), title }: NumberProps) {
  return (
    <div title={title}>
      <Field name={label} hint={saved === helm ? undefined : tr('Configured: {helm}', { helm })} className="w-40">
        <span className="flex items-center gap-2 font-normal text-muted">
          <Input type="number" name={name} min={min} max={max} step={1} required className="w-24" value={value} onChange={(e) => onChange(e.target.value)} />
          {unit}
        </span>
      </Field>
    </div>
  )
}

interface LinesProps<Line extends { key: number }> {
  name: string
  heads: string[]
  /** The widths of the columns, as a grid. */
  columns: string
  lines: Line[]
  onChange: (lines: Line[]) => void
  empty: () => Omit<Line, 'key'>
  add: string
  /** The first fitting line counts, so lines can be moved up. */
  ordered?: boolean
  children: (line: Line, set: (change: Partial<Line>) => void) => ReactNode
}
/** Lines that can be added, changed and removed. A new line gets the keyboard, and after Remove the line in its place. */
export function Lines<Line extends { key: number }>({ name, heads, columns, lines, onChange, empty, add, ordered, children }: LinesProps<Line>) {
  const box = useRef<HTMLDivElement>(null)
  /** What gets the keyboard once the lines are drawn again. */
  const next = useRef('')
  useEffect(() => {
    if (next.current) box.current?.querySelector<HTMLElement>(next.current)?.focus()
    next.current = ''
  }, [lines])
  return (
    <div ref={box} data-slot={name}>
      {lines.length > 0 && (
        <div className="mb-2 grid gap-1.5" style={{ '--columns': columns }}>
          <div aria-hidden="true" className="hidden gap-2 text-[13px] text-muted desk:grid desk:[grid-template-columns:var(--columns)]">
            {heads.map((head) => (
              <span key={head}>{head}</span>
            ))}
          </div>
          <div className="grid gap-1.5">
            {lines.map((line, i) => (
              <div key={line.key} data-line className="grid items-center gap-2 max-desk:border-b max-desk:pb-3 desk:[grid-template-columns:var(--columns)]">
                {children(line, (change) => onChange(lines.map((l) => (l.key === line.key ? { ...l, ...change } : l))))}
                <span className="flex gap-3 justify-self-start">
                  {ordered && (
                    <Button variant="link" data-up disabled={!i} title={i ? undefined : tr('It is the first one')} aria-label={tr('Move up, line {x1}', { x1: i + 1 })} onClick={() => {
                      next.current = i > 1 ? `[data-line]:nth-child(${i}) [data-up]` : '[data-line]:first-child :is(input, select)'
                      onChange(lines.map((l, k) => (k === i - 1 ? line : k === i ? (lines[i - 1] as Line) : l)))
                    }}>
                      {tr('Move up')}
                    </Button>
                  )}
                <Button variant="link" data-remove aria-label={tr('Remove {x1} {x2}', { x1: heads[0] && inside(heads[0]), x2: i + 1 })} onClick={() => {
                  next.current = lines.length > 1 ? `[data-line]:nth-child(${Math.min(i + 1, lines.length - 1)}) [data-remove]` : '[data-add]'
                  onChange(lines.filter((l) => l.key !== line.key))
                }}>
                  {tr('Remove')}
                </Button>
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
      <Button
        data-add={name}
        onClick={() => {
          next.current = '[data-line]:last-child :is(input, select)'
          onChange([...lines, withKey(empty()) as Line])
        }}
      >
        <Plus />
        {add}
      </Button>
    </div>
  )
}
