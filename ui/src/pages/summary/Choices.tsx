import { rich } from '@/rich'
import { tr } from '@/lang'
import { useState, type FocusEvent } from 'react'
import { filterBy } from '@/filters'
import { ErrorText, Input, Select } from '@/parts/ui/form'
import { useData } from '@/queries'
import { manyOf } from '@/scanners'
import { everything } from '../decisions/scopeText'
import { dayFromNow, nameOf } from '@/words'
import { datesProblem, periodChoices } from './texts'
import type { Report } from './types'

/** Which time and which hosts the report is about. */
export function Choices({ report, whole }: { report: Report; /** All hosts: only the time is a choice. */ whole?: boolean }) {
  const { owners, groups, kinds } = useData()
  const { period, scope } = report
  const choosePeriod = (id: string) => filterBy(id === 'dates' ? { period: id, from: period.first, to: period.last } : { period: id === '30' ? undefined : id, from: undefined, to: undefined })
  function chooseScope(value: string) {
    const at = value.indexOf(':')
    const [kind, id] = [value.slice(0, at), value.slice(at + 1)]
    filterBy({ team: kind === 'team' ? id : undefined, group: kind === 'group' ? id : undefined })
  }
  return (
    <div data-slot="choices" className="flex flex-wrap items-start gap-2 border-t px-(--edge) py-2 print:hidden">
      <Select name="period" aria-label={tr('Period')} className="max-sm:w-full max-sm:max-w-none" value={period.id} onChange={(e) => choosePeriod(e.target.value)}>
        {periodChoices().map(([id, name]) => (
          <option key={id} value={id}>
            {name}
          </option>
        ))}
      </Select>
      {period.id === 'dates' && <Dates first={period.first} last={period.last} />}
      {!whole && <Select name="scope" aria-label={tr('Hosts')} className="max-sm:w-full max-sm:max-w-none" value={scope.kind === 'all' ? 'all:' : `${scope.kind}:${scope.id}`} onChange={(e) => chooseScope(e.target.value)}>
        <option value="all:">{everything(kinds)}</option>
        <optgroup label={tr('Teams')}>
          {owners.map((t) => (
            <option key={t.id} value={'team:' + t.id}>
              {t.name}
            </option>
          ))}
          <option value="team:none">{rich('{x1} without a team', { x1: nameOf(manyOf(kinds)) })}</option>
        </optgroup>
        <optgroup label={tr('Groups')}>
          {groups.map((g) => (
            <option key={g} value={'group:' + g}>
              {g}
            </option>
          ))}
        </optgroup>
      </Select>}
    </div>
  )
}

/** The report follows when both days make sense; while one is typed they often do not. */
function Dates({ first, last }: { first: string; last: string }) {
  const [from, setFrom] = useState(first)
  const [to, setTo] = useState(last)
  const [seen, setSeen] = useState(first + last)
  // Back shows other days.
  if (seen !== first + last) {
    setSeen(first + last)
    setFrom(first)
    setTo(last)
  }
  const today = dayFromNow(0)
  const problem = datesProblem(from, to, today)
  const away = (e: FocusEvent<HTMLInputElement>) => {
    if (!e.currentTarget.form?.contains(e.relatedTarget)) leave()
  }
  function leave() {
    if (!problem && (from !== first || to !== last)) filterBy({ from, to })
  }
  return (
    <form
      className="grid gap-1 max-sm:w-full"
      onSubmit={(e) => {
        e.preventDefault()
        leave()
      }}
    >
      <div className="flex items-center gap-2">
        <Input type="date" name="from" aria-label={tr('First day')} className="w-37 max-sm:flex-1" value={from} max={today} onChange={(e) => setFrom(e.target.value)} onBlur={away} aria-describedby="dates-problem" aria-invalid={!!problem || undefined} />
        <span className="text-muted">{tr('to')}</span>
        <Input type="date" name="to" aria-label={tr('Last day')} className="w-37 max-sm:flex-1" value={to} max={today} onChange={(e) => setTo(e.target.value)} onBlur={away} aria-describedby="dates-problem" aria-invalid={!!problem || undefined} />
        <button type="submit" className="sr-only">
          {tr('Show these days')}
        </button>
      </div>
      <ErrorText id="dates-problem">{problem}</ErrorText>
    </form>
  )
}
