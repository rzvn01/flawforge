import { many, tr } from '@/lang'
import { X } from 'lucide-react'
import { openDecisions } from '@/decisions'
import { filterBy } from '@/filters'
import { useShown } from '@/navigation'
import { useData } from '@/queries'
import { levelName, levels, num, sum } from '@/words'

/** The findings of this list by severity, as one line and as buttons that narrow it. */
export function SeverityStrip({ byStatus }: { byStatus: number[][] }) {
  const { states, total: all, records } = useData()
  const { state, severity } = useShown().params
  const asked = state?.split(',') ?? []
  const chosenLevels = severity?.split(',') ?? []
  // "in-progress" and "open" stand for several decisions.
  const within = byStatus.filter((_, i) => {
    const name = states[i] ?? ''
    return !state || asked.includes(name) || ((asked.includes('in-progress') || asked.includes('open')) && openDecisions.includes(name)) || (asked.includes('open') && i === 0)
  })
  const parts = [4, 3, 2, 1, 0].map((i) => ({ i, level: levels[i] ?? '', name: levelName(i), n: sum(within.map((row) => row[i] ?? 0)) }))
  const total = sum(parts.map((p) => p.n))
  return (
    <figure data-slot="strip" aria-label={many(total, '{n} finding by severity', '{n} findings by severity')} className="min-w-0 shrink-0 px-(--edge) pb-2.5">
      <figcaption className="-ml-2 flex flex-wrap items-center gap-x-1 text-[13px]">
        {parts.map((p) => {
          const chosen = chosenLevels.includes(p.level)
          return (
            <button
              key={p.i}
              type="button"
              data-facet="severity"
              aria-pressed={chosen}
              disabled={!p.n && !chosen}
              title={chosen ? (chosenLevels.length > 1 ? tr('Leave out {name}', { name: p.name }) : tr('Show all severities again')) : tr('Show only {name}', { name: p.name })}
              className="flex h-7 items-center gap-2 rounded-control px-2 text-muted enabled:hover:bg-hover enabled:hover:text-ink disabled:opacity-50 aria-pressed:bg-action-soft aria-pressed:text-ink"
              onClick={() => filterBy({ severity: chosen ? chosenLevels.filter((level) => level !== p.level).join() : p.level })}
            >
              {p.name}
              <b className="font-figures font-semibold text-ink">{num(p.n)}</b>
              {chosen && <X className="size-3.5" />}
            </button>
          )
        })}
        {total === all && !!records && (
          <span className="ml-auto text-muted" title={tr('One finding is a CVE on a host. Wazuh keeps a record per affected package, so it shows more.')}>
            {many(records, '{n} Wazuh record', '{n} Wazuh records')}
          </span>
        )}
      </figcaption>
    </figure>
  )
}
