import { useMemo, useState } from 'react'
import type { Address } from '@/address'
import { openDecisions } from '@/decisions'
import { useStore } from '@/lib/store'
import { keepTicks } from '@/lib/useTicks'
import { useShown } from '@/navigation'
import type { CvePanel } from '@/panels'
import { rowsPerPage } from '@/preferences'
import { isAny } from '@/risks'
import { useData } from '@/queries'
import type { CveDetail, CveHost, Summary } from '@/types'
import { isRepeated } from '@/versions'
import { severityOf } from '@/words'
import { sortHosts, textOf, type HostColumn, type HostFilters, type HostOrder, type InstalledOn } from './hostColumns'
import { filterRows, hasFilters, withFilter, type ColumnFilter } from '@/parts/ui/order'

/** Opened from Vulnerabilities, a CVE starts with the hosts its row counts: the filters of the list apply to it too. */
export function inList(h: CveHost, severity: number | null, { page, params: p }: Address, data: Summary, exploited = false) {
  if (severity != null && severityOf(h) !== severity) return false
  if (page !== 'Vulnerabilities') return true
  // Several of them can stand in an address, with commas.
  const states = p.state?.split(',').flatMap((s) => (s === 'open' ? [data.states[0], ...openDecisions] : s === 'in-progress' ? openDecisions : s))
  const mine = data.user.groups ?? []
  // One of these is enough then. Without it, a CVE that is not exploited is not on the list at all.
  const any = isAny(p)
  const teams = p.mine === 'yes' && !any ? mine.filter((g) => !p.team || g === p.team) : p.team ? [p.team === 'none' ? null : p.team] : null
  return (
    (!p.group || p.group === h.group) &&
    (!p.host || p.host === h.id) &&
    (!p.scanner || !!h.scanners?.includes(p.scanner)) &&
    (!p.kind || p.kind === h.kind) &&
    (!p.versions || !isRepeated(h)) &&
    (!teams || teams.includes(h.team ?? null)) &&
    (severity != null || !p.severity || p.severity.split(',').includes(h.severity)) &&
    (!states || states.includes(h.state)) &&
    h.listed !== false &&
    (p.critical !== 'yes' || !!h.context?.critical) &&
    (p.exposed !== 'yes' || !!h.context?.exposed) &&
    (!p.window || p.window === h.context?.window) &&
    (!p.taken || (p.taken === 'nobody' ? !h.taken : !!h.taken && (p.taken !== 'me' || h.taken.actor === data.user.actor))) &&
    (any ? (p.kev === 'yes' && exploited) || (p.overdue === 'yes' && h.overdue) || (p.mine === 'yes' && mine.includes(h.team ?? '')) : p.overdue !== 'yes' || h.overdue) &&
    (p.unreported !== 'yes' || !!h.lost) &&
    (!p.why || p.why === h.lost?.why) &&
    (p.unconfirmed !== 'yes' || !!h.unconfirmed)
  )
}

/** The hosts in the CVE panel: which of them are listed, shown and ticked. */
export function useHostList(cve: CveDetail, { severity, all }: CvePanel, installed?: InstalledOn) {
  const data = useData()
  const shown = useShown()
  const from = shown.page === 'Host' ? shown.params.id : undefined
  const rows = useStore(rowsPerPage)
  const [search, setSearch] = useState('')
  const [wanted, setWanted] = useState(1)
  const [order, setOrder] = useState<HostOrder>()
  const [filters, setFilters] = useState<HostFilters>({})
  const [ticked, setTicked] = useState<ReadonlySet<string>>(new Set())
  // After a decision the search and the page stay, the ticks of what was decided go. All go when other hosts are listed.
  const [seen, setSeen] = useState({ cve, all })
  if (seen.cve !== cve || seen.all !== all) {
    setSeen({ cve, all })
    setTicked(seen.all !== all ? new Set() : keepTicks(ticked, seen.cve.hosts, cve.hosts))
    if (seen.all !== all) setWanted(1)
  }
  const inside = useMemo(() => cve.hosts.filter((h) => inList(h, severity, shown, data, !!cve.kev)), [cve, severity, shown, data])
  const listed = all ? cve.hosts : inside
  const q = search.toLowerCase()
  const searched = useMemo(() => listed.filter((h) => [h.name, h.os, h.group].some((v) => v.toLowerCase().includes(q))), [listed, q])
  const found = useMemo(() => {
    const kept = filterRows(searched, filters, (column: HostColumn, h) => textOf(column, h, data, installed))
    if (order) return sortHosts(kept, order, data, installed)
    // Whoever comes from the page of a host asks about that one.
    const own = from ? kept.find((h) => h.id === from) : undefined
    return own ? [own, ...kept.filter((h) => h !== own)] : kept
  }, [searched, filters, order, data, installed, from])
  // Only hosts that are listed count as ticked: a decision never acts on hosts that the search or a filter hides.
  const chosen = useMemo<ReadonlySet<string>>(() => new Set(found.filter((h) => ticked.has(h.id)).map((h) => h.id)), [found, ticked])
  // A page past the end moves to the last page.
  const number = Math.min(wanted, Math.max(1, Math.ceil(found.length / rows)))
  return {
    /** The host whose page this was opened from. */
    from,
    search,
    find(text: string) {
      setSearch(text)
      setWanted(1)
    },
    inside,
    listed,
    searched,
    found,
    order,
    /** Without `down` the list has its usual order again. */
    sortBy(column: HostColumn, down?: boolean) {
      setOrder(down === undefined ? undefined : { column, down })
      setWanted(1)
    },
    filters,
    filtered: hasFilters(filters),
    filterBy(column: HostColumn, filter?: ColumnFilter) {
      setFilters(withFilter(filters, column, filter))
      setWanted(1)
    },
    clearFilters() {
      setFilters({})
      setWanted(1)
    },
    /** What the hosts say in a column, in its order, to choose from. */
    valuesOf: (column: HostColumn) => sortHosts(searched, { column, down: false }, data, installed).map((h) => textOf(column, h, data, installed)),
    number,
    turn: setWanted,
    visible: found.slice((number - 1) * rows, number * rows),
    chosen,
    tick(ids: string[], on: boolean) {
      const next = new Set(chosen)
      for (const id of ids) if (on) next.add(id)
      else next.delete(id)
      setTicked(next)
    },
    clear: () => setTicked(new Set()),
  }
}
export type HostList = ReturnType<typeof useHostList>
