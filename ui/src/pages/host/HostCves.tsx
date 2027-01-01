import { many, tr } from '@/lang'
import { richMany } from '@/rich'
import { useQuery } from '@tanstack/react-query'
import { CheckCheck } from 'lucide-react'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { stateName } from '@/decisions'
import { filterInPlace, forgetTyped, typeSearch, useKnown } from '@/filters'
import { cn } from '@/lib/cn'
import { useStore } from '@/lib/store'
import { keepTicks, useTicks } from '@/lib/useTicks'
import { correctAddress, useShown, where } from '@/navigation'
import { dialog } from '@/panels'
import { NotLoaded } from '@/panels/cve/NotLoaded'
import { DueCell, DueDay, dueHeadShort, KevTag, NoCveTag, ScannerCell, scannerHead, Score } from '@/parts/cells'
import { DecisionCell } from '@/parts/DecisionCell'
import { ResetButton } from '@/parts/lists'
import { Pager } from '@/parts/Pager'
import { Button } from '@/parts/ui/button'
import { Checkbox, Input, Select } from '@/parts/ui/form'
import { FilterState, ListHead, useListHeads } from '@/parts/ui/ListHead'
import { filterRows, hasFilters, withFilter, type ColumnFilters } from '@/parts/ui/order'
import { Cell, HeadCell, Part, inRow, noMatch, NoRows, Row, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { whyNoReview } from '@/parts/whyOff'
import { rowsPerPage } from '@/preferences'
import { kernelMarkNames, markOfFinding, markWords, type KernelMarks } from '@/kernels'
import { KernelTag } from '@/parts/KernelTag'
import { hostInstalledQuery, openCve, useData } from '@/queries'
import type { HostDetail, Installed } from '@/types'
import { nothingFound } from '@/unchecked'
import { linkToCve } from '@/address'
import { epssText, nameOf, num } from '@/words'
import { fixOf, inOrder, textOf, versionOf, versionsOf } from './cveOrder'

const none: ReadonlySet<string> = new Set()
const notWhole = Error(tr('Wazuh does not answer at the moment, or not with everything that it has about this host.'))
/** So many can be selected with one click. */
const most = 1000

/** One or more versions of the packages behind a CVE; all of them are in the title. */
function Versions({ found = [], of, marks }: { found?: Installed[]; of: (p: Installed) => string; marks?: KernelMarks }) {
  const all = versionsOf(found, of)
  return (
    <Cell data-cut className="font-figures max-mid:hidden" title={found.map((p) => `${p.pkg} ${of(p) || tr('not known')}${markWords(marks, p)}`).join('; ')}>
      {all[0] ?? '–'}
      {all.length > 1 && <small className="ml-1.5 text-xs text-muted">+{all.length - 1}</small>}
    </Cell>
  )
}

/** The CVEs of the host. Search and filters work on what is loaded; ticked CVEs can be decided in one step. */
function matching(cves: HostDetail['cves'], search: string, state: string, severity: string) {
  const q = search.toLowerCase()
  return cves.filter(
    (c) =>
      (!q || [c.id, c.pkg, stateName(c.state), c.owner].some((v) => v?.toLowerCase().includes(q))) &&
      (!state || state.split(',').includes(c.state)) &&
      (!severity || severity.split(',').includes(c.severity)),
  )
}

export function HostCves({ host }: { host: HostDetail }) {
  const data = useData()
  const { cves } = host
  const several = (host.scanners?.length ?? 0) > 1
  // The list is there at once; the versions follow when the scanner answers.
  const { data: packages, error: noVersions, refetch: readVersions } = useQuery(hostInstalledQuery(host.id))
  const rows = useStore(rowsPerPage)
  const range = useTicks()
  // The filters and the page of the list are in the address, so that Back and a reload return to them.
  const { params, number: wanted } = useShown()
  const state = useKnown('state', [...data.states, params.state ?? ''])
  const severity = useKnown('severity', [...data.levels, params.severity ?? ''])
  const [search, setSearch] = useState(params.q ?? '')
  useEffect(() => forgetTyped, [])
  const [ticked, setTicked] = useState(none)
  // Read again after a decision: the filters and the page stay, the ticks of what was decided go.
  const [seen, setSeen] = useState(host)
  if (seen !== host) {
    setSeen(host)
    setTicked(keepTicks(ticked, seen.cves, cves))
  }
  const [filters, setFilters] = useState<ColumnFilters<string>>({})
  const installed = packages?.installed
  const passing = useCallback((rows: HostDetail['cves']) => filterRows(rows, filters, (column, c) => textOf(column, c, data, installed)), [filters, data, installed])
  const matched = useMemo(() => matching(cves, search, state, severity), [cves, search, state, severity])
  const found = useMemo(() => passing(matched), [passing, matched])
  // A filter that was just chosen is in the address before its rows are drawn. What is done meanwhile is about the new rows.
  const foundNow = () => {
    const { page, params: next } = where.get()
    if (page !== 'Host' || next.id !== params.id || (next.state === params.state && next.severity === params.severity)) return found
    return passing(matching(cves, search, next.state ?? '', next.severity ?? ''))
  }
  // Only rows that are listed count as ticked: a decision never acts on CVEs the filter hides.
  const picks = found.filter((c) => ticked.has(c.id)).map((c) => c.id)
  const number = Math.min(wanted, Math.max(1, Math.ceil(found.length / rows)))
  const ordered = useMemo(() => inOrder(found, { sort: params.sort, direction: params.direction }, installed), [found, params.sort, params.direction, installed])
  const visible = ordered.slice((number - 1) * rows, number * rows)
  const ids = visible.map((c) => c.id)
  function find(text: string) {
    setSearch(text)
    typeSearch(text)
  }
  function tick(which: string[], on: boolean) {
    const next = new Set(picks)
    for (const id of which) if (on) next.add(id)
    else next.delete(id)
    setTicked(next)
  }
  function turn(to: number) {
    correctAddress({ number: to })
    document.getElementById('host-cves')?.scrollIntoView({ block: 'start' })
  }
  function decide() {
    const chosen = foundNow().filter((c) => ticked.has(c.id))
    if (chosen.length) dialog.set({ kind: 'bulk', host, cves: chosen.map((c) => c.id) })
  }
  function filter(next: ColumnFilters<string>) {
    setFilters(next)
    correctAddress({ number: 1 })
  }
  // This table stands in the middle of its page, so the page must not start again at its top: the order goes into the
  // address in place, as the filters above do.
  const { head, menu } = useListHeads({
    order: params.sort ? { column: params.sort, down: params.direction !== 'asc' } : undefined,
    sortBy: (column, down) => filterInPlace(down === undefined ? { sort: undefined, direction: undefined } : { sort: column, direction: down ? 'desc' : 'asc' }),
    filters,
    filterBy: (column, one) => filter(withFilter(filters, column, one)),
    valuesOf: (column) => inOrder(matched, { sort: column, direction: 'asc' }, installed).map((c) => textOf(column, c, data, installed)),
  })
  const filtered = hasFilters(filters)
  const off = whyNoReview(data)
  const notAll = off ?? (!found.length ? tr('There is no CVE to select') : found.length > most ? tr('No more than {most} CVEs can be selected with one click', { most: num(most) }) : found.length === picks.length ? tr('All matching CVEs are selected') : undefined)
  return (
    <section id="host-cves" className="border-t">
      <div data-slot="filters" className="flex flex-wrap gap-2 px-(--edge) pt-2 max-desk:grid max-desk:grid-cols-2">
        <Input type="search" className="w-auto min-w-44 flex-1 max-desk:col-span-2" aria-label={tr('Search this {kind}', { kind: tr(host.kind) })} placeholder={tr('Search CVE, package or decision')} value={search} onChange={(e) => find(e.target.value)} />
        <Select name="hstate" aria-label={tr('Decision')} value={state} onChange={(e) => filterInPlace({ state: e.target.value || undefined })}>
          <option value="">{tr('All decisions')}</option>
          {[...data.states, ...(state.includes(',') ? [state] : [])].map((s) => (
            <option key={s} value={s}>
              {s.split(',').map(stateName).join(', ')}
            </option>
          ))}
        </Select>
        <Select name="hsev" aria-label={tr('Severity')} value={severity} onChange={(e) => filterInPlace({ severity: e.target.value || undefined })}>
          <option value="">{tr('All severities')}</option>
          {[...data.levels.toReversed(), ...(severity.includes(',') ? [severity] : [])].map((l) => (
            <option key={l} value={l}>
              {l.split(',').map(nameOf).join(', ')}
            </option>
          ))}
        </Select>
        <ResetButton off={!search && !state && !severity && !filtered && !params.sort} onClick={() => { find(''); filter({}); filterInPlace({ q: undefined, state: undefined, severity: undefined, sort: undefined, direction: undefined }) }} />
      </div>
      <div id="hostbar" className="flex min-h-12 flex-wrap items-center gap-x-4 gap-y-1 px-(--edge) py-2 text-muted">
        <span>{picks.length ? many(picks.length, '{n} CVE selected', '{n} CVEs selected') : (off ?? tr('Select CVEs to decide on several at once'))}</span>
        <Button variant="link" data-action="hpickall" disabled={!!notAll} title={notAll} onClick={() => tick(foundNow().map((c) => c.id), true)}>{richMany(found.length, 'Select all {n} matching CVE', 'Select all {n} matching CVEs', {  })}</Button>
        <Button variant="link" data-action="hpicknone" disabled={!picks.length} title={picks.length ? undefined : tr('No CVE is selected')} onClick={() => setTicked(none)}>
          {tr('Clear selection')}
        </Button>
        <Button variant="primary" data-action="hbulk" className="ml-auto" disabled={!!off || !picks.length} title={off ?? (picks.length ? undefined : tr('Select CVEs in the list first'))} onClick={decide}>
          <CheckCheck />
          {tr('Decide on selected')}
        </Button>
      </div>
      <div id="results" className="border-t">
        {noVersions && !packages && (
          <div className="border-b px-(--edge) py-1">
            <NotLoaded what={tr('The installed and fixed versions')} error={noVersions} again={readVersions} />
          </div>
        )}
        {packages?.partial && (
          <div className="border-b px-(--edge) py-1">
            <NotLoaded what={tr('Some installed and fixed versions')} error={notWhole} again={readVersions} />
          </div>
        )}
        {/* A filter of a column is cleared where it was set, so its heading stays. */}
        {!visible.length && !filtered ? (
          <NoRows>{cves.length ? noMatch : !host.hadFindings && !host.reported ? tr('There is nothing to list.') : nothingFound(host)}</NoRows>
        ) : (
          <>
            <Part value="page"><Table>
              <TableHead>
                <HeadCell className="w-10 pr-0">
                  <Checkbox data-hpick-page aria-label={tr('Select all on this page')} disabled={!!off || !ids.length} title={off ?? tr('Select or clear this page')} checked={ids.length > 0 && ids.every((id) => ticked.has(id))} onChange={(e) => tick(ids, e.target.checked)} />
                </HeadCell>
                <ListHead {...head('id')} name="CVE" className="sm:w-52" />
                <ListHead {...head('pkg')} name={tr('Package')} className="max-sm:hidden" />
                {several && <ListHead {...head('scanner')} name={tr('Scanner')} className={scannerHead} />}
                <ListHead {...head('installed')} name={tr('Installed')} className="w-34 max-mid:hidden full:w-44" />
                <ListHead {...head('fixed')} name={tr('Fixed in')} className="w-34 max-mid:hidden full:w-44" />
                <ListHead {...head('severity')} name={tr('Severity')} largestFirst className="w-23 sm:w-44" />
                <ListHead {...head('epss')} name="EPSS" largestFirst numeric className="w-19 max-desk:hidden" />
                <ListHead {...head('due')} name={tr('Due')} numeric tail="short" className={dueHeadShort} />
                <ListHead {...head('state')} name={tr('Decision')} className="max-desk:hidden" />
              </TableHead>
              <tbody>
                {visible.map((c) => {
                  const about = markOfFinding(packages?.kernels, packages?.installed[c.id], c.lost?.runs)
                  const mark = packages?.partial && about === 'not-running' ? undefined : about // the running kernel can be in what is missing
                  const kernel = mark ? ', ' + kernelMarkNames[mark] : ''
                  return (
                  <Row key={c.id} data-cve={c.id} className={cn(ticked.has(c.id) && 'bg-action-soft hover:bg-action-soft')} onClick={inRow(() => void openCve(c.id))}>
                    <Cell className="pr-0">
                      <Checkbox data-hpick={c.id} aria-label={tr('Select {id}', { id: c.id })} disabled={!!off} title={off} checked={ticked.has(c.id)} onChange={(e) => tick(range(c.id, ids), e.target.checked)} />
                    </Cell>
                    <Cell className="font-figures font-semibold">
                      <RowLink href={linkToCve(c.id)}>{c.id}</RowLink>
                      <NoCveTag id={c.id} />
              {c.kev && <KevTag />}
                      <SecondLine title={`${stateName(c.state)}, ${c.pkg}${kernel}`}>
                        {c.due && <DueDay due={c.due} late={c.overdue} />} {stateName(c.state)}, {c.pkg}{kernel}
                      </SecondLine>
                    </Cell>
                    <Cell data-cut className="text-muted max-sm:hidden" title={c.pkg + kernel}>{c.pkg}<KernelTag mark={mark} /></Cell>
                    {several && <ScannerCell names={c.scanners} />}
                    <Versions found={packages?.installed[c.id]} of={versionOf} marks={packages?.kernels} />
                    <Versions found={packages?.installed[c.id]} of={fixOf} />
                    <Cell>
                      <span className="inline-flex items-center gap-2">
                        <Score of={c} />
                        <span className="max-sm:sr-only">{nameOf(c.severity)}</span>
                      </span>
                    </Cell>
                    <Cell numeric className="max-desk:hidden">{epssText(c.epss)}</Cell>
                    <DueCell due={c.due} overdue={c.overdue} />
                    <DecisionCell className="max-desk:hidden" decision={c} />
                  </Row>
                  )
                })}
              </tbody>
            </Table></Part>
            {filtered && <FilterState rows={found.length} of={matched.length} onClear={() => filter({})} />}
            {menu}
            {found.length > 0 && <Pager number={number} total={found.length} onTurn={turn} />}
          </>
        )}
      </div>
    </section>
  )
}
