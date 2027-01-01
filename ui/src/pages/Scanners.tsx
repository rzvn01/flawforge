import { inside, many, tr } from '@/lang'
import { rich } from '@/rich'
import { useSuspenseQuery } from '@tanstack/react-query'
import { Plug, Trash2, Upload } from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { linkTo, type Params } from '@/address'
import * as api from '@/api'
import { isNarrowed } from '@/filters'
import { cn } from '@/lib/cn'
import { ask, report } from '@/messages'
import { correctAddress, go, useShown, where } from '@/navigation'
import { dialog } from '@/panels'
import { aroundHostName, HostName, KindTag } from '@/parts/cells'
import { ColumnsFilter, DropFilter, ResetButton, SearchBox, SortCell } from '@/parts/lists'
import { ListPager } from '@/parts/ListPage'
import { PageHeader } from '@/parts/PageHeader'
import { tabList, tabLook } from '@/parts/tabs'
import { Button } from '@/parts/ui/button'
import { switchedOff, whyNotAdmin } from '@/parts/whyOff'
import { Cell, HeadCell, Part, inRow, noMatch, NoRows, Row, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { connectionsQuery, refreshAndTell, reportsQuery, sourcesQuery, useData } from '@/queries'
import { kindNames, kindsOf } from '@/scanners'
import type { Reported, Source, Sources } from '@/types'
import { lately, localDay, momentWithYear, num } from '@/words'
import { Connections } from './scanners/Connections'
import { BarFilter } from './vulnerabilities/BarFilter'
import { mayHandIn } from './scanners/HandIn'
import { LeftOut } from './scanners/LeftOut'
import { RefusedReports } from './scanners/Refused'
import { UnreadableReports } from './scanners/Unreadable'
import { originText, partialText, signInText, stoppedText } from './scanners/texts'

/** What FlawForge reads, and what people hand in. What else could be connected is in the dialog that connects it. */
export function Scanners() {
  const { data: sources } = useSuspenseQuery(sourcesQuery)
  const { admin } = useData().user
  const handed = sources.items.filter((s) => s.handed.assets)
  return (
    <>
      <Head sources={sources} />
      <Connections admin={admin} />
      {handed.length > 0 && <SourceTable sources={{ ...sources, items: handed }} />}
    </>
  )
}
/** Every asset that a report is about, whoever brought it. */
export function Reported() {
  const { data: sources } = useSuspenseQuery(sourcesQuery)
  const reporting = sources.items.filter((s) => !s.read)
  return (
    <>
      <Head sources={sources} />
      {reporting.length > 0 ? <Assets sources={reporting} days={sources.days} perhaps={sources.perhaps} /> : <NoRows>{tr('There are no reports yet.')}</NoRows>}
    </>
  )
}

/** The heading of both, and the way between them once there are reports. */
function Head({ sources }: { sources: Sources }) {
  const { page } = useShown()
  const data = useData()
  const { data: { items: connections, editing } } = useSuspenseQuery(connectionsQuery)
  const reports = sources.items.some((s) => !s.read)
  const hands = mayHandIn(data)
  const notAdd = whyNotAdmin(data, tr('add a connection')) ?? (editing.may ? undefined : switchedOff)
  return (
    <>
      <PageHeader title={tr('Scanners')} about={tr('Connected scanners are read automatically. The same finding from several scanners counts once.')}>
        <Button variant={hands && !editing.may && !connections.length ? 'outline' : 'primary'} data-action="addconnection" disabled={!!notAdd} title={notAdd} onClick={() => dialog.set({ kind: 'connection' })}>
          <Plug />
          {tr('Add a connection')}
        </Button>
        <Button asChild variant={hands && !editing.may && !connections.length ? 'primary' : 'outline'}>
          <a data-action="handin" href={linkTo('HandIn')}>
            <Upload />
            {hands ? tr('Upload a report') : tr('How to upload a report')}
          </a>
        </Button>
      </PageHeader>
      {sources.blocked && (
        <p role="alert" data-slot="reports-blocked" className="bg-warn-soft px-(--edge) py-2 font-medium text-warn">
          {sources.blocked.problem} {sources.blocked.do}
        </p>
      )}
      {sources.unreadable && <UnreadableReports reports={sources.unreadable} />}
      {sources.refused && <RefusedReports assets={sources.refused} />}
      {(reports || page === 'Reported') && (
        <nav data-slot="tabs" aria-label={tr('Scanners')} className={tabList}>
          {([['Scanners', tr('Connections')], ['Reported', tr('Reports')]] as const).map(([to, name]) => (
            <a key={to} href={linkTo(to)} aria-current={to === page ? 'page' : undefined} className={tabLook}>
              {name}
            </a>
          ))}
        </nav>
      )}
    </>
  )
}

/** The state of a scanner in a few words. */
export function sourceState({ read, stale, old, assets, checked }: Pick<Source, 'read' | 'stale' | 'old' | 'assets' | 'checked'>, days: number): { text: string; late: boolean } {
  if (read && stale) return { text: tr('Not readable since {x1}: decisions about its findings are paused', { x1: checked ? lately(checked) : tr('the start') }), late: true }
  if (read) return { text: tr('Read by FlawForge'), late: false }
  if (old && old >= assets) return { text: tr('No report for {days} days', { days }), late: true }
  return { text: tr('Up to date'), late: false }
}

function SourceTable({ sources: { items: sources, days } }: { sources: Sources }) {
  return (
    <div data-slot="sources" className="shrink-0 border-t">
      <h2 className="px-(--edge) pt-3 pb-1 text-base font-semibold">{tr('Uploaded')}</h2>
      <Table>
        <TableHead>
          <HeadCell>{tr('Scanner')}</HeadCell>
          <HeadCell className="max-sm:hidden">{tr('State')}</HeadCell>
          <HeadCell className="w-40 max-sm:hidden">{tr('Last report')}</HeadCell>
          <HeadCell numeric className="w-18 sm:w-23">{tr('Assets')}</HeadCell>
          <HeadCell numeric className="w-22 sm:w-28">{tr('Findings')}</HeadCell>
          <HeadCell numeric className="w-17 sm:w-23" title={tr('Assets without a report for {days} days', { days })}>{tr('Old')}</HeadCell>
        </TableHead>
        <tbody>
          {sources.map((s) => {
            const { assets, findings, last, old } = s.handed
            const state = sourceState({ ...s, ...s.handed }, days)
            const list = { scanner: s.scanner, handed: 'yes' }
            const at = last ?? s.last
            return (
              <Row key={s.scanner} data-scanner={s.scanner}>
                <Cell className="font-semibold">
                  <span data-cut className="block truncate" title={s.scanner}>{s.scanner}</span>
                  <SecondLine title={state.text}>{state.late ? state.text : lately(at)}</SecondLine>
                </Cell>
                <Cell data-cut className={cn('max-sm:hidden', state.late && 'text-late')} title={state.text}>{state.text}</Cell>
                <Cell className="max-sm:hidden" title={momentWithYear(at)} value={at}>{lately(at)}</Cell>
                <Cell numeric>
                  <Count n={assets} href={linkTo('Reported', list)} />
                </Cell>
                <Cell numeric>
                  {num(findings)}
                </Cell>
                <Cell numeric className={cn(old && 'text-late')}>
                  <Count n={old} href={linkTo('Reported', { ...list, old: 'yes' })} />
                </Cell>
              </Row>
            )
          })}
        </tbody>
      </Table>
    </div>
  )
}
/** A number that opens what it counts. */
const Count = ({ n, href }: { n: number; href: string }) => (n ? <a className="hover:text-action hover:underline" href={href}>{num(n)}</a> : num(n))

function Assets({ sources, days, perhaps }: { sources: Source[]; days: number; perhaps: number }) {
  const data = useData()
  const { params, number, rows } = useShown()
  const { data: list } = useSuspenseQuery(reportsQuery({ params, number, rows }))
  useEffect(() => {
    if (list.number !== number && where.get().number === number) correctAddress({ number: list.number })
  }, [list.number, number])
  const { data: { items: connections } } = useSuspenseQuery(connectionsQuery)
  const [typed, setTyped] = useState('')
  const kinds = kindsOf(data.kinds)
  const off = whyNotAdmin(data, tr('change reports'))
  const notRemove = off ?? (params.old !== 'yes' ? tr('Choose "Only old ones" first') : !list.total ? tr('Nothing is on this list') : undefined)
  return (
    <section data-slot="reports" aria-labelledby="reports-title" className="flex min-w-0 flex-col border-t desk:min-h-60">
      <div className="px-(--edge) pt-3">
        <h2 id="reports-title" className="sr-only">{tr('What the reports are about')}</h2>
        <p className="text-muted">{rich('One line for each asset and scanner.{x1}', { x1: !off && ' ' + tr('With Change you join an asset with a host, separate it again, or remove it.') })}</p>
      </div>
      <div data-slot="filters" className="flex flex-wrap gap-2 px-(--edge) py-2 max-desk:grid max-desk:grid-cols-2">
        <SearchBox hint={tr('Search name, address or place')} onType={setTyped} />
        <BarFilter unusable={sources.length < 2 && tr('All reports are from one scanner')} name="scanner" label={tr('Scanner')} first={tr('All scanners')} options={sources.map((s) => [s.scanner, s.scanner] as const)} />
        <BarFilter unusable={kinds.length < 2 && tr('All of them are of one kind')} name="kind" label={tr('Kind')} first={tr('All kinds')} options={kinds.map((kind) => [kind, kindNames[kind][1]] as const)} />
        {params.connection && <DropFilter names={['connection']} text={tr('From {x1}', { x1: (connections.find((c) => c.id === params.connection)?.name ?? params.connection) })} />}
        {params.handed && <DropFilter names={['handed']} text={tr('Uploaded')} />}
        {params.old === 'yes' ? <DropFilter names={['old']} text={tr('No report for {days} days', { days })} /> : <OldButton sources={sources} days={days} />}
        {params.perhaps === 'yes' ? (
          <DropFilter names={['perhaps']} text={tr('Possible duplicate host')} />
        ) : (
          <FilterLink action="perhaps" title={tr('Hosts that may be the same machine as another one. Someone has to confirm it.')} n={perhaps} to={{ perhaps: 'yes' }}>{tr('Possible duplicate host')}</FilterLink>
        )}
        <Button data-action="removeold" disabled={!!notRemove} title={notRemove} onClick={() => void removeAll(params, list.total, days).catch(report)}>{rich('{trash2}Remove {x1}', { trash2: <Trash2 />, x1: params.old !== 'yes' || !list.total ? tr('old assets') : list.total === 1 ? tr('this asset') : tr('all {total} old assets', { total: num(list.total) }) })}</Button>
        <ColumnsFilter />
        <ResetButton off={!typed && !isNarrowed(params)} onClick={() => go('Reported')} />
      </div>
      <div id="results" className="flex min-w-0 flex-col desk:min-h-0">
        <LeftOut rows={list.items} />
        {(list.total > 0 || params.columns) && <Part value={list.items.length < list.total ? 'page' : 'paged'}><AssetTable rows={list.items} off={off} /></Part>}
        {!list.total && <NoRows>{noMatch}</NoRows>}
        <ListPager list={list} />
      </div>
    </section>
  )
}
/** A filter with the number of rows that it gives; null where that is not known. Without any it stays in sight, disabled. */
function FilterLink({ action, title, n, to, children }: { action: string; title: string; n: number | null; to: Params; children: ReactNode }) {
  const text = <>{children}{n != null && ` (${num(n)})`}</>
  if (n === 0) return <Button data-action={action} disabled title={title}>{text}</Button>
  return (
    <Button asChild>
      <a data-action={action} title={title} href={linkTo('Reported', to)}>{text}</a>
    </Button>
  )
}
function OldButton({ sources, days }: { sources: Source[]; days: number }) {
  const { params } = useShown()
  const old = sources.filter((s) => !params.scanner || s.scanner === params.scanner).reduce((n, s) => n + s.old, 0)
  // The figures of the scanners say nothing about the other filters.
  const known = !old || !isNarrowed(params, ['scanner', 'sort', 'direction'])
  return <FilterLink action="old" title={tr('Assets without a report for {days} days', { days })} n={known ? old : null} to={{ ...params, old: 'yes' }}>{tr('Only old ones')}</FilterLink>
}

const most = 500
/** Images get a new name with every version, so old ones pile up. */
async function removeAll(params: Params, total: number, days: number) {
  const n = Math.min(total, most)
  const text = tr('They had no report for {days} days.{x2} Their findings go away and do not count as fixed. Decisions stay stored and apply again when a new report comes.', { days, x2: total > most ? ' ' + tr('There are {total}; this removes the first {most}.', { total: num(total), most }) : '' })
  if (!(await ask({ title: many(n, 'Remove {n} old asset?', 'Remove {n} old assets?'), text, ok: n === 1 ? tr('Remove it') : tr('Remove them') }))) return
  const { items } = await api.assets(Object.fromEntries(Object.entries(params).map(([name, value]) => [name, value ?? ''])), 0, most)
  // A new report may have come meanwhile.
  const ids = items.filter((a) => a.old).map((a) => a.id)
  if (ids.length) await api.removeAssets(ids)
  await refreshAndTell(many(ids.length, '{n} asset removed', '{n} assets removed'))
}

/** The address of a host, or where an image runs. */
const placeOf = ({ used = [], address = '' }: Pick<Reported, 'used' | 'address'>) => (used.length > 1 ? many(used.length, '{n} place, {first}', '{n} places, {first}', { first: used[0] }) : (used[0] ?? address))
/** Who else sees the same, and under which name. */
function joinedText({ joined, shown, name, scanner, scanners, perhaps }: Reported) {
  if (perhaps && !perhaps.joined) return tr('Perhaps {otherName}', { otherName: perhaps.otherName })
  if (!joined) return ''
  const others = scanners.filter((s) => s !== scanner)
  return [shown !== name && shown, others.length ? tr('also {x1}', { x1: others.join(', ') }) : tr('another report')].filter(Boolean).join(', ')
}
const qualityOf = ({ old, partial, stopped }: Pick<Reported, 'old' | 'partial' | 'stopped'>) => (stopped ? tr('Not listed') : old ? tr('Old') : partial ? tr('Not complete') : tr('Complete'))

function AssetTable({ rows, off }: { rows: Reported[]; /** Why this person cannot change them. */ off?: string }) {
  return (
    <Table>
      <TableHead>
        <SortCell column="name" name={tr('Asset')} />
        <SortCell column="address" name={tr('Address, or where it runs')} className="w-60 max-wide:hidden" />
        <SortCell column="scanner" name={tr('Scanner')} className="w-28 max-sm:hidden" />
        <SortCell column="joined" name={tr('Joined with')} className="w-48 max-desk:hidden wide:w-64" title={tr('The same host, image or app as another scanner or report sees')} />
        <SortCell column="findings" name={tr('Findings')} numeric className="w-21 sm:w-23" />
        <SortCell column="scanned" name={tr('Last report')} className="w-32 max-sm:hidden" />
        <SortCell column="report" name={tr('Report')} className="w-29 max-desk:hidden" />
        <HeadCell className="w-24"><span className="sr-only">{tr('Change#verb')}</span></HeadCell>
      </TableHead>
      <tbody>
        {rows.map((a) => {
          const joined = joinedText(a)
          const quality = qualityOf(a)
          const line = [a.perhaps && tr('perhaps the same as another host'), a.scanner, localDay(a.scanned), quality !== tr('Complete') && inside(quality)].filter(Boolean).join(', ')
          return (
            <Row key={a.id} data-report={a.id} data-name={a.name} onClick={inRow(() => go('Host', { id: a.host }))}>
              <Cell className="font-semibold">
                <span className="flex items-center">
                  <KindTag kind={a.kind} />
                  <RowLink href={linkTo('Host', { id: a.host })} className={cn('min-w-0', aroundHostName)}>
                    <HostName name={a.name} />
                  </RowLink>
                </span>
                <SecondLine title={line}>{line}</SecondLine>
              </Cell>
              <Cell data-cut className="text-muted max-wide:hidden" title={a.used?.join(', ') ?? a.address}>{placeOf(a) || '–'}</Cell>
              <Cell data-cut className="max-sm:hidden" title={a.version ? a.scanner + ' ' + a.version : a.scanner}>{a.scanner}</Cell>
              <Cell data-cut className={cn('text-muted max-desk:hidden', a.joined && a.shown !== a.name && aroundHostName)} title={joined || undefined}>{a.perhaps?.joined ? tr('Joined, but {x1}', { x1: a.perhaps.why === 'address' ? tr('at another address') : tr('with another name') }) : a.joined && a.shown !== a.name ? <HostName name={a.shown} title={joined} /> : joined || '–'}</Cell>
              <Cell numeric title={a.skipped ? many(a.findings, '{n} CVE. {skipped} more entries have no CVE and are not counted.', '{n} CVEs. {skipped} more entries have no CVE and are not counted.', { skipped: num(a.skipped) }) : undefined}>{num(a.findings)}</Cell>
              <Cell className={cn('max-sm:hidden', a.old && 'text-late')} title={tr('Scanned {scanned}, {a}', { scanned: momentWithYear(a.scanned), a: originText(a) })}>{localDay(a.scanned)}</Cell>
              <Cell className={cn('max-desk:hidden', a.stopped ? 'text-muted' : a.old ? 'text-late' : a.partial && 'text-warn')} title={a.stopped ? stoppedText(a.stopped) : a.partial ? partialText(a.partial, a.kept) : a.noSignIn && signInText(a.noSignIn, a.kept)}>{quality}</Cell>
              <Cell className="text-right">
                <Button variant="link" data-own data-change={a.id} disabled={!!off} title={off} aria-label={tr('Change {name} of {scanner}', { name: a.name, scanner: a.scanner })} onClick={() => dialog.set({ kind: 'asset', asset: a })}>
                  {tr('Change#verb')}
                </Button>
              </Cell>
            </Row>
          )
        })}
      </tbody>
    </Table>
  )
}
