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
import { lately, localDay, momentWithYear, num, plural } from '@/words'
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
      {reporting.length > 0 ? <Assets sources={reporting} days={sources.days} perhaps={sources.perhaps} /> : <NoRows>There are no reports yet.</NoRows>}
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
  const notAdd = whyNotAdmin(data, 'add a connection') ?? (editing.may ? undefined : switchedOff)
  return (
    <>
      <PageHeader title="Scanners" about="Connected scanners are read automatically. The same finding from several scanners counts once.">
        <Button variant={hands && !editing.may && !connections.length ? 'outline' : 'primary'} data-action="addconnection" disabled={!!notAdd} title={notAdd} onClick={() => dialog.set({ kind: 'connection' })}>
          <Plug />
          Add a connection
        </Button>
        <Button asChild variant={hands && !editing.may && !connections.length ? 'primary' : 'outline'}>
          <a data-action="handin" href={linkTo('HandIn')}>
            <Upload />
            {hands ? 'Upload a report' : 'How to upload a report'}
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
        <nav data-slot="tabs" aria-label="Scanners" className={tabList}>
          {([['Scanners', 'Connections'], ['Reported', 'Reports']] as const).map(([to, name]) => (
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
  if (read && stale) return { text: `Not readable since ${checked ? lately(checked) : 'the start'}: decisions about its findings are paused`, late: true }
  if (read) return { text: 'Read by FlawForge', late: false }
  if (old && old >= assets) return { text: `No report for ${days} days`, late: true }
  return { text: 'Up to date', late: false }
}

function SourceTable({ sources: { items: sources, days } }: { sources: Sources }) {
  return (
    <div data-slot="sources" className="shrink-0 border-t">
      <h2 className="px-(--edge) pt-3 pb-1 text-base font-semibold">Uploaded</h2>
      <Table>
        <TableHead>
          <HeadCell>Scanner</HeadCell>
          <HeadCell className="max-sm:hidden">State</HeadCell>
          <HeadCell className="w-40 max-sm:hidden">Last report</HeadCell>
          <HeadCell numeric className="w-18 sm:w-23">Assets</HeadCell>
          <HeadCell numeric className="w-22 sm:w-28">Findings</HeadCell>
          <HeadCell numeric className="w-17 sm:w-23" title={`Assets without a report for ${days} days`}>Old</HeadCell>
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
  const off = whyNotAdmin(data, 'change reports')
  const notRemove = off ?? (params.old !== 'yes' ? 'Choose "Only old ones" first' : !list.total ? 'Nothing is on this list' : undefined)
  return (
    <section data-slot="reports" aria-labelledby="reports-title" className="flex min-w-0 flex-col border-t desk:min-h-60">
      <div className="px-(--edge) pt-3">
        <h2 id="reports-title" className="sr-only">What the reports are about</h2>
        <p className="text-muted">One line for each asset and scanner.{!off && ' With Change you join an asset with a host, separate it again, or remove it.'}</p>
      </div>
      <div data-slot="filters" className="flex flex-wrap gap-2 px-(--edge) py-2 max-desk:grid max-desk:grid-cols-2">
        <SearchBox hint="Search name, address or place" onType={setTyped} />
        <BarFilter unusable={sources.length < 2 && 'All reports are from one scanner'} name="scanner" label="Scanner" first="All scanners" options={sources.map((s) => [s.scanner, s.scanner] as const)} />
        <BarFilter unusable={kinds.length < 2 && 'All of them are of one kind'} name="kind" label="Kind" first="All kinds" options={kinds.map((kind) => [kind, kindNames[kind][1]] as const)} />
        {params.connection && <DropFilter names={['connection']} text={'From ' + (connections.find((c) => c.id === params.connection)?.name ?? params.connection)} />}
        {params.handed && <DropFilter names={['handed']} text="Uploaded" />}
        {params.old === 'yes' ? <DropFilter names={['old']} text={`No report for ${days} days`} /> : <OldButton sources={sources} days={days} />}
        {params.perhaps === 'yes' ? (
          <DropFilter names={['perhaps']} text="Possible duplicate host" />
        ) : (
          <FilterLink action="perhaps" title="Hosts that may be the same machine as another one. Someone has to confirm it." n={perhaps} to={{ perhaps: 'yes' }}>Possible duplicate host</FilterLink>
        )}
        <Button data-action="removeold" disabled={!!notRemove} title={notRemove} onClick={() => void removeAll(params, list.total, days).catch(report)}>
          <Trash2 />
          Remove {params.old !== 'yes' || !list.total ? 'old assets' : list.total === 1 ? 'this asset' : `all ${num(list.total)} old assets`}
        </Button>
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
  return <FilterLink action="old" title={`Assets without a report for ${days} days`} n={known ? old : null} to={{ ...params, old: 'yes' }}>Only old ones</FilterLink>
}

const most = 500
/** Images get a new name with every version, so old ones pile up. */
async function removeAll(params: Params, total: number, days: number) {
  const n = Math.min(total, most)
  const text = `They had no report for ${days} days.${total > most ? ` There are ${num(total)}; this removes the first ${most}.` : ''} Their findings go away and do not count as fixed. Decisions stay stored and apply again when a new report comes.`
  if (!(await ask({ title: `Remove ${plural(n, 'old asset')}?`, text, ok: n === 1 ? 'Remove it' : 'Remove them' }))) return
  const { items } = await api.assets(Object.fromEntries(Object.entries(params).map(([name, value]) => [name, value ?? ''])), 0, most)
  // A new report may have come meanwhile.
  const ids = items.filter((a) => a.old).map((a) => a.id)
  if (ids.length) await api.removeAssets(ids)
  await refreshAndTell(plural(ids.length, 'asset') + ' removed')
}

/** The address of a host, or where an image runs. */
const placeOf = ({ used = [], address = '' }: Pick<Reported, 'used' | 'address'>) => (used.length > 1 ? `${used.length} places, ${used[0] ?? ''}` : (used[0] ?? address))
/** Who else sees the same, and under which name. */
function joinedText({ joined, shown, name, scanner, scanners, perhaps }: Reported) {
  if (perhaps && !perhaps.joined) return `Perhaps ${perhaps.otherName}`
  if (!joined) return ''
  const others = scanners.filter((s) => s !== scanner)
  return [shown !== name && shown, others.length ? 'also ' + others.join(', ') : 'another report'].filter(Boolean).join(', ')
}
const qualityOf = ({ old, partial, stopped }: Pick<Reported, 'old' | 'partial' | 'stopped'>) => (stopped ? 'Not listed' : old ? 'Old' : partial ? 'Not complete' : 'Complete')

function AssetTable({ rows, off }: { rows: Reported[]; /** Why this person cannot change them. */ off?: string }) {
  return (
    <Table>
      <TableHead>
        <SortCell column="name" name="Asset" />
        <SortCell column="address" name="Address, or where it runs" className="w-60 max-wide:hidden" />
        <SortCell column="scanner" name="Scanner" className="w-28 max-sm:hidden" />
        <SortCell column="joined" name="Joined with" className="w-48 max-desk:hidden wide:w-64" title="The same host, image or app as another scanner or report sees" />
        <SortCell column="findings" name="Findings" numeric className="w-21 sm:w-23" />
        <SortCell column="scanned" name="Last report" className="w-32 max-sm:hidden" />
        <SortCell column="report" name="Report" className="w-29 max-desk:hidden" />
        <HeadCell className="w-24"><span className="sr-only">Change</span></HeadCell>
      </TableHead>
      <tbody>
        {rows.map((a) => {
          const joined = joinedText(a)
          const quality = qualityOf(a)
          const line = [a.perhaps && 'perhaps the same as another host', a.scanner, localDay(a.scanned), quality !== 'Complete' && quality.toLowerCase()].filter(Boolean).join(', ')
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
              <Cell data-cut className={cn('text-muted max-desk:hidden', a.joined && a.shown !== a.name && aroundHostName)} title={joined || undefined}>{a.perhaps?.joined ? `Joined, but ${a.perhaps.why === 'address' ? 'at another address' : 'with another name'}` : a.joined && a.shown !== a.name ? <HostName name={a.shown} title={joined} /> : joined || '–'}</Cell>
              <Cell numeric title={a.skipped ? `${plural(a.findings, 'CVE')}. ${num(a.skipped)} more entries have no CVE and are not counted.` : undefined}>{num(a.findings)}</Cell>
              <Cell className={cn('max-sm:hidden', a.old && 'text-late')} title={`Scanned ${momentWithYear(a.scanned)}, ${originText(a)}`}>{localDay(a.scanned)}</Cell>
              <Cell className={cn('max-desk:hidden', a.stopped ? 'text-muted' : a.old ? 'text-late' : a.partial && 'text-warn')} title={a.stopped ? stoppedText(a.stopped) : a.partial ? partialText(a.partial, a.kept) : a.noSignIn && signInText(a.noSignIn, a.kept)}>{quality}</Cell>
              <Cell className="text-right">
                <Button variant="link" data-own data-change={a.id} disabled={!!off} title={off} aria-label={`Change ${a.name} of ${a.scanner}`} onClick={() => dialog.set({ kind: 'asset', asset: a })}>
                  Change
                </Button>
              </Cell>
            </Row>
          )
        })}
      </tbody>
    </Table>
  )
}
