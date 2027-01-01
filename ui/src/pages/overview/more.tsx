// Blocks that somebody adds to Overview. Each asks for its own data, and only where it is shown.
import { many, tr } from '@/lang'
import { rich } from '@/rich'
import { useQuery } from '@tanstack/react-query'
import { linkTo, linkToCve, listKinds, readAddress } from '@/address'
import { connectionState } from '@/connections'
import { stateName } from '@/decisions'
import { cn } from '@/lib/cn'
import { go } from '@/navigation'
import { aroundHostName, CveLink, HostName, KevTag, NoCveTag, Score } from '@/parts/cells'
import { scannerParams } from '@/parts/ScannerFilters'
import { Cell, HeadCell, inRow, noMatch, Row, RowLink, Table, TableHead } from '@/parts/ui/table'
import { connectionsQuery, listQuery, openCve, teamsQuery, useData, viewsQuery } from '@/queries'
import type { SavedView } from '@/types'
import { lately, num, personOf, plural, shortDate } from '@/words'
import { Nothing, NotYet, Part } from './Part'
import { names } from './blocks'
import { endingFor } from './ending'

const few = 6
/** Reading for a block does not make the whole page look busy. */
const quietly = { meta: undefined }

export function TeamsLate() {
  const { data, error } = useQuery({ ...teamsQuery, ...quietly })
  return (
    <Part name="teams" title={names.teams} href={linkTo('Teams')}>
      {!data ? (
        <NotYet error={error} />
      ) : !data.items.length ? (
        <Nothing>{tr('No teams yet.')}</Nothing>
      ) : (
        <Table>
          <TableHead>
            <HeadCell>{tr('Team')}</HeadCell>
            <HeadCell numeric className="w-22">{tr('Past due')}</HeadCell>
            <HeadCell numeric className="w-21">{tr('Open')}</HeadCell>
          </TableHead>
          <tbody>
            {data.items.toSorted((a, b) => b.overdue - a.overdue).slice(0, few).map((t) => (
              <Row key={t.id} data-team={t.id} onClick={() => go('Teams', { id: t.id })}>
                <Cell className="font-medium">
                  <RowLink data-cut href={linkTo('Teams', { id: t.id })} title={t.name}>{t.name}</RowLink>
                </Cell>
                <Cell numeric data-late={t.overdue ? '' : undefined} className={cn(t.overdue && 'text-late')}>{num(t.overdue)}</Cell>
                <Cell numeric>{num(t.open)}</Cell>
              </Row>
            ))}
          </tbody>
        </Table>
      )}
    </Part>
  )
}

/** What this person saved, or what belongs to their teams, and ends within 30 days. */
export function EndingSoon() {
  const { user } = useData()
  const { data: mine, error } = useQuery({ queryKey: ['list', 'expiring', 'own', user.actor], queryFn: () => endingFor(user, few) })
  return (
    <Part name="ending" title={names.ending} about={tr('Yours and those of your teams, within 30 days')} href={linkTo('Expiring', { days: '30' })}>
      {!mine ? (
        <NotYet error={error} />
      ) : !mine.length ? (
        <Nothing>{tr('None of them ends soon.')}</Nothing>
      ) : (
        <Table>
          <TableHead>
            <HeadCell className="w-39">{tr('Vulnerability')}</HeadCell>
            <HeadCell>{tr('Decision')}</HeadCell>
            <HeadCell numeric className="w-28">{tr('Ends')}</HeadCell>
          </TableHead>
          <tbody>
            {mine.map((e) => (
              <Row key={e.id}>
                <Cell className="font-medium">
                  {e.many ? (
                    <a href={linkTo('Many', { id: e.id })} title={e.value} className="hover:text-action hover:underline">{plural(e.many.findings, 'finding')}</a>
                  ) : (
                    e.cve && <CveLink id={e.cve} className="hover:text-action hover:underline">{e.cve}</CveLink>
                  )}
                </Cell>
                <Cell data-cut title={tr('{state} by {e}', { state: stateName(e.state), e: personOf(e) })}>
                  {stateName(e.state)}
                  <small className="ml-2 text-[13px] text-muted">{rich('by {e}', { e: personOf(e) })}</small>
                </Cell>
                <Cell numeric>{e.expires ? shortDate(e.expires) : '–'}</Cell>
              </Row>
            ))}
          </tbody>
        </Table>
      )}
    </Part>
  )
}

export function ScannerStates() {
  const { data, error } = useQuery({ ...connectionsQuery, ...quietly })
  return (
    <Part name="scanners" title={names.scanners} href={linkTo('Scanners')}>
      {!data ? (
        <NotYet error={error} />
      ) : !data.items.length ? (
        <Nothing>{tr('FlawForge reads no scanner by itself yet.')}</Nothing>
      ) : (
        <Table>
          <TableHead>
            <HeadCell>{tr('Name')}</HeadCell>
            <HeadCell>{tr('State')}</HeadCell>
          </TableHead>
          <tbody>
            {data.items.map((c) => {
              const { text, bad } = connectionState(c)
              const more = c.state === 'ok' && c.good ? `, ${lately(c.good)}` : ''
              return (
                <Row key={c.id}>
                  <Cell data-cut className="font-medium" title={c.name}>{c.name}</Cell>
                  <Cell data-cut data-late={bad ? '' : undefined} className={cn(bad && 'text-late')} title={text + more}>{text + more}</Cell>
                </Row>
              )
            })}
          </tbody>
        </Table>
      )}
    </Part>
  )
}

/** How many hosts a scanner has looked at lately, for all and for each owner team. What is not known does not count. */
export function ScannedLately() {
  const { coverage } = useData()
  if (!coverage) return <Part name="scanned" title={names.scanned}><Nothing>{tr('This is not known.')}</Nothing></Part>
  const rows = [{ id: '', name: tr('All'), ...coverage }, ...(coverage.teams ?? [])]
  const count = (n: number, scan: string, team: string) =>
    n ? <a className="hover:text-action hover:underline" href={linkTo('Hosts', { scan, ...(team && { team }) })}>{num(n)}</a> : num(n)
  return (
    <Part name="scanned" title={names.scanned} about={many(coverage.days, 'In the last {n} day, images and apps included', 'In the last {n} days, images and apps included')} href={linkTo('Hosts')}>
      {!coverage.hosts ? (
        <Nothing>{tr('No hosts yet.')}</Nothing>
      ) : (
        <Table>
          <TableHead>
            <HeadCell>{tr('Team')}</HeadCell>
            <HeadCell numeric className="w-24">{tr('Scanned')}</HeadCell>
            <HeadCell numeric className="w-18">{tr('Not')}</HeadCell>
            <HeadCell numeric className="w-24">{tr('Not known')}</HeadCell>
          </TableHead>
          <tbody>
            {rows.map((t) => (
              <Row key={t.id} data-team={t.id || 'all'}>
                <Cell data-cut className="font-medium" title={t.name}>{t.name}</Cell>
                <Cell numeric>{tr('{scanned} of {hosts}', { scanned: num(t.scanned), hosts: num(t.hosts) })}</Cell>
                <Cell numeric>{count(t.notScanned, 'not', t.id)}</Cell>
                <Cell numeric>{count(t.unknown, 'unknown', t.id)}</Cell>
              </Row>
            ))}
          </tbody>
        </Table>
      )}
    </Part>
  )
}

/** A saved view of these lists can be a block. */
export const canBeBlock = ({ path }: SavedView) => ['vulnerabilities', 'hosts', 'packages'].includes(listKinds[readAddress(path).page] ?? '')

/** The first rows of a saved view. */
export function ViewList({ id }: { id: string }) {
  const views = useQuery(viewsQuery)
  const view = views.data?.items.find((v) => v.id === id)
  if (!view) return <Part name="view" title={tr('Saved view')}>{views.data ? <Nothing>{tr('This saved view was deleted.')}</Nothing> : <NotYet error={views.error} />}</Part>
  const { page, params } = readAddress(view.path)
  return (
    <Part name="view" title={view.name} href={view.path}>
      {page === 'Hosts' ? <HostList params={params} /> : page === 'Packages' ? <PackageList params={params} /> : <CveList params={params} />}
    </Part>
  )
}
type ListProps = Pick<ReturnType<typeof readAddress>, 'params'>
const first = (params: ListProps['params']) => ({ params, number: 1, rows: few })
function CveList({ params }: ListProps) {
  const { data, error } = useQuery({ ...listQuery('vulnerabilities', first(params)), ...quietly })
  if (!data) return <NotYet error={error} />
  if (!data.total) return <Nothing>{noMatch}</Nothing>
  return (
    <Table>
      <TableHead>
        <HeadCell>{tr('CVE ID')}</HeadCell>
        <HeadCell numeric className="w-16">CVSS</HeadCell>
        <HeadCell numeric className="w-19">{tr('Hosts')}</HeadCell>
      </TableHead>
      <tbody>
        {data.items.map((c) => (
          <Row key={c.id} data-cve={c.id} onClick={inRow(() => void openCve(c.id))}>
            <Cell className="font-medium" title={`${c.id}, ${c.pkg}`}>
              <RowLink href={linkToCve(c.id)}>{c.id}</RowLink>
              <NoCveTag id={c.id} />
              {c.kev && <KevTag />}
            </Cell>
            <Cell numeric><Score of={c} /></Cell>
            <Cell numeric>{num(c.total)}</Cell>
          </Row>
        ))}
      </tbody>
    </Table>
  )
}
function HostList({ params }: ListProps) {
  const { data, error } = useQuery({ ...listQuery('hosts', first(params)), ...quietly })
  if (!data) return <NotYet error={error} />
  if (!data.total) return <Nothing>{noMatch}</Nothing>
  return (
    <Table>
      <TableHead>
        <HeadCell>{tr('Host')}</HeadCell>
        <HeadCell numeric className="w-22">{tr('Past due')}</HeadCell>
        <HeadCell numeric className="w-26 wide:w-46">{tr('Critical awaiting review')}</HeadCell>
      </TableHead>
      <tbody>
        {data.items.map((h) => (
          <Row key={h.id} onClick={() => go('Host', { id: h.id })}>
            <Cell className="font-medium">
              <RowLink href={linkTo('Host', { id: h.id })} className={aroundHostName}><HostName name={h.name} /></RowLink>
            </Cell>
            <Cell numeric data-late={h.overdue ? '' : undefined} className={cn(h.overdue && 'text-late')}>{num(h.overdue)}</Cell>
            <Cell numeric>{num(h.critical)}</Cell>
          </Row>
        ))}
      </tbody>
    </Table>
  )
}
function PackageList({ params }: ListProps) {
  const { data, error } = useQuery({ ...listQuery('packages', first(params)), ...quietly })
  if (!data) return <NotYet error={error} />
  if (!data.total) return <Nothing>{noMatch}</Nothing>
  return (
    <Table>
      <TableHead>
        <HeadCell>{tr('Package')}</HeadCell>
        <HeadCell numeric className="w-19">{tr('Hosts')}</HeadCell>
        <HeadCell numeric className="w-22">{tr('Past due')}</HeadCell>
      </TableHead>
      <tbody>
        {data.items.map((p) => {
          const filters = { ...scannerParams(params), pkg: p.pkg }
          return (
            <Row key={p.pkg} onClick={() => go('Vulnerabilities', filters)}>
              <Cell className="font-medium">
                <RowLink data-cut href={linkTo('Vulnerabilities', filters)} title={p.pkg}>{p.pkg}</RowLink>
              </Cell>
              <Cell numeric>{num(p.hosts)}</Cell>
              <Cell numeric data-late={p.overdue ? '' : undefined} className={cn(p.overdue && 'text-late')}>{num(p.overdue)}</Cell>
            </Row>
          )
        })}
      </tbody>
    </Table>
  )
}
