import { many, tr } from '@/lang'
import { rich } from '@/rich'
import { ListOrdered } from 'lucide-react'
import { useState } from 'react'
import { linkTo, type Params } from '@/address'
import { stateName } from '@/decisions'
import { filterBy, isNarrowed, useKnown } from '@/filters'
import { go, useShown, where } from '@/navigation'
import { ColumnsFilter, DropFilter, Filters, FilterSelect, ResetButton, SearchBox } from '@/parts/lists'
import { ExportLink, ListPager, useList } from '@/parts/ListPage'
import { ScannerFilters } from '@/parts/ScannerFilters'
import { PageHeader } from '@/parts/PageHeader'
import { Button, LinkButton } from '@/parts/ui/button'
import { whyNotAdmin } from '@/parts/whyOff'
import { Part } from '@/parts/ui/table'
import { UnreportedList } from '@/parts/Unreported'
import { isAny, risksSet } from '@/risks'
import { useData } from '@/queries'
import { kindNames, kindsOf, listed, orderedOr } from '@/scanners'
import type { CveRow, List as Rows, Summary } from '@/types'
import { signedOut, whyName, whyTitle } from '@/unreported'
import { nameOf, plural } from '@/words'
import { PagePart, PageParts, PartTabs, useAsTabs } from '@/parts/PageParts'
import { noFixNames, reasonsOf } from '@/noFix'
import { BarFilter, type Option } from './vulnerabilities/BarFilter'
import { countsOf } from './vulnerabilities/counts'
import { CveTable } from './vulnerabilities/CveTable'
import { StatusMatrix } from './vulnerabilities/StatusMatrix'
import { FacetColumn } from './vulnerabilities/FacetGroup'
import { FixFilters } from './vulnerabilities/FixFilters'
import { nothingOwned, RiskFilters, tooFewRisks } from './vulnerabilities/RiskFilters'
import { SeverityStrip } from './vulnerabilities/SeverityStrip'
import { StatusFilter } from './vulnerabilities/StatusFilter'
import { TakenFilters, takenNames } from './vulnerabilities/TakenFilters'

const sorts = ['id', 'pkg', 'scanner', 'severity', 'score', 'hosts', 'critical', 'high', 'medium', 'low', 'unknown', 'epss', 'due']
/** An address can ask for several of them, with commas. */
const listOf = (words: string, name: (word: string) => string) => listed(words.split(',').map(name))
const commas = (texts: string[]) => texts.join(', ')
/** What the control offers, and what the address asks for when that is more than one. */
const orSeveral = (words: readonly string[], asked = '') => [...words, ...(asked && !words.includes(asked) ? [asked] : [])]
const teamName = (data: Summary, id: string) => (id === 'none' ? tr('No owner team') : (data.owners.find((o) => o.id === id)?.name ?? id))

/** The same answers as in the column. */
const fixOptions = (risk: Rows<CveRow>['risk']): Option[] => {
  const { fixable, noFix } = risk ?? {}
  return [['yes', tr('Fix available'), fixable === 0], ['no', tr('No fix available'), noFix && !reasonsOf(noFix).length], ...Object.entries(noFixNames).map(([id, name]): Option => [id, name, noFix && !noFix[id]])]
}

/** What the list is narrowed to, in the order people ask for it. */
function narrowedTo(data: Summary, p: Params, host = tr('One host')) {
  return [
    p.host && host,
    p.pkg,
    p.update && tr('Update of {update}', { update: p.update }),
    p.unfixed && tr('No update for {x1}', { x1: (p.unfixed === 'operating-system' ? tr('the operating system') : p.unfixed) }),
    p.critical === 'yes' && tr('Business-critical'),
    p.exposed === 'yes' && tr('Reachable from the internet'),
    p.window && tr('Window {window}', { window: p.window }),
    p.system,
    p.team && teamName(data, p.team),
    (isAny(p) ? orderedOr : commas)([
      p.kev === 'yes' && tr('Known exploited'),
      p.overdue === 'yes' && tr('Past due'),
      p.mine === 'yes' && (data.kinds.image || data.kinds.app ? tr('Owned by my teams') : tr('My teams\' hosts')),
    ].filter((text) => typeof text === 'string')),
    p.fix && (p.fix === 'yes' ? tr('Fix available') : p.fix === 'no' ? tr('No fix available') : noFixNames[p.fix]),
    takenNames[p.taken ?? ''],
    p.unconfirmed === 'yes' && tr('Fix not confirmed'),
    (p.unreported === 'yes' || p.why) && whyTitle(p.why),
    p.severity && listOf(p.severity, nameOf),
    p.scanner && tr('Found by {scanner}', { scanner: p.scanner }),
    kindsOf({ [p.kind ?? '']: 1 }).map((kind) => kindNames[kind][1]).join(),
    p.state && p.state !== 'needs-review' && listOf(p.state, stateName),
  ]
    .filter(Boolean)
    .join(', ')
}

const parts = [{ name: 'cves', title: tr('CVEs') }, { name: 'matrix', title: tr('By status and severity') }]
export const Vulnerabilities = () => (
  <PageParts parts={parts}>
    <List />
  </PageParts>
)
function List() {
  const asTabs = useAsTabs()
  // The column of filters beside the list has these. A layout without the column has them in the line, as a narrow window does.
  const beside = asTabs ? undefined : 'desk:hidden'
  const data = useData()
  const { params } = useShown()
  const list = useList('vulnerabilities')
  const counts = countsOf(data, params, list)
  useKnown('team', ['none', ...data.owners.map((o) => o.id)])
  useKnown('sort', sorts)
  const [typed, setTyped] = useState('')
  const narrowed = narrowedTo(data, params, list.host)
  /** The list of exploited CVEs never loaded: say so instead of counting zero. */
  const kevUnknown = params.kev === 'yes' && !data.feeds.loaded
  const waiting = params.state === 'needs-review'
  const findings = list.findings == null ? waiting && ' ' + tr('awaiting review') : ', ' + (waiting ? many(list.findings, '{n} finding awaiting review', '{n} findings awaiting review') : plural(list.findings, 'finding'))
  const count = kevUnknown ? tr('Not available') : plural(list.total, 'CVE') + (findings || '')
  const canReset = !!typed || isNarrowed(params, ['state', 'direction'])
  return (
    <div data-slot="vulnerabilities" className="flex min-w-0 flex-col desk:min-h-0 desk:flex-1">
      <PageHeader title={narrowed || tr('Vulnerabilities')} from={narrowed ? { page: 'Vulnerabilities', name: tr('Vulnerabilities'), params: { state: 'needs-review' } } : undefined} about={<span id="rowcount" aria-live="polite">{count}</span>}>
        {params.pkg && <LinkButton data-action="to-update" href={linkTo('Plan', { q: params.pkg })}>{tr('Update and hosts')}</LinkButton>}
        <ExportLink />
      </PageHeader>
      <PartTabs />
      <SeverityStrip byStatus={list.scope ?? data.byStatus} />
      <div className="flex min-w-0 border-t desk:min-h-0 desk:flex-1">
        <FacetColumn>
          <RiskFilters counts={counts} />
          <FixFilters risk={list.risk} />
          <TakenFilters counts={counts} />
          <StatusFilter narrowed={!!list.scope} counts={counts} />
        </FacetColumn>
        <div className="flex min-w-0 flex-1 flex-col">
        <Filters>
          <SearchBox name={tr('Search CVE or primary package')} hint={tr('Search CVE or package')} onType={setTyped} />
          <BarFilter className={beside} name="state" label={tr('Review status')} first={tr('All findings')} options={orSeveral(data.states, params.state).map((s) => [s, listOf(s, stateName), counts.states[data.states.indexOf(s)] === 0] as const)} />
          <BarFilter className={beside} count={counts.kev} name="kev" label={tr('Exploit status')} first={tr('Any exploit status')} options={[['yes', tr('Known exploited')]]} />
          <BarFilter className={beside} count={counts.overdue} name="overdue" label={tr('Due date')} first={tr('Any due date')} options={[['yes', tr('Past due')]]} />
          <BarFilter className={beside} count={counts.mine} unusable={!data.myHosts && nothingOwned} name="mine" label={tr('Hosts')} first={tr('All owners')} options={[['yes', tr('My teams')]]} />
          <BarFilter className={beside} unusable={risksSet(params).length < 2 && tooFewRisks} name="match" label={tr('How these filters go together')} first={tr('All of these')} options={[['any', tr('Any of these')]]} />
          <BarFilter className={beside} name="fix" label={tr('Fix')} first={tr('With or without a fix')} options={fixOptions(list.risk)} />
          <BarFilter className={beside} name="taken" label={tr('Assignment')} first={tr('Any assignment')} options={Object.entries(takenNames).map(([value, name = '']) => [value, name, value === 'me' && counts.me === 0] as const)} />
          <BarFilter className={beside} count={counts.unconfirmed} name="unconfirmed" label={tr('Fix confirmed')} first={tr('Confirmed or not')} options={[['yes', tr('Not confirmed')]]} />
          <BarFilter className={beside} count={counts.unreported} name="unreported" label={tr('Reported')} first={tr('Reported or not')} options={[['yes', tr('No longer reported')]]} />
          <BarFilter className={beside} count={counts.unlisted} name="why" label={tr('Why it is still open')} first={tr('For any reason')} options={orSeveral([signedOut], params.why).map((w) => [w, whyName(w)] as const)} />
          <FilterSelect name="group" label={tr('Host group')} first={tr('All groups')} options={data.groups} />
          <FilterSelect name="exposed" label={tr('Reachable from')} first={tr('Reachable from anywhere')} unusable={!data.exposedHosts && !params.exposed && tr('No host is marked as reachable from the internet. Administrators do that under Settings, Host facts')} options={[['yes', tr('From the internet')]]} />
          <FilterSelect name="severity" label={tr('Severity')} first={tr('All severities')} options={orSeveral(data.levels.toReversed(), params.severity).map((l) => [l, listOf(l, nameOf)] as const)} />
          <ScannerFilters />
          {params.host && <DropFilter names={['host']} text={list.host ?? tr('One host')} />}
          {params.pkg && <DropFilter names={['pkg']} text={tr('Package: {pkg}', { pkg: params.pkg })} />}
          {params.update && <DropFilter names={['update', 'take', 'first', 'of']} text={tr('Update: {update}', { update: params.update })} />}
          {params.unfixed && <DropFilter names={['unfixed']} text={tr('No update: {x1}', { x1: (params.unfixed === 'operating-system' ? tr('operating system') : params.unfixed) })} />}
          {params.critical && <DropFilter names={['critical']} text={tr('Business-critical')} />}
          {params.window && <DropFilter names={['window']} text={tr('Window: {window}', { window: params.window })} />}
          {params.system && <DropFilter names={['system']} text={tr('System: {system}', { system: params.system })} />}
          {params.team && <DropFilter names={['team']} text={tr('Team: {data}', { data: teamName(data, params.team) })} />}
          {params.why && !asTabs && <DropFilter names={['why']} text={whyName(params.why)} />}
          <ColumnsFilter />
          <Button data-action="priority" disabled={!params.sort} title={params.sort ? undefined : tr('The list is in priority order')} onClick={() => filterBy({ sort: undefined, direction: undefined })}>
            <ListOrdered />
            {tr('Priority order')}
          </Button>
          <ResetButton off={!canReset} onClick={() => go('Vulnerabilities', { state: where.get().params.state })} />
        </Filters>
        {(params.unreported === 'yes' || params.why) && <UnreportedList params={params} some={list.total > 0} />}
        {asTabs && (
          <PagePart name="matrix" className="flex flex-col desk:min-h-0">
            <StatusMatrix byStatus={list.scope ?? data.byStatus} />
          </PagePart>
        )}
        <PagePart name="cves" className="flex flex-col desk:min-h-0">
          <div id="results" className="flex min-w-0 flex-col desk:min-h-0">
            {kevUnknown ? (
              <KevUnknown />
            ) : (
              <>
                <Part value={list.items.length < list.total ? 'page' : 'paged'}><CveTable rows={list.items} /></Part>
                <ListPager list={list} />
              </>
            )}
          </div>
        </PagePart>
        </div>
      </div>
    </div>
  )
}

function KevUnknown() {
  const { feeds, user, demo } = useData()
  return (
    <div className="grid justify-items-center gap-3 px-4 py-12 text-center text-muted">
      <strong className="text-ink">{tr('The list of known exploited CVEs is not loaded.')}</strong>
      <p className="max-w-[70ch]">{rich('FlawForge cannot tell which of your CVEs are on it. This does not mean there are none.{x1}', { x1: feeds.error && ' ' + tr('Last error: {error}.', { error: feeds.error }) })}</p>
      <div className="flex gap-2">
        <LinkButton variant="primary" href="/about" why={whyNotAdmin({ user, demo }, tr('upload the list'))}>{tr('Upload the list manually')}</LinkButton>
        <Button asChild>
          <a href="/vulnerabilities?state=needs-review">{tr('Show all vulnerabilities')}</a>
        </Button>
      </div>
    </div>
  )
}
