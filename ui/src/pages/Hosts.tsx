import { locale, many, tr } from '@/lang'
import { rich } from '@/rich'
import { Users } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { linkTo } from '@/address'
import { useTicks } from '@/lib/useTicks'
import { dialog } from '@/panels'
import { Button } from '@/parts/ui/button'
import { Checkbox } from '@/parts/ui/form'
import { cn } from '@/lib/cn'
import { go, useShown } from '@/navigation'
import { restartListAbout, restartNeeded } from '@/kernels'
import { AgentState, LastSeen } from '@/parts/agents'
import { aroundHostName, HostName, KindTag } from '@/parts/cells'
import { HostMarks } from '@/parts/HostMarks'
import { DropFilter, FilterSelect, SortCell } from '@/parts/lists'
import { ListPage, useList } from '@/parts/ListPage'
import { ScannerFilters } from '@/parts/ScannerFilters'
import { Cell, HeadCell, Row, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { whyNotAdmin } from '@/parts/whyOff'
import { useData } from '@/queries'
import { hasSeveral, headOfOne, kindNames, kindsIn, kindsOf, kindsText, listed, oneOf, onlyWazuh, shortNames, listName } from '@/scanners'
import type { HostRow, Summary } from '@/types'
import { nothingFound, unknownSystems } from '@/unchecked'
import { versionMark } from '@/versions'
import { agentNames, nameOf, num, plural, sum } from '@/words'
import { BarFilter, type Option } from './vulnerabilities/BarFilter'

/** "150 hosts: 143 active, 4 disconnected. 6 report no vulnerability data." Every status is named. */
export function agentSentence({ agents, wazuh = true, kinds = {}, scanners = [], systemsUnknown }: Pick<Summary, 'agents'> & Partial<Pick<Summary, 'wazuh' | 'kinds' | 'scanners' | 'systemsUnknown'>>) {
  if (!wazuh) return tr('{kinds} from reports of {scanners}.', { kinds: kindsText(kinds), scanners: listed(scanners) })
  const unknown = systemsUnknown ? ` ${unknownSystems}.` : ''
  if (!agents) return tr('Machines with findings in the latest complete inventory.{unknown}', { unknown })
  const parts = ['active', 'disconnected', 'never-connected', 'pending', 'removed', 'unknown'].flatMap((status) => {
    const n = agents.byStatus[status]
    return n ? num(n) + ' ' + (agentNames[status] ?? status).toLocaleLowerCase(locale()).replace('wazuh', 'Wazuh') : []
  })
  const all = sum(Object.values(agents.byStatus).map((n) => n ?? 0))
  const clean = agents.clean ? many(agents.clean, ', {n} has no open findings', ', {n} have no open findings') : ''
  const more = kindsText({ ...kinds, host: Math.max(0, (kinds.host ?? 0) - all) })
  const others = scanners.length > 1 && more ? ' ' + tr('Only other scanners know {more}.', { more }) : ''
  return many(agents.noData, '{hosts}{x2}: {x3}. {n} reports no vulnerability data{x4}{clean}.{others}{unknown}', '{hosts}{x2}: {x3}. {n} report no vulnerability data{x4}{clean}.{others}{unknown}', { hosts: plural(all, 'host'), x2: others && ' ' + tr('in Wazuh'), x3: parts.join(', '), x4: agents.noPrograms ? ' ' + tr('({noPrograms} without a list of programs)', { noPrograms: num(agents.noPrograms) }) : '', clean, others, unknown })
}

const facts = [
  ['critical', tr('Business-critical')],
  ['exposed', tr('Reachable from the internet')],
  ['control', tr('With compensating control')],
  ['window', tr('With maintenance window')],
] as const
const support = [
  ['ended', tr('Support has ended')],
  ['soon', tr('Support ends soon')],
  ['depends', tr('Support depends on the edition')],
  ['paid', tr('Paid support')],
  ['stays', tr('Stays without support')],
  ['unknown', tr('End of support not known')],
] as const
const agentStates = (staleDays: number, unchecked: boolean, { listLost, notJudged, reportedOld, kernelGap }: Partial<NonNullable<Summary['agents']>>): Option[] => [
  ['active', tr('Active')],
  ['disconnected', tr('Disconnected')],
  ['never-connected', tr('Never connected')],
  ['removed', tr('Removed from Wazuh')],
  ['pending', tr('Pending')],
  ['stale', tr('Out of date (not seen {staleDays}+ days, never connected, removed)', { staleDays })],
  ['no-data', tr('No vulnerability data')],
  ['system-unchecked', tr('System seems unchecked'), !unchecked],
  ['list-incomplete', tr('Incomplete list of programs'), !listLost],
  ['not-judged', tr('May look cleaner than it is'), !notJudged],
  ['findings-old', tr('Findings of versions not installed'), !reportedOld],
  ['kernel-gap', tr('Kernel flaws can be missing'), !kernelGap],
]

export function Hosts() {
  const list = useList('hosts')
  const data = useData()
  const { agents, hostRules, contextRules, groups, owners, staleDays } = data
  const several = hasSeveral(data)
  // Images and apps have no agent, and their names are long.
  const { params } = useShown()
  const kind = kindsOf({ [params.kind ?? '']: 1 }).find((k) => k !== 'host')
  const lost = params.unreported === 'yes'
  const restart = params.restart === 'yes'
  const withAgents = !!agents && !kind
  // An installation without Wazuh has no agents at all: what belongs to them is not part of it, and nothing names Wazuh there.
  const noAgents = !withAgents && tr('Only hosts in Wazuh have this')
  const listedKinds = kindsIn(data, params)
  const unscanned = (data.coverage?.notScanned ?? 0) + (data.coverage?.unknown ?? 0)
  // The ticks stay while somebody turns pages or searches: hosts of a team are seldom next to each other.
  const [ticked, setTicked] = useState<ReadonlySet<string>>(new Set())
  const range = useTicks()
  const names = list.items.map((h) => h.name)
  const tick = (which: string[], on: boolean) => {
    const next = new Set(ticked)
    for (const name of which) if (on) next.add(name)
    else next.delete(name)
    setTicked(next)
  }
  const off = whyNotAdmin({ user: data.user, demo: null }, tr('assign hosts to a team'))
  return (
    <ListPage
      title={kind ? kindNames[kind][1] : listName(data.kinds)}
      from={kind && { page: 'Hosts', name: listName(data.kinds) }}
      about={restart ? restartListAbout : kind ? tr('{x1}, from the reports of other scanners{x2}.', { x1: plural(data.kinds[kind] ?? 0, kind), x2: agents ? ' ' + tr('than Wazuh') : '' }) : agentSentence(data)}
      hint={tr('Search {listedKinds}', { listedKinds: oneOf(listedKinds, tr('group'), 'OS') })}
      list={list}
      none={tr('No hosts yet. They appear here after the first read of {x1}.', { x1: onlyWazuh(data) ? 'Wazuh' : tr('a scanner') })}
      actions={
        <>
          <Button variant="link" data-action="clear-hosts" disabled={!ticked.size} title={ticked.size ? undefined : tr('No host is selected')} onClick={() => setTicked(new Set())}>{tr('Clear selection')}</Button>
          <Button data-action="team" disabled={!!off || !ticked.size} title={off ?? (ticked.size ? tr('Choose which team sees and owns the selected hosts') : tr('Select hosts in the list first'))} onClick={() => dialog.set({ kind: 'team', hosts: [...ticked], done: () => setTicked(new Set()) })}>{rich('{users}Assign to team{x1}', { users: <Users />, x1: ticked.size > 0 && ` (${num(ticked.size)})` })}</Button>
        </>
      }
      filters={
        <>
          <ScannerFilters />
          <BarFilter count={data.unreported} name="unreported" label={tr('Reported')} first={tr('Reported or not')} options={[['yes', tr('With findings no longer reported')]]} />
          <BarFilter unusable={!unscanned && tr('Every host was scanned lately')} name="scan" label={tr('Scanned')} first={tr('Scanned or not')} options={[['not', data.coverage ? many(data.coverage.days, 'Not scanned for {n} day', 'Not scanned for {n} days') : tr('Not scanned lately')], ['unknown', tr('Not known when scanned')]]} />
          {agents && <BarFilter unusable={noAgents} name="restart" label={tr('Restart')} first={tr('Restart needed or not')} options={[['yes', restartNeeded]]} />}
          <FilterSelect name="group" label={tr('Host group')} first={tr('All groups')} options={groups} />
          {params.product && <DropFilter names={['product']} text={tr('End of support: {product}', { product: params.product })} />}
          {params.software && <DropFilter names={['software', 'version']} text={tr('Software: {software}{x2}', { software: params.software, x2: (params.version ? tr(', version {version}', { version: params.version }) : '') })} />}
          {params.window && <DropFilter names={['window']} text={tr('Window: {window}', { window: params.window })} />}
          {params.system && <DropFilter names={['system']} text={tr('System: {system}', { system: params.system })} />}
          <BarFilter unusable={!contextRules && tr('No host facts are set')} name="context" label={tr('Host facts')} first={tr('Any host facts')} options={facts} />
          <FilterSelect name="support" label={tr('End of support')} first={tr('Any end of support')} options={support} />
          {agents && <BarFilter unusable={noAgents} name="agent" label={tr('Wazuh agent')} first={tr('All agents')} options={agentStates(staleDays, !!data.unchecked || !!data.systemsUnknown, agents)} />}
          <BarFilter unusable={!hostRules && tr('No host has a default owner team')} name="team" label={tr('Owner team')} first={tr('All owner teams')} options={[...owners.map((o) => [o.id, o.name] as const), ['none', tr('No owner team')] as const]} />
        </>
      }
    >
      <Table>
        <TableHead>
          <HeadCell className="w-10 pr-0">
            <Checkbox data-pick-page aria-label={tr('Select all on this page')} disabled={!!off} title={off ?? tr('Select or clear this page')} checked={names.length > 0 && names.every((n) => ticked.has(n))} onChange={(e) => tick(names, e.target.checked)} />
          </HeadCell>
          <SortCell column="name" name={headOfOne(listedKinds)} className={kind ? undefined : 'wide:w-72'} />
          <SortCell column="group" name={tr('Group')} className="w-42 max-desk:hidden" />
          <SortCell column="os" name={tr('Operating system')} className={cn('max-desk:hidden', kind ? 'w-56' : 'w-42 full:w-auto')} />
          {hostRules > 0 && <SortCell column="team" name={tr('Owner team')} className="w-42 max-desk:hidden" />}
          {withAgents && <SortCell column="agent" name={tr('Wazuh agent')} say={(status) => agentNames[status] ?? status} className="w-42 max-full:hidden" />}
          {/* With several scanners there is no room for both; the page of the host has the other one. */}
          {several ? <SortCell column="scanner" name={tr('Scanner')} className="w-36 max-[1500px]:hidden" /> : agents && <SortCell column="seen" name={tr('Last seen')} className="w-36 max-[1500px]:hidden" />}
          <SortCell column="total" name="CVEs" numeric className={cn('w-21 max-sm:w-19 wide:w-26', lost && 'max-sm:hidden')} />
          <SortCell column="critical" name={tr('Critical awaiting review')} numeric className="w-28 max-sm:hidden wide:w-50" />
          <SortCell column="pending" name={tr('Awaiting review')} numeric className="w-25 max-sm:hidden wide:w-39" />
          {lost && <SortCell column="unreported" name={tr('No longer reported')} numeric className="w-25 wide:w-39" />}
          {restart && <SortCell column="restart" name={tr('Open until restart')} numeric className="w-25 wide:w-39" />}
          <SortCell column="overdue" name={tr('Past due')} numeric className="w-21 wide:w-28" />
        </TableHead>
        <tbody>
          {list.items.map((h) => (
            <HostLine key={h.id} pick={<Checkbox data-pick={h.id} aria-label={tr('Select {name}', { name: h.name })} disabled={!!off} title={off} checked={ticked.has(h.name)} onChange={(e) => tick(range(h.name, names), e.target.checked)} />} host={h} hasTeams={hostRules > 0} hasAgents={!!agents} agentCell={withAgents} several={several} lost={lost} restart={restart} />
          ))}
        </tbody>
      </Table>
    </ListPage>
  )
}

function HostLine({ pick, host: h, hasTeams, hasAgents, agentCell, several, lost, restart }: { pick: ReactNode; host: HostRow; hasTeams: boolean; hasAgents: boolean; agentCell: boolean; several: boolean; lost: boolean; restart: boolean }) {
  const scanners = h.scanners ?? []
  const hasAgent = hasAgents && (!h.reported || !!h.wazuh)
  // Without findings the counts say why instead of zero.
  const count = (n: number) => (h.total ? num(n) : '–')
  return (
    <Row data-asset={h.id} data-name={h.name} onClick={() => go('Host', { id: h.id })}>
      <Cell className="pr-0" onClick={(e) => e.stopPropagation()}>{pick}</Cell>
      <Cell className="font-figures font-semibold">
        <span className="flex items-center">
          <KindTag kind={h.kind} />
          <RowLink href={linkTo('Host', { id: h.id })} className={cn('min-w-0', aroundHostName)}>
            <HostName name={h.name} />
          </RowLink>
          <HostMarks host={{ ...h, stale: hasAgents || h.reported ? h.stale : null }} />
        </span>
        <SecondLine title={h.group}>
          {h.group}
          {hasAgent && h.wazuh?.status !== 'active' && ', '}
          {hasAgent && h.wazuh?.status !== 'active' && <AgentState agent={h.wazuh} />}
          {several && !hasAgent && ', ' + shortNames(scanners)}
          {versionMark(h) && ', ' + versionMark(h)}
        </SecondLine>
        {versionMark(h) && <small data-slot="version-mark" className="block text-xs font-normal text-muted max-desk:hidden">{nameOf(versionMark(h))}</small>}
      </Cell>
      <Cell data-cut className="max-desk:hidden" title={h.group}>{h.group}</Cell>
      <Cell data-cut className="text-muted max-desk:hidden" title={h.os}>{h.os}</Cell>
      {hasTeams && (
        <Cell data-cut className={cn('max-desk:hidden', !h.team && 'text-muted')} title={h.team ?? ''}>
          {h.team || tr('None')}
        </Cell>
      )}
      {agentCell && (
        <Cell className="max-full:hidden">
          <AgentState agent={h.wazuh} />
        </Cell>
      )}
      {several ? (
        <Cell data-cut data-slot="found-by" className="text-muted max-[1500px]:hidden" title={scanners.join(', ')}>{scanners.join(', ')}</Cell>
      ) : (
        hasAgents && (
          <Cell className="max-[1500px]:hidden">
            <LastSeen at={h.wazuh?.lastSeen} />
          </Cell>
        )
      )}
      <Cell numeric className={cn(lost && 'max-sm:hidden')}>
        {h.total ? (
          num(h.total)
        ) : (
          <span className="font-text text-muted" title={nothingFound(h)}>
            {h.hadFindings || h.reported ? tr('No open findings') : h.noPrograms ? tr('Not checked') : tr('No data')}
          </span>
        )}
      </Cell>
      <Cell numeric className="max-sm:hidden">{count(h.critical)}</Cell>
      <Cell numeric className="max-sm:hidden">{count(h.pending)}</Cell>
      {lost && <Cell numeric>{num(h.unreported ?? 0)}</Cell>}
      {restart && <Cell numeric>{num(h.restart ?? 0)}</Cell>}
      <Cell numeric className={cn(h.overdue && 'text-late')}>{count(h.overdue)}</Cell>
    </Row>
  )
}
