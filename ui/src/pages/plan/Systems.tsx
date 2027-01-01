import { rich } from '@/rich'
import { many, tr } from '@/lang'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight } from 'lucide-react'
import { Fragment } from 'react'
import { linkTo } from '@/address'
import { exportUrl } from '@/api'
import { cn } from '@/lib/cn'
import { correctAddress, go, useShown } from '@/navigation'
import { FileLinks } from '@/parts/FileLinks'
import { Quiet } from '@/parts/More'
import { PageHeader } from '@/parts/PageHeader'
import { supportText } from '@/parts/SupportLines'
import { ErrorText } from '@/parts/ui/form'
import { Cell, HeadCell, inRow, NoRows, Row, RowBelow, RowButton, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { planQuery } from '@/queries'
import { kindNames, kindsOf } from '@/scanners'
import type { SystemRow } from '@/types'
import { messageOf, num } from '@/words'
import { usePlan } from '../Updates'
import { Choices } from './Choices'
import { hostsOfPlan, shortVersion } from './planText'
import { StepDetails } from './StepDetails'
import { useColumns } from './StepTable'

/** The system with its edition and version, which no other row has. */
export const fullName = ({ name, edition, version }: Pick<SystemRow, 'name' | 'edition' | 'version'>) => [name, edition, version].filter(Boolean).join(' ')
const capital = (text: string) => text.slice(0, 1).toUpperCase() + text.slice(1)

/** Its programs can have some all the same: they are on the page Software. */
const noneItself = tr('None of the system itself')
/** What can be done about a system: the version to install, or why there is none. */
export function updateText({ versions, steps, toUpdate, unfixed, unchecked, hosts, findings, support }: SystemRow) {
  // The version of a kernel is not the one of the system, so it says what it belongs to. The build of Windows is the system.
  const [step = ''] = steps
  const of = steps.length === 1 && !/windows/i.test(step) ? step + ' ' : ''
  if (toUpdate) return versions.length === 1 ? of + shortVersion(versions[0] ?? '') : versions.length ? tr('Depends on the version') : tr('Update known')
  // Without support, that nothing is found does not mean that all is well.
  if (unchecked === hosts) return tr('Not checked by Wazuh')
  if (support?.state === 'ended') return tr('No more updates')
  if (unfixed) return tr('No fix available')
  return findings ? '' : noneItself
}

/** The updates of one system, for its hosts only: so is everything that can be done with them. */
function SystemUpdates({ system, query: all }: { system: string; query: Record<string, string> }) {
  const query = { ...all, system }
  const { data: plan, error } = useQuery(planQuery(query))
  if (!plan) return <div className="bg-raised px-(--edge) py-3">{error ? <ErrorText>{messageOf(error)}</ErrorText> : <Quiet>{tr('Loading the updates…')}</Quiet>}</div>
  return plan.steps.map((step) => <StepDetails key={step.key} step={step} query={query} plan={plan} />)
}

/** Every operating system in use, with its update or the reason why there is none. */
export function Systems() {
  const { params } = useShown()
  const { query, plan } = usePlan({ of: 'systems' })
  const rows = plan.systems ?? []
  const columns = useColumns([3, 9, 10])
  const hostsWith = (system: string) => ({ ...hostsOfPlan(params), kind: kindsOf(plan.kinds).length > 1 ? plan.kind : undefined, system })
  const toggle = (name: string) => correctAddress({ params: { ...params, step: params.step === name ? undefined : name } })
  return (
    <>
      <PageHeader title={tr('Operating systems')} about={many(rows.length, '{x1}{n} operating system{x2}, those with {x3} vulnerabilities first. The figures are findings of the system itself. Those of its programs, also of a firewall or another appliance, are under All updates.', '{x1}{n} operating systems{x2}, those with {x3} vulnerabilities first. The figures are findings of the system itself. Those of its programs, also of a firewall or another appliance, are under All updates.', { x1: params.q || params.risk ? '' : tr('All') + ' ', x2: params.q || params.risk ? ' ' + tr('with these filters') : ' ' + tr('in use'), x3: params.first === 'critical' ? tr('critical') : tr('known exploited') })}>
        <FileLinks url={exportUrl('plan.csv', query)} title={tr('One row for each {kind} of each update, for a deployment tool', { kind: tr(plan.kind) })} />
      </PageHeader>
      <Choices plan={plan} hint={tr('Search operating system')} />
      <section data-slot="systems" className="min-w-0 border-t" aria-label={tr('Operating systems')}>
        {rows.length ? (
          <Table addressed show={params.step}>
            <TableHead>
              <HeadCell className="w-19 max-sm:w-16">{tr('No.')}</HeadCell>
              <HeadCell>{tr('System')}</HeadCell>
              <HeadCell className="w-40 max-sm:hidden wide:w-56">{tr('Edition')}</HeadCell>
              <HeadCell className="w-36 max-sm:hidden wide:w-60">{tr('Version')}</HeadCell>
              <HeadCell className="w-42 max-sm:hidden wide:w-60">{tr('Install at least')}</HeadCell>
              <HeadCell className="w-40 max-desk:hidden wide:w-50">{tr('Support')}</HeadCell>
              <HeadCell numeric className="w-24" title={tr('All with this system. Behind it, how many need the update')}>{kindNames[plan.kind][1]}</HeadCell>
              <HeadCell numeric className="w-24 max-sm:hidden">{tr('Findings')}</HeadCell>
              <HeadCell numeric className="w-26 max-sm:hidden wide:w-37">{tr('Known exploited')}</HeadCell>
              <HeadCell numeric className="w-24 max-sm:hidden">{tr('Critical#count')}</HeadCell>
            </TableHead>
            <tbody>
              {rows.map((s, i) => {
                const full = fullName(s)
                const open = params.step === full && s.steps.length > 0
                const text = updateText(s)
                const support = s.support ? capital(supportText(s.support).replace(/^support /i, '')) : tr('Not known')
                return (
                  <Fragment key={full}>
                    <Row data-system={full} className={cn(open && 'bg-hover')} onClick={inRow(() => (s.steps.length ? toggle(full) : go('Hosts', hostsWith(full))))}>
                      <Cell className="text-muted">
                        <span className="flex items-center gap-1.5">
                          <ChevronRight aria-hidden="true" className={cn('size-4 shrink-0 text-faint', open && 'rotate-90', !s.steps.length && 'invisible')} />
                          {i + 1}
                        </span>
                      </Cell>
                      <Cell className="font-semibold">
                        {s.steps.length ? (
                          <RowButton data-cut title={full} aria-expanded={open} aria-controls={open ? 'step-details' : undefined}>{s.name}</RowButton>
                        ) : (
                          <RowLink data-cut href={linkTo('Hosts', hostsWith(full))} title={tr('Show the hosts with {full}', { full })}>{s.name}</RowLink>
                        )}
                        <SecondLine title={full}>{[s.edition, s.version].filter(Boolean).join(' ') || '–'}</SecondLine>
                        <SecondLine title={text}>{text}</SecondLine>
                      </Cell>
                      <Cell data-cut title={s.edition} className={cn('max-sm:hidden', !s.edition && 'text-muted')}>{s.edition || '–'}</Cell>
                      <Cell data-cut title={s.version} className={cn('max-sm:hidden', !s.version && 'text-muted')}>{s.version || '–'}</Cell>
                      <Cell data-cut title={s.unchecked === s.hosts && !s.toUpdate && !s.unfixed ? tr('Wazuh reports no flaw of this system itself: it may not know the system, or every update is installed') : s.versions.join(', ') || text} className={cn('max-sm:hidden', s.versions.length === 1 && 'font-figures', !s.toUpdate && (text === noneItself ? 'text-muted' : 'text-warn'))}>{text}</Cell>
                      <Cell data-cut title={support} className={cn('max-desk:hidden', s.support?.state === 'ended' ? 'text-late' : 'text-muted')}>{support}</Cell>
                      <Cell numeric>
                        {num(s.hosts)}
                        {s.toUpdate > 0 && s.toUpdate < s.hosts && <small className="ml-2 font-text text-xs text-muted">{rich('{toUpdate} to update', { toUpdate: num(s.toUpdate) })}</small>}
                      </Cell>
                      <Cell numeric className="max-sm:hidden">{s.unchecked === s.hosts && !s.findings ? '–' : num(s.findings)}</Cell>
                      <Cell numeric className="max-sm:hidden">{s.unchecked === s.hosts && !s.findings ? '–' : num(s.exploited)}</Cell>
                      <Cell numeric className="max-sm:hidden">{s.unchecked === s.hosts && !s.findings ? '–' : num(s.critical)}</Cell>
                    </Row>
                    {open && (
                      <RowBelow>
                        <td colSpan={columns} id="step-details" className="border-b p-0">
                          <SystemUpdates system={full} query={query} />
                        </td>
                      </RowBelow>
                    )}
                  </Fragment>
                )
              })}
            </tbody>
          </Table>
        ) : (
          <NoRows>{params.q || params.risk ? tr('No operating system matches these filters.') : tr('No {kinds} here.', { kinds: tr(plan.kind + 's') })}</NoRows>
        )}
      </section>
    </>
  )
}
