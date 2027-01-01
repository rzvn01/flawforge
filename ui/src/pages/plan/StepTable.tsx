import { tr } from '@/lang'
import { ChevronRight } from 'lucide-react'
import { Fragment, useSyncExternalStore } from 'react'
import { cn } from '@/lib/cn'
import { correctAddress, useShown } from '@/navigation'
import { FixVersion } from '@/parts/cells'
import { secondLine } from '@/parts/PlanSteps'
import { Cell, HeadCell, inRow, Row, RowBelow, RowButton, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { kindNames } from '@/scanners'
import type { Plan } from '@/types'
import { num, share, shortDate } from '@/words'
import { versionsText } from './planText'
import { StepDetails } from './StepDetails'

function follow(listener: () => void) {
  addEventListener('resize', listener)
  return () => removeEventListener('resize', listener)
}
/** How many columns are on screen: an open step must not be wider, or the table gets empty ones. */
export const useColumns = ([phone, tablet, all, narrow = tablet]: [phone: number, tablet: number, all: number, narrow?: number]) => useSyncExternalStore(follow, () => (innerWidth < 761 ? phone : innerWidth < 1101 ? narrow : innerWidth < 1281 ? tablet : all))

/** The updates in their order. A row opens to its hosts; which one is open is in the address. */
export function StepTable({ plan, query }: { plan: Plan; query: Record<string, string> }) {
  const { params } = useShown()
  const all = useColumns([4, 9, 10, 8])
  const toggle = (key: string) => correctAddress({ params: { ...params, step: params.step === key ? undefined : key } })
  return (
    <Table addressed show={params.step}>
      <TableHead>
        <HeadCell className="w-19 max-sm:w-16">{tr('No.')}</HeadCell>
        <HeadCell>{tr('Update')}</HeadCell>
        <HeadCell className="w-44 max-[1100px]:hidden wide:w-72" title={tr('The installed versions that have findings. Behind each, its hosts')}>{tr('Installed versions')}</HeadCell>
        <HeadCell className="w-36 max-sm:hidden wide:w-60">{plan.kind === 'host' ? tr('Install at least') : tr('Build with at least')}</HeadCell>
        <HeadCell numeric className="w-19 max-sm:hidden">{kindNames[plan.kind][1]}</HeadCell>
        <HeadCell numeric className="w-26 max-sm:hidden wide:w-37" title={tr('Findings that this update resolves')}>{tr('Findings')}</HeadCell>
        <HeadCell numeric className="w-26 max-sm:w-23 wide:w-37" title={tr('Of these findings, those of known exploited vulnerabilities')}>{tr('Known exploited')}</HeadCell>
        <HeadCell numeric className="w-24 max-sm:w-22" title={tr('Of these findings, the critical ones')}>{tr('Critical#count')}</HeadCell>
        <HeadCell numeric className="w-26 max-wide:hidden">{tr('Past due')}</HeadCell>
        <HeadCell numeric className="w-24 max-sm:hidden desk:w-28 wide:w-41" title={tr('Share of all open critical findings on these {kinds} that is gone after this update', { kinds: tr(plan.kind + 's') })}>{tr('Critical removed so far')}</HeadCell>
      </TableHead>
      <tbody>
        {plan.steps.map((s, i) => {
          const open = params.step === s.key
          return (
            <Fragment key={s.key}>
              <Row data-step={s.key} className={cn(open && 'bg-hover')} onClick={inRow(() => toggle(s.key))}>
                <Cell className="text-muted">
                  <span className="flex items-center gap-1.5">
                    <ChevronRight aria-hidden="true" className={cn('size-4 shrink-0 text-faint', open && 'rotate-90')} />
                    {i + 1}
                  </span>
                </Cell>
                <Cell className="font-semibold">
                  <RowButton data-cut title={s.packages?.join(', ') ?? s.name} aria-expanded={open} aria-controls={open ? 'step-details' : undefined}>
                    {s.name}
                  </RowButton>
                  {s.ended && <span className="ml-2 font-normal text-late" title={tr('The vendor ended support on {ended}. Remove it instead of updating it.', { ended: shortDate(s.ended) })}>{tr('end of life')}</span>}
                  <SecondLine title={secondLine(s, plan.kind)}>{secondLine(s, plan.kind)}</SecondLine>
                </Cell>
                <Cell data-cut title={versionsText(s)} className={cn('max-[1100px]:hidden', !s.versions?.length && 'text-muted')}>{versionsText(s, 3)}</Cell>
                <FixVersion row={{ fixVersions: s.fixVersions, fixed: s.cves, cves: s.cves }} updates={s.windowsUpdates} className="max-sm:hidden" />
                <Cell numeric className="max-sm:hidden">{num(s.hosts)}</Cell>
                <Cell numeric className="max-sm:hidden">{num(s.findings)}</Cell>
                <Cell numeric>{num(s.exploited)}</Cell>
                <Cell numeric>{num(s.critical)}</Cell>
                <Cell numeric className={cn('max-wide:hidden', s.late && 'text-late')}>{num(s.late)}</Cell>
                <Cell numeric className="max-sm:hidden">{share(s.after.critical, plan.all.critical)}</Cell>
              </Row>
              {open && (
                <RowBelow>
                  <td colSpan={all} id="step-details" className="border-b p-0">
                    <StepDetails step={s} query={query} plan={plan} />
                  </td>
                </RowBelow>
              )}
            </Fragment>
          )
        })}
      </tbody>
    </Table>
  )
}
