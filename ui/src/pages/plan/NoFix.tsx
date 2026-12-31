import { linkTo, type Params } from '@/address'
import { exportUrl } from '@/api'
import { cn } from '@/lib/cn'
import { go, useShown } from '@/navigation'
import { noFixNames } from '@/noFix'
import { FileLinks } from '@/parts/FileLinks'
import { PageHeader } from '@/parts/PageHeader'
import { Cell, HeadCell, NoRows, Row, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { kindNames, kindsOf } from '@/scanners'
import type { UnfixedRow } from '@/types'
import { num, shortDate } from '@/words'
import { usePlan } from '../Updates'
import { AcceptNoFix } from './AcceptNoFix'
import { Choices } from './Choices'
import { planParams, versionsText } from './planText'

/** What the scanner says, and when it says nothing, that the support has ended. */
const reasonOf = ({ why, ended }: UnfixedRow) => (why === 'unexplained' && ended ? `Support ended on ${shortDate(ended)}` : (noFixNames[why] ?? 'No reason given'))
const versionOf = (r: UnfixedRow, most?: number) => (r.system ? r.version || '–' : versionsText(r, most))

/** Findings that stay whatever is installed. */
export function NoFix() {
  const { params } = useShown()
  const { query, plan } = usePlan({ of: 'nofix' })
  const { noFix, kind, kinds, unfixed: rows = [] } = plan
  // A column in which no row says anything only takes room.
  const editions = rows.some((r) => r.edition), reasons = rows.some((r) => r.why !== 'unexplained' || r.ended)
  const only = kindsOf(kinds).length > 1 ? kind : undefined
  const at = (r?: UnfixedRow): Params => ({ state: 'open', ...planParams(params), take: undefined, first: undefined, kind: only, ...(r ? { unfixed: r.key, ...(r.system && { system: r.system }) } : { fix: 'no' }) })
  return (
    <>
      <PageHeader title="No fix available" about="Software and systems for which the scanner names no fixed version. Check the vendor for a newer version, remove it, or accept the risk.">
        <AcceptNoFix plan={plan} />
        <FileLinks url={exportUrl('plan.csv', query)} title="The rows of this page" />
      </PageHeader>
      <Choices plan={plan} hint="Search software or system" />
      <section data-slot="notfixed" className="min-w-0 border-t" aria-label="No fix available">
        {rows.length ? (
          <Table addressed>
            <TableHead>
              <HeadCell className="w-19 max-sm:w-16">No.</HeadCell>
              <HeadCell>Name</HeadCell>
              {editions && <HeadCell className="w-40 max-desk:hidden wide:w-56">Edition</HeadCell>}
              <HeadCell className="w-50 max-desk:hidden wide:w-80" title="Of software, the installed versions that have findings. Behind each, its hosts">Version</HeadCell>
              {reasons && <HeadCell className="w-50 max-sm:hidden wide:w-60" title="What the scanner says about most of these findings, or that the support has ended">Reason</HeadCell>}
              <HeadCell className="w-36 max-desk:hidden">Type</HeadCell>
              <HeadCell numeric className="w-24 max-sm:hidden">{kindNames[kind][1]}</HeadCell>
              <HeadCell numeric className="w-24 max-sm:hidden">Findings</HeadCell>
              <HeadCell numeric className="w-26 max-sm:hidden wide:w-37">Known exploited</HeadCell>
              <HeadCell numeric className="w-24">Critical</HeadCell>
            </TableHead>
            <tbody>
              {rows.map((r, i) => (
                <Row key={r.system ?? r.key} data-package={r.system ?? r.key} onClick={() => go('Vulnerabilities', at(r))}>
                  <Cell className="text-muted">{i + 1}</Cell>
                  <Cell className="font-semibold">
                    <RowLink data-cut href={linkTo('Vulnerabilities', at(r))} title={r.system ?? r.key}>{r.name}</RowLink>
                    <SecondLine title={versionOf(r)}>{[r.edition, versionOf(r, 2)].filter(Boolean).join(' ')}</SecondLine>
                  </Cell>
                  {editions && <Cell data-cut title={r.edition} className={cn('max-desk:hidden', !r.edition && 'text-muted')}>{r.edition || '–'}</Cell>}
                  <Cell data-cut title={versionOf(r)} className={cn('max-desk:hidden', !r.version && !r.versions?.length && 'text-muted')}>{versionOf(r, 3)}</Cell>
                  {reasons && <Cell data-cut title={reasonOf(r)} className={cn('max-sm:hidden', r.why === 'unexplained' && !r.ended && 'text-muted')}>{reasonOf(r)}</Cell>}
                  <Cell className="max-desk:hidden">{r.system ? 'Operating system' : 'Software'}</Cell>
                  <Cell numeric className="max-sm:hidden">{num(r.hosts)}</Cell>
                  <Cell numeric className="max-sm:hidden">{num(r.findings)}</Cell>
                  <Cell numeric className="max-sm:hidden">{num(r.exploited)}</Cell>
                  <Cell numeric>{num(r.critical)}</Cell>
                </Row>
              ))}
            </tbody>
          </Table>
        ) : (
          <NoRows>{params.q || params.risk ? 'Nothing matches these filters.' : `Every open finding on these ${kind}s has an update.`}</NoRows>
        )}
        {rows.length > 0 && !reasons && <p className="px-(--edge) pt-2 text-[13px] text-muted">The scanners give no reason for any of these.</p>}
        {noFix.findings > 0 && (
          <p className="px-(--edge) py-2 text-[13px] text-muted">
            <a className="text-action underline" href={linkTo('Vulnerabilities', at())}>Show all {num(noFix.findings)} findings</a>
          </p>
        )}
      </section>
    </>
  )
}
