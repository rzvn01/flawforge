import { richMany } from '@/rich'
import { inside, tr } from '@/lang'
import { linkTo, linkToCve } from '@/address'
import { go } from '@/navigation'
import { HostName } from '@/parts/cells'
import { Cell, HeadCell, Row, RowLink, Table, TableHead } from '@/parts/ui/table'
import { openCve, useData } from '@/queries'
import { headOf } from '@/scanners'
import { everything } from '../decisions/scopeText'
import { levelName, levels, num, personOf, shortDate } from '@/words'
import { acceptedText } from './texts'
import type { Report } from './types'
import { stateName } from '@/decisions'

/** What was decided in this time, and the accepted risks in force with their end dates, also older ones. */
export function Decided({ decisions, accepted }: Pick<Report, 'decisions' | 'accepted'>) {
  const { made, byState, risks, riskCount } = decisions
  const { kinds } = useData()
  const now = acceptedText(accepted)
  const today = now && <p data-slot="accepted" className="px-(--edge) pb-2">{now}</p>
  return (
    <>
      {today}
      {!made ? <p className="px-(--edge) pb-2 text-muted">{tr('No decision was made in this time.')}</p> : <p className="px-(--edge) pb-2">{richMany(made, '{n} decision in this time: {x1}.', '{n} decisions in this time: {x1}.', { x1: byState.map(({ state, n }) => `${num(n)} ${inside(stateName(state))}`).join(', ') })}</p>}
      {risks.length > 0 && (
        <Table>
          <TableHead>
            <HeadCell>{tr('Accepted risk')}</HeadCell>
            <HeadCell numeric className="w-18 sm:w-21 print:w-13 wide:whitespace-normal">{headOf(kinds)}</HeadCell>
            <HeadCell numeric className="w-35 print:w-28">{tr('Ends')}</HeadCell>
          </TableHead>
          <tbody>
            {risks.map((r, i) => {
              const about = [r.kev && tr('Known exploited'), levelName(levels.indexOf(r.severity)), r.pkg, r.owner, r.by && tr('accepted by {by}', { by: personOf(r.by) }), r.by?.approval && tr('approved by {approval}', { approval: personOf(r.by.approval) })].filter(Boolean).join(', ')
              return (
                <Row key={r.cve + i} data-cve={r.cve || undefined} onClick={() => (r.many ? go('Many', { id: r.many.id }) : void openCve(r.cve))}>
                  <Cell className="py-1">
                    {r.many ? <RowLink href={linkTo('Many', { id: r.many.id })} className="font-medium">{richMany(r.many.cves, '{n} CVE with one decision', '{n} CVEs with one decision', {  })}</RowLink> : <RowLink href={linkToCve(r.cve)} className="font-medium">{r.cve}</RowLink>}
                    {r.applies !== 'All hosts' && <small className="block text-xs text-muted"><HostName name={r.applies} /></small>}
                    <small data-cut title={about} className="block truncate text-xs text-muted print:whitespace-normal">
                      {r.applies === 'All hosts' && everything(kinds) + ', '}
                      {about}
                    </small>
                  </Cell>
                  <Cell numeric>{num(r.hosts)}</Cell>
                  <Cell numeric>{r.expires ? shortDate(r.expires) : tr('No end')}</Cell>
                </Row>
              )
            })}
          </tbody>
        </Table>
      )}
      {riskCount > risks.length && <p className="border-t px-(--edge) pt-2 text-[13px] text-muted">{richMany(riskCount - risks.length, 'And {n} more accepted risk.', 'And {n} more accepted risks.', {  })}</p>}
    </>
  )
}
