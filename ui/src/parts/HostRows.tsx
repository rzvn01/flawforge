import { tr } from '@/lang'
import { linkTo } from '@/address'
import { cn } from '@/lib/cn'
import { go } from '@/navigation'
import type { Summary } from '@/types'
import { num } from '@/words'
import { countKinds, headOfOne } from '@/scanners'
import { aroundHostName, HostName, KindTag } from './cells'
import { Cell, HeadCell, Part, Row, RowLink, Table, TableHead } from './ui/table'

/** The hosts with most past-due findings, of the fleet or of one team. */
export const HostRows = ({ hosts, criticalName }: { hosts: Summary['topHosts']; criticalName: string }) => (
  <Part value="first"><Table>
    <TableHead>
      <HeadCell>{headOfOne(countKinds(hosts))}</HeadCell>
      <HeadCell className="w-36 max-wide:hidden">{tr('Group')}</HeadCell>
      <HeadCell numeric className="w-23">{tr('Past due')}</HeadCell>
      <HeadCell numeric className={criticalName.length > 10 ? 'w-26 wide:w-46' : 'w-22'}>{criticalName}</HeadCell>
    </TableHead>
    <tbody>
      {hosts.map((h) => (
        <Row key={h.id} data-asset={h.id} data-name={h.name} onClick={() => go('Host', { id: h.id })}>
          <Cell className="font-figures font-semibold">
            <span className="flex items-center">
              <KindTag kind={h.kind} />
              <RowLink href={linkTo('Host', { id: h.id })} className={cn('min-w-0', aroundHostName)}>
                <HostName name={h.name} title={`${h.name}, ${h.kind === 'host' ? '' : h.kind + ', '}${h.group}`} />
              </RowLink>
            </span>
          </Cell>
          <Cell data-cut className="text-muted max-wide:hidden" title={h.group}>{h.group}</Cell>
          <Cell numeric className="text-late">{num(h.overdue)}</Cell>
          <Cell numeric>{num(h.critical)}</Cell>
        </Row>
      ))}
    </tbody>
  </Table></Part>
)
