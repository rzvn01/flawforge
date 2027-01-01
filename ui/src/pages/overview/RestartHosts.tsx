// The block "Restart needed" of Overview. It asks for its own data, and only where it is shown.
import { tr } from '@/lang'
import { useQuery } from '@tanstack/react-query'
import { linkTo } from '@/address'
import { restartAbout } from '@/kernels'
import { cn } from '@/lib/cn'
import { go } from '@/navigation'
import { aroundHostName, HostName, KindTag } from '@/parts/cells'
import { Cell, HeadCell, Row, RowLink, Table, TableHead } from '@/parts/ui/table'
import { listQuery } from '@/queries'
import { num } from '@/words'
import { names } from './blocks'
import { Nothing, NotYet, Part } from './Part'

const few = 6

/** Hosts whose repaired kernel is installed while the one before still runs. Nothing here restarts one. */
export function RestartHosts() {
  const { data, error } = useQuery({ ...listQuery('hosts', { params: { restart: 'yes' }, number: 1, rows: few }), meta: undefined })
  return (
    <Part name="restart" title={names.restart} about={restartAbout} href={linkTo('Hosts', { restart: 'yes' })}>
      {!data ? (
        <NotYet error={error} />
      ) : !data.items.length ? (
        <Nothing>{tr('No host is known to wait for a restart.')}</Nothing>
      ) : (
        <Table>
          <TableHead>
            <HeadCell>{tr('Host')}</HeadCell>
            <HeadCell numeric className="w-36">{tr('Open until restart')}</HeadCell>
          </TableHead>
          <tbody>
            {data.items.slice(0, few).map((h) => (
              <Row key={h.id} data-asset={h.id} data-name={h.name} onClick={() => go('Host', { id: h.id })}>
                <Cell className="font-figures font-semibold">
                  <span className="flex items-center">
                    <KindTag kind={h.kind} />
                    <RowLink href={linkTo('Host', { id: h.id })} className={cn('min-w-0', aroundHostName)}>
                      <HostName name={h.name} title={`${h.name}, ${h.group}`} />
                    </RowLink>
                  </span>
                </Cell>
                <Cell numeric>{num(h.restart ?? 0)}</Cell>
              </Row>
            ))}
          </tbody>
        </Table>
      )}
    </Part>
  )
}
