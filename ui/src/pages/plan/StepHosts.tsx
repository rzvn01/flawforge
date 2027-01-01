import { tr } from '@/lang'
import { linkTo } from '@/address'
import { cn } from '@/lib/cn'
import { go } from '@/navigation'
import { aroundHostName, HostName } from '@/parts/cells'
import { HostMarks } from '@/parts/HostMarks'
import { Cell, HeadCell, Row, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { kindNames } from '@/scanners'
import type { AssetKind, StepHost } from '@/types'
import { num, windowText } from '@/words'
import { shortVersion } from './planText'

/** The hosts that need an update, with what it removes there and when they can be patched. */
export const StepHosts = ({ hosts, kind, versions = false }: { hosts: StepHost[]; kind: AssetKind; /** An update of a program has them, one of a system does not. */ versions?: boolean }) => (
  <Table whileFiltered={tr('Decide, tickets, commands and files are still for all {length}. To narrow those too, choose the {kinds} above the list of updates.', { length: num(hosts.length), kinds: tr(kind + 's') })}>
    <TableHead>
      <HeadCell>{kindNames[kind][0]}</HeadCell>
      {versions && <HeadCell className="w-42 max-sm:hidden wide:w-60">{tr('Installed version')}</HeadCell>}
      <HeadCell className="w-42 max-desk:hidden wide:w-60">{tr('Group')}</HeadCell>
      {/* A small window has room for the name of the host first: the text here is cut and has a title. */}
      <HeadCell className="w-66 max-sm:hidden max-[1000px]:w-36">{kind === 'image' ? tr('Runs in') : tr('Maintenance window')}</HeadCell>
      <HeadCell numeric className="w-26 max-sm:hidden wide:w-37">{tr('Findings removed')}</HeadCell>
      <HeadCell numeric className="w-26 max-desk:hidden wide:w-37">{tr('Known exploited')}</HeadCell>
      <HeadCell numeric className="w-24">{tr('Critical#count')}</HeadCell>
      <HeadCell numeric className="w-27 max-sm:w-24">{tr('Past due')}</HeadCell>
    </TableHead>
    <tbody>
      {hosts.map((h) => {
        const window = kind === 'image' ? (h.used?.join(', ') ?? '') : h.context?.window ? windowText(h.context) : ''
        const installed = h.versions?.map(shortVersion).join(', ')
        return (
          <Row key={h.id} data-asset={h.id} onClick={() => go('Host', { id: h.id })}>
            <Cell className="font-semibold">
              <span className="flex items-center">
                <RowLink href={linkTo('Host', { id: h.id })} className={cn('min-w-0', aroundHostName)}>
                  <HostName name={h.name} />
                </RowLink>
                <HostMarks host={h} />
              </span>
              <SecondLine title={window || h.group}>{window || h.group}</SecondLine>
            </Cell>
            {versions && <Cell data-cut className={cn('max-sm:hidden', !installed && 'text-muted')} title={installed || (h.unsynced ? tr('Wazuh was not asked for the versions yet. This takes a few minutes after the start.') : tr('No scanner says which version is installed'))}>{installed || (h.unsynced ? tr('Not synced yet') : tr('Not known'))}</Cell>}
            <Cell data-cut className="max-desk:hidden" title={h.group}>{h.group}</Cell>
            <Cell data-cut className={cn('max-sm:hidden', !window && 'text-muted')} title={window || (kind === 'image' ? tr('No scanner says where it runs') : tr('No maintenance window is known'))}>{window || '–'}</Cell>
            <Cell numeric className="max-sm:hidden">{num(h.findings)}</Cell>
            <Cell numeric className="max-desk:hidden">{num(h.exploited)}</Cell>
            <Cell numeric>{num(h.critical)}</Cell>
            <Cell numeric className={cn(h.late && 'text-late')}>{num(h.late)}</Cell>
          </Row>
        )
      })}
    </tbody>
  </Table>
)
