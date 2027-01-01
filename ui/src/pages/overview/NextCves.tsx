import { tr } from '@/lang'
import { linkToCve } from '@/address'
import { DueCell, DueDay, dueHead, HostsCell, KevTag, NoCveTag, Severity } from '@/parts/cells'
import { Cell, HeadCell, Part as Shown, Row, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { openCve, useData } from '@/queries'
import { headOf } from '@/scanners'
import { epssText } from '@/words'
import { Nothing } from './Part'

export function NextCves() {
  const { priority, wazuh, kinds } = useData()
  if (!priority.length) return <Nothing>{wazuh ? tr('Nothing is awaiting review. New findings appear here after the next read.') : tr('Nothing is awaiting review. New findings appear here after the next report.')}</Nothing>
  return (
    <Shown value="first"><Table>
      <TableHead>
        <HeadCell className="sm:w-58">{tr('CVE ID')}</HeadCell>
        <HeadCell className="max-sm:hidden">{tr('Package')}</HeadCell>
        <HeadCell className="w-22 sm:w-30">{tr('Severity')}</HeadCell>
        <HeadCell numeric className="w-19 max-mid:hidden">EPSS</HeadCell>
        <HeadCell numeric className="w-19 sm:w-29 wide:whitespace-normal">{headOf(kinds)}</HeadCell>
        <HeadCell numeric tail className={dueHead}>{tr('Due')}</HeadCell>
      </TableHead>
      <tbody>
        {priority.map((c) => (
          <Row key={c.id} data-cve={c.id} onClick={() => void openCve(c.id)}>
            <Cell className="font-medium">
              <RowLink href={linkToCve(c.id)}>{c.id}</RowLink>
              <NoCveTag id={c.id} />
              {c.kev && <KevTag />}
              <SecondLine title={c.pkg}>
                {c.due && <DueDay due={c.due} late={!!c.overdue} />} {c.pkg}
              </SecondLine>
            </Cell>
            <Cell data-cut className="text-muted max-sm:hidden" title={c.pkg}>{c.pkg}</Cell>
            <Cell>
              <Severity of={c} />
            </Cell>
            <Cell numeric className="max-mid:hidden">{epssText(c.epss)}</Cell>
            <HostsCell n={c.pending} all={c.allHosts} kinds={c.kinds} />
            <DueCell due={c.due} overdue={c.overdue} />
          </Row>
        ))}
      </tbody>
    </Table></Shown>
  )
}
