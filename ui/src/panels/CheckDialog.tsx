import { richMany } from '@/rich'
import { tr } from '@/lang'
import { linkTo } from '@/address'
import { shouldBe } from '@/checks'
import { AcceptedSetting } from './AcceptedSetting'
import type { ReactNode } from 'react'
import { go } from '@/navigation'
import { closeDialog } from '@/panels'
import { aroundHostName, HostName } from '@/parts/cells'
import { Button } from '@/parts/ui/button'
import { Cell, HeadCell, Row, RowLink, Table, TableHead } from '@/parts/ui/table'
import type { CheckDetail } from '@/types'

const Part = ({ title, children }: { title: string; children: ReactNode }) => (
  <section>
    <h3 className="mb-1 font-semibold">{title}</h3>
    {children}
  </section>
)
/** One configuration check: what it is, how to fix it, which hosts fail it. */
export function CheckDialog({ check }: { check: CheckDetail }) {
  const { id, title, policyName, hosts, description, rationale, remediation, compliance, hostList } = check
  return (
    <div data-slot="check" className="grid gap-4 p-5 wrap-anywhere">
      <div>
        <h2 id="modal-title" className="text-lg font-semibold" title={title}>{shouldBe(title)}</h2>
        <p className="mt-1 text-muted">{richMany(hosts, '{policyName}, check {id}. To correct on {n} host.', '{policyName}, check {id}. To correct on {n} hosts.', { policyName, id })}</p>
      </div>
      {description && <p>{description}</p>}
      {rationale && <Part title={tr('Why it matters')}>{rationale}</Part>}
      {remediation && <Part title={tr('How to correct it')}>{remediation}</Part>}
      {!!compliance?.length && (
        <p className="flex flex-wrap gap-1.5">
          {compliance.map((t) => (
            <span key={t} className="rounded-control border px-2 py-0.5 text-xs text-muted">{t}</span>
          ))}
        </p>
      )}
      <AcceptedSetting check={check.key} />
      <Part title={tr('Hosts to correct')}>
        {/* The height ends in the middle of a row, so a longer list is seen to go on. */}
        <div className="-mx-5 flex max-h-75 flex-col border-t">
          <Table>
            <TableHead>
              <HeadCell>{tr('Host')}</HeadCell>
              <HeadCell>{tr('Owner team')}</HeadCell>
              <HeadCell className="max-sm:hidden">{tr('Group')}</HeadCell>
              <HeadCell className="max-sm:hidden">{tr('Operating system')}</HeadCell>
            </TableHead>
            <tbody>
              {hostList.map((h) => (
                <Row key={h.id} data-asset={h.id} data-name={h.name} onClick={() => go('Host', { id: h.id })}>
                  <Cell className="font-figures font-semibold">
                    <RowLink href={linkTo('Host', { id: h.id })} className={aroundHostName}>
                      <HostName name={h.name} />
                    </RowLink>
                  </Cell>
                  <Cell data-cut title={h.team ?? tr('No owner team')} className={h.team ? undefined : 'text-muted'}>{h.team ?? tr('No owner team')}</Cell>
                  <Cell data-cut className="max-sm:hidden" title={h.group}>{h.group}</Cell>
                  <Cell data-cut className="max-sm:hidden" title={h.os}>{h.os}</Cell>
                </Row>
              ))}
            </tbody>
          </Table>
        </div>
      </Part>
      <Button data-action="cancel" className="justify-self-end" onClick={closeDialog}>{tr('Close')}</Button>
    </div>
  )
}
