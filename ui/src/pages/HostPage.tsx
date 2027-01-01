import { useQuery, useSuspenseQuery } from '@tanstack/react-query'
import { shouldBe } from '@/checks'
import { Download, ExternalLink, ListChecks, TriangleAlert } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { cn } from '@/lib/cn'
import { dialog } from '@/panels'
import { useTabTitle } from '@/lib/useTabTitle'
import { linkTo, type Params } from '@/address'
import { useShown } from '@/navigation'
import { restartText, runningText } from '@/kernels'
import { AgentState, LastSeen } from '@/parts/agents'
import { ChangeRows } from '@/parts/ChangeRows'
import { KindTag } from '@/parts/cells'
import { HostMarks } from '@/parts/HostMarks'
import { More, Quiet } from '@/parts/More'
import { PageHeader } from '@/parts/PageHeader'
import { PagePart, PageParts, PartTabs } from '@/parts/PageParts'
import { Button } from '@/parts/ui/button'
import { supportText } from '@/parts/SupportLines'
import { UnreportedHere } from '@/parts/Unreported'
import { ErrorText } from '@/parts/ui/form'
import { Cell, HeadCell, Row, RowButton, Table, TableHead } from '@/parts/ui/table'
import { hostChangesQuery, hostQuery, openCheck, useData } from '@/queries'
import { hasSeveral, kindNames, listed, wazuh as nameOfWazuh, withoutAdvice, listName } from '@/scanners'
import type { HostDetail, Summary } from '@/types'
import { kernelGapHost, listLostHost, listWithoutHost, notJudgedHost, nothingFound, whyNoData, reportedOldHost, uncheckedHost, unsureHost } from '@/unchecked'
import { messageOf, nameOf, num, plural, shortName, windowText } from '@/words'
import { PartNotForRole } from './NotForRole'
import { HostCves } from './host/HostCves'
import { HostReportChanges } from './host/HostReportChanges'
import { HostReports } from './host/HostReports'
import { PerhapsTheSame } from './host/PerhapsTheSame'
import { HostVersions } from './host/HostVersions'

/** One host: what is known about it, its CVEs with decisions, and its failed configuration checks. */
export function HostPage() {
  const { params } = useShown()
  const data = useData()
  const { data: host } = useSuspenseQuery(hostQuery(params.id ?? ''))
  useTabTitle(shortName(host.name))
  const facts = factsSentence(host, data)
  const dashboard = data.dashboardUrl?.replace(/\/$/, '')
  const parts = [
    { name: 'cves', title: `CVEs (${num(host.total)})` },
    { name: 'more', title: 'Reports and changes' },
    ...(host.checks?.length ? [{ name: 'checks', title: 'Insecure settings' }] : []),
  ]
  return (
    <PageParts parts={parts}>
      <PageHeader title={shortName(host.name)} about={<><KindTag kind={host.kind} />{[host.kind !== 'host' && host.group === kindNames[host.kind][1] ? '' : host.group, host.kind !== 'host' && host.os === 'Unknown' ? '' : host.os].filter(Boolean).join(', ')}</>} from={{ page: 'Hosts', name: host.kind === 'host' ? listName(data.kinds) : kindNames[host.kind][1], params: host.kind === 'host' ? undefined : { kind: host.kind } }}>
        {dashboard && inWazuh(host) && !further.test(host.id) && (
          <Button asChild>
            <a target="_blank" rel="noopener noreferrer" href={`${dashboard}/app/endpoints-summary#/agents?tab=welcome&agent=${encodeURIComponent(agentId(host))}`}>
              <ExternalLink />
              Open in Wazuh
            </a>
          </Button>
        )}
        <Button asChild>
          <a data-action="hostqueue" href={linkTo('Vulnerabilities', { host: host.id })}>
            <ListChecks />
            Show in Vulnerabilities
          </a>
        </Button>
        <Button asChild>
          <a data-action="hostupdates" href={linkTo('Plan', { host: host.id, name: host.name, kind: host.kind === 'host' ? undefined : host.kind })}>
            <Download />
            Updates for this {host.kind}
          </a>
        </Button>
      </PageHeader>
      {facts && (
        <p data-slot="host-facts" className="flex items-baseline gap-2 border-t bg-raised px-(--edge) py-2">
          <HostMarks host={{ context: host.context }} />
          {facts}
        </p>
      )}
      {host.stale && (
        <p data-slot="host-stale" className="flex items-center gap-2 bg-warn-soft px-(--edge) py-2 font-medium text-warn">
          <TriangleAlert className="size-4 shrink-0" />
          {withoutAdvice(host.stale)}.
        </p>
      )}
      {(host.listLost || host.listWithout) && (
        <p data-slot="host-list-lost" className="flex items-start gap-2 border-t bg-warn-soft px-(--edge) py-2 text-warn">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" />
          {host.listLost ? listLostHost(host.listLost) : listWithoutHost(host.listWithout ?? '', host.listWithoutUntil)}
        </p>
      )}
      {[host.notJudged && notJudgedHost(host.notJudged), host.reportedOld && reportedOldHost(host.reportedOld)].map((text) => text && (
        <p key={text} data-slot="host-misfit" className="flex items-start gap-2 border-t bg-warn-soft px-(--edge) py-2 text-warn">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" />
          <span className="min-w-0 break-words">{text}</span>
        </p>
      ))}
      {host.uncheckedSystem && (
        <p data-slot="host-unchecked" className="flex items-start gap-2 border-t bg-warn-soft px-(--edge) py-2 text-warn">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" />
          {uncheckedHost(host.uncheckedSystem)}
        </p>
      )}
      {host.kernelGap && (
        <p data-slot="host-kernel-gap" className="flex items-start gap-2 border-t bg-warn-soft px-(--edge) py-2 text-warn">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" />
          {kernelGapHost}
        </p>
      )}
      {!host.total && !host.hadFindings && !host.reported && (
        <p data-slot="host-no-data" className="flex items-start gap-2 border-t bg-warn-soft px-(--edge) py-2 text-warn">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" />
          No vulnerability data: 0 does not mean that this {host.kind} is safe. {nothingFound(host)} {whyNoData(host)}
        </p>
      )}
      {host.unsureSystem && <p data-slot="host-unsure" className="border-t bg-raised px-(--edge) py-2 text-muted">{unsureHost(host.unsureSystem)}</p>}
      {!!host.kernel?.restart.length && (
        <p data-slot="host-restart" className="flex items-start gap-2 border-t bg-warn-soft px-(--edge) py-2 text-warn">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" />
          <span className="min-w-0 break-words">{restartText(host.kernel, host.kind)}</span>
        </p>
      )}
      <PerhapsTheSame host={host} />
      <Facts host={host} />
      <UnreportedHere host={host} />
      <PartTabs />
      <PagePart name="cves">
        <HostCves host={host} />
      </PagePart>
      <PagePart name="more">
        <div className="border-t px-(--edge) pt-2 [&>details:first-child]:border-t-0">
          <HostVersions host={host} />
          <HostReports host={host} />
          {data.user.teamReader ? <PartNotForRole what="What was fixed here, and who brought which report, are" /> : <><HostChanges host={host} /><HostReportChanges host={host} /></>}
        </div>
      </PagePart>
      <PagePart name="checks">
        <div className="px-(--edge) pb-2">
          {host.checks?.map((p) => (
            <More key={p.policy} id={'policy-' + p.policy} title={`${p.name}: ${num(p.fail)} to correct, score ${p.score}%`}>
              <Table>
                <TableHead>
                  <HeadCell>Should be</HeadCell>
                </TableHead>
                <tbody>
                  {p.failed.slice(0, 500).map((c) => (
                    <Row key={c.key} data-sca={c.key} onClick={() => void openCheck(c.key)}>
                      <Cell>
                        <RowButton data-cut title={c.title}>{shouldBe(c.title)}</RowButton>
                      </Cell>
                    </Row>
                  ))}
                </tbody>
              </Table>
            </More>
          ))}
        </div>
      </PagePart>
    </PageParts>
  )
}
/** A host of a further Wazuh server has the key of that server before its agent: "1f2e3d4c.001@name". */
const further = /^[0-9a-f]{8}\./
const agentId = (host: HostDetail) => host.id.replace(further, '').split('@')[0] ?? ''
const inWazuh = ({ scanners }: HostDetail) => !scanners || scanners.includes(nameOfWazuh)

/** What the host facts mean for its deadlines. */
export function factsSentence({ context, beforeWindow, deadlines: own }: Pick<HostDetail, 'context' | 'beforeWindow' | 'deadlines'>, { sla }: Pick<Summary, 'sla'>) {
  if (!context?.critical && !context?.exposed && !context?.control && !own) return ''
  const days = own &&
    `Other deadlines${own.rule ? ' by ' + own.rule : ''}: ` +
      [...(['critical', 'high', 'medium', 'low'] as const).map((l) => `${l} ${plural(own.days[l], 'day')}`), `no severity ${plural(own.days.unknown, 'day')}`, `known exploited ${plural(own.kev, 'day')}`].join(', ')
  const known = [days, context?.critical && `Business-critical: deadlines are ${sla.criticalShare}% of ${own ? 'these' : 'the normal time'}`, context?.exposed && 'Reachable from the internet', context?.control && 'Compensating control: ' + context.control]
  const soon = beforeWindow ? ` ${plural(beforeWindow, 'open finding')} ${beforeWindow === 1 ? 'is' : 'are'} due before the next maintenance window.` : ''
  return known.filter(Boolean).join('. ') + '.' + soon
}

export function Facts({ host }: { host: HostDetail }) {
  const data = useData()
  const { feeds } = data
  const { cves, context, wazuh, beforeWindow, scanners = [] } = host
  const running = host.reports?.filter((r) => !r.stopped && r.used?.length) ?? []
  const used = [...new Set((running.length ? running : (host.reports ?? [])).flatMap((r) => r.used ?? []))]
  const support = host.support?.filter((s) => s.kind === 'system' || s.state !== 'later') ?? []
  const [more, setMore] = useState(false)
  const late = cves.filter((c) => c.overdue).length
  const kev = cves.filter((c) => c.kev)
  /** Without data a zero would look like good news, and the list of hosts has a dash too. */
  const of = (figure: ReactNode) => (!host.total && !host.hadFindings && !host.reported ? '–' : figure)
  /** A number that opens what it counts. */
  const to = (n: number, filters: Params) => (n ? <a className="hover:text-action hover:underline" href={linkTo('Vulnerabilities', { host: host.id, name: host.name, ...filters })}>{num(n)}</a> : num(n))
  return (
    <div data-slot="facts" className="flex flex-wrap gap-x-9 gap-y-3 border-t px-(--edge) py-3.5 max-sm:grid max-sm:grid-cols-3 max-sm:gap-x-3 max-sm:gap-y-2 max-sm:py-2.5">
      {/* A phone shows the figures, and the rest when it is asked for: the list of findings is what people open the page for. */}
      <dl className="contents">
      <Fact name="CVEs">{of(to(host.total, {}))}</Fact>
      <Fact name="Awaiting review">{of(to(host.pending, { state: 'needs-review' }))}</Fact>
      <Fact name="Critical awaiting review">{of(to(host.critical, { state: 'needs-review', severity: 'critical' }))}</Fact>
      <Fact name="Past due">
        <span className={late ? 'text-late' : undefined}>{of(to(late, { overdue: 'yes' }))}</span>
      </Fact>
      <Fact name="Known exploited (KEV), open">{feeds.loaded ? <>{to(kev.filter((c) => c.due).length, { state: 'open', kev: 'yes' })} of {to(kev.length, { kev: 'yes' })}</> : 'List not loaded'}</Fact>
      </dl>
      <button type="button" data-action="more-facts" aria-expanded={more} className="col-span-3 justify-self-start text-[13px] text-action sm:hidden" onClick={() => setMore(!more)}>{more ? 'Less' : 'More'} about this {host.kind}</button>
      <dl className={cn('contents', !more && 'max-sm:hidden')}>
      {(host.teamName || data.owners.length > 0) && (
        <Fact name="Owner team">
          {host.teamName ?? 'None'}
          {!host.teamName && data.user.admin && <button type="button" data-action="assign-host" className="ml-2 text-action hover:underline" onClick={() => dialog.set({ kind: 'team', hosts: [host.name], done: () => undefined })}>Assign to team</button>}
        </Fact>
      )}
      {support.map((s) => (
        <Fact key={s.name} name={s.kind === 'system' ? 'Support of the system' : 'Support of ' + s.name}>
          {s.page ? (
            <a href={s.page} target="_blank" rel="noreferrer" title={s.name + ': where the vendor says so'} className={s.state === 'ended' ? 'text-late' : s.state === 'soon' ? 'text-warn' : undefined}>
              {nameOf(supportText(s))}
            </a>
          ) : (
            nameOf(supportText(s))
          )}
        </Fact>
      ))}
      {context?.window && (
        <Fact name="Maintenance window">
          <span title={beforeWindow != null ? plural(beforeWindow, 'open finding') + ' due before it' : undefined}>{windowText(context)}</span>
        </Fact>
      )}
      {hasSeveral(data) && scanners.length > 0 && <Fact name="Found by">{listed(scanners)}</Fact>}
      {used.length > 0 && (
        <Fact name={running.length ? 'Runs in' : 'Ran in'}>
          <span title={used.join(', ')}>{used.slice(0, 2).join(', ')}{used.length > 2 && ` and ${num(used.length - 2)} more`}</span>
        </Fact>
      )}
      {!!host.servers?.length && <Fact name={host.servers.length > 1 ? 'Wazuh servers' : 'Wazuh server'}>{listed(host.servers)}</Fact>}
      {inWazuh(host) && <Fact name="Agent ID">{agentId(host)}</Fact>}
      {host.kernel && <Fact name="Running kernel">{runningText(host.kernel.running)}</Fact>}
      {wazuh && (
        <>
          <Fact name="Agent status">
            <AgentState agent={wazuh} />
          </Fact>
          <Fact name="Last seen">
            <LastSeen at={wazuh.lastSeen} />
          </Fact>
          {!!wazuh.groups?.length && <Fact name="Wazuh groups">{wazuh.groups.join(', ')}</Fact>}
        </>
      )}
      </dl>
    </div>
  )
}
const Fact = ({ name, children }: { name: string; children: ReactNode }) => (
  <div className="min-w-0">
    <dt className="text-[13px] text-muted">{name}</dt>
    <dd className="font-figures text-lg leading-6 font-semibold wrap-anywhere">{children}</dd>
  </div>
)

function HostChanges({ host: { id, kind } }: { host: HostDetail }) {
  const { data, error } = useQuery(hostChangesQuery(id))
  const rows = data?.items ?? []
  return (
    <More id="hostchanges" title={`Fixed and reopened on this ${kind}${data ? ` (${num(rows.length)}${rows.length === 200 ? '+' : ''})` : ''}`}>
      {error && <ErrorText>{messageOf(error)}</ErrorText>}
      {data && !rows.length && <Quiet>{`Nothing fixed or reopened on this ${kind} yet.`}</Quiet>}
      {rows.length > 0 && <ChangeRows rows={rows} />}
    </More>
  )
}
