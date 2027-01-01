import { tr } from '@/lang'
import { ChevronRight, TriangleAlert } from 'lucide-react'
import { linkTo } from '@/address'
import { connectionsLine } from '@/connections'
import { cn } from '@/lib/cn'
import { useQuery } from '@tanstack/react-query'
import { ticketSystemsQuery, useData } from '@/queries'
import { aScanner } from '@/scanners'
import type { Summary } from '@/types'
import { uncheckedLine } from '@/unchecked'
import { num } from '@/words'

interface Line {
  href: string
  text: string
  /** Without a number the line carries a warning sign. */
  n?: number
  late?: boolean
}
/** Only what asks for something; each line opens its list. */
function linesFor(data: Summary) {
  const { feeds, user, kevPending, mine, toApprove, unconfirmed, unreported, expiring, agents, unchecked, unreadable, hostRules, sync } = data
  const lines: Line[] = []
  // Only administrators can do something about it. The line on top of the page tells everybody.
  if (user.admin && sync.failing.length) lines.push({ href: linkTo('Scanners'), text: connectionsLine(sync).text, late: true })
  const count = (n: number | undefined, href: string, one: string, many = one, late = false) => {
    if (n) lines.push({ n, href, text: n === 1 ? one : many, late })
  }
  count(unreadable, linkTo('Scanners'), tr('stored report cannot be read: its findings are not in the lists'), tr('stored reports cannot be read: their findings are not in the lists'), true)
  if (!feeds.loaded) lines.push({ href: '/about', text: tr('Known exploited CVEs are unknown, and their shorter deadlines do not count: {x1}', { x1: (user.admin ? tr('load the list') : tr('the list is not loaded')) }) })
  else {
    if (feeds.missing?.length) lines.push({ href: '/about', text: tr('The {x1} list of exploited CVEs is not loaded: what only it has is not marked', { x1: feeds.missing.includes('eu') ? 'EU' : 'CISA' }) })
    else if (feeds.error) lines.push({ href: '/about', text: tr('A list of exploited CVEs could not be loaded for a week: the last one counts') })
    count(kevPending, '/vulnerabilities?state=needs-review&kev=yes', tr('known exploited CVE awaits review'), tr('known exploited CVEs await review'), true)
  }
  count(mine, '/decisions/my-teams?work=overdue', tr('of your teams\' decisions have past-due findings'), undefined, true)
  count(toApprove, '/decisions/approvals?approvable=yes', tr('decision awaiting your approval'), tr('decisions awaiting your approval'))
  count(data.requests, '/decisions/requests', tr('request for an exception waits'), tr('requests for an exception wait'))
  count(unconfirmed, '/vulnerabilities?unconfirmed=yes', tr('marked fixed, but {data} still reports them', { data: aScanner(data) }))
  count(unreported, '/vulnerabilities?state=open&unreported=yes', tr('finding no longer reported'), tr('findings no longer reported'))
  count(expiring, '/decisions/expiring', tr('decision ends within 14 days'), tr('decisions end within 14 days'))
  count(agents?.byStatus.disconnected, '/hosts?agent=disconnected', tr('host is not connected to Wazuh'), tr('hosts are not connected to Wazuh'))
  count(agents?.listLost, '/hosts?agent=list-incomplete', tr('host has an incomplete list of programs'), tr('hosts have an incomplete list of programs'))
  count(agents?.notJudged, '/hosts?agent=not-judged', tr('host may look cleaner than it is'), tr('hosts may look cleaner than they are'))
  count(agents?.reportedOld, '/hosts?agent=findings-old', tr('host has findings of replaced versions'), tr('hosts have findings of replaced versions'))
  count(agents?.kernelGap, '/hosts?agent=kernel-gap', tr('host can lack kernel flaws: Red Hat or CentOS 9'), tr('hosts can lack kernel flaws: Red Hat or CentOS 9'))
  if (unchecked) count(unchecked.hosts, '/hosts?agent=system-unchecked', uncheckedLine(unchecked))
  count(agents?.noData, '/hosts?agent=no-data', tr('host reports no vulnerability data'), tr('hosts report no vulnerability data'))
  if (!hostRules && user.admin) lines.push({ href: '/settings/teams', text: tr('No team has hosts yet: assign them') })
  return lines
}

export function TodoList() {
  const data = useData()
  const { data: desks } = useQuery({ ...ticketSystemsQuery, meta: undefined, enabled: data.user.admin && data.tickets !== 'off' })
  const broken = desks?.items.filter((d) => d.state === 'problem' || d.state === 'unreadable') ?? []
  const lines = [...broken.map((d): Line => ({ href: '/settings/ticket-systems', text: tr('Ticket system {name} does not work', { name: d.name }), late: true })), ...linesFor(data)]
  return (
    <section data-slot="todo" className="min-w-0 overflow-hidden rounded-control border">
      <h2 className="bg-raised px-(--edge) py-2.5 text-base leading-6 font-semibold">{tr('Needs attention')}</h2>
      {lines.map(({ href, text, n, late }) => (
        <a key={text} data-slot="todo-line" href={href} className="group/line flex min-h-(--row) items-center gap-3 border-t px-(--edge) hover:bg-hover">
          <b className={cn('min-w-9 shrink-0 text-right font-semibold', late && 'text-late')}>{n ? num(n) : <TriangleAlert className="ml-auto size-4 text-warn" />}</b>
          <span className="min-w-0 flex-1 truncate" title={text}>{text}</span>
          <ChevronRight className="size-4 shrink-0 text-faint group-hover/line:text-ink" />
        </a>
      ))}
      {!lines.length && <p className="px-(--edge) pb-4 text-muted">{tr('Nothing right now.')}</p>}
    </section>
  )
}
