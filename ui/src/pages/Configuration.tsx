import { useQuery } from '@tanstack/react-query'
import { useEffect } from 'react'
import { linkTo } from '@/address'
import { correctAddress, go, useShown, where } from '@/navigation'
import { dialog } from '@/panels'
import { shouldBe } from '@/checks'
import { SortCell } from '@/parts/lists'
import { ListPage, useList } from '@/parts/ListPage'
import { More, Quiet } from '@/parts/More'
import { ErrorText } from '@/parts/ui/form'
import { Cell, Row, RowButton, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { acceptedChecksQuery, openCheck, unreadChecksQuery, useData } from '@/queries'
import type { AcceptedCheck, Summary } from '@/types'
import { messageOf, moment, num, personOf, plural, shortDate } from '@/words'
import { BarFilter } from './vulnerabilities/BarFilter'

/** Says how many hosts are missing in the list, or have old results there. */
export function unreadText({ unread = 0, unknown = 0 }: { unread?: number; unknown?: number }) {
  if (!unread) return ''
  const old = unread - unknown
  return ` ${plural(unread, 'host')} could not be read this time: ${[old && `${num(old)} with ${old === 1 ? 'its' : 'their'} earlier results here`, unknown && `${num(unknown)} not in this list`].filter(Boolean).join(', ')}. The log says why.`
}

/** How far the first reading is. It takes long, because Wazuh allows only so many questions a minute. */
export const readingText = ({ read, of }: { read?: number; of?: number }) => (of ? `Reading from Wazuh: ${num(read ?? 0)} of ${plural(of, 'host')} so far.` : 'Still being read from Wazuh, so hosts are missing here.')

const about = (checks: Summary['checks']) =>
  checks?.enabled
    ? `Settings on your hosts that differ from the security checklists in Wazuh, such as those of CIS. Select one to see why it matters and how to correct it.${checks.reading ? ` ${readingText(checks)}` : checks.updated ? ` Read ${moment(checks.updated)}.` : ' Not read yet.'}${unreadText(checks)}`
    : 'Settings on your hosts that differ from the security checklists in Wazuh. FlawForge needs a read-only login for the Wazuh API to show them (WAZUH_API_URL).'

/** Which hosts these are, for administrators. */
function UnreadHosts({ count }: { count: number }) {
  const { data, error } = useQuery(unreadChecksQuery)
  return (
    <div data-slot="unread" className="px-(--edge)">
      <More id="unread-hosts" title={count === 1 ? 'The host that could not be read' : `The ${num(count)} hosts that could not be read`}>
        {error ? <ErrorText>{messageOf(error)}</ErrorText> : !data && <Quiet>Loading…</Quiet>}
        {data && (
          <ul className="grid gap-1 text-[13px]">
            {data.items.map((h) => (
              <li key={h.id} className="wrap-anywhere">
                <a className="font-semibold text-action hover:underline" href={linkTo('Host', { id: h.id })}>{h.name}</a>
                <span className="text-muted">{h.earlier ? ', with its earlier results' : ', no results'}</span>
              </li>
            ))}
            {data.total > data.items.length && <li className="text-muted">and {num(data.total - data.items.length)} more</li>}
          </ul>
        )}
      </More>
    </div>
  )
}

/** What somebody decided to leave as it is, also when no host fails it any more. */
function Accepted({ all }: { all: AcceptedCheck[] }) {
  const { params } = useShown()
  const over = all.filter((a) => a.over).length
  return (
    <div data-slot="accepted-settings" className="px-(--edge)">
      <More id="accepted-settings" title={`${plural(all.length, 'accepted setting')}${over ? `, ${num(over)} of them over` : ''}`}>
        <ul className="grid gap-1 text-[13px]">
          {all.map((a) => (
            <li key={a.key} className="wrap-anywhere">
              <a className="font-semibold text-action hover:underline" href={linkTo('Configuration', { ...params, check: a.key })}>{shouldBe(a.title)}</a>
              <span className={a.over ? 'text-late' : 'text-muted'}>, {a.until ? `${a.over ? 'ended on' : 'until'} ${shortDate(a.until)}` : 'no end date'}, {personOf(a)}: {a.reason}</span>
            </li>
          ))}
        </ul>
      </More>
    </div>
  )
}

export function Configuration() {
  const list = useList('checks')
  const { checks, wazuh, user } = useData()
  const { params } = useShown()
  const { check } = params
  // The open setting is in the address: Back from one of its hosts comes to it again, and it can be sent to somebody.
  useEffect(() => {
    if (!check) return
    void openCheck(check)
    let was = false
    let timer: ReturnType<typeof setTimeout> | undefined
    // Closed by hand it leaves the address. A link in it, or Back, closes it too, and has an address of its own: that is
    // known only when the step is done.
    const closed = () => {
      const now = where.get()
      if (dialog.get()?.kind !== 'check' && now.page === 'Configuration' && now.params.check === check) correctAddress({ params: { ...now.params, check: undefined } })
    }
    const stop = dialog.subscribe(() => {
      const open = dialog.get()?.kind === 'check'
      if (was && !open) timer = setTimeout(closed, 60)
      was ||= open
    })
    return () => {
      stop()
      clearTimeout(timer)
    }
  }, [check])
  const { data: all } = useQuery({ ...acceptedChecksQuery, enabled: !user.teamReader && !!checks?.enabled })
  const accepted = all?.items ?? []
  const stays = new Map(accepted.filter((a) => !a.over).map((a) => [a.key, a]))
  const policies = checks?.policies ?? []
  const none = !wazuh
    ? 'Nothing to show.'
    : !checks?.enabled
    ? 'Not set up yet.'
    : checks.updated
      ? 'All hosts follow their checklists.'
      : 'The first reading from Wazuh has begun. The first hosts appear here in a few minutes.'
  return (
    <ListPage
      title="Insecure settings"
      about={wazuh ? about(checks) : 'These settings come from Wazuh, which this installation does not use.'}
      hint="Search setting, checklist or rule"
      list={list}
      loose={['check']}
      none={none}
      above={<>
        {user.admin && !!checks?.unread && <UnreadHosts count={checks.unread} />}
        {accepted.length > 0 && <Accepted all={accepted} />}
      </>}
      filters={<BarFilter name="policy" label="Checklist" first="All checklists" options={policies.length > 1 ? policies.map((p) => [p.id, p.name] as const) : []} unusable={policies.length < 2 && (policies.length ? 'There is only one checklist' : 'There is no checklist yet')} />}
    >
      <Table>
        <TableHead>
          <SortCell column="check" name="Should be" say={shouldBe} />
          <SortCell column="policy" name="Checklist" className="w-1/4 max-sm:hidden" />
          <SortCell column="failing" name="Hosts to correct" numeric className="w-23 sm:w-50" />
          <SortCell column="compliance" name="Rule" className="w-55 max-desk:hidden" />
        </TableHead>
        <tbody>
          {list.items.map((c) => {
            const compliance = (c.compliance ?? []).slice(0, 2).join(', ')
            return (
              <Row key={c.key} data-sca={c.key} onClick={() => go('Configuration', { ...params, check: c.key })}>
                <Cell>
                  <span className="flex min-w-0 items-baseline gap-2">
                    <RowButton data-cut title={c.title}>{shouldBe(c.title)}</RowButton>
                    {stays.has(c.key) && <small data-slot="accepted" className="shrink-0 rounded-xs bg-raised px-1.5 text-xs text-muted" title={stays.get(c.key)?.reason}>Accepted</small>}
                  </span>
                  <SecondLine title={c.policyName}>{c.policyName}</SecondLine>
                </Cell>
                <Cell data-cut className="text-muted max-sm:hidden" title={c.policyName}>{c.policyName}</Cell>
                <Cell numeric title={`Hosts checked with this list: ${num(c.assessed)}`}>
                  {num(c.hosts)}
                  <small className="ml-2 font-text text-xs whitespace-nowrap text-muted max-sm:block max-sm:ml-0">of {num(c.assessed)} checked</small>
                </Cell>
                <Cell data-cut className="text-muted max-desk:hidden" title={compliance}>{compliance}</Cell>
              </Row>
            )
          })}
        </tbody>
      </Table>
    </ListPage>
  )
}
