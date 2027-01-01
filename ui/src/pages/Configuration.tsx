import { rich } from '@/rich'
import { many, tr } from '@/lang'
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
import { messageOf, moment, num, personOf, shortDate } from '@/words'
import { BarFilter } from './vulnerabilities/BarFilter'

/** Says how many hosts are missing in the list, or have old results there. */
export function unreadText({ unread = 0, unknown = 0 }: { unread?: number; unknown?: number }) {
  if (!unread) return ''
  const old = unread - unknown
  return ' ' + many(unread, '{n} host could not be read this time: {x1}. The log says why.', '{n} hosts could not be read this time: {x1}. The log says why.', { x1: [old && many(old, '{n} with its earlier results here', '{n} with their earlier results here'), unknown && tr('{unknown} not in this list', { unknown: num(unknown) })].filter(Boolean).join(', ') })
}

/** How far the first reading is. It takes long, because Wazuh allows only so many questions a minute. */
export const readingText = ({ read, of }: { read?: number; of?: number }) => (of ? many(of, 'Reading from Wazuh: {x1} of {n} host so far.', 'Reading from Wazuh: {x1} of {n} hosts so far.', { x1: num(read ?? 0) }) : tr('Still being read from Wazuh, so hosts are missing here.'))

const about = (checks: Summary['checks']) =>
  checks?.enabled
    ? tr('Settings on your hosts that differ from the security checklists in Wazuh, such as those of CIS. Select one to see why it matters and how to correct it.{x1}{checks}', { x1: checks.reading ? ` ${readingText(checks)}` : checks.updated ? ' ' + tr('Read {updated}.', { updated: moment(checks.updated) }) : ' ' + tr('Not read yet.'), checks: unreadText(checks) })
    : tr('Settings on your hosts that differ from the security checklists in Wazuh. To show them, FlawForge needs a read-only login for the Wazuh API. Set it on the page Scanners, in the connection to Wazuh.')

/** Which hosts these are, for administrators. */
function UnreadHosts({ count }: { count: number }) {
  const { data, error } = useQuery(unreadChecksQuery)
  return (
    <div data-slot="unread" className="px-(--edge)">
      <More id="unread-hosts" title={count === 1 ? tr('The host that could not be read') : tr('The {count} hosts that could not be read', { count: num(count) })}>
        {error ? <ErrorText>{messageOf(error)}</ErrorText> : !data && <Quiet>{tr('Loading…')}</Quiet>}
        {data && (
          <ul className="grid gap-1 text-[13px]">
            {data.items.map((h) => (
              <li key={h.id} className="wrap-anywhere">
                <a className="font-semibold text-action hover:underline" href={linkTo('Host', { id: h.id })}>{h.name}</a>
                <span className="text-muted">{h.earlier ? tr(', with its earlier results') : tr(', no results')}</span>
              </li>
            ))}
            {data.total > data.items.length && <li className="text-muted">{rich('and {x1} more', { x1: num(data.total - data.items.length) })}</li>}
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
      <More id="accepted-settings" title={`${many(all.length, '{n} accepted setting', '{n} accepted settings')}${over ? tr(', {over} of them over', { over: num(over) }) : ''}`}>
        <ul className="grid gap-1 text-[13px]">
          {all.map((a) => (
            <li key={a.key} className="wrap-anywhere">
              <a className="font-semibold text-action hover:underline" href={linkTo('Configuration', { ...params, check: a.key })}>{shouldBe(a.title)}</a>
              <span className={a.over ? 'text-late' : 'text-muted'}>, {!a.until ? tr('no end date') : a.over ? tr('ended on {day}', { day: shortDate(a.until) }) : tr('until {expires}', { expires: shortDate(a.until) })}, {personOf(a)}: {a.reason}</span>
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
    ? tr('Nothing to show.')
    : !checks?.enabled
    ? tr('Not set up yet.')
    : checks.updated
      ? tr('All hosts follow their checklists.')
      : tr('The first reading from Wazuh has begun. The first hosts appear here in a few minutes.')
  return (
    <ListPage
      title={tr('Insecure settings')}
      about={wazuh ? about(checks) : tr('These settings come from Wazuh, which this installation does not use.')}
      hint={tr('Search setting, checklist or rule')}
      list={list}
      loose={['check']}
      none={none}
      above={<>
        {user.admin && !!checks?.unread && <UnreadHosts count={checks.unread} />}
        {accepted.length > 0 && <Accepted all={accepted} />}
      </>}
      filters={<BarFilter name="policy" label={tr('Checklist')} first={tr('All checklists')} options={policies.length > 1 ? policies.map((p) => [p.id, p.name] as const) : []} unusable={policies.length < 2 && (policies.length ? tr('There is only one checklist') : tr('There is no checklist yet'))} />}
    >
      <Table>
        <TableHead>
          <SortCell column="check" name={tr('Should be')} say={shouldBe} />
          <SortCell column="policy" name={tr('Checklist')} className="w-1/4 max-sm:hidden" />
          <SortCell column="failing" name={tr('Hosts to correct')} numeric className="w-23 sm:w-50" />
          <SortCell column="compliance" name={tr('Rule')} className="w-55 max-desk:hidden" />
        </TableHead>
        <tbody>
          {list.items.map((c) => {
            const compliance = (c.compliance ?? []).slice(0, 2).join(', ')
            return (
              <Row key={c.key} data-sca={c.key} onClick={() => go('Configuration', { ...params, check: c.key })}>
                <Cell>
                  <span className="flex min-w-0 items-baseline gap-2">
                    <RowButton data-cut title={c.title}>{shouldBe(c.title)}</RowButton>
                    {stays.has(c.key) && <small data-slot="accepted" className="shrink-0 rounded-xs bg-raised px-1.5 text-xs text-muted" title={stays.get(c.key)?.reason}>{tr('Accepted')}</small>}
                  </span>
                  <SecondLine title={c.policyName}>{c.policyName}</SecondLine>
                </Cell>
                <Cell data-cut className="text-muted max-sm:hidden" title={c.policyName}>{c.policyName}</Cell>
                <Cell numeric title={tr('Hosts checked with this list: {assessed}', { assessed: num(c.assessed) })}>
                  {num(c.hosts)}
                  <small className="ml-2 font-text text-xs whitespace-nowrap text-muted max-sm:block max-sm:ml-0">{rich('of {assessed} checked', { assessed: num(c.assessed) })}</small>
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
