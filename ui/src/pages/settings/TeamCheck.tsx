import { rich } from '@/rich'
import { many, tr } from '@/lang'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import * as api from '@/api'
import { linkTo } from '@/address'
import { ErrorText } from '@/parts/ui/form'
import { Cell, HeadCell, Row, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { teamCheckQuery } from '@/queries'
import { listed } from '@/scanners'
import type { TeamCheck as Check } from '@/types'
import { messageOf, momentWithYear, num } from '@/words'

const firstOf = (names: string[], all: number) => (names.length < all ? tr('{x1} and {x2} more', { x1: names.join(', '), x2: num(all - names.length) }) : listed(names))

/** A value once it has not changed for a moment. */
function useSettled<Value>(value: Value) {
  const [settled, setSettled] = useState(value)
  const same = JSON.stringify(value) === JSON.stringify(settled)
  useEffect(() => {
    if (same) return
    const timer = setTimeout(() => setSettled(value), 300)
    return () => clearTimeout(timer)
  }, [value, same])
  return settled
}

/** Which rule gave which hosts to whom, as saved. Only somebody who knows the hosts can see that a rule is wrong. */
export function TeamCheck({ draft }: { draft?: Parameters<typeof api.teamDraft>[0] }) {
  const { data: saved, error: noAnswer } = useQuery(teamCheckQuery)
  // What is typed is asked about when the typing pauses.
  const asked = useSettled(draft)
  const { data: next, error: notNext } = useQuery({ queryKey: ['settings', 'teams', asked], queryFn: () => api.teamDraft(asked ?? { owners: {}, hostOwners: [] }), enabled: !!asked, placeholderData: keepPreviousData })
  const data = draft ? (next ?? saved) : saved
  const error = draft ? notNext : noAnswer
  return (
    <section data-slot="team-check" aria-label={tr('Who sees which hosts')} className="border-t py-4">
      <div className="px-(--edge)">
        <h2 className="text-base font-semibold">{tr('Who sees which hosts')}</h2>
        <p className="mt-0.5 mb-3 max-w-[110ch] text-muted">{rich('People limited to their own teams see only the hosts of these, and these rules decide which those are. Check them before you limit anyone: a wrong rule shows a host to the wrong people. {x1}', { x1: draft ? <strong className="font-medium text-warn">{tr('This is what the rules above would do. They are not saved yet.')}</strong> : tr('This is what the saved rules do now.') })}</p>
        <ErrorText>{error ? messageOf(error) : ''}</ErrorText>
      </div>
      {data && <Rules check={data} />}
      {!!saved?.moved.length && <Moved hosts={saved.moved} />}
    </section>
  )
}

/** Somebody who renames a host in Wazuh, or hands in a report with a group, decides who sees the host. */
const Moved = ({ hosts }: { hosts: Check['moved'] }) => (
  <div data-slot="moved-hosts" className="px-(--edge) pt-4">
    <h3 className="font-semibold">{tr('Hosts that changed their team without a change of the rules')}</h3>
    <p className="mt-0.5 mb-2 max-w-[110ch] text-muted">{tr('Wazuh or a report has given them another name or group. Look whether that is right. The audit trail has them too.')}</p>
    <ul className="grid gap-1.5">
      {hosts.map((h, i) => (
        <li key={i} className="wrap-anywhere">
          <strong className="font-medium">{h.host}</strong>: {h.note}
          <small className="block text-[13px] text-muted">{rich('{at}, by {by}', { at: momentWithYear(h.at), by: h.by })}</small>
        </li>
      ))}
    </ul>
  </div>
)

function Rules({ check: { rules, teams, without, first } }: { check: Check }) {
  return (
    <>
      <div className="border-y">
        <Table>
          <TableHead>
            <HeadCell>{tr('Rule')}</HeadCell>
            <HeadCell className="max-sm:hidden">{tr('Owner team')}</HeadCell>
            <HeadCell numeric className="w-22">{tr('Hosts')}</HeadCell>
            <HeadCell className="max-desk:hidden">{tr('First hosts')}</HeadCell>
          </TableHead>
          <tbody>
            {rules.map((r, i) => (
              <Row key={i} data-rule={r.match}>
                <Cell data-cut className="font-medium" title={r.match}>
                  {r.match}
                  <SecondLine title={r.name}>{r.name || tr('No such team')}</SecondLine>
                </Cell>
                <Cell data-cut className="max-sm:hidden" title={r.name}>{r.name || <span className="text-warn">{tr('No such team any more')}</span>}</Cell>
                <Cell numeric title={r.also ? many(r.also, 'It fits {n} more host too, but a rule before it decides there', 'It fits {n} more hosts too, but a rule before it decides there') : undefined}>{num(r.hosts)}</Cell>
                <Cell data-cut className="max-desk:hidden" title={r.first.join(', ')}>
                  {r.reported > 0 && <span className="text-warn">{rich('{reported} known from reports only.', { reported: num(r.reported) })}{' '}</span>}
                  {r.hosts ? firstOf(r.first, r.hosts) : r.also ? tr('None: a rule before it decides for all {also}', { also: num(r.also) }) : r.match && !r.match.includes('*') ? tr('None: no host or group has exactly this name. Did you mean {match}*?', { match: r.match }) : tr('None')}
                </Cell>
              </Row>
            ))}
            <Row data-rule="">
              <Cell className="font-medium">{rich('No rule fits<link>No team</link>', { link: (text) => <SecondLine title={tr('No team')}>{text}</SecondLine> })}</Cell>
              <Cell className="max-sm:hidden">{tr('None, so no team sees them')}</Cell>
              <Cell numeric>
                {without ? <a className="text-action underline underline-offset-3" href={linkTo('Hosts', { team: 'none' })}>{num(without)}</a> : 0}
              </Cell>
              <Cell data-cut className="max-desk:hidden" title={first.join(', ')}>{without ? firstOf(first, without) : tr('None')}</Cell>
            </Row>
          </tbody>
        </Table>
      </div>
      {teams.length > 0 && (
        <p className="px-(--edge) pt-3 text-muted">{rich('All hosts of a team: {x1}', { x1: teams.map((t, i) => (
            <span key={t.id}>
              {i > 0 && ', '}
              <a className="text-action underline underline-offset-3" href={linkTo('Hosts', { team: t.id })}>{t.name}</a> ({num(t.hosts)})
            </span>
          )) })}</p>
      )}
    </>
  )
}
