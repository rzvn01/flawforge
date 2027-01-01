import { many, tr } from '@/lang'
import { useSuspenseQuery } from '@tanstack/react-query'
import { useState } from 'react'
import * as api from '@/api'
import { cn } from '@/lib/cn'
import { report } from '@/messages'
import { CheckText } from '@/pages/scanners/Connections'
import { dialog } from '@/panels'
import { Button } from '@/parts/ui/button'
import { switchedOff } from '@/parts/whyOff'
import { Cell, HeadCell, Row, RowBelow, SecondLine, Table, TableHead, WideCell } from '@/parts/ui/table'
import { client, ticketSystemsQuery, useData } from '@/queries'
import type { CheckResult, TicketSystem } from '@/types'
import { lately, momentWithYear } from '@/words'

const states: Record<TicketSystem['state'], string> = { ok: tr('In use'), problem: tr('Does not work'), paused: tr('Paused'), waits: tr('Waits for you'), vanished: tr('No longer in the configuration'), unreadable: tr('Cannot be read'), ignored: tr('Ignored: only the configuration counts') }

/** The systems that tickets go to. They are set up like the connections to scanners. */
export function TicketSystems() {
  const { data } = useSuspenseQuery(ticketSystemsQuery)
  const { live } = useData()
  const { items, editing } = data
  return (
    <section data-slot="ticket-systems" className="border-t py-4">
      <div className="px-(--edge)">
        <h2 className="text-base font-semibold">{tr('Ticket systems')}</h2>
        <p className="mt-0.5 mb-3 max-w-[110ch] text-muted">
          {tr('Where tickets for a CVE or for an update go. FlawForge creates them and reads whether they are closed. It never closes one, and a closed ticket does not count as fixed.')}
        </p>
        {!editing.on && editing.ignored > 0 && (
          <p className="mb-3 text-[13px] text-warn">{many(editing.ignored, 'Changes on this page are switched off by the configuration of the server. {n} is ignored.', 'Changes on this page are switched off by the configuration of the server. {n} are ignored.')}</p>
        )}
        {!live && <p className="mb-3 text-muted">{demoText}.</p>}
      </div>
      {items.length > 0 && (
        <div className="border-t">
          <Table>
            <TableHead>
              <HeadCell>{tr('Name')}</HeadCell>
              <HeadCell className="w-40 max-desk:hidden">{tr('Kind')}</HeadCell>
              <HeadCell className="w-64 max-wide:hidden">{tr('Host')}</HeadCell>
              <HeadCell className="w-64 max-sm:hidden">{tr('Teams')}</HeadCell>
              <HeadCell className="w-52 max-sm:hidden">{tr('State')}</HeadCell>
              <HeadCell className="w-32 max-desk:hidden">{tr('Last answer')}</HeadCell>
            </TableHead>
            <tbody>
              {items.map((s) => (
                <SystemRow key={s.id} system={s} live={live} may={editing.may} />
              ))}
            </tbody>
          </Table>
        </div>
      )}
      {!items.length && <p className="px-(--edge) text-muted">{tr('No ticket system is set up yet.')}</p>}
      <div className="px-(--edge) pt-3">
        <Button data-action="addsystem" disabled={!editing.may} title={editing.may ? undefined : live ? switchedOff : demoText} onClick={() => dialog.set({ kind: 'connection', to: 'ticket-systems' })}>{tr('Add a ticket system')}</Button>
      </div>
    </section>
  )
}

const demoText = tr('Ticket systems cannot be changed in the demo')
function SystemRow({ system: s, live, may }: { system: TicketSystem; live: boolean; may: boolean }) {
  const { owners } = useData()
  const [checked, setChecked] = useState<CheckResult | 'running' | null>(null)
  const teams = s.teams.map((id) => owners.find((o) => o.id === id)?.name ?? id).join(', ') || tr('All others')
  const text = states[s.state]
  const bad = s.state === 'problem' || s.state === 'waits' || s.state === 'vanished' || s.state === 'unreadable'
  const runs = s.state === 'ok' || s.state === 'problem' || s.state === 'waits'
  const notes = [
    s.problem && { text: [s.problem, s.do].filter(Boolean).join(' '), bad: true },
    !s.reads && s.state === 'ok' && { text: tr('It cannot be read, so FlawForge does not know which tickets are closed.') },
    s.configured && s.changed > 0 && { text: many(s.changed, 'Set by the configuration of the server, with {n} change from this page.', 'Set by the configuration of the server, with {n} changes from this page.') },
  ].filter((n) => !!n)
  async function check() {
    setChecked('running')
    try {
      setChecked(await api.checkConnection(s.id, {}, 'ticket-systems'))
      await client.invalidateQueries({ queryKey: ticketSystemsQuery.queryKey })
    } catch (e) {
      setChecked(null)
      report(e)
    }
  }
  const off = live ? undefined : demoText
  const notCheck = off ?? (runs ? undefined : s.state === 'paused' ? tr('It is paused') : tr('It cannot be read as it is now'))
  return (
    <>
      <Row data-system={s.id} data-state={s.state} className="[&>td]:border-b-0">
        <Cell className="font-semibold">
          <span data-cut className="block truncate" title={s.name}>{s.name}</span>
          <SecondLine title={`${s.title}, ${text}`} className={cn(bad && 'text-late')}>{s.title}, {text}</SecondLine>
        </Cell>
        <Cell data-cut className="max-desk:hidden" title={s.title}>{s.title}</Cell>
        <Cell data-cut className="text-muted max-wide:hidden" title={s.host}>{s.host ?? '–'}</Cell>
        <Cell data-cut className="max-sm:hidden" title={teams}>{teams}</Cell>
        <Cell data-cut className={cn('max-sm:hidden', bad && 'text-late')} title={text}>{text}</Cell>
        <Cell value={s.good ?? ''} className="max-desk:hidden" title={s.good && momentWithYear(s.good)}>{s.good ? lately(s.good) : '–'}</Cell>
      </Row>
      <RowBelow data-notes={s.id}>
        <WideCell className="pb-2.5 text-[13px]">
          <div className="grid gap-1">
            {notes.map((n) => (
              <p key={n.text} className={n.bad ? 'text-late' : 'text-muted'}>{n.text}</p>
            ))}
            {checked && <CheckText result={checked} />}
            <p className="flex flex-wrap gap-x-4 gap-y-1">
              <Button variant="link" className="text-[13px]" data-check={s.id} disabled={!!notCheck} title={notCheck} aria-label={tr('Check the connection {name}', { name: s.name })} onClick={() => void check()}>{tr('Check the connection')}</Button>
              <Button variant="link" className="text-[13px]" data-edit={s.id} disabled={!!off} title={off} aria-label={`${may ? tr('Change#verb') : tr('Show')} ${s.name}`} onClick={() => dialog.set({ kind: 'connection', id: s.id, to: 'ticket-systems' })}>
                {may ? tr('Change#verb') : tr('Show')}
              </Button>
            </p>
          </div>
        </WideCell>
      </RowBelow>
    </>
  )
}
