import { rich } from '@/rich'
import { many, tr } from '@/lang'
import { useQuery, useSuspenseQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { linkTo } from '@/address'
import * as api from '@/api'
import { connectionState } from '@/connections'
import { cn } from '@/lib/cn'
import { notify, report } from '@/messages'
import { dialog } from '@/panels'
import { Button } from '@/parts/ui/button'
import { whyNotAdmin } from '@/parts/whyOff'
import { Cell, HeadCell, Row, RowBelow, SecondLine, Table, TableHead, WideCell } from '@/parts/ui/table'
import { client, connectionsQuery, refresh, syncQuery, useData } from '@/queries'
import { startSync } from '@/sync'
import type { CheckResult, Connection, Connections as All } from '@/types'
import { noListsText } from '@/unreported'
import { lately, momentWithYear, num, plural } from '@/words'

/** Everything that FlawForge reads by itself, one row for each. */
export function Connections({ admin }: { admin: boolean }) {
  const { data } = useSuspenseQuery(connectionsQuery)
  // While something is read, its row says so until it is done.
  useQuery({ ...connectionsQuery, meta: undefined, refetchInterval: ({ state }) => (state.data?.items.some((c) => c.running || c.state === 'new') ? 3000 : false) })
  // What was read is in the other lists of the page too.
  const read = data.items.map((c) => c.id + ' ' + (c.good ?? '')).join('\n')
  const before = useRef(read)
  useEffect(() => {
    if (before.current === read) return
    before.current = read
    void refresh().catch(() => undefined)
  }, [read])
  const { items: connections, editing } = data
  return (
    <section data-slot="connections" aria-labelledby="connections-title" className="shrink-0 border-t">
      <h2 id="connections-title" className="px-(--edge) pt-3 pb-1 text-base font-semibold">{tr('Connections')}</h2>
      {connections.length ? (
        <Table>
          <TableHead>
            <HeadCell>{tr('Name')}</HeadCell>
            <HeadCell className="w-44 max-desk:hidden">{tr('Kind')}</HeadCell>
            {admin && <HeadCell className="w-56 max-wide:hidden">{tr('Host')}</HeadCell>}
            <HeadCell className="w-58 max-sm:hidden">{tr('State')}</HeadCell>
            <HeadCell className="w-32 max-desk:hidden">{tr('Last read')}</HeadCell>
            <HeadCell className="w-32 max-wide:hidden">{tr('Next read')}</HeadCell>
            <HeadCell numeric className="w-18 sm:w-20">{tr('Assets')}</HeadCell>
            <HeadCell numeric className="w-26 sm:w-30">{tr('Findings')}</HeadCell>
          </TableHead>
          <tbody>
            {connections.map((c) => (
              <ConnectionRow key={c.id} connection={c} admin={admin} all={data} />
            ))}
          </tbody>
        </Table>
      ) : (
        <p className="px-(--edge) pb-3 text-muted">{rich('FlawForge reads no scanner by itself yet.{x1}', { x1: editing.may && ' ' + tr('Add a connection to one, or upload reports.') })}</p>
      )}
      {!editing.on && editing.ignored > 0 && (
        <p data-slot="editing-off" className="border-t px-(--edge) py-2 text-[13px] text-warn">{many(editing.ignored, 'Changes on this page are switched off by the configuration of the server. What was changed here for one connection is ignored.', 'Changes on this page are switched off by the configuration of the server. What was changed here for {n} connections is ignored.')}</p>
      )}
    </section>
  )
}

function ConnectionRow({ connection: c, admin, all }: { connection: Connection; admin: boolean; all: All }) {
  const [checked, setChecked] = useState<CheckResult | 'running' | null>(null)
  const { text, bad, quiet } = connectionState(c)
  const { live, user, demo } = useData()
  const wazuh = c.id === 'wazuh' // the one in the configuration; others are connections like the rest
  const server = c.kind === 'wazuh'
  const runs = c.state !== 'paused' && c.state !== 'vanished' && c.state !== 'ignored' && c.state !== 'unreadable'
  const notes = notesOf(c, admin)
  const last = c.good ? lately(c.good) : '–'
  async function check() {
    setChecked('running')
    try {
      setChecked(await api.checkConnection(c.id))
    } catch (e) {
      setChecked(null)
      report(e)
    }
  }
  async function fetchNow() {
    try {
      if (wazuh) return await startSync()
      await api.fetchConnection(c.id)
      notify(tr('{name} is being read', { name: c.name }))
      await Promise.all([client.invalidateQueries({ queryKey: connectionsQuery.queryKey }), client.invalidateQueries({ queryKey: syncQuery.queryKey })])
    } catch (e) {
      report(e)
    }
  }
  async function confirm(sort: string) {
    try {
      await api.confirmDoubt(c.id, sort)
      notify(tr('Confirmed. {name} is being read', { name: c.name }))
      await Promise.all([client.invalidateQueries({ queryKey: connectionsQuery.queryKey }), client.invalidateQueries({ queryKey: syncQuery.queryKey })])
    } catch (e) {
      report(e)
    }
  }
  const doubts = c.doubts ?? []
  const off = whyNotAdmin({ user, demo }, tr('change or read a connection')) ?? (live ? undefined : tr('This is off in the demo'))
  const notRead = off ?? (runs ? undefined : c.state === 'paused' ? tr('It is paused') : tr('It cannot be read as it is now'))
  return (
    <>
      <Row data-connection={c.id} data-state={c.state} className="[&>td]:border-b-0">
        <Cell className="font-semibold">
          <span data-cut className="block truncate" title={c.name}>{c.name}</span>
          <SecondLine title={`${c.title}, ${text}`} className={cn(bad && 'text-late')}>{text}</SecondLine>
        </Cell>
        <Cell data-cut className="max-desk:hidden" title={c.title}>{c.title}</Cell>
        {admin && <Cell data-cut className="text-muted max-wide:hidden" title={c.host}>{c.host || '–'}</Cell>}
        <Cell data-cut className={cn('max-sm:hidden', bad && 'text-late', quiet && 'text-muted')} title={text}>{text}</Cell>
        <Cell value={c.good ?? ''} className="max-desk:hidden" title={c.good && momentWithYear(c.good)}>{last}</Cell>
        <Cell value={(runs && c.next) || ''} className="text-muted max-wide:hidden" title={c.next && momentWithYear(c.next)}>{runs && c.next ? lately(c.next) : '–'}</Cell>
        <Cell numeric>{c.assets && !server ? <a className="hover:text-action hover:underline" href={linkTo('Reported', { connection: c.id })}>{num(c.assets)}</a> : num(c.assets)}</Cell>
        <Cell numeric>{wazuh && c.findings ? <a className="hover:text-action hover:underline" href={linkTo('Vulnerabilities', { state: '', scanner: 'Wazuh' })}>{num(c.findings)}</a> : num(c.findings)}</Cell>
      </Row>
      <RowBelow data-notes={c.id}>
        <WideCell className="pb-2.5 text-[13px]">
          <div className="grid gap-1">
            {notes.map((n) => (
              <p key={n.text} className={n.bad ? 'text-late' : 'text-muted'}>{n.text}</p>
            ))}
            {doubts.map((d) => (
              <p key={d.sort} data-doubt={d.sort} className="text-muted">
                {d.text}{' '}
                <Button variant="link" className="text-[13px]" data-confirm={d.sort} disabled={!!notRead} title={notRead} aria-label={tr('Confirm for {name}: {text}', { name: c.name, text: d.text })} onClick={() => void confirm(d.sort)}>
                  {tr('Confirm')}
                </Button>
              </p>
            ))}
            {checked && <CheckText result={checked} />}
            <p className="flex flex-wrap gap-x-4 gap-y-1">
              <Button variant="link" className="text-[13px]" data-fetch={c.id} disabled={!!notRead} title={notRead} aria-disabled={c.running || undefined} aria-label={tr('Fetch now from {name}', { name: c.name })} onClick={() => c.running || void fetchNow()}>
                {c.running ? tr('Being read') : tr('Fetch now')}
              </Button>
              {/* The one of the configuration has no settings here. */}
              {!wazuh && (
                <Button variant="link" className="text-[13px]" data-check={c.id} disabled={!!notRead} title={notRead} aria-label={tr('Check the connection {name}', { name: c.name })} onClick={() => void check()}>
                  {tr('Check the connection')}
                </Button>
              )}
              {!wazuh && (
                <Button variant="link" className="text-[13px]" data-edit={c.id} disabled={!!off} title={off} aria-label={`${all.editing.may ? tr('Change#verb') : tr('Show')} ${c.name}`} onClick={() => dialog.set({ kind: 'connection', id: c.id })}>
                  {all.editing.may ? tr('Change#verb') : tr('Show')}
                </Button>
              )}
            </p>
          </div>
        </WideCell>
      </RowBelow>
    </>
  )
}

export function CheckText({ result }: { result: CheckResult | 'running' }) {
  if (result === 'running') return <p role="status" className="text-muted">{tr('Checking the connection…')}</p>
  return (
    <p role="status" data-slot="checked" data-works={result.works} className={result.works ? 'text-ok' : 'text-late'}>
      {result.text}{result.do && <span className="text-ink"> {result.do}</span>}
    </p>
  )
}

/** What a source does not list any more. Only a cluster says what runs; the others have a list of images or of projects. */
export function leftText({ kind, stopped }: Pick<Connection, 'kind' | 'stopped'>) {
  if (kind === 'trivy-operator') return many(stopped, '{n} image no longer runs there.', '{n} images no longer run there.')
  if (kind === 'dependency-track') return many(stopped, '{n} project is no longer listed there.', '{n} projects are no longer listed there.')
  return many(stopped, '{n} image is no longer listed there.', '{n} images are no longer listed there.')
}

/** What somebody should know about a connection, the most important first. */
function notesOf(c: Connection, admin: boolean) {
  const notes: { text: string; bad?: boolean }[] = []
  if (c.problem) notes.push({ text: [c.problem, admin && c.do].filter(Boolean).join(' '), bad: true })
  if (c.problem && c.assets > 0 && c.id !== 'wazuh') notes.push({ text: tr('Its findings stay as they were read last. Nothing counts as fixed meanwhile.') })
  if (c.noLists) notes.push({ text: noListsText(admin, c.listsWhy), bad: true })
  if (c.unread?.length) notes.push({ text: tr('Not readable: {x1}', { x1: c.unread.join('; ') }), bad: true })
  if (c.badCount) notes.push({ text: many(c.badCount, '{n} report could not be imported: {x1}', '{n} reports could not be imported: {x1}', { x1: (c.bad ?? []).join('; ') }), bad: true })
  if (c.stopped) notes.push({ text: many(c.stopped, '{c} It leaves after {days}, and its findings do not count as fixed.', '{c} They leave after {days}, and their findings do not count as fixed.', { c: leftText(c), days: plural(c.goneDays ?? 3, 'day') }) })
  if (c.version) notes.push({ text: c.version + '.' })
  if (c.note) notes.push({ text: c.note })
  if (c.state === 'vanished') notes.push({ text: c.kind === 'wazuh' ? tr('Its hosts stay as they were read last. Remove it here to let them go, or put it back into the configuration.') : tr('Its changes from this page are kept, but do nothing.') })
  if (admin && c.configured && c.changed > 0) notes.push({ text: many(c.changed, 'Set by the configuration of the server, with {n} change from this page.', 'Set by the configuration of the server, with {n} changes from this page.') })
  return notes
}
