import { tr } from '@/lang'
import { rich } from '@/rich'
import { CheckCheck } from 'lucide-react'
import { useState, type MouseEvent } from 'react'
import { changeCve } from '@/navigation'
import { dialog, type CvePanel } from '@/panels'
import { Button } from '@/parts/ui/button'
import { report } from '@/messages'
import { giveBack, take, whoText } from '@/taken'
import { keepKeyboard, useData } from '@/queries'
import { countKinds, countOf, countOfLevel } from '@/scanners'
import type { CveDetail, CveHost } from '@/types'
import { levelName, num } from '@/words'
import type { HostList } from './hostList'
import { whyNoReviewOf, whyNoTake } from '@/parts/whyOff'

const count = (hosts: CveHost[], level = '') => (level ? countOfLevel(hosts.length, countKinds(hosts), level) : countOf(hosts.length, countKinds(hosts)))

/** Who takes care of the hosts that are shown, or of those that are ticked, and one click to do it oneself or to stop. */
function TakeBar({ cve, list: { found, chosen } }: { cve: CveDetail; list: HostList }) {
  const data = useData()
  const { user } = data
  const about = chosen.size ? cve.hosts.filter((h) => chosen.has(h.id)) : found
  const mine = about.filter((h) => h.taken?.actor === user.actor)
  const who = whoText(about, user.actor)
  const ids = (hosts: CveHost[]) => (hosts.length === cve.hosts.length ? undefined : hosts.map((h) => h.id))
  const [busy, setBusy] = useState(false)
  // After the first click of a double click the other button can stand in the same place.
  const run = (e: MouseEvent, what: () => Promise<void>) => {
    if (busy || e.detail > 1) return
    setBusy(true)
    void keepKeyboard(what).catch(report).finally(() => setBusy(false))
  }
  const notMine = whyNoTake(data) ?? (mine.length ? undefined : tr('Nothing here is assigned to you'))
  const notTake = whyNoTake(data) ?? (!about.length ? tr('Nothing is listed') : mine.length === about.length ? tr('All of it is assigned to you') : undefined)
  return (
    <span data-slot="takebar" className="flex flex-wrap items-center gap-x-4 gap-y-1">
      {who && <span>{rich('Assigned to: {who}', { who })}</span>}
      <Button variant="link" data-action="take" disabled={!!notTake} title={notTake ?? tr('Shows others that you are working on it. Status and deadline do not change')} onClick={(e) => run(e, () => take(cve.id, ids(about)))}>
        {chosen.size ? tr('Assign selected to me') : tr('Assign to me')}
      </Button>
      <Button variant="link" data-action="giveback" disabled={!!notMine} title={notMine} onClick={(e) => run(e, () => giveBack(cve.id, ids(about)))}>{tr('Unassign me')}</Button>
    </span>
  )
}

/** How many hosts are listed and ticked, and what can be done with them. */
export function HostBar({ cve, opened, list }: { cve: CveDetail; opened: CvePanel; list: HostList }) {
  const data = useData()
  const { severity, all } = opened
  const { found, listed, inside, chosen } = list
  const off = whyNoReviewOf(data, cve)
  const notAll = off ?? (!found.length ? tr('Nothing is listed') : chosen.size === found.length ? tr('All of them are selected') : undefined)
  const everyHost = cve.hosts.length
  const fewer = listed.length < everyHost
  const level = severity != null && !all ? levelName(severity) : ''
  function showAll(yes: boolean) {
    changeCve({ ...opened, all: yes })
    document.getElementById('host-search')?.focus({ preventScroll: true })
  }
  return (
    <div data-slot="hostbar" className="flex min-h-12 flex-wrap items-center gap-x-4 gap-y-1 px-(--edge) py-2 text-muted">
      <span>
        {count(found, level)}
        {fewer && ' ' + tr('in this list')}
        {chosen.size > 0 && (
          <>
            , <strong className="font-semibold text-ink">{rich('{size} selected', { size: num(chosen.size) })}</strong>
          </>
        )}
      </span>
      {fewer && (
        <Button variant="link" data-action="showall" onClick={() => showAll(true)}>{rich('Show all {hosts}', { hosts: count(cve.hosts) })}</Button>
      )}
      {all && inside.length > 0 && inside.length < everyHost && (
        <Button variant="link" data-action="showlisted" onClick={() => showAll(false)}>{rich('Show only the {length} in this list', { length: num(inside.length) })}</Button>
      )}
      <Button variant="link" data-action="cpickall" disabled={!!notAll} title={notAll} onClick={() => list.tick(found.map((h) => h.id), true)}>{rich('Select all {found}', { found: count(found) })}</Button>
      <TakeBar cve={cve} list={list} />
      <Button variant="link" data-action="cpicknone" disabled={!chosen.size} title={chosen.size ? undefined : tr('Nothing is selected')} onClick={list.clear}>{tr('Clear selection')}</Button>
      <Button
        variant={chosen.size ? 'primary' : 'outline'}
        data-action="bulk"
        className="ml-auto"
        disabled={!!off || !chosen.size}
        title={off ?? (chosen.size ? tr('Decide on the selected hosts') : tr('Select hosts in the list first'))}
        onClick={() => dialog.set({ kind: 'review', cve, how: 'selection', hosts: cve.hosts.filter((h) => chosen.has(h.id)), rule: false })}
      >
        <CheckCheck />
        {tr('Review')}
      </Button>
    </div>
  )
}
