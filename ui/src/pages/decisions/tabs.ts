import { tr } from '@/lang'
import type { PageName, Params } from '@/address'
import type { Summary } from '@/types'

interface Tab {
  page: PageName
  name: string
  count?: number
  what?: string
  /** The tab opens what its number counts. */
  params?: Params
  /** Why there is nothing behind it. It stays in sight. */
  off?: string
}
/** The decision lists are tabs of one page. */
export function decisionTabs({ approval, waiting, toApprove, expiring, mine, user, askExceptions, requests }: Summary, page: PageName) {
  const tabs: Tab[] = [
    { page: 'Exceptions', name: tr('Current') },
    { page: 'Rules', name: tr('Rules') },
    ...(user.teamReader ? [] : [{ page: 'Many' as const, name: tr('For many findings') }]),
    { page: 'Expiring', name: tr('Expiring'), count: expiring, what: tr('ending within 14 days') },
  ]
  tabs.push(
    { page: 'Approvals', name: tr('Approvals'), count: toApprove, what: tr('you can approve'), params: toApprove ? { approvable: 'yes' } : undefined, off: approval === 'off' && !waiting ? tr('No decision needs a second person. An administrator can change that under Settings, General') : undefined },
    { page: 'Mine', name: tr('My teams'), count: mine, what: tr('with past-due findings'), params: mine ? { work: 'overdue' } : undefined, off: user.groups?.length ? undefined : tr('You are in no owner team') },
    { page: 'Requests', name: tr('Requests'), count: requests, what: requests === 1 ? tr('request waits for an answer') : tr('requests wait for an answer'), off: askExceptions ? undefined : tr('Readers cannot request an exception. An administrator can turn that on under Settings, General') },
  )
  tabs.push({ page: 'Exceptions', name: tr('Audit log'), params: { history: 'yes' } })
  // Who is there already by a link gets the page, which says the same.
  return tabs.map((t) => (t.page === page ? { ...t, off: undefined } : t))
}
