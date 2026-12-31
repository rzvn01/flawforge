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
    { page: 'Exceptions', name: 'Current' },
    { page: 'Rules', name: 'Rules' },
    ...(user.teamReader ? [] : [{ page: 'Many' as const, name: 'For many findings' }]),
    { page: 'Expiring', name: 'Expiring', count: expiring, what: 'ending within 14 days' },
  ]
  tabs.push(
    { page: 'Approvals', name: 'Approvals', count: toApprove, what: 'you can approve', params: toApprove ? { approvable: 'yes' } : undefined, off: approval === 'off' && !waiting ? 'No decision needs a second person. An administrator can change that under Settings, General' : undefined },
    { page: 'Mine', name: 'My teams', count: mine, what: 'with past-due findings', params: mine ? { work: 'overdue' } : undefined, off: user.groups?.length ? undefined : 'You are in no owner team' },
    { page: 'Requests', name: 'Requests', count: requests, what: requests === 1 ? 'request waits for an answer' : 'requests wait for an answer', off: askExceptions ? undefined : 'Readers cannot request an exception. An administrator can turn that on under Settings, General' },
  )
  tabs.push({ page: 'Exceptions', name: 'Audit log', params: { history: 'yes' } })
  // Who is there already by a link gets the page, which says the same.
  return tabs.map((t) => (t.page === page ? { ...t, off: undefined } : t))
}
