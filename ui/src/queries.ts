// Everything that comes from the server goes through this cache: what is there already is not asked for again, and
// an older answer never replaces a newer one, because every set of filters has a place of its own.
import { tr } from '@/lang'
import { QueryClient, queryOptions, useIsFetching } from '@tanstack/react-query'
import { createContext, use } from 'react'
import * as api from './api'
import type { Address, Params } from './address'
import { placeOfKeyboard } from '@/lib/keyboard'
import { createStore, useStore } from '@/lib/store'
import { notify, notifyFailed, report, type Action } from './messages'
import { takeTypedNow } from './filters'
import { closeCve, mayLeaveCve, pushCve, where } from './navigation'
import { cvePanel, dialog, type CvePanel } from './panels'
import type { ListKind, Summary } from './types'
import { messageOf } from './words'

/** Half a minute: Back and a second look are instant, and a colleague's decision is still seen soon. */
const keep = 30_000
export const client = new QueryClient({
  defaultOptions: {
    queries: {
      // What is on screen belongs to one inventory, so nothing is read again on its own: see src/sync.ts.
      staleTime: Infinity,
      gcTime: keep,
      // The page changes when somebody does something, not by itself under the hand.
      refetchOnWindowFocus: false,
      refetchOnReconnect: false,
      retry: false,
      // Without this a request waits in silence while the computer is offline, and a decision is saved later unseen.
      networkMode: 'always',
    },
    mutations: { networkMode: 'always' },
  },
})
/** Whether this form is on its way. The second click of a double click comes before the form is drawn again, so the cache is asked. */
export const isSending = (form: string) => client.isMutating({ mutationKey: [form] }) > 0

/** Marks what a page is made of: while it is on its way, the page shows that it is busy. */
const page = { page: true }
export function useBusy() {
  const fetching = useIsFetching({ predicate: (q) => q.meta?.page === true }) > 0
  return !useStore(quiet) && fetching
}
/** Reading that nobody asked for: the page does not look busy. */
const quiet = createStore(false)
async function quietly(read: () => Promise<void>) {
  quiet.set(true)
  await read().finally(() => quiet.set(false))
}

export const summaryQuery = queryOptions({ queryKey: ['summary'], queryFn: api.summary, meta: page })
export const syncQuery = queryOptions({ queryKey: ['sync'], queryFn: api.syncState })
export const viewsQuery = queryOptions({ queryKey: ['views'], queryFn: api.views, staleTime: Infinity, gcTime: Infinity })
/** The filters of the list for which only the server knows which hosts of a CVE pass: its package can have another name on each. */
function narrowOf({ page, params }: Pick<Address, 'page' | 'params'>) {
  if (page !== 'Vulnerabilities') return {}
  const names = ['q', 'pkg', 'fix', 'system', ...(params.update || params.unfixed ? ['update', 'unfixed', 'take', 'first', 'of', 'find', 'risk', 'kind', 'versions', 'group', 'team', 'critical', 'window'] : [])]
  return Object.fromEntries(names.flatMap((name) => (params[name] ? [[name, params[name]]] : []))) as Record<string, string>
}
export const detailQuery = (id: string, address: Pick<Address, 'page' | 'params'> = where.get()) =>
  queryOptions({ queryKey: ['detail', id, narrowOf(address)], queryFn: () => api.detail(id, narrowOf(address)), meta: page })
export const whyQuery = (id: string, host: string) => queryOptions({ queryKey: ['why', id, host], queryFn: () => api.whyHere(id, host), staleTime: keep })
export const infoQuery = (id: string) => queryOptions({ queryKey: ['info', id], queryFn: () => api.cveInfo(id) })
export const cveChangesQuery = (id: string) => queryOptions({ queryKey: ['changes', 'cve', id], queryFn: () => api.cveChanges(id) })
export const commentsQuery = (id: string) => queryOptions({ queryKey: ['comments', id], queryFn: () => api.comments(id), staleTime: keep })
/** After a new one, wherever tickets are listed. */
export const newTickets = () => client.invalidateQueries({ predicate: ({ queryKey: [kind, list] }) => kind === 'tickets' || (kind === 'list' && list === 'tickets') })
export const stepTicketsQuery = (update: string) => queryOptions({ queryKey: ['tickets', 'step', update], queryFn: () => api.stepTickets(update), staleTime: keep })
export const ticketsQuery = (id: string) => queryOptions({ queryKey: ['tickets', id], queryFn: () => api.tickets(id), staleTime: keep })

export const hostQuery = (id: string) => queryOptions({ queryKey: ['host', id], queryFn: () => api.host(id), meta: page })
export const hostInstalledQuery = (id: string) => queryOptions({ queryKey: ['installed', id], queryFn: () => api.hostInstalled(id) })
export const hostChangesQuery = (id: string) => queryOptions({ queryKey: ['changes', 'host', id], queryFn: () => api.hostChanges(id) })
export const hostReportChangesQuery = (id: string) => queryOptions({ queryKey: ['changes', 'reports', id], queryFn: () => api.hostReportChanges(id) })
export const changesQuery = (days: number, team?: string) => queryOptions({ queryKey: ['changes', 'days', days, team], queryFn: () => api.remediation(days, team) })
export const acceptedChecksQuery = queryOptions({ queryKey: ['checks', 'accepted'], queryFn: api.acceptedChecks })
export const everyChangeQuery = ({ params, number, rows }: ListRequest) =>
  queryOptions({ queryKey: ['changes', 'list', params, number, rows], queryFn: () => readPages((offset, limit) => api.everyChange(given(params), offset, limit), number, rows), meta: page })
export const reportQuery = (query: Record<string, string>) => queryOptions({ queryKey: ['report', query], queryFn: () => api.comparison(query), meta: page })
export const requestsQuery = ({ number, rows }: ListRequest) => queryOptions({ queryKey: ['requests', number, rows], queryFn: () => readPages(api.requests, number, rows), meta: page })
export const setQuery = (id: string) => queryOptions({ queryKey: ['set', id], queryFn: () => api.set(id), meta: page })
/** To choose from while somebody types: those with the most that awaits review. */
export const packageNamesQuery = queryOptions({ queryKey: ['packages', 'names'], queryFn: () => api.list('packages', { sort: 'pending' }, 0, 500).then((l) => l.items.map((p) => p.pkg)), staleTime: keep })
export const teamsQuery = queryOptions({ queryKey: ['teams'], queryFn: api.teams, meta: page })
export const teamQuery = (id: string) => queryOptions({ queryKey: ['team', id], queryFn: () => api.team(id), meta: page })
export const planQuery = (plan: Record<string, string>) => queryOptions({ queryKey: ['plan', plan], queryFn: () => api.plan(plan), meta: page })
export const planStepQuery = (plan: Record<string, string>, update: string) => queryOptions({ queryKey: ['planstep', plan, update], queryFn: () => api.planHosts({ ...plan, update }) })
export const aboutQuery = queryOptions({ queryKey: ['about'], queryFn: api.about, meta: page })
export const sourcesQuery = queryOptions({ queryKey: ['scanners'], queryFn: api.scanners, meta: page })
export const connectionsQuery = queryOptions({ queryKey: ['connections'], queryFn: api.connections, meta: page })
export const unreadChecksQuery = queryOptions({ queryKey: ['checks', 'unread'], queryFn: api.unreadChecks, staleTime: 0 })
export const ticketSystemsQuery = queryOptions({ queryKey: ['ticket-systems'], queryFn: api.ticketSystems, meta: page })
export const connectionQuery = (id: string, to: api.ConnectionsTo = 'connections') => queryOptions({ queryKey: ['connection', to, id], queryFn: () => api.connectionDetail(id, to), staleTime: 0, gcTime: 0 })
export const reportsQuery = ({ params, number, rows }: ListRequest) =>
  queryOptions({ queryKey: ['assets', params, number, rows], queryFn: () => readPages((offset, limit) => api.assets(given(params), offset, limit), number, rows), meta: page })
export const lookQuery = queryOptions({ queryKey: ['look'], queryFn: api.look, staleTime: keep })
export const settingsQuery = queryOptions({ queryKey: ['settings'], queryFn: api.settings, meta: page })
export const teamCheckQuery = queryOptions({ queryKey: ['settings', 'teams'], queryFn: api.teamCheck, staleTime: 0 })
export const tokensQuery = queryOptions({ queryKey: ['tokens'], queryFn: api.tokens, staleTime: keep })
export const usersQuery = queryOptions({ queryKey: ['users'], queryFn: api.users, staleTime: keep })

interface ListRequest {
  params: Params
  number: number
  rows: number
}
export const listQuery = <Kind extends ListKind>(kind: Kind, { params, number, rows }: ListRequest) =>
  queryOptions({ queryKey: ['list', kind, params, number, rows], queryFn: () => readList(kind, { params, number, rows }), meta: page })
/** What is open over a list is no filter of it. */
const given = (params: Params) => Object.fromEntries(Object.entries(params).flatMap(([name, value]) => (name === 'check' ? [] : [[name, value ?? '']])))
const readList = <Kind extends ListKind>(kind: Kind, { params, number, rows }: ListRequest) => readPages((offset, limit) => api.list(kind, given(params), offset, limit), number, rows)
/** A page past the end (its rows were reviewed, or the link is old) gives the last page. */
async function readPages<Answer extends { total: number }>(ask: (offset: number, limit: number) => Promise<Answer>, number: number, rows: number) {
  const read = (n: number) => ask((n - 1) * rows, rows)
  const list = await read(number)
  const last = Math.max(1, Math.ceil(list.total / rows))
  return number <= last ? { ...list, number } : { ...(await read(last)), number: last }
}

const Data = createContext<Summary | null>(null)
export const DataProvider = Data.Provider
/** The figures and settings that every page needs. */
export function useData() {
  const data = use(Data)
  if (!data) throw Error(tr('The summary is not loaded yet'))
  return data
}

/** A CVE is always read again when it is opened, because decisions are made on it. */
let asked = 0
export async function openCve(id: string, severity: number | null = null) {
  // Beside the list, another one can be open with a comment that is not sent.
  if (cvePanel.get() && !(await mayLeaveCve())) return
  const mine = ++asked
  try {
    await client.query({ ...detailQuery(id), staleTime: 0 })
    if (mine !== asked) return
    takeTypedNow()
    pushCve({ id, severity, all: false })
  } catch (e) {
    if (mine === asked) report(e)
  }
}
/** The address names a CVE, after a reload, with Forward or in a link; without one the panel closes. */
export async function showCve(cve: CvePanel | null) {
  const mine = ++asked
  if (!cve) return cvePanel.set(null)
  try {
    await client.query({ ...detailQuery(cve.id), staleTime: 0 })
    if (mine === asked) cvePanel.set(cve)
  } catch (e) {
    if (mine !== asked) return
    // After a restart the page waits for the inventory, and so does the CVE.
    if (e instanceof api.StartingError) return void setTimeout(() => mine === asked && void showCve(cve), 8000)
    closeCve()
    report(e)
  }
}
export async function openCheck(key: string) {
  try {
    dialog.set({ kind: 'check', check: await api.check(key) })
  } catch (e) {
    report(e)
  }
}
/** Answers about the inventory and the decisions on it. */
export const ofInventory = ({ queryKey: [kind] }: { queryKey: readonly unknown[] }) => !['views', 'info', 'sync', 'file'].includes(String(kind))
/** Forgets what is not on screen and was read before that time. What is still on its way stays. */
const forget = (before: number) => client.removeQueries({ type: 'inactive', fetchStatus: 'idle', predicate: (q) => ofInventory(q) && q.state.dataUpdatedAt < before })
export const forgetOld = () => forget(Date.now() - keep)
/** After a change: what is on screen is read again and changes in place; the rest is forgotten. */
export async function refresh() {
  forget(Infinity)
  // The summary first: what is on the page may be newer than the revision that its changes are sent with, but never older.
  const before = client.getQueryData(summaryQuery.queryKey)?.updated
  const isSummary = ({ queryKey }: { queryKey: readonly unknown[] }) => queryKey[0] === summaryQuery.queryKey[0]
  await client.invalidateQueries({ predicate: isSummary }, { throwOnError: true })
  await client.invalidateQueries({ predicate: (q) => ofInventory(q) && !isSummary(q) }, { throwOnError: true })
  // What the scanners say about a CVE can take seconds, so nothing waits for it, and only new data can change it.
  if (client.getQueryData(summaryQuery.queryKey)?.updated !== before) void client.invalidateQueries({ queryKey: ['info'] })
}
/** The own copy of the public demo is gone: everything is read again, also what only this person has. */
export async function startFresh() {
  await Promise.all([refresh(), client.invalidateQueries({ queryKey: viewsQuery.queryKey })])
}
/**
 * Looks for what colleagues decided meanwhile. With another page (`all`) the page is read again when there is something;
 * from time to time only the figures of the menu and of Overview follow, so that no list moves under the hand.
 */
export async function lookAgain(all: boolean) {
  const { queryKey } = summaryQuery
  const before = client.getQueryState(queryKey)
  if (!before?.data || Date.now() - before.dataUpdatedAt < 1000) return
  const now = await api.summary()
  // Something was saved and read again meanwhile: that is newer than this answer.
  const current = client.getQueryState(queryKey)
  if (current?.dataUpdatedAt !== before.dataUpdatedAt || current.fetchStatus !== 'idle') return
  // New data from Wazuh, and a pause, are for src/sync.ts to show.
  const { revision, taken, updated, stale, demo } = before.data
  if (demo?.copy && now.demo?.copy !== demo.copy) return quietly(refresh)
  const same = now.updated === updated && now.stale === stale
  const news = now.revision !== revision || now.taken !== taken
  if (all && !(same && !news)) return quietly(refresh)
  if (!same) return
  // The page stays, and so does the revision that its changes are sent with: the server refuses them if a colleague was faster.
  client.setQueryData(queryKey, { ...now, revision, taken })
  if (news) client.removeQueries({ type: 'inactive', fetchStatus: 'idle', predicate: ofInventory })
}
/**
 * Saves something that the server refuses when something was decided about the same findings, because the page may show an
 * older state. Then the page is read again under the form, and the form can be saved as it is.
 */
export async function onCurrent<Answer>(change: Promise<Answer>) {
  try {
    return await change
  } catch (e) {
    if (!(e instanceof api.ConflictError)) throw e
    try {
      await refresh()
    } catch {
      throw Error(tr('Something changed meanwhile, and the page could not be read again. Reload it, then look at it once more.'))
    }
    // The server does not say who it was.
    throw Error(e.message.startsWith(tr('Already changed')) ? tr('Someone saved another decision about the same findings meanwhile. The list is up to date now: look at it again, then save.') : e.message)
  }
}
/** What just changed is on screen: answers reach the components in a timer of their own, which was set before this one. */
export const drawn = () => new Promise((done) => setTimeout(done))
/** For a change that takes the control away that holds the keyboard: it goes on to what is in its place. */
export async function keepKeyboard<Answer>(change: () => Promise<Answer>) {
  // A question that was answered gives the keyboard back first.
  await drawn()
  const back = placeOfKeyboard()
  const answer = await change()
  await drawn()
  back()
  return answer
}
/**
 * After a change was saved: read again, give the keyboard back to where it was, and say what happened. When reading
 * again fails, that is said instead: the change itself is saved, and its page still shows the older state.
 */
export async function refreshAndTell(text: string, action?: Action) {
  // The dialog that saved is gone first, and its keyboard is back on the row it was opened from.
  await drawn()
  const back = placeOfKeyboard()
  try {
    await refresh()
    await drawn()
    back()
    notify(text, action)
  } catch (e) {
    await drawn()
    back()
    notifyFailed(tr('{text}, but the page could not be refreshed. {e}', { text, e: messageOf(e) }), action)
  }
}
/** The same for one decision about many findings. */
export const undoSetAction = (id: string) => ({ label: tr('Undo'), run: () => void api.undoSet(id).then(() => refreshAndTell(tr('Undone'))).catch(report) })
/** Takes back decisions just saved; the server allows it for ten minutes. */
/** Makes a decision again as it was before it was revoked: for the same hosts that still have the vulnerability, with the same end. The history has both. */
export async function decideSame(id: string, cve: string) {
  const { history } = await api.detail(cve)
  const was = history.find((e) => e.id === id)
  if (!was) throw Error(tr('The decision is not in the history any more.'))
  const ofHosts = was.scope === 'selection'
  if ((ofHosts || was.scope === 'host') && !was.same?.length) throw Error(tr('None of its hosts has this vulnerability any more.'))
  const { waiting } = await onCurrent(api.decide({
    cve, scope: was.scope ?? 'all', value: was.value ?? '', severity: was.severity ?? 'all', future: !!was.future, ...(ofHosts && { hosts: was.same }),
    state: was.state ?? '', owner: (was.ownerGroup || was.owner) ?? '', justification: was.justification ?? '', reason: was.reason ?? '', expires: was.expires ?? (was.state === 'risk-accepted' ? 'never' : ''),
  }))
  await refreshAndTell(waiting ? tr('Sent for approval: a decision that closes findings needs a new one') : tr('The decision is in force again'))
}
export const undoAction = (ids: string[]) =>
  ids.length
    ? {
        label: tr('Undo'),
        run: () => {
          api
            .undo(ids)
            .then(() => refreshAndTell(tr('Undone')))
            .catch(report)
        },
      }
    : undefined
