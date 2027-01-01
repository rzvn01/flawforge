import { tr } from '@/lang'
import { createStore } from '@/lib/store'
import { segment, type Params } from './address'
import type { Report } from './pages/summary/types'
import type * as T from './types'

/** The session ended: the page stays readable and offers to sign in again. */
export const signedOut = createStore(false)
/** Somebody else signed in in this browser: what is on this page belongs to the person before. */
export const otherAccount = createStore(false)
/** The account that the page belongs to, as the server marks it. */
let account = ''
/** Every question is refused until somebody signs in; the line at the bottom of the page says so. */
export class SignedOutError extends Error {}
/** The server is still reading the inventory after a restart. */
export class StartingError extends Error {}
/** Somebody else changed the same thing meanwhile, or a report is older than the one there is. */
export class ConflictError extends Error {}
/** The server takes only so many changes a minute from one person. */
export class TooManyError extends Error {}

/** Public demo: the own copy that the page shows. The server refuses a change when it has another one by now. */
export const shownCopy = createStore<string | null>(null)
/** The copy that a change went to. The first change makes it. */
export const usedCopy = createStore<string | null>(null)
/** Counts how often the server refused a change for another copy. */
export const copyGone = createStore(0)

type Query = Record<string, string | number>
const address = (route: string, query: Query = {}) => {
  const q = new URLSearchParams(Object.entries(query).flatMap(([k, v]) => (v === '' ? [] : [[k, String(v)]]))).toString()
  return '/api/v1/' + route + (q ? '?' + q : '')
}

/** What went wrong, in a sentence for people. */
interface Problem {
  detail?: string
  code?: string
}
async function answer<Answer>(r: Response, sentence: (detail: string | undefined, status: number) => string): Promise<Answer> {
  const value = (r.status === 204 ? undefined : await r.json().catch(() => ({}))) as Answer & Problem
  const copy = r.headers.get('Demo-Copy')
  if (copy && copy !== usedCopy.get()) usedCopy.set(copy)
  const who = r.headers.get('Account')
  account ||= who ?? ''
  if (who && who !== account) otherAccount.set(true)
  // The same person may sign in again in another tab: then this one goes on with what is typed in it.
  if (r.ok) {
    if (signedOut.get()) signedOut.set(false)
    return value
  }
  const text = sentence(value.detail, r.status)
  if (r.status === 401) {
    signedOut.set(true)
    throw new SignedOutError(text)
  }
  if (value.code === 'starting') throw new StartingError(text)
  if (r.status === 410) copyGone.set(copyGone.get() + 1)
  if (r.status === 409) throw new ConflictError(text)
  if (r.status === 429) throw new TooManyError(text)
  throw Error(text)
}
const plain = (detail: string | undefined, status: number) => detail || tr('The server could not answer (status {status}). Try again in a moment.', { status })

async function get<Answer>(route: string, query?: Query): Promise<Answer> {
  const r = await fetch(address(route, query)).catch(unreachable)
  return answer<Answer>(r, plain)
}
const ofAccount = (): Record<string, string> => (account ? { Account: account } : {})
/** With `lasting` the browser sends it even when the page is closing. */
async function send<Answer = undefined>(method: 'POST' | 'PUT' | 'PATCH' | 'DELETE', route: string, body?: object, lasting = false): Promise<Answer> {
  const copy = shownCopy.get()
  const headers = { ...(body && { 'Content-Type': 'application/json' }), ...(copy && { 'Demo-Copy': copy }), ...ofAccount() }
  const r = await fetch(address(route), { method, headers, keepalive: lasting, ...(body && { body: JSON.stringify(body) }) }).catch(unreachable)
  return answer<Answer>(r, plain)
}
export function unreachable(): never {
  throw Error(tr('FlawForge cannot be reached. Check the connection and try again.'))
}
const cveAt = (id: string) => 'vulnerabilities/' + segment(id)
const hostAt = (id: string) => 'hosts/' + segment(id)

// Reading
export const summary = () => get<T.Summary>('summary')
/** Where each list is. The lists of decisions are one address with a parameter. */
const listAt: Record<T.ListKind, [route: string, query?: Query]> = {
  vulnerabilities: ['vulnerabilities'], hosts: ['hosts'], packages: ['packages'], checks: ['checks'], 'other-results': ['other-results'], tickets: ['tickets'],
  active: ['decisions'], rules: ['decisions', { list: 'rules' }], expiring: ['decisions', { list: 'expiring' }], approvals: ['decisions', { list: 'approvals' }], 'my-teams': ['decisions', { list: 'my-teams' }],
}
export function list<Kind extends T.ListKind>(kind: Kind, params: Query, offset: number, limit: number) {
  const [route, query] = listAt[kind]
  return get<T.List<T.ListRows[Kind]>>(route, { ...params, ...query, offset, limit })
}
export const detail = (id: string, narrow: Query = {}) => get<T.CveDetail>(cveAt(id), narrow)
export const cveInfo = (id: string) => get<{ info: T.CveInfo | null; installed: Partial<Record<string, T.Installed[]>> }>(cveAt(id) + '/details')
/** Why one host has it. */
export const whyHere = (id: string, host: string) => get<T.Why>(cveAt(id) + '/' + hostAt(host))
export const cveChanges = (cve: string) => get<T.List<T.Change>>(cveAt(cve) + '/changes')
export const hostChanges = (host: string) => get<T.List<T.Change>>(hostAt(host) + '/changes')
export const hostReportChanges = (host: string) => get<T.List<T.ReportChange>>(hostAt(host) + '/report-changes')
/** The installed packages behind the CVEs of a host, by CVE. */
export const hostInstalled = (id: string) => get<{ installed: Partial<Record<string, T.Installed[]>>; partial?: boolean; kernels?: Partial<Record<string, 'running' | 'not-running' | 'unknown'>> }>('hosts/' + segment(id) + '/installed')
export const everyChange = (query: Query, offset: number, limit: number) => get<T.List<T.Change>>('remediation/changes', { ...query, offset, limit })
export const remediation = (days: number, team = '') => get<T.Changes>('remediation', { days, team })
export const comparison = (query: Record<string, string>) => get<Report>('comparison', query)
export const comments = (cve: string) => get<T.List<T.Comment>>(cveAt(cve) + '/comments')
export const teamCheck = () => get<T.TeamCheck>('settings/teams')
/** The same for rules that are not saved. */
export const teamDraft = (draft: { owners: Record<string, string>; hostOwners: { match: string; team: string }[] }) => send<T.TeamCheck>('POST', 'settings/teams/check', draft)
export const tickets = (cve: string) => get<T.List<T.TicketRow>>(cveAt(cve) + '/tickets')
export const host = (id: string) => get<T.HostDetail>(hostAt(id))
export const unreadChecks = () => get<{ items: T.UnreadHost[]; total: number }>('checks/unread?limit=500')
export const acceptedChecks = () => get<T.List<T.AcceptedCheck>>('checks/accepted')
export const acceptCheck = (key: string, how: { reason: string; until?: string }) => send<T.AcceptedCheck>('PUT', 'checks/' + segment(key) + '/accepted', how)
export const returnCheck = (key: string) => send('DELETE', 'checks/' + segment(key) + '/accepted')
export const check = (key: string) => get<T.CheckDetail>('checks/' + segment(key))
/** `query` is the address of the plan: its hosts and how many updates. */
export const plan = (query: Query) => get<T.Plan>('plan', query)
export const planHosts = (query: Query) => get<T.List<T.StepHost>>('plan/hosts', query)
export const planCommands = (query: Query) => get<T.PlanCommands>('plan/commands', query)
export const teams = () => get<T.List<T.TeamRow> & { days: number }>('teams')
export const team = (id: string) => get<T.TeamDetail>('teams/' + segment(id))
export const about = () => get<T.About>('about')
export const settings = () => get<T.Settings>('settings')
export const tokens = () => get<T.List<T.Token>>('tokens')
export const users = () => get<T.List<T.Account>>('users')
export const views = () => get<T.Views>('views')
export const syncState = () => get<T.SyncState>('sync')
/** The address of a download; the browser fetches it by itself. */
export const exportUrl = (file: string, query?: Query) => address('exports/' + file, query)
/** The file of the fixes, with the filters and the order of their list. */
export const fixesUrl = ({ days = '30', change = '', sort = '', direction = '', columns = '', team = '' }: Params) => exportUrl('remediation.csv', { days, change, sort, direction, columns, team })
/** What the rows of a list say in one column, each text once. */
export const columnValues = (list: string, query: Query) => get<{ items: { text: string; rows: number }[]; total: number }>('columns/' + list, query)
export function listUrl(kind: T.ListKind, query: Query) {
  const [route, own] = listAt[kind]
  return exportUrl(route + '.csv', { ...query, ...own })
}

// Decisions
export const preview = (request: T.DecisionRequest) => send<T.Preview>('POST', 'decisions/preview', request)
export const decide = (request: T.DecisionRequest) => send<T.Decision & { waiting: boolean; unchanged?: boolean }>('POST', 'decisions', request).then(savedOne)
export const editDecision = ({ id, ...request }: T.Terms & { id: string; revision: number }) => send<T.Decision & { waiting: boolean }>('PATCH', 'decisions/' + id, request).then(savedOne)
const savedOne = ({ id, waiting, unchanged }: { id: string; waiting: boolean; unchanged?: boolean }): T.Saved => (unchanged ? { ids: [], waiting, unchanged: 1, same: id } : { ids: [id], waiting })
// Requests for an exception
export const requests = (offset: number, limit: number) => get<T.List<T.ExceptionRequest>>('requests', { offset, limit })
export const askException = ({ cve, ...request }: { cve: string; hosts: string[]; reason: string; until: string }) => send<T.ExceptionRequest>('POST', cveAt(cve) + '/requests', request)
export const answerRequest = ({ id, ...answer }: { id: string; decision?: string; reason?: string }) => send<T.ExceptionRequest>('POST', 'requests/' + segment(id) + '/answer', answer)
export const revoke = ({ id, ...request }: { id: string; reason: string; revision: number }) => send('DELETE', 'decisions/' + id, request)
export const approve = (ids: string[]) => send('POST', 'decisions/approve', { ids })
export const undo = (ids: string[]) => send('POST', 'decisions/undo', { ids })
type BulkRequest = T.Terms & { host: string; anyVersion?: boolean; cves: string[]; severities?: string[]; revision: number; fingerprint?: string }
export const previewBulk = ({ host: on, ...request }: BulkRequest) => send<{ count: number; replaced: number; fingerprint: string }>('POST', hostAt(on) + '/decisions/preview', request)
export const decideBulk = ({ host: on, ...request }: BulkRequest) => send<T.Saved>('POST', hostAt(on) + '/decisions', request)
interface MarkRequest {
  state?: 'remediation-required' | 'fixed'
  plan: string
  update: string
  owner: string
  reason: string
  revision: number
  fingerprint?: string
}
export const previewMark = (request: MarkRequest) => send<T.Marked>('POST', 'plan/decisions/preview', request)
export const markStep = (request: MarkRequest) => send<T.Saved>('POST', 'plan/decisions', request)
interface LostRequest {
  /** The filters of the list, as in its address. */
  list: string
  owner: string
  reason: string
  revision: number
  fingerprint?: string
}
export const previewLost = (request: LostRequest) => send<T.Marked>('POST', 'decisions/unreported/preview', request)
export const checkLost = (request: LostRequest) => send<T.Saved>('POST', 'decisions/unreported', request)

// Decisions for many findings
type SetRequest = Partial<T.SetChoice> & { expires: string; owner?: string; reason?: string; again?: string; fingerprint?: string }
const setAt = (id: string, action = '') => 'decision-sets/' + segment(id) + action
export const sets = (offset: number, limit: number) => get<T.List<T.DecisionSet>>('decision-sets', { offset, limit })
export const set = (id: string) => get<T.DecisionSet>(setAt(id))
export const previewSet = (request: SetRequest) => send<T.SetPreview>('POST', 'decision-sets/preview', request)
export const saveSet = (request: SetRequest) => send<T.DecisionSet>('POST', 'decision-sets', request)
export const approveSet = (id: string, fingerprint: string) => send<T.DecisionSet>('POST', setAt(id, '/approve'), { fingerprint })
export const undoSet = (id: string) => send('POST', setAt(id, '/undo'))
export const endSet = (id: string, reason: string) => send('DELETE', setAt(id), { reason })

// Everything else that changes something
export const sync = () => send<T.SyncState & { started: boolean }>('POST', 'sync')
/** Without hosts it is about all of them. */
export const take = (cve: string, request: { hosts?: string[]; over?: boolean }) => send<T.Taking>('PUT', cveAt(cve) + '/taken', request)
export const giveBack = (cve: string, request: { hosts?: string[] }) => send<T.Taking>('DELETE', cveAt(cve) + '/taken', request)
export const rate = (cve: string, request: { severity: T.Level; scope: string; value?: string; hosts?: string[]; reason: string }) => send<{ ratings: T.OwnRating[] }>('POST', cveAt(cve) + '/ratings', request)
export const unrate = (cve: string, id: string) => send<{ ratings: T.OwnRating[] }>('DELETE', cveAt(cve) + '/ratings/' + segment(id))
export const addComment = (cve: string, text: string) => send('POST', cveAt(cve) + '/comments', { text })
export const deleteComment = (cve: string, id: string) => send('DELETE', cveAt(cve) + '/comments/' + id)
interface TicketRequest {
  title: string
  note: string
  system?: string
  /** Also for findings with a ticket of which nobody can say whether it is still open. */
  again?: boolean
}
export const createTicket = ({ cve, ...request }: TicketRequest & { cve: string; team: string }) => send<T.TicketRow>('POST', cveAt(cve) + '/tickets', request)
export const createStepTicket = (request: TicketRequest & { plan: string; update: string }) => send<T.TicketRow>('POST', 'plan/tickets', request)
export const stepTickets = (update: string) => get<T.List<T.TicketRow>>('tickets', { update })
export const addView = (view: Omit<T.SavedView, 'id'>) => send<T.SavedView>('POST', 'views', view)
export const changeView = (id: string, change: Partial<Pick<T.SavedView, 'path' | 'start'>>) => send<T.SavedView>('PATCH', 'views/' + id, change)
export const deleteView = (id: string) => send('DELETE', 'views/' + id)
export const setStartPage = (path: string) => send('PUT', 'me/start-page', { path })
export const look = () => get<T.CurrentLook>('me/appearance')
export const chooseLook = (own: Partial<T.Look>) => send<T.CurrentLook>('PUT', 'me/appearance', own, true)
export const removeLogo = () => send('DELETE', 'settings/logo')
export const changePassword = (current: string, next: string) => send('PUT', 'me/password', { current, next })
export const saveSettings = (values: { [Key in T.SettingKey]?: T.SettingValues[Key] | null }, revision: number) => send<T.Settings>('PATCH', 'settings', { values, revision })
/** The public demo sends nothing and answers with the text instead. */
export const testMail = (kind: string, email: string) => send<{ shown: string | null }>('POST', 'settings/test-message', { kind, email, team: 'all' })
export const startOver = () => send('DELETE', 'demo/copy')
export const createToken = (name: string, days: number, kind: T.TokenKind, team: string) => send<{ token: string }>('POST', 'tokens', { name, days, kind, ...(team && { team }) })
export const deleteToken = (id: string) => send('DELETE', 'tokens/' + id)
const userAt = (username: string) => 'users/' + segment(username)
/** A new account and one with a reset password come back with a temporary one. */
export const createUser = (user: { username: string; name: string; role: T.Role; groups: string[] }) => send<{ password: string }>('POST', 'users', user)
export const resetPassword = (username: string) => send<{ password: string }>('POST', userAt(username) + '/password')
export const changeUser = (username: string, change: Partial<Pick<T.Account, 'name' | 'role' | 'groups' | 'disabled'>> & { locked?: false }) => send('PATCH', userAt(username), change)
export const deleteUser = (username: string) => send('DELETE', userAt(username))

// Connections to scanners and to ticket systems
export type ConnectionsTo = 'connections' | 'ticket-systems'
const connection = (id: string, action = '', to: ConnectionsTo = 'connections') => to + '/' + segment(id) + action
export const connections = () => get<T.Connections>('connections')
export const ticketSystems = () => get<T.TicketSystems>('ticket-systems')
export const connectionDetail = (id: string, to?: ConnectionsTo) => get<T.ConnectionDetail>(connection(id, '', to))
export const addConnection = (request: T.ConnectionRequest, to: ConnectionsTo = 'connections') => send<{ id: string }>('POST', to, request)
export const changeConnection = (id: string, request: T.ConnectionRequest, to?: ConnectionsTo) => send<{ id: string }>('PATCH', connection(id, '', to), request)
export const removeConnection = (id: string, request: T.ConnectionRequest, to?: ConnectionsTo) => send('DELETE', connection(id, '', to), request)
/** Without an ID for one that is not saved yet. */
export const checkConnection = (id?: string, request: T.ConnectionRequest = {}, to: ConnectionsTo = 'connections') => send<T.CheckResult>('POST', id ? connection(id, '/check', to) : to + '/check', request)
export const confirmDoubt = (id: string, sort: string) => send<T.Connection>('POST', connection(id, '/confirm'), { sort })
export const fetchConnection = (id: string) => send<T.Connection>('POST', connection(id, '/fetch'))

// Reports of scanners
export const scanners = () => get<T.Sources>('scanners')
export const assets = (query: Query, offset: number, limit: number) => get<T.List<T.Reported>>('assets', { ...query, offset, limit })
const assetAt = (id: string) => 'assets/' + segment(id)
export const removeAssets = (ids: string[]) => send('DELETE', 'assets', { ids })
export const joinAsset = (id: string, host: string) => send('PUT', assetAt(id) + '/host', { host })
export const separateAsset = (id: string) => send('DELETE', assetAt(id) + '/host')
/** The file is the problem, not the way to the server: sending it again changes nothing. */
export class FileError extends Error {}
/** What the person knows better than the report. The names can be empty. */
export interface ReportNames {
  name: string
  group: string
  /** Nothing was left out of the report: what it does not have is gone. */
  complete?: boolean
}
/** Sends the report of a scanner as it is. `onPart` gets how much of it is sent, from 0 to 1; only this way of asking tells it. */
export async function uploadReport(file: File, { name, group, complete }: ReportNames, onPart: (part: number) => void) {
  const r = await new Promise<Response>((resolve, reject) => {
    const x = new XMLHttpRequest()
    x.open('POST', address('reports', { name, group, complete: complete ? 'true' : '' }))
    x.setRequestHeader('Content-Type', 'application/octet-stream')
    if (account) x.setRequestHeader(tr('Account'), account)
    x.upload.onprogress = (e) => e.lengthComputable && onPart(e.loaded / e.total)
    x.onload = () => resolve(new Response(x.responseText, { status: x.status }))
    x.onerror = () => reject(Error(tr('The upload was interrupted. Check the connection and try again.')))
    x.send(file)
  })
  const said = answer<{ assets: T.Taken[] }>(r, (detail, status) => detail ?? (status === 413 ? tr('The web proxy in front of FlawForge does not accept files this large.') : plain(detail, status)))
  return said.catch((e: unknown) => {
    throw e instanceof Error && [400, 409, 413].includes(r.status) ? new FileError(e.message) : e
  })
}

const putFile = (route: string, file: File) =>
  fetch(address(route), { method: 'PUT', headers: { 'Content-Type': 'application/octet-stream', ...ofAccount() }, body: file }).catch(() => {
    throw Error(tr('The upload was interrupted. Try again.'))
  })
/** The VEX file of a vendor. Nothing is saved and the file is not kept. */
export async function readVex(file: File) {
  const r = await fetch(address('vex'), { method: 'POST', headers: { 'Content-Type': 'application/octet-stream', 'X-File-Name': encodeURIComponent(file.name), ...ofAccount() }, body: file }).catch(() => {
    throw Error(tr('The upload was interrupted. Try again.'))
  })
  return answer<T.VexAnswer>(r, (detail, status) => detail ?? (status === 413 ? tr('The file is too large.') : plain(detail, status)))
}
/** A PNG or an SVG. */
export const uploadLogo = async (file: File) => answer<T.CurrentLook>(await putFile('settings/logo', file), plain)
/** A list of exploited CVEs or an EPSS file as it is, or several in one zip. */
export async function uploadFeed(file: File) {
  const r = await putFile('exploit-data', file)
  return answer<{ loaded: { kind: 'kev' | 'eukev' | 'epss'; count: number }[] }>(
    r,
    (detail, status) => file.name + ': ' + (detail || (status === 413 ? tr('the web proxy in front of FlawForge does not accept files this large') : tr('the server could not answer (status {status})', { status }))) + '.',
  )
}
