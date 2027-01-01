// The settings while somebody edits them. Numbers are kept as they are typed; empty lines are dropped when saving.
import { tr } from '@/lang'
import type { settingsTabs } from '@/address'
import type { SettingKey, Settings, SettingValues } from '@/types'

let last = 0
/** Every line of a list needs a name of its own while lines come and go. */
export const withKey = <Line extends object>(line: Line) => ({ ...line, key: ++last })
type Keyed<Line> = Line & { key: number }

export const severities = ['critical', 'high', 'medium', 'low', 'unknown'] as const
export interface Draft {
  days: Record<(typeof severities)[number], string>
  kev: string
  criticalShare: string
  lists: 'cisa' | 'eu' | 'both'
  deadlineRules: Keyed<{ by: 'hosts' | 'team'; match: string; team: string; days: Record<(typeof severities)[number], string>; kev: string }>[]
  defaultExpiryDays: string
  maxExpiryDays: string
  quietDays: string
  supportMonths: string
  scanDays: string
  support: Keyed<{ match: string; until: string; paid: boolean; reason: string }>[]
  approval: SettingValues['approval']
  reasonRequired: SettingValues['reasonRequired']
  teamReaderNotes: 'hidden' | 'shown'
  askExceptions: 'off' | 'readers'
  owners: Keyed<{ id: string; name: string }>[]
  hostOwners: Keyed<{ match: string; team: string }>[]
  hostContext: Keyed<{ match: string; critical: boolean; exposed: boolean; control: string; window: string }>[]
  enabled: boolean
  hour: string
  /** Empty for no weekly report. */
  weekday: string
  dueDays: string
  /** From which severity on; empty for none. */
  newFindings: '' | 'critical' | 'high'
  /** Empty for no monthly report. */
  monthDay: string
  recipients: Keyed<{ team: string; emails: string; only: string }>[]
  notice: string
  appearance: SettingValues['appearance']
}

const typed = (days: SettingValues['sla']['days']) => Object.fromEntries(severities.map((s) => [s, String(days[s])])) as Draft['days']
const counted = (days: Draft['days']) => Object.fromEntries(severities.map((s) => [s, Number(days[s])])) as SettingValues['sla']['days']

export function toDraft({ sla, owners, hostOwners, hostContext, notify, support, deadlineRules = [], ...v }: SettingValues): Draft {
  return {
    days: typed(sla.days),
    deadlineRules: deadlineRules.map((r) => withKey({ by: r.team ? ('team' as const) : ('hosts' as const), match: r.match ?? '', team: r.team ?? '', days: typed(r.days), kev: String(r.kev) })),
    kev: String(sla.kev),
    criticalShare: String(sla.criticalShare),
    lists: sla.exploitedLists ?? 'cisa',
    defaultExpiryDays: String(v.defaultExpiryDays),
    maxExpiryDays: String(v.maxExpiryDays),
    quietDays: String(v.quietDays),
    supportMonths: String(v.supportMonths),
    scanDays: String(v.scanDays),
    support: support.map(withKey),
    approval: v.approval,
    reasonRequired: v.reasonRequired,
    teamReaderNotes: v.teamReaderNotes ?? 'hidden',
    askExceptions: v.askExceptions ?? 'off',
    owners: Object.entries(owners).map(([id, name]) => withKey({ id, name })),
    hostOwners: hostOwners.map(withKey),
    hostContext: hostContext.map((f) => withKey({ match: f.match, critical: !!f.critical, exposed: !!f.exposed, control: f.control ?? '', window: f.window ?? '' })),
    enabled: notify.enabled,
    hour: String(notify.hour),
    weekday: notify.weekday == null ? '' : String(notify.weekday),
    dueDays: String(notify.dueDays),
    newFindings: notify.newFindings ?? '',
    monthDay: notify.monthDay ? String(notify.monthDay) : '',
    recipients: [
      ...notify.recipients.map((r) => withKey({ team: r.team, emails: r.emails.join(', '), only: r.only ?? '' })),
      ...(notify.monthlyRecipients ?? []).map((r) => withKey({ team: r.team, emails: r.emails.join(', '), only: 'monthly' })),
    ],
    notice: v.notice,
    appearance: v.appearance,
  }
}
/** Who gets the monthly report alone is a list of its own. */
const toRecipients = (d: Draft, which: (only: string) => boolean) => d.recipients.filter((r) => which(r.only)).map(({ team, emails, only }) => ({ team, emails: emails.split(/[,;\s]+/).filter(Boolean), only }))
export function toValues(d: Draft): SettingValues {
  const monthly = toRecipients(d, (only) => only === 'monthly').map(({ team, emails }) => ({ team, emails }))
  return {
    deadlineRules: d.deadlineRules.map((r) => ({ ...(r.by === 'team' ? { team: r.team } : { match: r.match.trim() }), days: counted(r.days), kev: Number(r.kev) })),
    sla: { days: counted(d.days), kev: Number(d.kev), criticalShare: Number(d.criticalShare), ...(d.lists !== 'cisa' && { exploitedLists: d.lists }) },
    defaultExpiryDays: Number(d.defaultExpiryDays),
    maxExpiryDays: Number(d.maxExpiryDays),
    quietDays: Number(d.quietDays),
    supportMonths: Number(d.supportMonths),
    scanDays: Number(d.scanDays),
    support: d.support.map(({ match, until, paid, reason }) => ({ match: match.trim(), until: until.trim(), paid, reason: reason.trim() })).filter((r) => r.match || r.until || r.reason),
    approval: d.approval,
    reasonRequired: d.reasonRequired,
    teamReaderNotes: d.teamReaderNotes,
    askExceptions: d.askExceptions,
    owners: Object.fromEntries(d.owners.map(({ id, name }) => [id.trim(), name.trim()])),
    hostOwners: d.hostOwners.map(({ match, team }) => ({ match: match.trim(), team })).filter((r) => r.match),
    hostContext: d.hostContext.map(({ match, critical, exposed, control, window }) => ({ match: match.trim(), critical, exposed, control: control.trim(), window: window.trim() })).filter((f) => f.match || f.control || f.window || f.critical || f.exposed),
    notify: {
      enabled: d.enabled,
      hour: Number(d.hour),
      weekday: d.weekday === '' ? null : Number(d.weekday),
      dueDays: Number(d.dueDays),
      recipients: toRecipients(d, (only) => only !== 'monthly').map(({ team, emails, only }) => ({ team, emails, ...(only === 'weekly' && { only }) })),
      ...(monthly.length > 0 && { monthlyRecipients: monthly }),
      ...(d.newFindings && { newFindings: d.newFindings }),
      ...(d.monthDay && { monthDay: Number(d.monthDay) }),
    },
    notice: d.notice,
    appearance: { ...d.appearance, accent: d.appearance.accent.trim().toLowerCase(), organization: d.appearance.organization.trim() },
  }
}

/** The fields of the form behind each setting. */
const fieldsOf: Record<SettingKey, (keyof Draft)[]> = {
  sla: ['days', 'kev', 'criticalShare', 'lists'],
  deadlineRules: ['deadlineRules'],
  owners: ['owners'],
  hostOwners: ['hostOwners'],
  hostContext: ['hostContext'],
  notify: ['enabled', 'hour', 'weekday', 'dueDays', 'newFindings', 'monthDay', 'recipients'],
  approval: ['approval'],
  reasonRequired: ['reasonRequired'],
  teamReaderNotes: ['teamReaderNotes'],
  askExceptions: ['askExceptions'],
  defaultExpiryDays: ['defaultExpiryDays'],
  maxExpiryDays: ['maxExpiryDays'],
  quietDays: ['quietDays'],
  supportMonths: ['supportMonths'],
  scanDays: ['scanDays'],
  support: ['support'],
  notice: ['notice'],
  appearance: ['appearance'],
}
/** The settings were saved elsewhere while somebody edits them: what was edited here stays, the rest is what is saved now. */
export function onNewer(draft: Draft, before: SettingValues, now: SettingValues): Draft {
  const was = toValues(toDraft(before))
  const mine = toValues(draft)
  const edited = (Object.keys(fieldsOf) as SettingKey[]).filter((key) => JSON.stringify(mine[key]) !== JSON.stringify(was[key]))
  return { ...toDraft(now), ...Object.fromEntries(edited.flatMap((key) => fieldsOf[key]).map((field) => [field, draft[field]])) }
}

export type SettingsTab = (typeof settingsTabs)[number]
const tabOf: Record<SettingKey, SettingsTab> = {
  sla: 'general', deadlineRules: 'general', approval: 'general', reasonRequired: 'general', askExceptions: 'general', defaultExpiryDays: 'general', maxExpiryDays: 'general', quietDays: 'general', supportMonths: 'general', scanDays: 'general', notice: 'general',
  owners: 'teams', hostOwners: 'teams', teamReaderNotes: 'teams', hostContext: 'host-facts', support: 'host-facts', notify: 'notifications', appearance: 'appearance',
}
/** The tabs with something that is not saved: one button saves all of them. */
export function editedTabs(draft: Draft, saved: SettingValues): SettingsTab[] {
  const was = toValues(toDraft(saved)), mine = toValues(draft)
  return [...new Set((Object.keys(tabOf) as SettingKey[]).filter((key) => JSON.stringify(mine[key]) !== JSON.stringify(was[key])).map((key) => tabOf[key]))]
}
const isEmpty = (typed: string) => !typed.trim()
/** The first number field of the tab General that is empty. It would be saved as 0, which switches some settings off. */
function emptyNumber(d: Draft) {
  const deadline = tr('Enter a number of days for each remediation deadline.')
  const numbers: [typed: string, at: string, text: string][] = [
    ...severities.map((s): [string, string, string] => [d.days[s], `[name=sla-${s}]`, deadline]),
    [d.kev, '[name=sla-kev]', deadline],
    [d.criticalShare, '[name=sla-share]', tr('Enter a percentage for the time on critical hosts.')],
    ...d.deadlineRules.flatMap((r) => [...Object.values(r.days), r.kev]).map((n): [string, string, string] => [n, '[type=number][name^=deadline-]:invalid', tr('Enter a number of days in each field of a deadline rule, or remove the rule.')]),
    [d.defaultExpiryDays, '[name=defaultExpiryDays]', tr('Enter a number of days for the default length of decisions.')],
    [d.maxExpiryDays, '[name=maxExpiryDays]', tr('Enter a number of days for the longest allowed decision.')],
    [d.quietDays, '[name=quietDays]', tr('Enter a number of days for findings that are no longer reported. 0 turns it off.')],
    [d.scanDays, '[name=scanDays]', tr('Enter a number of days within which a host counts as scanned.')],
    [d.supportMonths, '[name=supportMonths]', tr('Enter a number of months for the warning before support ends. With 0, it comes only once support has ended.')],
  ]
  return numbers.find(([typed]) => isEmpty(typed))
}
/** What cannot be saved, and the tab where it is. The server checks everything else. */
export function problemIn(d: Draft): { tab: SettingsTab; text: string; at?: string } | null {
  const empty = emptyNumber(d)
  if (empty) return { tab: 'general', at: empty[1], text: empty[2] }
  const ids = d.owners.map((o) => o.id.trim())
  if (new Set(ids).size !== ids.length) return { tab: 'teams', text: tr('Each group claim value can appear once.') }
  if (isEmpty(d.dueDays)) return { tab: 'notifications', text: tr('Enter a number of days for the announcement before findings are due.'), at: '[name=n-due]' }
  if (d.recipients.some((r) => !r.emails.trim())) return { tab: 'notifications', text: tr('Enter an e-mail address for each recipient line, or remove the line.'), at: '[name=mail-to]:placeholder-shown' }
  return null
}

export const settingNames: Record<SettingKey, string> & { exploitData: string; logo: string } = {
  sla: tr('Remediation deadlines'),
  deadlineRules: tr('Deadline rules for some hosts'),
  owners: tr('Owner teams'),
  hostOwners: tr('Hosts of each team'),
  hostContext: tr('Host facts'),
  notify: tr('Notifications'),
  approval: tr('Approval'),
  reasonRequired: tr('Reason required'),
  teamReaderNotes: tr('Notes and names for people with own teams only'),
  askExceptions: tr('Requests for an exception'),
  defaultExpiryDays: tr('Default decision length'),
  maxExpiryDays: tr('Longest decision'),
  quietDays: tr('Days until a finding that no scan finds again leaves'),
  supportMonths: tr('Months before support ends'),
  scanDays: tr('Days within which a host counts as scanned'),
  support: tr('Extended support'),
  notice: tr('Notice'),
  appearance: tr('Appearance'),
  logo: tr('Logo'),
  exploitData: tr('Exploit data uploaded'),
}
export const nameOfSetting = (key: string) => (key in settingNames ? settingNames[key as SettingKey] : key)

/** What every part of the form gets. */
export interface PartProps {
  settings: Settings
  draft: Draft
  onChange: (change: Partial<Draft>) => void
  onReset: (key: SettingKey) => void
}
