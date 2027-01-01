import { tr } from '@/lang'
import { rich } from '@/rich'
import { Send } from 'lucide-react'
import * as api from '@/api'
import { ask, notify, report } from '@/messages'
import { useDemo } from '@/parts/shell/DemoBar'
import { Button } from '@/parts/ui/button'
import { Checkbox, Field, Input, Select } from '@/parts/ui/form'
import type { Settings } from '@/types'
import type { Draft, PartProps } from './draft'
import { EventsState } from './EventsState'
import { startAgain } from '@/connections'
import { Lines, NumberField, Section } from './parts'

const weekdays = [tr('Sunday'), tr('Monday'), tr('Tuesday'), tr('Wednesday'), tr('Thursday'), tr('Friday'), tr('Saturday')]

export const hasChannel = ({ mail, webhook }: Settings['channels']) => mail || webhook
function about({ mail, webhook }: Settings['channels'], demo: boolean) {
  if (!mail && !webhook) return tr('No channel is set up yet. Set SMTP_URL and SMTP_FROM for e-mail, or NOTIFY_WEBHOOK_URL for a chat channel, and {startAgain}.', { startAgain })
  const by = [mail && tr('e-mail to the recipients below'), webhook && tr('chat webhook for all teams')].filter(Boolean).join(' ' + tr('and by') + ' ')
  return tr('A daily digest (past due and not named before, due soon, decisions ending, fixes not confirmed), a weekly report, a monthly report for people without an account (the whole report, with a CSV file), and an alert at once when a known exploited CVE appears. New critical findings can have a message too: each CVE once for a team, gathered until the scan is through. Days with nothing to say are skipped. Sent by {by}.{x2}', { by, x2: demo ? ' ' + tr('This demo sends nothing; the buttons show the messages instead.') : '' })
}
/** Sends the digest or a report to one address now, to see what it looks like. */
async function sendTest(kind: 'digest' | 'weekly' | 'monthly') {
  const answer = await ask({ title: tr('Send a test message'), text: tr('It uses the saved settings.'), ok: tr('Send'), fields: [{ name: 'email', label: tr('E-mail address'), type: 'email' }] })
  const email = answer?.email?.trim()
  if (!email) return
  const { shown } = await api.testMail(kind, email)
  if (shown) await ask({ title: tr('Not sent: this is a demo'), text: tr('This would go to {email}:\n\n{shown}', { email, shown }), ok: tr('Close'), only: true })
  else notify(tr('Sent to {email}', { email }))
}

/** Who should get one report alone gets nothing at all while that report is off. */
const offFor = (draft: Draft, only: string, day: string) => (!day && draft.recipients.some((r) => r.only === only) ? tr('Off, so those who get only this report get nothing') : undefined)

export function NotifyTab({ settings, draft, onChange, onReset }: PartProps) {
  const { values: saved, defaults: helm, channels } = settings
  const demo = useDemo()
  const teams = [['all', tr('All teams')], ...Object.entries(saved.owners), ['none', tr('Hosts without a team')]]
  // Without a channel nothing is sent, whatever is chosen here.
  if (!hasChannel(channels)) return <Section settings={settings} onReset={onReset} title={tr('Notifications')} keys={['notify']} about={about(channels, demo)}><EventsState state={channels.events} /></Section>
  return (
    <Section settings={settings} onReset={onReset} title={tr('Notifications')} keys={['notify']} about={about(channels, demo)}>
      <div className="mb-4 flex flex-wrap items-start gap-x-6 gap-y-3">
        <label className="mt-6 flex min-h-8 items-center gap-2">
          <Checkbox name="n-on" checked={draft.enabled} onChange={(e) => onChange({ enabled: e.target.checked })} />
          {tr('Send notifications')}
        </label>
        <Field name={tr('Time (UTC)')}>
          <Select name="n-hour" value={draft.hour} onChange={(e) => onChange({ hour: e.target.value })}>
            {Array.from({ length: 24 }, (_, i) => (
              <option key={i} value={i}>
                {String(i).padStart(2, '0')}:00
              </option>
            ))}
          </Select>
        </Field>
        <Field name={tr('Weekly report')} hint={offFor(draft, 'weekly', draft.weekday)}>
          <Select name="n-weekday" value={draft.weekday} onChange={(e) => onChange({ weekday: e.target.value })}>
            <option value="">{tr('Off')}</option>
            {weekdays.map((day, i) => (
              <option key={day} value={i}>
                {day}
              </option>
            ))}
          </Select>
        </Field>
        <Field name={tr('Monthly report')} hint={offFor(draft, 'monthly', draft.monthDay)}>
          <Select name="n-month" value={draft.monthDay} onChange={(e) => onChange({ monthDay: e.target.value })}>
            <option value="">{tr('Off')}</option>
            {Array.from({ length: 28 }, (_, i) => (
              <option key={i} value={i + 1}>{rich('On day {x1}', { x1: i + 1 })}</option>
            ))}
          </Select>
        </Field>
        <NumberField name="n-due" label={tr('Announce before due')} max={30} value={draft.dueDays} saved={saved.notify.dueDays} helm={helm.notify.dueDays} onChange={(dueDays) => onChange({ dueDays })} />
        <Field name={tr('New findings')} className="w-full sm:w-65">
          <Select name="n-new" value={draft.newFindings} onChange={(e) => onChange({ newFindings: e.target.value as Draft['newFindings'] })}>
            <option value="">{tr('No message of their own')}</option>
            <option value="critical">{tr('Critical')}</option>
            <option value="high">{tr('Critical and high')}</option>
          </Select>
        </Field>
      </div>
      <Lines name="mail" heads={[tr('Team'), tr('E-mail addresses'), tr('Messages')]} columns="minmax(0,300px) minmax(0,560px) minmax(0,190px) auto" lines={draft.recipients} onChange={(recipients) => onChange({ recipients })} empty={() => ({ team: 'all', emails: '', only: '' })} add={tr('Add recipients')}>
        {(line, set) => (
          <>
            <Select name="mail-team" aria-label={tr('Team')} className="w-full max-w-none" value={line.team} onChange={(e) => set({ team: e.target.value })}>
              {teams.map(([id, name]) => (
                <option key={id} value={id}>
                  {name}
                </option>
              ))}
              {!teams.some(([id]) => id === line.team) && <option value={line.team}>{rich('Removed team: {team}', { team: line.team })}</option>}
            </Select>
            <Input name="mail-to" aria-label={tr('E-mail addresses')} placeholder="team@example.org, lead@example.org" value={line.emails} onChange={(e) => set({ emails: e.target.value })} />
            <Select name="mail-only" aria-label={tr('Messages')} className="w-full max-w-none" value={line.only} onChange={(e) => set({ only: e.target.value })}>
              <option value="">{tr('All messages')}</option>
              <option value="weekly">{tr('Weekly report only')}</option>
              <option value="monthly">{tr('Monthly report only')}</option>
            </Select>
          </>
        )}
      </Lines>
      {channels.mail && (
        <div className="mt-4 flex flex-wrap gap-2">
          <Button data-test-mail="digest" onClick={() => void sendTest('digest').catch(report)}>
            <Send />
            {tr('Send me today\'s digest')}
          </Button>
          <Button data-test-mail="weekly" onClick={() => void sendTest('weekly').catch(report)}>
            <Send />
            {tr('Send me the weekly report')}
          </Button>
          <Button data-test-mail="monthly" onClick={() => void sendTest('monthly').catch(report)}>
            <Send />
            {tr('Send me the monthly report')}
          </Button>
        </div>
      )}
      <EventsState state={channels.events} />
    </Section>
  )
}
