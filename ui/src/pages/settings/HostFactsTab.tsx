import { tr } from '@/lang'
import { Checkbox, Input } from '@/parts/ui/form'
import type { PartProps } from './draft'
import { Lines, Section } from './parts'

const windows = ['Sunday', '1st Sunday', '2nd Sunday', 'last Sunday', 'Saturday', 'last Friday']

export function HostFactsTab({ settings, draft, onChange, onReset }: PartProps) {
  return (
    <>
    <Section
      settings={settings}
      onReset={onReset}
      title={tr('Host facts')}
      keys={['hostContext']}
      about={tr('What analysts should know about a host. Business-critical hosts get shorter deadlines, and CVEs that are critical on them come early in the list. Hosts that can be reached from the internet get a mark and a filter; their deadlines stay the same. A compensating control explains why an unpatched host is protected. A maintenance window is a weekday (Sunday), a monthly day (2nd Sunday, last Friday) or a date (2027-01-10). Match a host group exactly, or a host name where * stands for any characters; every matching line adds its facts.')}
    >
      <Lines
        name="fact"
        heads={[tr('Host group or name'), tr('Business-critical'), tr('From the internet'), tr('Compensating control'), tr('Maintenance window')]}
        columns="minmax(0,300px) 120px 130px minmax(0,420px) minmax(0,200px) auto"
        lines={draft.hostContext}
        onChange={(hostContext) => onChange({ hostContext })}
        empty={() => ({ match: '', critical: false, exposed: false, control: '', window: '' })}
        add={tr('Add host facts')}
      >
        {(fact, set) => (
          <>
            <Input name="fact-match" aria-label={tr('Host group or name')} placeholder={tr('Kiosks or db-*')} maxLength={120} list="group-names" value={fact.match} onChange={(e) => set({ match: e.target.value })} />
            <label className="flex items-center gap-2 text-[13px] desk:justify-center">
              <Checkbox name="fact-critical" aria-label={tr('Business-critical')} checked={fact.critical} onChange={(e) => set({ critical: e.target.checked })} />
              <span className="desk:hidden">{tr('Business-critical')}</span>
            </label>
            <label className="flex items-center gap-2 text-[13px] desk:justify-center">
              <Checkbox name="fact-exposed" aria-label={tr('Reachable from the internet')} checked={fact.exposed} onChange={(e) => set({ exposed: e.target.checked })} />
              <span className="desk:hidden">{tr('Reachable from the internet')}</span>
            </label>
            <Input name="fact-control" aria-label={tr('Compensating control')} placeholder={tr('Isolated VLAN')} maxLength={200} value={fact.control} onChange={(e) => set({ control: e.target.value })} />
            <Input name="fact-window" aria-label={tr('Maintenance window')} placeholder="2nd Sunday" maxLength={40} list="window-names" value={fact.window} onChange={(e) => set({ window: e.target.value })} />
          </>
        )}
      </Lines>
      <datalist id="window-names">
        {windows.map((w) => (
          <option key={w} value={w} />
        ))}
      </datalist>
    </Section>
    <Section
      settings={settings}
      onReset={onReset}
      title={tr('Extended support and exceptions')}
      keys={['support']}
      about={tr('FlawForge knows when vendor support ends, but not your contracts. Enter which systems have paid support, or stay in use without support, until when and why. They stay visible, separate from those that need action.')}
    >
      <Lines
        name="support"
        heads={[tr('Host group or name'), tr('Last day'), tr('Paid support'), tr('Reason')]}
        columns="minmax(0,300px) 150px 120px minmax(0,420px) auto"
        lines={draft.support}
        onChange={(support) => onChange({ support })}
        empty={() => ({ match: '', until: '', paid: false, reason: '' })}
        add={tr('Add hosts')}
      >
        {(rule, set) => (
          <>
            <Input name="support-match" aria-label={tr('Host group or name')} placeholder={tr('Line 4 or press-*')} maxLength={120} list="group-names" value={rule.match} onChange={(e) => set({ match: e.target.value })} />
            <Input name="support-until" type="date" aria-label={tr('Last day')} value={rule.until} onChange={(e) => set({ until: e.target.value })} />
            <label className="flex items-center gap-2 text-[13px] desk:justify-center">
              <Checkbox name="support-paid" aria-label={tr('Paid support')} checked={rule.paid} onChange={(e) => set({ paid: e.target.checked })} />
              <span className="desk:hidden">{tr('Paid support')}</span>
            </label>
            <Input name="support-reason" aria-label={tr('Reason')} placeholder={tr('The machine needs it')} maxLength={200} value={rule.reason} onChange={(e) => set({ reason: e.target.value })} />
          </>
        )}
      </Lines>
    </Section>
    </>
  )
}
