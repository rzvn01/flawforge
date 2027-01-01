import { tr } from '@/lang'
import { nameOf } from '@/words'
import { Field, Select, Textarea } from '@/parts/ui/form'
import type { Approval, ReasonRequired } from '@/types'
import { DeadlineRules } from './DeadlineRules'
import { severities, type Draft, type PartProps } from './draft'
import { NumberField, Section } from './parts'

export function GeneralTab({ settings, draft, onChange, onReset }: PartProps) {
  const { values: saved, defaults: helm } = settings
  const common = { settings, onReset }
  return (
    <>
      <Section {...common} title={tr('Remediation deadlines')} keys={['sla']} about={tr('Days from the first detection on a host. Known exploited CVEs use the KEV limit when it is shorter.')}>
        <div className="flex flex-wrap gap-x-4 gap-y-3">
          {severities.slice(0, 4).map((s) => (
            <NumberField key={s} name={'sla-' + s} label={nameOf(s)} value={draft.days[s]} saved={saved.sla.days[s]} helm={helm.sla.days[s]} onChange={(n) => onChange({ days: { ...draft.days, [s]: n } })} />
          ))}
          <NumberField name="sla-kev" label={tr('Known exploited')} value={draft.kev} saved={saved.sla.kev} helm={helm.sla.kev} onChange={(kev) => onChange({ kev })} />
          <NumberField name="sla-unknown" label={tr('No severity given')} value={draft.days.unknown} saved={saved.sla.days.unknown} helm={helm.sla.days.unknown} onChange={(n) => onChange({ days: { ...draft.days, unknown: n } })} />
          <NumberField name="sla-share" label={tr('Time on critical hosts')} title={tr('Share of the normal time that business-critical hosts get')} unit="%" max={100} value={draft.criticalShare} saved={saved.sla.criticalShare} helm={helm.sla.criticalShare} onChange={(criticalShare) => onChange({ criticalShare })} />
          <Field name={tr('Known exploited means')} className="w-full max-w-[460px]">
            <Select name="exploitedLists" value={draft.lists} onChange={(e) => onChange({ lists: e.target.value as Draft['lists'] })}>
              <option value="cisa">{tr('On the list of CISA (US)')}</option>
              <option value="eu">{tr('On the list of the EU (ENISA)')}</option>
              <option value="both">{tr('On the list of CISA or of the EU')}</option>
            </Select>
          </Field>
        </div>
      </Section>
      <DeadlineRules settings={settings} draft={draft} onChange={onChange} onReset={onReset} />
      <Section {...common} title={tr('Decisions')} keys={['defaultExpiryDays', 'maxExpiryDays', 'approval', 'reasonRequired', 'askExceptions']} about={tr('How long decisions last before their findings return to review, and who has to agree.')}>
        <div className="flex flex-wrap gap-x-4 gap-y-3">
          <NumberField name="defaultExpiryDays" label={tr('Default length')} max={1095} value={draft.defaultExpiryDays} saved={saved.defaultExpiryDays} helm={helm.defaultExpiryDays} onChange={(defaultExpiryDays) => onChange({ defaultExpiryDays })} />
          <NumberField name="maxExpiryDays" label={tr('Longest allowed')} max={1095} value={draft.maxExpiryDays} saved={saved.maxExpiryDays} helm={helm.maxExpiryDays} onChange={(maxExpiryDays) => onChange({ maxExpiryDays })} />
          <Field name={tr('Second person for decisions that close a finding without a fix')} hint={saved.approval === 'off' && draft.approval !== 'off' ? tr('Switching this on can bring findings back to review that an old decision had closed.') : undefined} className="w-full max-w-[460px]">
            <Select name="approval" value={draft.approval} onChange={(e) => onChange({ approval: e.target.value as Approval })}>
              <option value="off">{tr('Not needed: decisions apply at once')}</option>
              <option value="analyst">{tr('Another analyst or administrator')}</option>
              <option value="admin">{tr('Another administrator')}</option>
            </Select>
          </Field>
          <Field name={tr('Reason for such decisions')} className="w-full max-w-[460px]">
            <Select name="reasonRequired" value={draft.reasonRequired} onChange={(e) => onChange({ reasonRequired: e.target.value as ReasonRequired })}>
              <option value="off">{tr('Not required')}</option>
              <option value="critical">{tr('Required for critical and known exploited CVEs')}</option>
              <option value="always">{tr('Always required')}</option>
            </Select>
          </Field>
          <Field name={tr('Requests for an exception')} hint={tr('Read-only users can request an exception on the page of a CVE, for hosts that they can see. A request does not change a finding: an analyst answers it under Decisions, Requests.')} className="w-full max-w-[460px]">
            <Select name="askExceptions" value={draft.askExceptions} onChange={(e) => onChange({ askExceptions: e.target.value as Draft['askExceptions'] })}>
              <option value="off">{tr('Off')}</option>
              <option value="readers">{tr('Readers can request')}</option>
            </Select>
          </Field>
        </div>
      </Section>
      <Section {...common} title={tr('Findings that are no longer reported')} keys={['quietDays']} about={tr('A finding that scanners no longer report stays open until a fix is proven. After this many days and at least three complete scans, it is closed as no longer reported, which does not count as fixed. Critical and known exploited findings are never closed this way. 0 turns it off.')}>
        <NumberField name="quietDays" label={tr('Days')} min={0} max={1095} value={draft.quietDays} saved={saved.quietDays} helm={helm.quietDays} onChange={(quietDays) => onChange({ quietDays })} />
      </Section>
      <Section {...common} title={tr('Scanned hosts')} keys={['scanDays']} about={tr('A host counts as scanned if a scanner checked it within this many days. This does not affect findings or deadlines.')}>
        <NumberField name="scanDays" label={tr('Within')} unit={tr('days')} min={1} max={365} value={draft.scanDays} saved={saved.scanDays} helm={helm.scanDays} onChange={(scanDays) => onChange({ scanDays })} />
      </Section>
      <Section {...common} title={tr('End of life')} keys={['supportMonths']} about={tr('How many months before vendor support ends the pages, the report and the weekly message warn about it. With 0, they warn only once it has ended. This does not affect findings or deadlines.')}>
        <NumberField name="supportMonths" label={tr('Before the end')} unit={tr('months')} min={0} max={60} value={draft.supportMonths} saved={saved.supportMonths} helm={helm.supportMonths} onChange={(supportMonths) => onChange({ supportMonths })} />
      </Section>
      <Section {...common} title={tr('Notice')} keys={['notice']} about={tr('Shown above every page, for example before maintenance. Leave empty for none.')}>
        <Textarea name="notice" maxLength={300} rows={2} aria-label={tr('Notice')} className="max-w-[110ch]" value={draft.notice} onChange={(e) => onChange({ notice: e.target.value })} />
      </Section>
    </>
  )
}
