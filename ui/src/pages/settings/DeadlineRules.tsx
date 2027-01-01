import { tr } from '@/lang'
import { nameOf } from '@/words'
import { Input, Select } from '@/parts/ui/form'
import { severities, type Draft, type PartProps } from './draft'
import { Lines, Section } from './parts'

type Rule = Draft['deadlineRules'][number]

export function DeadlineRules({ settings, draft, onChange, onReset }: PartProps) {
  // A rule can only name a team that is saved.
  const teams = Object.entries(settings.values.owners)
  return (
    <Section
      settings={settings}
      onReset={onReset}
      title={tr('Other deadlines for some hosts')}
      keys={['deadlineRules']}
      about={tr('Give some hosts shorter or longer deadlines, for example production servers or test machines. Match a host group, a host name or an owner team. The first matching rule applies; all other hosts use the days above. The share for business-critical hosts is applied on top. Up to 50 rules. A change also moves the due dates of existing findings.')}
    >
      <Lines
        name="deadline"
        heads={[tr('Rule for'), tr('Which'), tr('Days')]}
        columns="minmax(0,140px) minmax(0,260px) minmax(0,1fr) auto"
        ordered
        lines={draft.deadlineRules}
        onChange={(deadlineRules) => onChange({ deadlineRules })}
        empty={(): Omit<Rule, 'key'> => ({ by: 'hosts', match: '', team: teams[0]?.[0] ?? '', days: { ...draft.days }, kev: draft.kev })}
        add={tr('Add deadline rule')}
      >
        {(rule, set) => (
          <>
            <Select name="deadline-by" aria-label={tr('Rule for')} className="w-full max-w-none self-end" value={rule.by} onChange={(e) => set({ by: e.target.value as Rule['by'] })}>
              <option value="hosts">{tr('Hosts')}</option>
              <option value="team" disabled={!teams.length}>
                {tr('Owner team')}
              </option>
            </Select>
            {rule.by === 'team' ? (
              <Select name="deadline-team" aria-label={tr('Owner team')} className="w-full max-w-none self-end" value={rule.team} onChange={(e) => set({ team: e.target.value })}>
                {teams.map(([id, name]) => (
                  <option key={id} value={id}>
                    {name}
                  </option>
                ))}
              </Select>
            ) : (
              <Input name="deadline-match" aria-label={tr('Host group or name')} className="self-end" placeholder={tr('Production or web-*')} maxLength={120} list="group-names" required value={rule.match} onChange={(e) => set({ match: e.target.value })} />
            )}
            <span className="flex flex-wrap gap-x-3 gap-y-1">
              {severities.map((s) => (
                <Days key={s} name={'deadline-' + s} label={s === 'unknown' ? tr('No severity') : nameOf(s)} value={rule.days[s]} onChange={(n) => set({ days: { ...rule.days, [s]: n } })} />
              ))}
              <Days name="deadline-kev" label={tr('Known exploited')} value={rule.kev} onChange={(kev) => set({ kev })} />
            </span>
          </>
        )}
      </Lines>
    </Section>
  )
}

function Days({ name, label, value, onChange }: { name: string; label: string; value: string; onChange: (value: string) => void }) {
  return (
    <label className="flex flex-col text-[13px] text-muted">
      {label}
      <Input type="number" name={name} min={1} max={3650} step={1} required className="w-24" value={value} onChange={(e) => onChange(e.target.value)} />
    </label>
  )
}
