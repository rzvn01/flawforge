import { tr } from '@/lang'
import { Input, Select } from '@/parts/ui/form'
import { TriangleAlert } from 'lucide-react'
import { useData } from '@/queries'
import { TeamCheck } from './TeamCheck'
import { toDraft, toValues, type Draft, type PartProps } from './draft'
import { Lines, Section } from './parts'

export function TeamsTab({ settings, draft, onChange, onReset }: PartProps) {
  const { signIn } = useData()
  const common = { settings, onReset }
  // Also those that are not saved yet: teams and rules are saved together.
  const teams = draft.owners.flatMap((o) => (o.id.trim() && o.name.trim() ? [[o.id.trim(), o.name.trim()] as const] : []))
  const values = toValues(draft), saved = toValues(toDraft(settings.values))
  const changed = JSON.stringify([values.owners, values.hostOwners]) !== JSON.stringify([saved.owners, saved.hostOwners])
  return (
    <>
      <Section
        {...common}
        title={tr('Owner teams')}
        keys={['owners']}
        about={tr('Teams that can own decisions. With single sign-on, the group value is what the sign-in token carries in its groups claim (for Microsoft Entra: the object ID, or the account name for groups synced from Active Directory). With FlawForge accounts, choose any short value, such as network: administrators put people into the team under Access.')}
      >
        {signIn.allHosts && (
          <p data-slot="all-hosts" className="mb-3 flex max-w-[110ch] items-start gap-2 rounded-control bg-warn-soft px-3 py-2 text-warn">
            <TriangleAlert className="mt-0.5 size-4 shrink-0" />
            <span>{tr('These groups limit nobody yet: everyone who signs in with single sign-on sees all hosts. To limit people to the hosts of their teams, set ROLES_TEAM_READER or ROLES_TEAM_ANALYST (in the Helm chart roles.teamReader, roles.teamAnalyst) to a role of your sign-in provider and give them that role.')}</span>
          </p>
        )}
        <Lines name="team" heads={[tr('Group claim value'), tr('Display name')]} columns="minmax(0,360px) minmax(0,360px) auto" lines={draft.owners} onChange={(owners) => onChange({ owners })} empty={() => ({ id: '', name: '' })} add={tr('Add team')}>
          {(team, set) => (
            <>
              <Input name="team-id" aria-label={tr('Group claim value')} placeholder={tr('Group claim value')} maxLength={256} required value={team.id} onChange={(e) => set({ id: e.target.value })} />
              <Input name="team-name" aria-label={tr('Display name')} placeholder={tr('Display name')} maxLength={120} required value={team.name} onChange={(e) => set({ name: e.target.value })} />
            </>
          )}
        </Lines>
      </Section>
      <Section
        {...common}
        title={tr('Hosts of each team')}
        keys={['hostOwners']}
        about={tr('Which team owns a host. To choose hosts one by one, select them under Hosts and use Assign to team. Here, match a host group exactly, or a host name where * stands for any characters, for example web-*, or registry.example.org/shop/* for images. The first matching rule wins, so put the rule for one host above the one for its group. Findings on a team\'s hosts appear under My teams\' hosts, and the team is the suggested owner in the decision form.')}
      >
        <Lines name="rule" ordered heads={[tr('Host group or name'), tr('Owner team')]} columns="minmax(0,360px) minmax(0,360px) auto" lines={draft.hostOwners} onChange={(hostOwners) => onChange({ hostOwners })} empty={() => ({ match: '', team: teams.length === 1 ? (teams[0]?.[0] ?? '') : '' })} add={tr('Add rule')}>
          {(rule, set) => (
            <>
              <Input name="rule-match" aria-label={tr('Host group or name')} placeholder={tr('Workstations or web-*')} maxLength={120} list="group-names" required value={rule.match} onChange={(e) => set({ match: e.target.value })} />
              <Select name="rule-team" aria-label={tr('Owner team')} className="w-full max-w-none" required value={rule.team} onChange={(e) => set({ team: e.target.value })}>
                {!teams.some(([id]) => id === rule.team) && <option value={rule.team} disabled>{rule.team ? tr('This team is gone: choose another') : tr('Choose a team')}</option>}
                {teams.map(([id, name]) => (
                  <option key={id} value={id}>
                    {name}
                  </option>
                ))}
              </Select>
            </>
          )}
        </Lines>
        {!teams.length && <p className="mt-2 text-[13px] text-muted">{tr('Add an owner team first; a rule needs one.')}</p>}
      </Section>
      <Section
        {...common}
        title={tr('What people with own teams only see of decisions')}
        keys={['teamReaderNotes']}
        about={tr('People limited to their own teams see the decisions on their hosts. Notes can mention other hosts, so notes and names are hidden unless you show them here.')}
      >
        <Select name="teamReaderNotes" aria-label={tr('Notes and names for people with own teams only')} className="w-full max-w-[460px]" value={draft.teamReaderNotes} onChange={(e) => onChange({ teamReaderNotes: e.target.value as Draft['teamReaderNotes'] })}>
          <option value="hidden">{tr('The decision and its end, without note and names')}</option>
          <option value="shown">{tr('Everything, with note and names')}</option>
        </Select>
      </Section>
      <TeamCheck draft={changed ? { owners: values.owners, hostOwners: values.hostOwners } : undefined} />
    </>
  )
}
