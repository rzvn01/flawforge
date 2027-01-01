import { isUndecided, stateName } from '@/decisions'
import type { Review } from '@/panels'
import { claimant } from '@/parts/DecisionCell'
import { Checkbox, Field, Select } from '@/parts/ui/form'
import { useData } from '@/queries'
import { countKinds, countOf, kindsOf, listed, manyOf, oneOf } from '@/scanners'
import type { CveHost, Kinds, Preview } from '@/types'
import { levelName, levels, nameOf, num, plural } from '@/words'
import { Impact } from './DialogFrame'
import { matching, scopeFor, severitiesUpTo, valuesFor, type Scope } from './scope'

/** What the decision is about, and what is in force there now. A long selection names the first hosts and counts the rest. */
export function Target({ review: { cve, how, hosts } }: { review: Review }) {
  const data = useData()
  const host = how === 'host' ? hosts[0] : undefined
  const many = manyOf(countKinds(cve.hosts))
  const few = hosts.slice(0, 8)
  const current = host && !isUndecided(data, host.state) && !host.unconfirmed
  return (
    <>
      <strong className="font-semibold">
        {cve.id} on {how === 'scope' && `the ${many} that match when you save`}
        {few.map((h, i) => (
          <span key={h.id}>
            {i > 0 && ', '}
            <span data-slot="host-name" className="inline-block max-w-full">{h.name}</span>
          </span>
        ))}
        {hosts.length > few.length && ` and ${num(hosts.length - few.length)} more`}
      </strong>
      {current && <span>Currently: {stateName(host.state)}{host.owner && ', ' + host.owner}.</span>}
      {host?.waiting && <span className="text-action">{stateName(host.waiting.state)} by {claimant(host.waiting)} is awaiting approval.</span>}
      {how === 'scope' && <span>{nameOf(many)} with a decision of their own keep it.</span>}
      {host?.context?.exposed && <span>Reachable from the internet.</span>}
      {host?.context?.control && <span>Compensating control: {host.context.control}.</span>}
    </>
  )
}

interface ScopeProps {
  hosts: CveHost[]
  scope: Scope
  onChange: (next: Scope) => void
  rule: boolean
  onRule: (on: boolean) => void
}
export function ScopeFields({ hosts, scope, onChange, rule, onRule }: ScopeProps) {
  const covered = matching(hosts, scope)
  const upTo = severitiesUpTo(covered)
  const count = (n: number, of = covered) => countOf(n, countKinds(of))
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field name="Scope">
          <Select name="scope" value={scope.scope} onChange={(e) => onChange(scopeFor(hosts, e.target.value as Scope['scope']))}>
            {hosts.some((h) => h.image) && <option value="image">Image, any version</option>}
            <option value="group">Host group</option>
            <option value="os">Operating system</option>
            <option value="all">All {listed(kindsOf(countKinds(hosts)).map((kind) => kind + 's')) || 'hosts'}</option>
          </Select>
        </Field>
        {/* "All hosts" has nothing to choose. */}
        {scope.scope !== 'all' && (
          <Field name="Applies to">
            <Select name="value" value={scope.value} onChange={(e) => onChange({ ...scope, value: e.target.value, severity: 'all' })}>
              {valuesFor(hosts, scope.scope).map(([name, n]) => (
                <option key={name} value={name}>
                  {name} ({count(n, matching(hosts, { ...scope, value: name }))})
                </option>
              ))}
            </Select>
          </Field>
        )}
        {upTo.length > 0 && (
          <Field name="Severity">
            <Select name="severity" value={scope.severity} onChange={(e) => onChange({ ...scope, severity: e.target.value })}>
              <option value="all">All severities ({count(covered.length)})</option>
              {upTo.map(({ severity, n }) => (
                <option key={severity} value={levels[severity]}>
                  Up to {levelName(severity)} only ({count(n)})
                </option>
              ))}
            </Select>
          </Field>
        )}
      </div>
      {scope.scope === 'image' ? (
        <p className="text-[13px] text-muted">Versions that come later are covered too, up to this severity.</p>
      ) : (
        <label className="flex min-h-8 items-center gap-2">
          <Checkbox name="rule" checked={rule} onChange={(e) => onRule(e.target.checked)} />
          Also apply to {manyOf(countKinds(covered))} that appear later (a rule)
        </label>
      )}
    </>
  )
}

/** What saving would change. */
export function ReviewImpact({ found: { count, protectedCount, previous }, kinds, forRule, anyVersion, note, still }: { found: Preview; kinds: Kinds; forRule: boolean; anyVersion?: boolean; note: string; still: string }) {
  const all = count === 1 ? 'This ' + oneOf(kinds) : 'All ' + countOf(count, kinds)
  return (
    <Impact>
      <strong className="font-semibold">
        {protectedCount ? `${num(count - protectedCount)} of ${countOf(count, kinds)}` : all} will receive this decision{anyVersion ? ', and every version that comes later' : forRule && `, and ${manyOf(kinds)} that match later`}.
      </strong>
      {previous > 0 && <span>It replaces {plural(previous, 'earlier decision')}.</span>}
      {protectedCount > 0 && <span>{protectedCount === 1 ? '1 of them keeps its own decision' : num(protectedCount) + ' of them keep their own decision'}, made for a smaller scope.</span>}
      {still && <span data-slot="still-installed" className="text-late">{still}</span>}
      {note && <span>{note}</span>}
    </Impact>
  )
}
