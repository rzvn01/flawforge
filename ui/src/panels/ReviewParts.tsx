import { tr } from '@/lang'
import { rich, richMany } from '@/rich'
import { isUndecided, stateName } from '@/decisions'
import type { Review } from '@/panels'
import { claimant } from '@/parts/DecisionCell'
import { Checkbox, Field, Select } from '@/parts/ui/form'
import { useData } from '@/queries'
import { countKinds, countOf, manyOf, oneOf } from '@/scanners'
import type { CveHost, Kinds, Preview } from '@/types'
import { levelName, levels, nameOf, num } from '@/words'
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
      <strong className="font-semibold">{rich('{id} on {x2}{x3}{x4}', { id: cve.id, x2: how === 'scope' && tr('the {many} that match when you save', { many }), x3: few.map((h, i) => (
          <span key={h.id}>
            {i > 0 && ', '}
            <span data-slot="host-name" className="inline-block max-w-full">{h.name}</span>
          </span>
        )), x4: hosts.length > few.length && ' ' + tr('and {x1} more', { x1: num(hosts.length - few.length) }) })}</strong>
      {current && <span>{rich('Currently: {state}{x2}.', { state: stateName(host.state), x2: host.owner && ', ' + host.owner })}</span>}
      {host?.waiting && <span className="text-action">{rich('{state} by {waiting} is awaiting approval.', { state: stateName(host.waiting.state), waiting: claimant(host.waiting) })}</span>}
      {how === 'scope' && <span>{rich('{many} with a decision of their own keep it.', { many: nameOf(many) })}</span>}
      {host?.context?.exposed && <span>{tr('Reachable from the internet.')}</span>}
      {host?.context?.control && <span>{rich('Compensating control: {control}.', { control: host.context.control })}</span>}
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
        <Field name={tr('Scope')}>
          <Select name="scope" value={scope.scope} onChange={(e) => onChange(scopeFor(hosts, e.target.value as Scope['scope']))}>
            {hosts.some((h) => h.image) && <option value="image">{tr('Image, any version')}</option>}
            <option value="group">{tr('Host group')}</option>
            <option value="os">{tr('Operating system')}</option>
            <option value="all">{rich('All {x1}', { x1: manyOf(countKinds(hosts)) })}</option>
          </Select>
        </Field>
        {/* "All hosts" has nothing to choose. */}
        {scope.scope !== 'all' && (
          <Field name={tr('Applies to')}>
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
          <Field name={tr('Severity')}>
            <Select name="severity" value={scope.severity} onChange={(e) => onChange({ ...scope, severity: e.target.value })}>
              <option value="all">{rich('All severities ({length})', { length: count(covered.length) })}</option>
              {upTo.map(({ severity, n }) => (
                <option key={severity} value={levels[severity]}>{rich('Up to {severity} only ({n2})', { severity: levelName(severity), n2: count(n) })}</option>
              ))}
            </Select>
          </Field>
        )}
      </div>
      {scope.scope === 'image' ? (
        <p className="text-[13px] text-muted">{tr('Versions that come later are covered too, up to this severity.')}</p>
      ) : (
        <label className="flex min-h-8 items-center gap-2">{rich('{checkbox}Also apply to {x1} that appear later (a rule)', { checkbox: <Checkbox name="rule" checked={rule} onChange={(e) => onRule(e.target.checked)} />, x1: manyOf(countKinds(covered)) })}</label>
      )}
    </>
  )
}

/** What saving would change. */
export function ReviewImpact({ found: { count, protectedCount, previous }, kinds, forRule, anyVersion, note, still }: { found: Preview; kinds: Kinds; forRule: boolean; anyVersion?: boolean; note: string; still: string }) {
  const all = count === 1 ? tr('This {kinds}', { kinds: oneOf(kinds) }) : tr('All {count}', { count: countOf(count, kinds) })
  return (
    <Impact>
      <strong className="font-semibold">{rich('{x1} will receive this decision{x2}.', { x1: protectedCount ? tr('{x1} of {count}', { x1: num(count - protectedCount), count: countOf(count, kinds) }) : all, x2: anyVersion ? tr(', and every version that comes later') : forRule && tr(', and {kinds} that match later', { kinds: manyOf(kinds) }) })}</strong>
      {previous > 0 && <span>{richMany(previous, 'It replaces {n} earlier decision.', 'It replaces {n} earlier decisions.', {  })}</span>}
      {protectedCount > 0 && <span>{rich('{x1}, made for a smaller scope.', { x1: protectedCount === 1 ? tr('1 of them keeps its own decision') : tr('{protectedCount} of them keep their own decision', { protectedCount: num(protectedCount) }) })}</span>}
      {still && <span data-slot="still-installed" className="text-late">{still}</span>}
      {note && <span>{note}</span>}
    </Impact>
  )
}
