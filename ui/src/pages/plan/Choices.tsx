import { rich } from '@/rich'
import { tr } from '@/lang'
import type { Params } from '@/address'
import { filterBy, useKnown } from '@/filters'
import { go, useShown } from '@/navigation'
import { DropFilter, Filters, FilterSelect, ResetButton, SearchBox } from '@/parts/lists'
import { VersionFilter } from '@/parts/ScannerFilters'
import { Select } from '@/parts/ui/form'
import { useData } from '@/queries'
import { kindNames, kindsOf } from '@/scanners'
import type { Plan } from '@/types'
import { num, plural } from '@/words'
import { takeOf } from './planText'

/** Another choice closes the step that is open. */
const everywhere: Params = { group: undefined, team: undefined, critical: undefined, window: undefined, host: undefined, name: undefined, step: undefined }

const risks = [['exploited', tr('Known exploited')], ['critical', tr('Critical')], ['late', tr('Past due')]] as const

/** Which hosts, how many updates, and what counts first. */
export function Choices({ plan: { kind, kinds, windowNames }, updates = true, hint, states }: { plan: Plan; /** On the page of what has no support: what to choose from. */ states?: readonly (readonly [string, string])[]; /** What the search looks for, on a page that has one. */ hint?: string; /** Whether the page lists updates, so that there is something to put first. */ updates?: boolean }) {
  const { groups, owners, hostRules, contextRules } = useData()
  const { page, params } = useShown()
  const team = useKnown('team', ['none', ...owners.map((o) => o.id)])
  const group = useKnown('group', groups)
  const window = useKnown('window', windowNames)
  const { critical } = params
  // The hosts are one choice, so a plan is never about two filters at once.
  const value = group ? 'group:' + group : team ? 'team:' + team : critical ? 'critical:yes' : window ? 'window:' + window : ''
  function choose(next: string) {
    const at = next.indexOf(':')
    filterBy({ ...everywhere, ...(at > 0 && { [next.slice(0, at)]: next.slice(at + 1) }) })
  }
  const several = kindsOf(kinds).length > 1
  const same = (names: string[]) => names.map((name) => [name, name] as const)
  const lists: [string, string, (readonly [string, string])[]][] = [
    ['group', tr('Host groups'), same(groups)],
    ['team', tr('Owner teams'), hostRules ? [...owners.map((o) => [o.id, o.name] as const), ['none', tr('No owner team')]] : []],
    ['window', tr('Maintenance windows'), same(windowNames)],
  ]
  return (
    <Filters className="items-center border-t">
      {hint && <SearchBox hint={hint} />}
      <Select name="kind" aria-label={tr('What to update')} value={kind} disabled={!several} title={several ? undefined : tr('All of them are of one kind')} onChange={(e) => filterBy({ kind: e.target.value, step: undefined })}>
        {(several ? kindsOf(kinds) : [kind]).map((name) => (
          <option key={name} value={name}>
            {`${kindNames[name][1]} (${num(kinds[name] ?? 0)})`}
          </option>
        ))}
      </Select>
      <Select name="scope" aria-label={tr('Hosts')} value={value} onChange={(e) => choose(e.target.value)}>
        <option value="">{params.host ? (params.name ?? tr('One host')) : tr('All {kinds}', { kinds: tr(kind + 's') })}</option>
        <option value="critical:yes" disabled={!contextRules && !critical}>{rich('Business-critical {kinds}{x2}', { kinds: tr(kind + 's'), x2: !contextRules && ' ' + tr('(none set)') })}</option>
        {lists.map(
          ([field, name, options]) =>
            options.length > 0 && (
              <optgroup key={field} label={name}>
                {options.map(([id, text]) => (
                  <option key={id} value={field + ':' + id}>
                    {text}
                  </option>
                ))}
              </optgroup>
            ),
        )}
      </Select>
      {params.host && <DropFilter names={['host', 'name']} text={params.name || tr('One host')} />}
      {updates && page === 'Plan' && <Take />}
      <VersionFilter images={kind === 'image'} />
      {page === 'Plan' && <FilterSelect name="of" label={tr('Kind of update')} first={tr('Software and systems')} options={[['programs', tr('Software only')], ['systems', tr('Operating systems only')]]} />}
      {hint && <FilterSelect name="risk" label={tr('Findings')} first={tr('Any findings')} options={risks} />}
      {states && <FilterSelect name="support" label={tr('Support')} first={tr('Any support')} options={states} />}
      {updates && <FilterSelect name="first" label={tr('Priority')} first={tr('Known exploited first')} options={[['critical', tr('Critical first')]]} />}
      <ResetButton off={!value && !params.host && !params.system && !params.take && !params.first && !params.kind && !params.versions && !params.q && !params.risk && !params.support && !params.of} onClick={() => go(page)} />
    </Filters>
  )
}

const usual = 'all'
const lists: [string, string[]][] = [
  [tr('By number'), [usual, '1', '3', '5', '10', '15', '20', '30', '50']],
  [tr('By target'), ['50%', '75%', '90%', '100%']],
]
const takeText = (n: string) => (n === usual ? tr('All updates') : n.endsWith('%') ? tr('{n1} of critical findings removed', { n1: n }) : plural(Number(n), 'update'))
function Take() {
  const take = takeOf(useShown().params)
  return (
    <Select name="take" aria-label={tr('How many updates')} value={take} onChange={(e) => filterBy({ take: e.target.value === usual ? undefined : e.target.value, step: undefined })}>
      {!lists.some(([, all]) => all.includes(take)) && <option value={take}>{takeText(take)}</option>}
      {lists.map(([name, all]) => (
        <optgroup key={name} label={name}>
          {all.map((n) => (
            <option key={n} value={n}>
              {takeText(n)}
            </option>
          ))}
        </optgroup>
      ))}
    </Select>
  )
}
