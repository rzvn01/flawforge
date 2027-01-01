import { tr } from '@/lang'
import { linkTo, type Params } from '@/address'
import { go } from '@/navigation'
import { useData } from '@/queries'
import { kindNames, kindsOf, listName } from '@/scanners'
import type { AssetKind, Kinds, PlanStep } from '@/types'
import { num, plural } from '@/words'
import { FixVersion, releasesOf } from './cells'
import { Cell, HeadCell, Part, Row, RowLink, SecondLine, Table, TableHead } from './ui/table'

/** For a phone: "2.15.0, 63 hosts". */
export function secondLine(step: PlanStep, kind: AssetKind) {
  const [first, ...others] = releasesOf(step)
  return `${others.every((r) => r.version === first?.version) ? first?.version : tr('Depends on the OS')}, ${plural(step.hosts, kind)}`
}

/** The first steps of the patch plan, away from its page. Each opens there, with the hosts it is for. */
export function PlanSteps({ steps, kind, filters = {} }: { steps: PlanStep[]; kind: AssetKind; filters?: Params }) {
  const { feeds } = useData()
  const at = (step: PlanStep): Params => ({ ...filters, step: step.key })
  return (
    <Part value="first"><Table>
      <TableHead>
        <HeadCell className="w-17 max-sm:w-15">{tr('No.')}</HeadCell>
        <HeadCell>{tr('Update')}</HeadCell>
        <HeadCell className="w-36 max-sm:hidden wide:w-60 print:table-cell print:w-36">{kind === 'host' ? tr('Install at least') : tr('Build with at least')}</HeadCell>
        <HeadCell numeric className="w-19 max-sm:hidden print:table-cell print:w-15">{kindNames[kind][1]}</HeadCell>
        <HeadCell numeric className="w-28 max-sm:hidden desk:max-mid:hidden print:table-cell print:w-19">{tr('Findings')}</HeadCell>
        <HeadCell numeric className="w-23 wide:w-34 print:w-21">{tr('Known exploited')}</HeadCell>
        <HeadCell numeric className="w-22 print:w-17">{tr('Critical#count')}</HeadCell>
      </TableHead>
      <tbody>
        {steps.map((s, i) => (
          <Row key={s.key} data-step={s.key} onClick={() => go('Plan', at(s))}>
            <Cell className="text-muted">{i + 1}</Cell>
            <Cell className="font-medium">
              <RowLink data-cut href={linkTo('Plan', at(s))} title={s.packages?.join(', ') ?? s.name}>{s.name}</RowLink>
              <SecondLine className="print:hidden" title={secondLine(s, kind)}>{secondLine(s, kind)}</SecondLine>
            </Cell>
            <FixVersion row={{ fixVersions: s.fixVersions, fixed: s.cves, cves: s.cves }} updates={s.windowsUpdates} className="max-sm:hidden print:table-cell" />
            <Cell numeric className="max-sm:hidden print:table-cell">{num(s.hosts)}</Cell>
            <Cell numeric className="max-sm:hidden desk:max-mid:hidden print:table-cell">{num(s.findings)}</Cell>
            <Cell numeric>{feeds.loaded ? num(s.exploited) : '–'}</Cell>
            <Cell numeric>{num(s.critical)}</Cell>
          </Row>
        ))}
      </tbody>
    </Table></Part>
  )
}
/** Images and apps are built again and not updated, so a plan leaves them out when it is for hosts. */
export function leftOut(kind: AssetKind, kinds: Kinds) {
  const others = kindsOf(kinds).filter((k) => k !== kind)
  return others.length ? ' ' + tr('{kinds} are listed on their own.', { kinds: listName(Object.fromEntries(others.map((k) => [k, 1]))) }) : ''
}
/** What the figures of the steps mean, for the line under their heading. */
export const aboutSteps = (kind: AssetKind, kinds: Kinds) => tr('Known exploited first, then critical. Findings resolved by a row above are not counted again.{kind}', { kind: leftOut(kind, kinds) })
