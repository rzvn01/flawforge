import { rich } from '@/rich'
import { many, tr } from '@/lang'
import { linkTo, type Params } from '@/address'
import { exportUrl } from '@/api'
import { useData } from '@/queries'
import { cn } from '@/lib/cn'
import { go, useShown } from '@/navigation'
import { FileLinks } from '@/parts/FileLinks'
import { PageHeader } from '@/parts/PageHeader'
import { supportText } from '@/parts/SupportLines'
import { Cell, HeadCell, NoRows, Row, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { kindNames, kindsOf, placesText } from '@/scanners'
import type { EndRow } from '@/types'
import { num } from '@/words'
import { usePlan } from '../Updates'
import { Choices } from './Choices'
import { hostsOfPlan, versionsText } from './planText'
import { fullName } from './Systems'

export const endStates = [
  ['ended', tr('Support has ended')],
  ['soon', tr('Support ends soon')],
  ['depends', tr('Depends on the edition')],
  ['paid', tr('Paid support')],
  ['stays', tr('Stays without support')],
] as const

/** What nobody repairs any more, or not for long: each system in its edition and version, and each program. */
export function EndOfLife() {
  const { params } = useShown()
  const { user } = useData()
  const { query, plan } = usePlan({ of: 'ends' })
  const rows = plan.ends ?? []
  const unknown = plan.support.find((s) => s.state === 'unknown')
  // Until the lists of programs were read, only findings tell what is installed.
  const unasked = !!plan.programsUnsynced
  const narrowed = !!(params.q || params.risk || params.support)
  return (
    <>
      <PageHeader title={tr('End of life')} about={many(rows.length, '{n} system or program without vendor support, or with support that ends soon{x1}. Replace or remove them: new vulnerabilities will not be fixed. 0 findings does not mean safe: scanners do not report every flaw of old versions.', '{n} systems and programs without vendor support, or with support that ends soon{x1}. Replace or remove them: new vulnerabilities will not be fixed. 0 findings does not mean safe: scanners do not report every flaw of old versions.', { x1: narrowed ? tr(', with these filters') : '' })}>
        <FileLinks url={exportUrl('plan.csv', query)} title={tr('The rows of this page')} />
      </PageHeader>
      <p className="px-(--edge) pb-2 text-[13px] text-muted">{rich('Paid support, or that something stays in use without support, is {x1}.', { x1: user.admin ? <>{rich('entered under <link>Settings, Host facts</link>', { link: (text) => <a className="text-action underline underline-offset-3" href="/settings/host-facts">{text}</a> })}</> : tr('entered by an administrator under Settings, Host facts') })}</p>
      <Choices plan={plan} hint={tr('Search system or software')} states={endStates} />
      <section data-slot="endoflife" className="min-w-0 border-t" aria-label={tr('End of life')}>
        {rows.length ? (
          <Table addressed>
            <TableHead>
              <HeadCell className="w-19 max-sm:w-16">{tr('No.')}</HeadCell>
              <HeadCell>{tr('Name')}</HeadCell>
              <HeadCell className="w-40 max-sm:hidden wide:w-56">{tr('Edition')}</HeadCell>
              <HeadCell className="w-36 max-sm:hidden wide:w-60">{tr('Version')}</HeadCell>
              <HeadCell className="w-36 max-desk:hidden">{tr('Type')}</HeadCell>
              <HeadCell className="w-50 max-sm:hidden wide:w-60">{tr('Support')}</HeadCell>
              <HeadCell numeric className="w-24">{kindNames[plan.kind][1]}</HeadCell>
              <HeadCell numeric className="w-24 max-sm:hidden">{tr('Findings')}</HeadCell>
              <HeadCell numeric className="w-26 max-desk:hidden wide:w-37">{tr('Known exploited')}</HeadCell>
              <HeadCell numeric className="w-24 max-sm:hidden">{tr('Critical#count')}</HeadCell>
            </TableHead>
            <tbody>
              {rows.map((r, i) => (
                <EndLine key={[r.kind, r.name, r.system, r.edition, r.version, r.state].join('\n')} n={i + 1} row={r} to={{ ...hostsOfPlan(params), kind: kindsOf(plan.kinds).length > 1 ? plan.kind : undefined }} />
              ))}
            </tbody>
          </Table>
        ) : (
          <NoRows>{narrowed ? tr('Nothing matches these filters.') : tr('Nothing here is out of support, or close to it.')}</NoRows>
        )}
        <p className="px-(--edge) py-2 text-[13px] text-muted">{rich('{x1}Software on Linux is not listed: the distribution maintains it, so the support of the system counts.{x2}', { x1: unknown && tr('For {kinds} the date is not known.', { kinds: placesText(unknown.kinds) }) + ' ', x2: unasked && ' ' + tr('The list of installed programs is not synced yet, so only software with findings is here.') })}</p>
      </section>
    </>
  )
}

function EndLine({ n, row: r, to }: { n: number; row: EndRow; to: Params }) {
  const system = r.kind === 'system'
  const full = system ? fullName({ name: r.system, edition: r.edition, version: r.version }) : r.name
  // The number and the list behind it are the same hosts.
  const hosts: Params = { ...to, support: r.state, product: r.name, ...(system && { system: full }) }
  const text = supportText(r)
  const support = text.slice(0, 1).toUpperCase() + text.slice(1)
  const version = system ? r.version || '–' : versionsText(r, 3)
  const known = system ? !!r.version : !!r.versions?.length
  const unchecked = system && r.unchecked === r.hosts && !r.findings
  const figure = (value: number) => (unchecked ? '–' : num(value))
  return (
    <Row data-end={full} data-support={r.state} onClick={() => go('Hosts', hosts)}>
      <Cell className="text-muted">{n}</Cell>
      <Cell className="font-semibold">
        <RowLink data-cut href={linkTo('Hosts', hosts)} title={tr('Show the hosts with {full}', { full })}>{system ? r.system : r.name}</RowLink>
        <SecondLine title={version}>{[r.edition, known && version].filter(Boolean).join(' ') || '–'}</SecondLine>
        <SecondLine title={support}>{support}</SecondLine>
      </Cell>
      <Cell data-cut title={r.edition} className={cn('max-sm:hidden', !r.edition && 'text-muted')}>{r.edition || '–'}</Cell>
      <Cell data-cut title={system ? r.version : versionsText(r)} className={cn('max-sm:hidden', !known && 'text-muted')}>{version}</Cell>
      <Cell className="max-desk:hidden">{system ? tr('Operating system') : tr('Software')}</Cell>
      <Cell data-cut title={support} className={cn('max-sm:hidden', r.state === 'ended' && 'text-late')}>{support}</Cell>
      <Cell numeric>{num(r.hosts)}</Cell>
      <Cell numeric className="max-sm:hidden" title={unchecked ? tr('Not checked by Wazuh') : undefined}>{figure(r.findings)}</Cell>
      <Cell numeric className="max-desk:hidden">{figure(r.exploited)}</Cell>
      <Cell numeric className="max-sm:hidden">{figure(r.critical)}</Cell>
    </Row>
  )
}
