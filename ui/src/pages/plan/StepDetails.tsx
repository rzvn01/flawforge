import { many, tr } from '@/lang'
import { richMany } from '@/rich'
import { useQuery } from '@tanstack/react-query'
import { CheckCheck, ClipboardCopy, ListChecks, SquareTerminal, Ticket } from 'lucide-react'
import { Fragment, useState } from 'react'
import { linkTo } from '@/address'
import { exportUrl } from '@/api'
import { dialog } from '@/panels'
import { FileLinks } from '@/parts/FileLinks'
import { releasesOf } from '@/parts/cells'
import { Quiet } from '@/parts/More'
import { Button } from '@/parts/ui/button'
import { ErrorText } from '@/parts/ui/form'
import { planStepQuery, useData } from '@/queries'
import { kindsOf } from '@/scanners'
import type { Plan, PlanStep } from '@/types'
import { messageOf, num, plural } from '@/words'
import { copyText } from './copyText'
import { hostsOfPlan, shortVersion, stepText, withoutVersion } from './planText'
import { StepCommands } from './StepCommands'
import { StepHosts } from './StepHosts'
import { whyNotAnalyst, whyNotMany } from '@/parts/whyOff'

const Fact = ({ name, children }: { name: string; children: string }) => (
  <p className="wrap-anywhere">
    <span className="text-muted">{name}:</span> {children}
  </p>
)
const some = 6
const list = (names: string[]) => names.slice(0, some).join('; ') + (names.length > some ? ' ' + tr('and {x1} more', { x1: num(names.length - some) }) : '')

function toInstall(step: PlanStep) {
  const releases = releasesOf(step)
  const [first] = releases
  if (first && releases.length > 1 && releases.every((r) => r.version === first.version)) return tr('{version} on every system', { version: first.version })
  return releases.map((r) => (r.os === 'Unknown' ? r.version : tr('{version} on {os}', { version: r.version, os: r.os }))).join('; ')
}

/** One step: versions, packages, its hosts, and what to do with it. */
export function StepDetails({ step, query, plan: { kind, kinds } }: { step: PlanStep; query: Record<string, string>; plan: Plan }) {
  const data = useData()
  const [commands, setCommands] = useState(false)
  const { data: found, error } = useQuery(planStepQuery(query, step.key))
  const { packages = [], versions = [], shared, cves, pending } = step
  // With nothing left to review, an update can still be marked as installed.
  const why = whyNotMany(data, kind === 'host' ? Math.max(pending, step.findings) : pending)
  const noTicket = data.tickets === 'off' ? tr('Tickets are turned off in the settings') : whyNotAnalyst(data, tr('create tickets'))
  return (
    <div data-slot="step-details" className="grid min-w-0 gap-3 bg-raised pt-3">
      <div className="grid gap-0.5 px-(--edge) text-[13px]">
        <Fact name={kind === 'host' ? tr('Install at least') : tr('Build again with at least')}>{toInstall(step)}</Fact>
        {packages.length > 0 && <Fact name={plural(packages.length, 'package') + ' ' + tr('updated together')}>{list(packages)}</Fact>}
        {versions.length > 0 && (
          <p className="wrap-anywhere">
            <span className="text-muted">{many(versions.length, '{n} installed version', '{n} installed versions')}:</span>{' '}
            {versions.map((v, i) => (
              <Fragment key={v.version}>
                {i > 0 && ', '}
                <a data-version={v.version} className="text-action underline underline-offset-3" href={linkTo('Hosts', { ...hostsOfPlan(query), kind: kindsOf(kinds).length > 1 ? kind : undefined, software: step.key, version: v.version })} title={tr('Show the {kinds} with this version', { kinds: tr(kind + 's') })}>{shortVersion(v.version)}</a> ({num(v.hosts)})
              </Fragment>
            ))}
            {withoutVersion(step).map((text) => ', ' + text)}
          </p>
        )}
        <Fact name={tr('Fixes#verb')}>{plural(cves, 'CVE')}</Fact>
        {shared > 0 && <p>{richMany(shared, '{n} more finding on these {kinds} also need another update. They are not counted here: they go when both are installed.', '{n} more findings on these {kinds} also need another update. They are not counted here: they go when both are installed.', { kinds: tr(kind + 's') })}</p>}
      </div>
      <div className="flex flex-wrap gap-2 px-(--edge)">
        <Button variant="primary" data-action="mark" disabled={!!why} title={why} onClick={() => dialog.set({ kind: 'mark', step, of: kind, plan: query })}>
          <CheckCheck />
          {tr('Decide')}
        </Button>
        <Button data-action="ticket" disabled={!!noTicket} title={noTicket} onClick={() => dialog.set({ kind: 'ticket', step, of: kind, plan: query })}>
          <Ticket />
          {tr('Create ticket')}
        </Button>
        <Button data-action="copystep" disabled={!found} onClick={() => found && void copyText(stepText(step, found.items, kind))}>
          <ClipboardCopy />
          {tr('Copy as text')}
        </Button>
        {kind === 'host' && (
          <Button data-action="commands" aria-expanded={commands} onClick={() => setCommands(!commands)}>
            <SquareTerminal />
            {tr('Commands')}
          </Button>
        )}
        <FileLinks url={exportUrl('plan.csv', { ...query, update: step.key })} label={tr('Export {kinds} as', { kinds: tr(kind + 's') })} />
        <Button asChild>
          <a href={linkTo('Vulnerabilities', { state: 'open', ...query, update: step.key, kind: kindsOf(kinds).length > 1 ? kind : undefined })}>
            <ListChecks />
            {tr('Show CVEs')}
          </a>
        </Button>
      </div>
      {commands && <StepCommands step={step.key} query={query} />}
      <div className="flex max-h-105 min-w-0 flex-col border-t bg-pane">
        {found ? (
          <StepHosts hosts={found.items} kind={kind} versions={versions.length > 0 || !!step.unversioned} />
        ) : (
          <div className="px-(--edge) py-3">{error ? <ErrorText>{messageOf(error)}</ErrorText> : <Quiet>{tr('Loading the {kinds}…', { kinds: tr(kind + 's') })}</Quiet>}</div>
        )}
      </div>
    </div>
  )
}
