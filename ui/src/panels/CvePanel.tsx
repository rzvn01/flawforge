import { tr } from '@/lang'
import { rich } from '@/rich'
import { useQuery, useSuspenseQuery } from '@tanstack/react-query'
import { hasNumber } from '@/noCve'
import { NoCveTag } from '@/parts/cells'
import { ChevronDown, ChevronUp, Plus, Users, X } from 'lucide-react'
import { Suspense, useEffect, type MouseEvent, type SyntheticEvent } from 'react'
import { exportUrl } from '@/api'
import { decides } from '@/decisions'
import { cn } from '@/lib/cn'
import { useStore } from '@/lib/store'
import { closeCve as close, mayLeaveCve, useShown } from '@/navigation'
import { report } from '@/messages'
import { LoadErrors } from '@/pages/LoadErrors'
import { cvePanel, dialog, halfWritten, type CvePanel as Opened } from '@/panels'
import { FileLinks } from '@/parts/FileLinks'
import { Button } from '@/parts/ui/button'
import { Dialog } from '@/parts/ui/dialog'
import { Input } from '@/parts/ui/form'
import { releasesOf, Severity } from '@/parts/cells'
import { linkTo } from '@/address'
import { detailQuery, infoQuery, listQuery, openCve, useData } from '@/queries'
import type { CveDetail, Installed } from '@/types'
import { aOneOf, countKinds, placesText } from '@/scanners'
import { epssText, num, ordinal, severityOf, shortDate } from '@/words'
import { CveAbout } from './cve/CveAbout'
import { fixedIn } from './cve/fixedIn'
import { useLayout } from '@/layout'
import { DecideBar, endWalk, neighbour } from './Keys'
import { HostBar } from './cve/HostBar'
import { HostTable } from './cve/HostTable'
import { useHostList } from './cve/hostList'
import { NotLoaded } from './cve/NotLoaded'
import { whyNoRule } from '@/parts/whyOff'

/** A click beside the panel closes it, unless a comment is half written. */
function pressBeside(e: MouseEvent<HTMLDialogElement>) {
  const el = e.currentTarget
  if (e.target === el && e.clientX < el.getBoundingClientRect().left && !halfWritten()) close()
}

/** Close and Escape ask before something half written is lost. */
const leave = () => void mayLeaveCve().then((yes) => yes && close(), report)
function pressEscape(e: SyntheticEvent<HTMLDialogElement>) {
  if (e.target !== e.currentTarget || !halfWritten()) return
  e.preventDefault()
  leave()
}

/** The panel on the right, over the page. */
export function CvePanel() {
  const opened = useStore(cvePanel)
  // In the workbench it stands beside the page. It is the same element, so that a layout can change under a half-written comment.
  const beside = useLayout() === 'workbench'
  useEffect(() => {
    if (!opened) endWalk()
  }, [opened])
  if (!opened) return null
  return (
    // The keyboard closes it with Escape and with the Close button.
    <Dialog key={opened.id} beside={beside} data-beside={beside || undefined} id="drawer" data-slot="sheet" aria-label={tr('{id} details', { id: opened.id })} className="mr-0 h-dvh max-h-dvh w-full max-w-full border-0 border-l desk:w-[min(1600px,90vw)]" onClose={close} onCancel={pressEscape} onMouseDown={beside ? undefined : pressBeside}>
      <LoadErrors part={opened.id} way={<Button onClick={close}>{tr('Close')}</Button>}>
        <Suspense>
          <OneCve opened={opened} />
        </Suspense>
      </LoadErrors>
    </Dialog>
  )
}

/** One CVE: what it is, what was said and decided about it, and its hosts. */
function OneCve({ opened }: { opened: Opened }) {
  const data = useData()
  const beside = useLayout() === 'workbench'
  const { data: cve } = useSuspenseQuery(detailQuery(opened.id, useShown()))
  // The panel is usable at once; the description, links and installed versions fill in when the index answers.
  const { data: more, error, refetch } = useQuery({ ...infoQuery(opened.id), enabled: !data.user.teamReader })
  const list = useHostList(cve, opened, more?.installed)
  const kinds = countKinds(cve.hosts)
  const off = whyNoRule(data, cve)
  const decide = (rule: boolean) => dialog.set({ cve, kind: 'review', how: 'scope', hosts: [], rule })
  return (
    <div data-slot="cve-panel" className="desk:h-full">
      <div data-slot="cve-parts" className={cn('max-desk:flex max-desk:flex-col', !beside && 'desk:grid desk:h-full desk:grid-cols-[320px_minmax(0,1fr)] wide:grid-cols-[370px_minmax(0,1fr)]')}>
        <section data-slot="cve-about" aria-label={tr('About this CVE')} className="min-w-0 px-(--edge) py-4 max-desk:contents desk:overflow-auto desk:border-r desk:bg-raised max-desk:[&>*]:mx-(--edge) max-desk:[&>:first-child]:mt-4">
          <h2 tabIndex={-1} data-autofocus className="pr-10 outline-none text-[22px] leading-7 font-semibold">{cve.id}<NoCveTag id={cve.id} /></h2>
          <p className="mb-3 text-muted wrap-anywhere">{rich('{pkg}{x2} on {kinds}', { pkg: cve.pkg, x2: cve.multiple && ' ' + tr('and other packages'), kinds: placesText(kinds) })}</p>
          <Facts cve={cve} installed={more?.installed} />
          {/* On a phone the hosts come before all of this. */}
          <div data-slot="cve-more" className="max-desk:order-last max-desk:pt-4 max-desk:pb-4">
            <CveAbout cve={cve} info={more?.info} failed={error && <NotLoaded what={tr('Description and installed versions')} error={error} again={refetch} />} chosen={list.chosen} />
          </div>
        </section>
        <section data-slot="cve-hosts" className="flex min-h-0 min-w-0 flex-col">
          <div className="flex flex-wrap items-center gap-2 px-(--edge) pt-4">
            <Input id="host-search" type="search" className="w-auto min-w-44 flex-1" placeholder={tr('Find {kinds}', { kinds: aOneOf(kinds, tr('group')) })} aria-label={tr('Find {kinds}', { kinds: aOneOf(kinds, tr('group')) })} value={list.search} onChange={(e) => list.find(e.target.value)} />
            <Button data-action="group" disabled={!!off} title={off ?? tr('For a host group, an operating system or everywhere. For ticked hosts, use Review')} onClick={() => decide(false)}>
              <Users />
              {tr('Decide for a group or all')}
            </Button>
            <Button data-action="rule" disabled={!!off} title={off} onClick={() => decide(true)}>
              <Plus />
              {tr('Create rule')}
            </Button>
            {!decides(data.user) && (
              <Button data-action="request" disabled={!data.askExceptions || !cve.hosts.length} title={!data.askExceptions ? tr('Requests are off here. Ask an administrator, who can turn them on under Settings, General') : cve.hosts.length ? undefined : tr('No host has this vulnerability any more')} onClick={() => dialog.set({ kind: 'request', cve })}>
                {tr('Request an exception')}
              </Button>
            )}
            <FileLinks url={exportUrl('vulnerability-hosts.csv', { cve: cve.id })} title={tr('All hosts of this CVE, with versions and decisions')} />
            {!beside && <Neighbours id={cve.id} />}
            <Button variant="ghost" size="icon" aria-label={tr('Close')} data-action="close" className="max-desk:absolute max-desk:top-3 max-desk:right-2" onClick={leave}>
              <X />
            </Button>
          </div>
          <HostBar cve={cve} opened={opened} list={list} />
          <HostTable cve={cve} list={list} installed={more?.installed} />
        </section>
      </div>
      {beside && <DecideBar cve={cve} list={list} />}
    </div>
  )
}

/** On to the next one without closing this one. A half-written comment is asked about, as when it is closed. */
function Neighbours({ id }: { id: string }) {
  return ([[-1, tr('Previous vulnerability of the list'), ChevronUp], [1, tr('Next vulnerability of the list'), ChevronDown]] as const).map(([step, name, Icon]) => {
    const to = neighbour(id, step)
    return (
      <Button key={step} variant="ghost" size="icon" data-action={step < 0 ? 'previous' : 'next'} aria-label={name} disabled={!to} title={to ? `${name}: ${to}` : step < 0 ? tr('It is the first one on this page of the list') : tr('It is the last one on this page of the list')} onClick={() => to && void openCve(to)}>
        <Icon />
      </Button>
    )
  })
}

function Facts({ cve, installed }: { cve: CveDetail; installed?: Partial<Record<string, Installed[]>> }) {
  const { feeds } = useData()
  const { kev, epss, hosts } = cve
  const late = hosts.filter((h) => h.overdue)
  const fixes = fixedIn(hosts, installed)
  const [worst] = hosts.toSorted((a, b) => severityOf(b) - severityOf(a))
  return (
    <dl className="mb-3 grid gap-1 [&_dt]:w-26 [&_dt]:shrink-0 [&_dt]:text-muted [&>div]:flex [&>div]:gap-3">
      {worst && (
        <div>
          <dt>{tr('Severity')}</dt>
          <dd className="font-medium"><Severity of={worst} /></dd>
        </div>
      )}
      <div>
        <dt>{tr('Known exploited (KEV)')}</dt>
        <dd className="font-medium">{!hasNumber(cve.id) ? tr('Not known without a CVE number') : kev ? listedText(kev) : !feeds.loaded ? tr('List not loaded') : feeds.missing?.length ? tr('Not known: the {x1} list is not loaded', { x1: feeds.missing.includes('eu') ? 'EU' : 'CISA' }) : tr('Not listed')}</dd>
      </div>
      <div>
        <dt>EPSS</dt>
        <dd className="font-medium">{epss ? tr('{epss}, {x2} percentile', { epss: epssText(epss), x2: ordinal(Math.round(epss.percentile * 100)) }) : hasNumber(cve.id) ? tr('No score') : tr('Not known without a CVE number')}</dd>
      </div>
      <div>
        <dt>{tr('Past due')}</dt>
        <dd className={late.length ? 'font-semibold text-late' : 'font-medium'}>{late.length ? placesText(countKinds(late)) : tr('None')}</dd>
      </div>
      {fixes && (
        <div>
          <dt>{tr('Fixed in')}</dt>
          <dd className="min-w-0 font-medium wrap-anywhere">{fixes}</dd>
        </div>
      )}
      {fixes && <WholePackage pkg={cve.pkg} than={fixes} />}
    </dl>
  )
}
/** The version of this row closes this one vulnerability. Another one of the same package can need a higher one, and nobody wants to patch twice. */
function WholePackage({ pkg, than }: { pkg: string; than: string }) {
  const { data } = useQuery({ ...listQuery('packages', { params: { q: pkg }, number: 1, rows: 25 }), meta: undefined })
  const found = data?.items.find((p) => p.pkg === pkg)
  if (!found || found.cves < 2) return null
  const [first, ...others] = releasesOf(found)
  if (!first || (!others.length && than.includes(first.version))) return null
  return (
    <div data-slot="whole-package">
      <dt>{rich('All {cves} CVEs of it', { cves: num(found.cves) })}</dt>
      <dd className="min-w-0 font-medium wrap-anywhere">
        {others.every((r) => r.version === first.version) ? tr('need {version} or newer.', { version: first.version }) + ' ' : tr('need a version that depends on the system.') + ' '}
        <a className="text-action underline underline-offset-3" href={linkTo('Plan', { q: pkg })}>{tr('See the update')}</a>
      </dd>
    </div>
  )
}

/** Which list has it, when there is a choice, and since when. */
function listedText({ added, ransomware, lists }: NonNullable<CveDetail['kev']>) {
  const since = (day: string) => (day ? ' ' + tr('since {day}', { day: shortDate(day) }) : '')
  const on = lists ? lists.map((l) => tr('{x1} list{since}', { x1: l.list === 'eu' ? 'EU' : 'CISA', since: since(l.since) })).join(', ') : tr('Listed{added}', { added: since(added) })
  return on + (ransomware ? tr(', used by ransomware') : '')
}
