import { tr } from '@/lang'
import { rich } from '@/rich'
import { useSuspenseQuery } from '@tanstack/react-query'
import { Plug, Upload } from 'lucide-react'
import { label, linkTo, type PageName } from '@/address'
import { PageHeader } from '@/parts/PageHeader'
import { Button, LinkButton } from '@/parts/ui/button'
import { whyNotAdmin } from '@/parts/whyOff'
import { connectionsQuery, useData } from '@/queries'
import { listed } from '@/scanners'
import { HandInParts, mayHandIn } from './HandIn'

/** The pages that are only tables of findings. */
export const withoutData: PageName[] = ['Vulnerabilities', 'Packages', 'Hosts', 'Configuration', 'OtherResults', 'Dashboard', 'Fixes', 'Teams']

/** The first page of an installation, until the first report is there. */
export function Welcome() {
  const data = useData()
  const { user } = data
  const { data: { items, kinds } } = useSuspenseQuery(connectionsQuery)
  return (
    <>
      <PageHeader title={tr('Welcome to FlawForge')} about={tr('FlawForge collects what your vulnerability scanners find and helps you decide what to do first. It has no data yet: it starts with the first scanner.')}>
        <LinkButton variant="primary" data-action="connect" href={linkTo('Scanners')} why={whyNotAdmin(data, tr('connect a scanner'))}>
          <Plug />
          {tr('Connect a scanner')}
        </LinkButton>
      </PageHeader>
      <ol data-slot="first-steps" className="grid gap-3 border-t px-(--edge) py-4 sm:grid-cols-3 sm:gap-6 [&_strong]:block [&_strong]:font-semibold">
        <li>{rich('<b>1. Connect</b>FlawForge reads the scanners that you have by itself. {x1}', { b: (text) => <strong>{text}</strong>, x1: !user.admin ? tr('An administrator sets them up.') : items.length ? tr('Set them up under Scanners.') : tr('Under Scanners you can connect {x1}.', { x1: listed(kinds.map((k) => k.title)) }) })}</li>
        <li>{rich('<b>2. Or upload a report</b>Drop the file of a scan below. A script can do it after every scan.', { b: (text) => <strong>{text}</strong> })}</li>
        <li>{rich('<b>3. Decide</b>Overview then shows what to look at first. For each finding you say what happens with it.', { b: (text) => <strong>{text}</strong> })}</li>
      </ol>
      <HandInParts />
    </>
  )
}

/** Any other page before the first report. */
export function NothingYet({ page }: { page: PageName }) {
  const data = useData()
  return (
    <>
      <PageHeader title={label(page)} />
      <div data-slot="nothing-yet" className="grid justify-items-center gap-3 border-t px-4 py-12 text-center text-muted">
        <p>{tr('Nothing here yet. This page fills with the first findings of a scanner.')}</p>
        <Button asChild variant={mayHandIn(data) ? 'primary' : 'outline'}>
          <a href={linkTo('HandIn')}>
            <Upload />
            {mayHandIn(data) ? tr('Upload a report') : tr('How to upload a report')}
          </a>
        </Button>
      </div>
    </>
  )
}
