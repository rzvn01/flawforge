import { useSuspenseQuery } from '@tanstack/react-query'
import { Plug, Upload } from 'lucide-react'
import { label, linkTo, type PageName } from '@/address'
import { PageHeader } from '@/parts/PageHeader'
import { Button, LinkButton } from '@/parts/ui/button'
import { whyNotAdmin } from '@/parts/whyOff'
import { connectionsQuery, useData } from '@/queries'
import { documentation, startAgain } from '@/connections'
import { listed } from '@/scanners'
import { HandInParts, mayHandIn } from './HandIn'

/** The pages that are only tables of findings. */
export const withoutData: PageName[] = ['Vulnerabilities', 'Packages', 'Hosts', 'Configuration', 'OtherResults', 'Dashboard', 'Fixes', 'Teams']

/** The first page of an installation without Wazuh, until the first report is there. */
export function Welcome() {
  const data = useData()
  const { user } = data
  const { data: { items, kinds } } = useSuspenseQuery(connectionsQuery)
  return (
    <>
      <PageHeader title="Welcome to FlawForge" about="FlawForge collects what your vulnerability scanners find and helps you decide what to do first. It has no data yet: it starts with the first scanner.">
        <LinkButton variant="primary" data-action="connect" href={linkTo('Scanners')} why={whyNotAdmin(data, 'connect a scanner')}>
          <Plug />
          Connect a scanner
        </LinkButton>
      </PageHeader>
      <ol data-slot="first-steps" className="grid gap-3 border-t px-(--edge) py-4 sm:grid-cols-3 sm:gap-6 [&_strong]:block [&_strong]:font-semibold">
        <li>
          <strong>1. Connect</strong>
          FlawForge reads the scanners that you have by itself. {!user.admin ? 'An administrator sets them up.' : items.length ? 'Set them up under Scanners.' : `Under Scanners you can connect ${listed(kinds.map((k) => k.title))}.`}
        </li>
        <li>
          <strong>2. Or upload a report</strong>
          Drop the file of a scan below. A script can do it after every scan.
        </li>
        <li>
          <strong>3. Decide</strong>
          Overview then shows what to look at first. For each finding you say what happens with it.
        </li>
      </ol>
      <HandInParts />
      {user.admin && (
        <p data-slot="use-wazuh" className="border-t px-(--edge) py-4 text-muted">
          Wazuh is connected in the configuration of the server: set <code>INDEXER_URL</code>, <code>INDEXER_USERNAME</code> and <code>INDEXER_PASSWORD</code>, and <code>WAZUH_ROOT_CA</code> when its certificate is its own. Then {startAgain}. <a className="text-action underline underline-offset-3" href={documentation + 'wazuh-access'} target="_blank" rel="noreferrer">How to make the read-only user in Wazuh</a>.
        </p>
      )}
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
        <p>Nothing here yet. This page fills with the first findings of a scanner.</p>
        <Button asChild variant={mayHandIn(data) ? 'primary' : 'outline'}>
          <a href={linkTo('HandIn')}>
            <Upload />
            {mayHandIn(data) ? 'Upload a report' : 'How to upload a report'}
          </a>
        </Button>
      </div>
    </>
  )
}
