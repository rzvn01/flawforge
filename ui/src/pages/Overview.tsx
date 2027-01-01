import { tr } from '@/lang'
import { LayoutGrid } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { useLayout } from '@/layout'
import { isClosedBlock } from '@/closed'
import { cn } from '@/lib/cn'
import { useStore } from '@/lib/store'
import { useNarrow } from '@/lib/useNarrow'
import { shownLook } from '@/looks'
import { cvePanel } from '@/panels'
import { SeverityChart } from '@/parts/charts/SeverityChart'
import { HostRows } from '@/parts/HostRows'
import { PageHeader } from '@/parts/PageHeader'
import { ReviewButton } from '@/parts/ReviewButton'
import { Button } from '@/parts/ui/button'
import { linkTo } from '@/address'
import { useData } from '@/queries'
import { countKinds, manyOf } from '@/scanners'
import { repeatText } from '@/versions'
import { nameOf } from '@/words'
import { ArrangeBar, Tools, useArrangement } from './overview/Arrange'
import { names, packed, toBlocks, usualWidth, viewOf, type Block, type Own } from './overview/blocks'
import { Figures } from './overview/Figures'
import { EndingSoon, ScannedLately, ScannerStates, TeamsLate, ViewList } from './overview/more'
import { FirstSteps } from './overview/FirstSteps'
import { NextCves } from './overview/NextCves'
import { Nothing, Part } from './overview/Part'
import { RestartHosts } from './overview/RestartHosts'
import { TodoList } from './overview/TodoList'

const spans = ['', 'desk:col-span-1', 'desk:col-span-2', 'desk:col-span-3', 'desk:col-span-4']
const parts: Record<Own, () => ReactNode> = {
  figures: () => <><Figures /><Repeats /></>,
  next: () => <Part name="next" title={names.next} about={tr('Known exploited first, then most critical findings, business-critical hosts before others')}><NextCves /></Part>,
  todo: () => <TodoList />,
  hosts: () => <LateHosts />,
  trend: () => <Part name="trend" title={names.trend}><SeverityChart className="px-(--edge) py-3" /></Part>,
  plan: () => <FirstSteps />,
  teams: () => <TeamsLate />,
  ending: () => <EndingSoon />,
  scanners: () => <ScannerStates />,
  scanned: () => <ScannedLately />,
  restart: () => <RestartHosts />,
}
function LateHosts() {
  const { topHosts } = useData()
  return (
    <Part name="hosts" title={tr('{x1} with most past-due findings', { x1: nameOf(manyOf(countKinds(topHosts))) })}>
      {topHosts.length ? <HostRows hosts={topHosts} criticalName={tr('Critical awaiting review')} /> : <Nothing>{tr('Nothing is past due.')}</Nothing>}
    </Part>
  )
}
/** What the figures count more than once. */
function Repeats() {
  const { versions } = useData()
  const text = versions && repeatText(versions)
  if (!text) return null
  return (
    <p data-slot="repeats" className="mt-3 text-[13px] text-muted">
      {text} <a className="text-action underline" href={linkTo('Vulnerabilities', { versions: 'newest' })}>{tr('Show only the newest versions')}</a>
    </p>
  )
}
/** Hidden blocks are gone from the page; saved views come from the person. */
function contentOf({ name }: Block) {
  const view = viewOf(name)
  return view ? <ViewList id={view} /> : parts[name as Own]()
}

/** The bar on top gives the page more room than the menu at the side, so it starts with four columns. */
const usualInBar = 'figures:3 next:2 todo:1 hosts:1 plan:2 trend:2'

/** What to do first, then where the fleet stands: blocks that everybody arranges for themselves. */
export function Overview() {
  const { hosts, sync, user } = useData()
  const layout = useLayout()
  const narrow = useNarrow()
  const beside = !!useStore(cvePanel) && layout === 'workbench'
  const { overview } = useStore(shownLook)
  const blocks = toBlocks(overview || (layout === 'dashboard' ? usualInBar : '')).filter(({ name }) => !isClosedBlock(user, name))
  const [arranging, setArranging] = useState(false)
  const arrangement = useArrangement(blocks)
  const columns = beside || narrow ? 1 : layout === 'dashboard' ? 4 : 3
  const spanned = blocks.map((block) => ({ ...block, span: columns === 1 ? 1 : block.width === 3 ? columns : block.width }))
  // While somebody arranges them, they stand exactly in the order that is kept.
  const shown = arranging ? spanned : packed(spanned, columns)
  // Zeros would look like good news. What is wrong stands on top of the page.
  if (sync.missing && !hosts) return <PageHeader title={tr('Overview')} about={tr('There are no findings to show yet.')} />
  return (
    <>
      <PageHeader title={tr('Overview')}>
        {!narrow && (
          <Button data-action="arrange" aria-pressed={arranging} onClick={() => setArranging(!arranging)}>
            <LayoutGrid />
            {arranging ? tr('Done') : tr('Arrange')}
          </Button>
        )}
        <ReviewButton />
      </PageHeader>
      {arranging && <ArrangeBar blocks={blocks} arrangement={arrangement} />}
      <div data-slot="overview" className={cn('grid gap-4 px-(--edge) pb-6 [--edge:16px] desk:px-6', layout === 'dashboard' && 'desk:gap-2 desk:px-4 desk:[--edge:12px]', columns === 4 && 'desk:grid-cols-4', columns === 3 && 'desk:grid-cols-3')}>
        {shown.map(({ name, width, span }) => (
          <div key={name} data-block={name} data-narrow={width < usualWidth(name) || undefined} className={cn('grid min-w-0', arranging && 'grid-rows-[auto_minmax(0,1fr)]', spans[span])}>
            {arranging && <Tools block={{ name, width }} blocks={blocks} arrangement={arrangement} />}
            <div className="grid min-w-0 content-stretch" inert={arranging}>{contentOf({ name, width })}</div>
          </div>
        ))}
        {!blocks.length && !arranging && <p className="py-8 text-muted desk:col-span-3">{tr('Every block is hidden. Arrange brings them back.')}</p>}
      </div>
    </>
  )
}
