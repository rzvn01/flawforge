import { tr } from '@/lang'
import { QueryClientProvider, useSuspenseQuery } from '@tanstack/react-query'
import { Megaphone } from 'lucide-react'
import { Suspense, useDeferredValue, useEffect, useLayoutEffect, useMemo, useState } from 'react'
import { sightOf } from './closed'
import { cn } from './lib/cn'
import { useStore } from './lib/store'
import { arrive, go, ShownProvider, where } from './navigation'
import { Page, pageKey } from './pages/Page'
import { LoadErrors, LoadingPageGoes } from './pages/LoadErrors'
import { CvePanel } from './panels/CvePanel'
import { ModalDialog } from './panels/ModalDialog'
import { AskDialog } from './parts/AskDialog'
import { SessionEnded } from './parts/SessionEnded'
import { DemoBar } from './parts/shell/DemoBar'
import { Shell } from './parts/shell/Shell'
import { TourHost } from './tour/TourHost'
import { CutTexts } from './parts/CutTexts'
import { WithoutWazuh } from './parts/WazuhProblem'
import { Toast } from './parts/Toast'
import { useLayout, useMenuCollapsed, useTooNarrow } from './layout'
import { ListKeys, NothingOpen } from './panels/Keys'
import { cvePanel } from './panels'
import { rowsPerPage } from './preferences'
import { client, DataProvider, lookAgain, summaryQuery, useBusy } from './queries'
import { useNews } from './sync'
import type { PageName } from './address'
import { knowPeople, moment } from './words'

export function App() {
  return (
    <QueryClientProvider client={client}>
      <LoadErrors>
        <Suspense>
          <Workspace />
        </Suspense>
      </LoadErrors>
      <AskDialog />
      <Toast />
      <CutTexts />
    </QueryClientProvider>
  )
}

function Workspace() {
  const { data } = useSuspenseQuery(summaryQuery)
  knowPeople(data.people, data.user.admin)
  const layout = useLayout()
  useTooNarrow()
  const [collapsed] = useMenuCollapsed()
  const beside = !!useStore(cvePanel) && layout === 'workbench'
  const visit = useStore(where)
  const rows = useStore(rowsPerPage)
  const target = useMemo(() => ({ ...visit, rows }), [visit, rows])
  // Until everything the next page needs is there, `shown` stays the old one and so does the page on screen.
  const shown = useDeferredValue(target)
  const waiting = shown !== target
  const busy = useBusy() || waiting
  useLayoutEffect(() => arrive(shown), [shown])
  // Another page, not another letter in the search box.
  useEffect(() => {
    if (visit.scroll.page != null) void lookAgain(true).catch(() => undefined)
  }, [visit])
  // A temporary password has to be replaced before anything else.
  const mustChange = !!data.user.mustChange && target.page !== 'Password'
  useEffect(() => {
    if (mustChange) go('Password')
  }, [mustChange])
  // Another role or other teams: what is on the page, and what it has kept, belongs to the sight before.
  const sight = sightOf(data.user)
  const [first] = useState(sight)
  useEffect(() => {
    if (sight !== first) location.reload()
  }, [sight, first])
  return (
    <DataProvider value={data}>
      <ShownProvider value={shown}>
      <button type="button" className="fixed -top-20 left-3 z-50 rounded-control bg-ink px-4 py-2 text-pane focus:top-3" data-action="skip" onClick={() => document.querySelector('main')?.focus()}>
        {tr('Skip to content')}
      </button>
      <div className={cn(
        'desk:grid desk:h-dvh',
        layout === 'dashboard' ? 'desk:grid-rows-[auto_minmax(0,1fr)]' : collapsed ? 'desk:grid-cols-[56px_minmax(0,1fr)]' : 'desk:grid-cols-[var(--menu-width)_minmax(0,1fr)]',
        layout === 'workbench' && (beside || shown.page === 'Vulnerabilities') && (collapsed ? 'desk:grid-cols-[56px_minmax(0,1fr)_var(--dock)]' : 'desk:grid-cols-[var(--menu-width)_minmax(0,1fr)_var(--dock)]'),
      )}>
        <Shell />
        <main id="main" tabIndex={-1} data-beside={beside || undefined} className="relative flex min-h-0 min-w-0 flex-col desk:overflow-auto" aria-busy={busy || undefined} inert={waiting && (target.page !== shown.page || target.thrown !== shown.thrown)}>
          {data.demo && <DemoBar copy={data.demo.copy} />}
          {data.notice && (
            <p role="status" data-slot="notice" className="flex items-center gap-2.5 border-b bg-action-soft px-(--edge) py-2">
              <Megaphone className="size-4 shrink-0" />
              <span className="min-w-0 wrap-anywhere">{data.notice}</span>
            </p>
          )}
          {data.noTeams && (
            <p role="status" data-slot="no-teams" className="border-b bg-warn-soft px-(--edge) py-2 font-medium text-warn">
              {data.noTeams}
            </p>
          )}
          <WithoutWazuh />
          {data.stale && !data.sync.missing && (
            <p data-slot="paused" className="bg-warn-soft px-(--edge) py-2 font-medium text-warn">
              {data.problem
                ? tr('{problem} Nothing of it was imported. You see what was read before, last on {checked}, and decisions about it are paused.', { problem: data.problem, checked: moment(data.sync.checked) })
                : tr('The inventory is older than expected: Wazuh was last read on {checked}. A new read starts by itself. Decisions are paused until it finishes, and this page then updates by itself.', { checked: moment(data.sync.checked) })}
              {data.scanners.length > 1 && ' ' + tr('What only other scanners report can still be decided in the panel of its CVE.')}
            </p>
          )}
          <LoadErrors again={shown}>
            <Suspense>
              {!mustChange && <Page key={pageKey(shown)} />}
              <LoadingPageGoes />
            </Suspense>
          </LoadErrors>
        </main>
        {layout === 'workbench' && !beside && <NothingOpen />}
      </div>
      <News page={target.page} />
      <ListKeys />
      <CvePanel />
      <ModalDialog />
      {data.demo && <TourHost />}
      <SessionEnded />
      </ShownProvider>
    </DataProvider>
  )
}

/** Looks for newer data in the background and announces it. A component of its own, so that its answers do not draw the page again. */
function News({ page }: { page: PageName }) {
  const newer = useNews(page)
  useEffect(() => {
    const look = () => {
      if (document.visibilityState === 'visible') void lookAgain(false).catch(() => undefined)
    }
    const timer = setInterval(look, 60_000)
    document.addEventListener('visibilitychange', look)
    return () => {
      clearInterval(timer)
      document.removeEventListener('visibilitychange', look)
    }
  }, [])
  return (
    <p role="status" data-slot="news" className="sr-only">
      {newer && tr('Newer data is available.')}
    </p>
  )
}
