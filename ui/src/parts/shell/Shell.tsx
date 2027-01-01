import { stop, tr } from '@/lang'
import { rich } from '@/rich'
import { decides } from '@/decisions'
import { Moon, Sun } from 'lucide-react'
import { linkTo } from '@/address'
import { connectionsLine } from '@/connections'
import { cn } from '@/lib/cn'
import { useStore } from '@/lib/store'
import { useLayout, useMenuCollapsed } from '@/layout'
import { chooseLook, shownLook, useDark } from '@/looks'
import { useData } from '@/queries'
import { showNews, useSync } from '@/sync'
import { lately, moment } from '@/words'
import { Button } from '../ui/button'
import { MainMenu } from './MainMenu'
import { SyncButton } from './SyncButton'
import { FindBox, MenuButton, Path } from './TopBar'
import { UserMenu } from './UserMenu'

const bar = 'h-1 origin-left rounded-xs group-hover/brand:animate-[bar-grows_0.5s_cubic-bezier(0.2,0.8,0.2,1)_both]'
function Brand({ short }: { short: boolean }) {
  return (
    <a data-slot="brand" href="/overview" className={cn('group/brand flex shrink-0 items-center gap-2.5 text-base leading-none font-semibold desk:px-3.5 desk:pt-4 desk:pb-3.5', short && 'desk:justify-center desk:px-0')}>
      <span aria-hidden="true" data-slot="mark" className="grid size-7 shrink-0 content-center gap-[3px] rounded-[7px] bg-[#1f2a36] px-1.5">
        <i className={cn(bar, 'bg-[#f04a3e]')} />
        <i className={cn(bar, 'w-3/4 bg-[#f58a45] [animation-delay:60ms]')} />
        <i className={cn(bar, 'w-1/2 bg-[#efc75e] [animation-delay:120ms]')} />
      </span>
      <span className={cn(short && 'desk:sr-only')}>{tr('FlawForge')}</span>
    </a>
  )
}

/** Whose FlawForge it is, when the administrator says so. A phone has no room for it. */
function Organization({ short }: { short: boolean }) {
  const { organization, logo } = useStore(shownLook)
  if (!organization && !(logo && !short)) return null
  return (
    <p data-slot="organization" title={organization} className={cn('flex min-w-0 items-center gap-2 text-[13px] text-muted max-sm:hidden desk:px-3.5 desk:pb-3', short && 'desk:hidden')}>
      {logo && <img src={logo} alt={organization ? '' : tr('Logo')} className="max-h-6 max-w-24 shrink-0 object-contain" />}
      <span className="truncate">{organization}</span>
    </p>
  )
}

/** Brand, menu and what concerns the whole app: a column on the left, or a line on top of a narrow window, where a button opens the menu. */
export function Shell() {
  const [collapsed] = useMenuCollapsed()
  const isDark = useDark()
  if (useLayout() === 'dashboard')
    return (
      <header id="rail" className="flex h-11 min-w-0 items-center gap-3 border-b bg-menu px-3 [&_[data-slot=brand]]:p-0 [&_[data-slot=organization]]:max-w-48 [&_[data-slot=organization]]:p-0 [&_[data-slot=source]]:w-auto [&_[data-slot=source]]:max-w-72 [&_[data-slot=source]_span]:truncate [&_[data-slot=user-button]]:w-auto [&_[data-action=news]]:w-auto">
        <MenuButton className="px-2" />
        <Brand short />
        <Organization short={false} />
        <MainMenu />
        <Path />
        <FindBox className="ml-auto w-full max-w-80 max-desk:hidden" />
        <Source narrow={false} />
        <UserMenu short={false} />
      </header>
    )
  return (
    <header id="rail" className="flex min-w-0 max-desk:items-center max-desk:gap-x-2 max-sm:gap-x-1 max-desk:border-b max-desk:bg-menu max-desk:px-(--edge) max-desk:py-1.5 desk:min-h-0 desk:flex-col desk:border-r desk:bg-menu">
      <MenuButton className="-ml-2 px-2 desk:hidden" />
      <Brand short={collapsed} />
      <Organization short={collapsed} />
      <FindBox narrow={collapsed} className="desk:mx-2 desk:mb-2 max-desk:w-8 max-desk:shrink-0 max-desk:justify-center max-desk:px-0" />
      <MainMenu />
      <div className="flex min-w-0 items-center gap-1 max-desk:ml-auto desk:flex-wrap desk:border-t desk:p-2">
        <Source narrow={collapsed} />
        <Button variant="ghost" data-action="theme" className={cn('px-2.5', !collapsed && 'desk:ml-auto', collapsed && 'desk:w-full')} aria-pressed={isDark} aria-label={tr('Dark theme')} title={tr('Dark theme')} onClick={() => void chooseLook({ mode: isDark ? 'light' : 'dark' })}>
          {isDark ? <Sun /> : <Moon />}
        </Button>
        <UserMenu short={collapsed} />
      </div>
    </header>
  )
}

/** How current the data is, the button that shows newer data, and the one that reads it again. */
function Source({ narrow }: { narrow: boolean }) {
  const { live, stale, updated, user, hosts } = useData()
  const { reading, unfinished, checked, newer, connections, failing, synced, missing, problem, wazuh } = useSync()
  // Several connections share one line; Wazuh alone is named. Without any, the data is as new as the last report.
  const all = connections > (wazuh ? 1 : 0) ? connectionsLine({ connections, failing, synced }) : null
  const reports = hosts ? tr('Last change {updated}', { updated: lately(updated) }) : tr('No reports yet')
  const hangs = !reading && unfinished ? tr('Reading has not finished since {unfinished}', { unfinished: lately(unfinished) }) : ''
  return (
    <>
      <a
        data-slot="source"
        href={linkTo(user.teamReader ? 'About' : 'Scanners')}
        className={cn('flex w-full min-w-0 items-center gap-2 rounded-control px-2.5 py-1 text-xs text-muted hover:bg-hover max-desk:hidden', (stale || hangs || all?.bad) && 'bg-warn-soft text-warn', narrow && 'justify-center')}
        title={all ? tr('{text}. The findings last changed on {updated}.', { text: all.text, updated: moment(updated) }) : !wazuh ? (hosts ? tr('The findings last changed on {updated}', { updated: moment(updated) }) : tr('Upload the first scanner report')) : missing ? (problem?.text ?? tr('Wazuh is being read')) : stale ? tr('Wazuh could not be read since then. Decisions are paused until it can.') : tr('The findings last changed on {updated}', { updated: moment(updated) })}
      >
        <i data-slot="dot" className={cn('size-2 shrink-0 rounded-full', stale || hangs || all?.bad ? 'bg-late' : wazuh || hosts || all ? 'bg-ok' : 'bg-unknown', reading && 'animate-pulse')} />
        <span className={cn('min-w-0', narrow && 'sr-only')}>{all ? all.text : !wazuh ? reports : missing ? (problem ? tr('Wazuh cannot be read') : tr('Reading Wazuh')) : stale ? tr('{x1} from {checked}, {x3}{x4}', { x1: live ? tr('Wazuh data') : tr('Demo data'), checked: lately(checked), x3: reading ? tr('new read running') : tr('out of date'), x4: hangs && stop() + hangs }) : tr('{x1}, checked {checked}{x3}', { x1: live ? 'Wazuh' : tr('Demo data'), checked: lately(checked), x3: hangs && stop() + hangs })}</span>
      </a>
      {newer && (
        <Button variant="link" data-action="news" className={cn('h-7 gap-1 px-2.5 text-[13px] max-sm:px-1.5', narrow ? 'desk:w-full desk:px-0' : 'desk:w-full desk:justify-start')} title={tr('Show what changed since this page was loaded')} aria-label={tr('Newer data · Show')} onClick={() => void showNews()}>{rich('<span>Newer data ·</span>Show', { span: (text) => <span className={cn('max-desk:hidden', narrow && 'desk:hidden')}>{text}</span> })}</Button>
      )}
      <SyncButton short={narrow} why={!user.edit ? tr('Only an analyst or an administrator can start a read') : wazuh || connections ? undefined : tr('Nothing is connected that could be read')} />
      {!decides(user) && <span className={cn('rounded-control border border-line-strong px-2 text-xs text-muted', narrow && 'desk:hidden', newer && 'max-sm:sr-only')}>{tr('Read only')}</span>}
    </>
  )
}
