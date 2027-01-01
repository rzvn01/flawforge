import { many, tr } from '@/lang'
import { groupHead } from '@/parts/ui/headings'
import { useEffect, useRef } from 'react'
import { Ban, CalendarClock, ChartArea, ClipboardList, ChevronsLeft, ChevronsRight, Download, FileCheck, Hourglass, LayoutDashboard, MonitorCog, Package, Radar, Server, ShieldAlert, ShieldCheck, Settings, Ticket, UsersRound, X, type LucideIcon } from 'lucide-react'
import { isDecisionPage, label, linkTo, type PageName } from '@/address'
import { isClosed } from '@/closed'
import { cn } from '@/lib/cn'
import { useStore } from '@/lib/store'
import { useNarrow } from '@/lib/useNarrow'
import { useLayout, useMenuCollapsed } from '@/layout'
import { takenAlong, where } from '@/navigation'
import { useData } from '@/queries'
import { listName } from '@/scanners'
import type { Summary } from '@/types'
import { num } from '@/words'
import { Button } from '../ui/button'
import { SavedViews } from './SavedViews'

const groups: [string, [PageName, LucideIcon][]][] = [
  ['', [['Overview', LayoutDashboard]]],
  [tr('Findings'), [['Vulnerabilities', ShieldAlert], ['Packages', Package], ['Configuration', ShieldCheck], ['OtherResults', ClipboardList]]],
  [tr('Updates'), [['Plan', Download], ['Systems', MonitorCog], ['EndOfLife', Hourglass], ['NoFix', Ban], ['Maintenance', CalendarClock]]],
  [tr('Inventory'), [['Hosts', Server], ['Scanners', Radar]]],
  [tr('Follow-up'), [['Exceptions', FileCheck], ['Tickets', Ticket]]],
  [tr('Reporting'), [['Dashboard', ChartArea], ['Teams', UsersRound]]],
  [tr('Administration'), [['Settings', Settings]]],
]
export const menuLink = 'flex h-8 desk:[@media(max-height:860px)]:h-6.5 min-w-0 items-center gap-2 rounded-control px-2.5 text-ink whitespace-nowrap hover:bg-hover aria-[current=page]:bg-action-soft aria-[current=page]:font-semibold aria-[current=page]:text-action aria-[current=page]:[&_svg]:text-action [&_svg]:size-4 [&_svg]:text-muted [&_svg]:shrink-0 [&_svg]:stroke-[1.8]'

interface Count {
  n: number
  title: string
  late?: boolean
  /** Where the number leads when the entry itself opens more than it counts. */
  href?: string
}
/** What waits behind an entry, for the numbers at its end. */
function waiting(page: PageName, { pendingCVEs, toApprove, mine }: Summary) {
  const counts: Count[] = []
  if (page === 'Vulnerabilities') counts.push({ n: pendingCVEs, title: many(pendingCVEs, '{n} CVE with hosts awaiting review', '{n} CVEs with hosts awaiting review') })
  if (page === 'Exceptions') {
    counts.push({ n: toApprove, title: tr('{toApprove} you can approve', { toApprove: num(toApprove) }), href: '/decisions/approvals?approvable=yes' })
    counts.push({ n: mine, title: many(mine, '{n} decision of your teams with past-due findings', '{n} decisions of your teams with past-due findings'), href: '/decisions/my-teams?work=overdue', late: true })
  }
  return counts.filter(({ n }) => n)
}
const short = (n: number) => (n >= 10000 ? `${Math.floor(n / 1000)}k` : num(n))
const countLook = 'shrink-0 rounded-xs px-1 font-figures text-xs font-semibold'

/** The entry of the menu that a page belongs to. */
export const entryOf = (page: PageName): PageName =>
  page === 'Host' ? 'Hosts' : page === 'HandIn' || page === 'Reported' ? 'Scanners' : isDecisionPage(page) ? 'Exceptions' : page === 'Summary' || page === 'Fixes' || page === 'Evidence' ? 'Dashboard' : page

export function MainMenu() {
  const data = useData()
  const [collapsed, toggleMenu] = useMenuCollapsed()
  // The current entry follows the address, so it answers at the click, before the page has arrived.
  const address = useStore(where)
  const { page } = address
  const current = entryOf(page)
  // Without room beside the page, it opens over it. The browser closes it with Escape.
  const inBar = useLayout() === 'dashboard'
  const narrow = useNarrow() || inBar
  const menu = useRef<HTMLElement>(null)
  useEffect(() => {
    const open = menu.current
    if (!narrow || !open) return
    const chosen = (e: MouseEvent) => (e.target as Element).closest('a') && open.hidePopover()
    open.addEventListener('click', chosen)
    return () => open.removeEventListener('click', chosen)
  }, [narrow])
  return (
    <nav
      ref={menu}
      id="side"
      aria-label={tr('Main')}
      popover={narrow ? 'auto' : undefined}
      className={cn(
        'min-w-0 flex-col gap-4 desk:[@media(max-height:860px)]:gap-1.5 overflow-auto overscroll-contain px-2 text-ink open:flex max-desk:fixed max-desk:inset-y-0 max-desk:right-auto max-desk:left-0 max-desk:m-0 max-desk:h-dvh max-desk:w-64 max-desk:max-w-[85vw] max-desk:border-r max-desk:bg-menu max-desk:pt-1.5 max-desk:pb-3',
        // The window decides by itself, so that nothing is wide for a moment when it gets narrow.
        inBar ? 'desk:fixed desk:inset-y-0 desk:right-auto desk:left-0 desk:m-0 desk:h-dvh desk:w-64 desk:border-r desk:bg-menu desk:pt-1.5 desk:pb-3' : 'desk:flex desk:min-h-0 desk:flex-1 desk:pt-1 desk:pb-2',
      )}
    >
      {narrow && (
        <>
          {/* It takes the tap that closes the menu, so that nothing under the finger is pressed too. */}
          <div data-slot="beside-menu" aria-hidden="true" className="fixed inset-y-0 right-0 left-[min(16rem,85vw)] touch-none" onClick={() => menu.current?.hidePopover()} />
          <Button variant="ghost" data-action="closemenu" className="shrink-0 self-start px-2" popoverTarget="side" popoverTargetAction="hide" aria-label={tr('Close menu')} title={tr('Close menu')}>
            <X />
          </Button>
        </>
      )}
      {groups.filter(([, items]) => items[0]?.[0] !== 'Settings' || data.user.admin).map(([name, items]) => (
        <div key={name} className="flex shrink-0 flex-col gap-px">
          {name && <p className={cn('px-2.5 pb-1 desk:[@media(max-height:860px)]:pb-0', groupHead, collapsed && 'desk:sr-only')}>{name}</p>}
          {items
            // The configuration checks come from Wazuh, and the other results from scanners that have some.
            .filter(([item]) => !isClosed(data.user, item) && (item !== 'Tickets' || data.tickets !== 'off') && (item !== 'Configuration' || (data.wazuh && !!data.checks?.enabled)) && (item !== 'OtherResults' || data.otherResults > 0) && (item !== 'Maintenance' || data.windows))
            .map(([item, Icon]) => {
              const counts = waiting(item, data)
              const links = counts.filter((count) => count.href)
              const name = item === 'Hosts' ? listName(data.kinds) : label(item)
              return (
                <span key={item} className="relative flex shrink-0">
                  <a
                    className={cn(menuLink, 'flex-1', links.length === 1 && 'pr-11', links.length > 1 && 'pr-17', collapsed && 'desk:justify-center desk:px-0')}
                    href={linkTo(item, { ...(item === 'Vulnerabilities' && { state: 'needs-review' }), ...takenAlong(item, address) })}
                    title={name}
                    aria-current={current === item ? 'page' : undefined}
                  >
                    <Icon />
                    <span className={cn('min-w-0 truncate', collapsed && 'desk:hidden')}>{name}</span>
                    {counts.map(({ n, title, href }) =>
                      href ? null : (
                        <span key={title} data-slot="menu-count" className={cn(countLook, 'ml-auto text-muted', collapsed && 'desk:hidden')} title={title}>
                          {short(n)}
                        </span>
                      ),
                    )}
                  </a>
                  {/* A number that is not all the entry opens is a link of its own beside it. */}
                  {links.length > 0 && (
                    <span className={cn('absolute inset-y-0 right-2.5 flex items-center gap-1', collapsed && 'desk:hidden')}>
                      {links.map(({ n, title, href, late }) => (
                        <a key={title} data-slot="menu-count" href={href} title={title} aria-label={title} className={cn(countLook, 'hover:underline', late ? 'bg-late-soft text-late' : 'bg-hover text-ink')}>
                          {short(n)}
                        </a>
                      ))}
                    </span>
                  )}
                </span>
              )
            })}
        </div>
      ))}
      <SavedViews />
      <button type="button" data-action="nav" className={cn(menuLink, 'mt-auto shrink-0 text-faint max-desk:hidden', collapsed && 'justify-center px-0', inBar && 'hidden')} aria-controls="side" aria-expanded={!collapsed} aria-label={collapsed ? tr('Show menu text') : undefined} title={collapsed ? tr('Show menu text') : undefined} onClick={toggleMenu}>
        {collapsed ? <ChevronsRight /> : <ChevronsLeft />}
        {!collapsed && tr('Collapse menu')}
      </button>
    </nav>
  )
}
