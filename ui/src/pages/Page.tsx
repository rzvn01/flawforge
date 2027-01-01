import { tr } from '@/lang'
import { useSuspenseQuery } from '@tanstack/react-query'
import type { ComponentType } from 'react'
import type { Address, PageName } from '@/address'
import { isClosed } from '@/closed'
import { useShown } from '@/navigation'
import { pageFile } from '@/newVersion'
import { useData } from '@/queries'
import { isEmpty } from '@/scanners'
import { About } from './About'
import { Appearance } from './Appearance'
import { Configuration } from './Configuration'
import { Decisions } from './Decisions'
import { HostPage } from './HostPage'
import { Hosts } from './Hosts'
import { Many } from './Many'
import { Requests } from './Requests'
import { NotForRole } from './NotForRole'
import { OtherResults } from './OtherResults'
import { Overview } from './Overview'
import { Packages } from './Packages'
import { Password } from './Password'
import { Plan } from './Plan'
import { Profile } from './Profile'
import { TeamPage } from './TeamPage'
import { NothingYet, Welcome, withoutData } from './scanners/Welcome'
import { HandIn } from './scanners/HandIn'
import { Reported, Scanners } from './Scanners'
import { Teams } from './Teams'
import { Tickets } from './Tickets'
import { EndOfLife, Maintenance, NoFix, Systems } from './Updates'
import { Vulnerabilities } from './Vulnerabilities'

/** The large pages come as files of their own when somebody opens them. "Try again" asks for a file again. */
function fromFile(name: string, load: () => Promise<ComponentType>) {
  return function PageFromFile() {
    const { data: Shown } = useSuspenseQuery({ queryKey: ['file', name], queryFn: () => pageFile(load), gcTime: Infinity, meta: { page: true } })
    return <Shown />
  }
}
const Reports = fromFile(tr('Reports'), () => import('./Reports').then((m) => m.Reports))
const Fixes = fromFile('Fixes', () => import('./Fixes').then((m) => m.Fixes))
const Evidence = fromFile('Evidence', () => import('./Evidence').then((m) => m.Evidence))
const Summary = fromFile('Summary', () => import('./Summary').then((m) => m.Summary))
const Settings = fromFile('Settings', () => import('./Settings').then((m) => m.Settings))

const pages: Record<PageName, ComponentType> = {
  Overview, Vulnerabilities, Packages, Hosts, Host: HostPage, Configuration, OtherResults, Tickets, Plan, Systems, EndOfLife, NoFix, Maintenance,
  Exceptions: Decisions, Rules: Decisions, Expiring: Decisions, Approvals: Decisions, Mine: Decisions, Many, Requests,
  Dashboard: Reports, Summary, Fixes, Evidence, Teams, Settings, Profile, Appearance, Password, About,
  Scanners, Reported, HandIn,
}
/** The same key keeps the page, and with it the focus, what is open and what is typed; another one starts it afresh. */
export const pageKey = ({ page, params, thrown = 0 }: Address & { thrown?: number }) => `${thrown} ${page === 'Host' || page === 'Teams' || page === 'Many' ? page + (params.id ?? '') : page}`

export function Page() {
  const { page, params } = useShown()
  const data = useData()
  if (isClosed(data.user, page)) return <NotForRole page={page} />
  // What there is to do first is for people who see everything.
  const empty = isEmpty(data) && !data.user.teamReader
  if (empty && page === 'Overview') return <Welcome />
  if (empty && withoutData.includes(page)) return <NothingYet page={page} />
  const Shown = page === 'Teams' && params.id ? TeamPage : pages[page]
  return <Shown />
}
