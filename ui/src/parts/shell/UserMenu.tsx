import { tr } from '@/lang'
import { groupHead } from '@/parts/ui/headings'
import { documentation } from '@/connections'
import { BookOpen, ChevronDown, CircleUserRound, Info, KeyRound, LogOut, Settings, Palette, UserRound, type LucideIcon } from 'lucide-react'
import { label, linkTo, type PageName } from '@/address'
import { cn } from '@/lib/cn'
import { useStore } from '@/lib/store'
import { where } from '@/navigation'
import { useData } from '@/queries'
import type { Role, User } from '@/types'
import { basicOf, hostChoices, isOwn, roleName, roleOf, roles, roleWith, type Basic } from '@/pages/settings/roles'
import { Button } from '../ui/button'
import { Menu, MenuChoice, MenuItem, MenuOption } from '../ui/menu'
import { LookMenu } from './LookMenu'

const items: [PageName, LucideIcon, (user: User) => boolean][] = [
  ['Profile', UserRound, () => true],
  ['Appearance', Palette, () => true],
  ['Password', KeyRound, (user) => !!user.local],
  ['Settings', Settings, (user) => user.admin],
  ['About', Info, () => true],
]

/** The menu closes at the click, and a form inside it would be gone before the browser sends it. */
function signOut() {
  const form = document.createElement('form')
  form.method = 'post'
  form.action = '/logout'
  document.body.append(form)
  form.submit()
}

const option = 'data-disabled:cursor-default data-disabled:opacity-45 flex h-8 cursor-pointer items-center rounded-control px-2.5 text-sm outline-none data-highlighted:bg-hover data-[state=checked]:bg-action-soft data-[state=checked]:font-semibold data-[state=checked]:text-action'
/** The demo has no accounts: each role can be tried here. */
function ViewAs() {
  const { user } = useData()
  const now = roleOf(user), basic = basicOf(now)
  function choose(role: Role) {
    document.cookie = `demo-role=${role}; path=/; SameSite=Lax`
    location.assign('/')
  }
  return (
    <div className="mt-1.5 border-t pt-1.5">
      <p className={cn('px-2.5 py-1', groupHead)}>{tr('View as')}</p>
      <MenuChoice name={tr('View as')} value={basic} onChange={(value) => choose(roleWith(value as Basic, isOwn(now)))}>
        {roles.toReversed().map(([role, name]) => (
          <MenuOption key={role} value={role} className={option}>{name}</MenuOption>
        ))}
      </MenuChoice>
      <p className={cn('px-2.5 pt-2 pb-1', groupHead)}>{tr('Hosts')}</p>
      <MenuChoice name={tr('Hosts')} value={isOwn(now) ? 'own' : 'all'} onChange={(value) => choose(roleWith(basic, value === 'own'))}>
        {hostChoices.map(([id, name]) => (
          <MenuOption key={id} value={id} disabled={basic === 'admin'} title={basic === 'admin' ? tr('Administrators see all hosts') : undefined} className={option}>{name}</MenuOption>
        ))}
      </MenuChoice>
    </div>
  )
}

/** Everything about the signed-in person, and what concerns the whole app. */
export function UserMenu({ short }: { short: boolean }) {
  const { user, live } = useData()
  const { page } = useStore(where)
  return (
    <Menu
      button={
        <Button variant="ghost" data-slot="user-button" className={cn('min-w-0 px-2.5 desk:w-full desk:justify-start', short && 'desk:justify-center')} aria-label={tr('Your account: {name}', { name: user.name })} title={user.name}>
          <CircleUserRound />
          <span className={cn('min-w-0 truncate max-desk:hidden', short && 'desk:hidden')}>{user.name}</span>
          <ChevronDown className={cn(short && 'desk:hidden')} />
        </Button>
      }
    >
      <p className="mb-1.5 grid border-b px-2.5 pt-1.5 pb-2.5 text-sm">
        <strong className="font-semibold">{user.name}</strong>
        <small className="text-xs text-muted">{roleName(user)}</small>
      </p>
      {items
        .filter(([, , mayUse]) => mayUse(user))
        .map(([name, Icon]) => (
          <MenuItem key={name}>
            <a href={linkTo(name)} aria-current={page === name ? 'page' : undefined}>
              <Icon />
              {label(name)}
            </a>
          </MenuItem>
        ))}
      <MenuItem>
        <a data-action="documentation" href={documentation} target="_blank" rel="noreferrer">
          <BookOpen />
          {tr('Documentation')}
        </a>
      </MenuItem>
      <LookMenu />
      {!live && <ViewAs />}
      {live && (
        <div className="mt-1.5 border-t pt-1.5">
          <MenuItem>
            <button type="button" onClick={signOut}>
              <LogOut />
              {tr('Sign out')}
            </button>
          </MenuItem>
        </div>
      )}
    </Menu>
  )
}
