import { tr } from '@/lang'
import { Menu, Search } from 'lucide-react'
import { useEffect } from 'react'
import { label, linkTo } from '@/address'
import { pathEnd } from '@/layout'
import { useStore } from '@/lib/store'
import { cn } from '@/lib/cn'
import { where } from '@/navigation'
import { dialog } from '@/panels'
import { useData } from '@/queries'
import { listName } from '@/scanners'
import { entryOf } from './MainMenu'
import { Button } from '../ui/button'

export const MenuButton = ({ className }: { className?: string }) => (
  <Button variant="ghost" data-action="menu" className={className} popoverTarget="side" aria-label={tr('Menu')} title={tr('Menu')}>
    <Menu />
  </Button>
)

/** Where the page on screen is, as links. */
export function Path() {
  const { page } = useStore(where)
  const end = useStore(pathEnd)
  const { kinds } = useData()
  const list = entryOf(page)
  const steps: [string, string | undefined][] = [
    [list === 'Hosts' ? listName(kinds) : label(list), linkTo(list, list === 'Vulnerabilities' ? { state: 'needs-review' } : {})],
    ...(end ? ([[end, undefined]] as [string, undefined][]) : []),
  ]
  return (
    <nav aria-label={tr('Path')} className="min-w-0 max-w-[34vw] max-desk:hidden">
      <ol className="flex items-center gap-1.5">
        {steps.map(([name, href], i) => {
          const last = i === steps.length - 1
          return (
            <li key={name} className="flex min-w-0 items-center gap-1.5">
              {i > 0 && <span aria-hidden="true" className="text-faint">/</span>}
              {last ? <b aria-current="page" className="truncate font-semibold" title={name}>{name}</b> : <a href={href} className="text-muted underline-offset-4 hover:text-action hover:underline">{name}</a>}
            </li>
          )
        })}
      </ol>
    </nav>
  )
}

/** Opens the search over everything: a button that looks like its field, and Ctrl+K as in other apps. */
export function FindBox({ narrow = false, className }: { narrow?: boolean; className?: string }) {
  useEffect(() => {
    const press = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() !== 'k' || !(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || dialog.get()) return
      e.preventDefault()
      dialog.set({ kind: 'find' })
    }
    addEventListener('keydown', press)
    return () => removeEventListener('keydown', press)
  }, [])
  return (
    <button type="button" data-action="find" title={tr('Search vulnerabilities, hosts and packages (Ctrl+K)')} className={cn('flex h-8 min-w-0 items-center gap-2 rounded-control border border-line-strong bg-pane px-2.5 text-muted hover:border-action', narrow && 'justify-center px-0', className)} onClick={() => dialog.set({ kind: 'find' })}>
      <Search aria-hidden="true" className="size-4 shrink-0" />
      <span className={cn('min-w-0 flex-1 truncate text-left max-desk:sr-only', narrow && 'sr-only')}>{tr('Search')}</span>
      <kbd aria-hidden="true" className={cn('font-text text-xs text-muted max-desk:hidden', narrow && 'hidden')}>{tr('Ctrl K')}</kbd>
    </button>
  )
}
