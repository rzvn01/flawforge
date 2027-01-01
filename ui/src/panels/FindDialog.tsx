import { rich } from '@/rich'
import { tr } from '@/lang'
import { useQuery } from '@tanstack/react-query'
import { Search } from 'lucide-react'
import { useDeferredValue, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { label, linkTo, linkToCve, type PageName } from '@/address'
import { isClosed } from '@/closed'
import type { Summary } from '@/types'
import { Input } from '@/parts/ui/form'
import { listQuery, useData } from '@/queries'
import { listName } from '@/scanners'
import { num, plural } from '@/words'

const few = { number: 1, rows: 5 }
const row = 'flex min-w-0 items-baseline gap-2 rounded-control px-2 py-1 hover:bg-hover'

const settingsPages = { 'Settings: general, deadlines': '/settings', 'Settings: teams': '/settings/teams', 'Settings: host facts, maintenance windows': '/settings/host-facts', 'Settings: notifications, mail': '/settings/notifications', 'Settings: ticket systems': '/settings/ticket-systems', 'Settings: appearance for all': '/settings/appearance', 'Settings: access, API tokens, accounts': '/settings/access', 'Settings: change history': '/settings/history' }
/** The pages by their names, so that nobody has to know in which part of the menu they are. */
function pagesFor(q: string, data: Summary) {
  const all: { name: string; to: string }[] = [
    ...(['Overview', 'Vulnerabilities', 'Packages', 'Configuration', 'OtherResults', 'Plan', 'Systems', 'EndOfLife', 'NoFix', 'Maintenance', 'Hosts', 'Scanners', 'Exceptions', 'Rules', 'Expiring', 'Tickets', 'Dashboard', 'Summary', 'Fixes', 'Evidence', 'Teams', 'About'] as const).filter((p) => !isClosed(data.user, p)).map((p) => ({ name: label(p), to: linkTo(p) })),
    { name: tr('Decisions: audit log'), to: linkTo('Exceptions', { history: 'yes' }) },
    ...(data.user.admin ? Object.entries(settingsPages).map(([name, to]) => ({ name, to })) : []),
  ]
  return all.filter(({ name }) => name.toLowerCase().includes(q.toLowerCase())).slice(0, 5)
}

/** One search over the lists that people look in, from every page: the same words may be a CVE, a host or a package. */
export function FindDialog({ text: first = '' }: { text?: string }) {
  const data = useData()
  const { kinds } = data
  const [text, setText] = useState(first)
  const q = useDeferredValue(text.trim())
  const on = q.length > 1
  const ask = { params: { q }, ...few }
  const quietly = { enabled: on, meta: undefined }
  const cves = useQuery({ ...listQuery('vulnerabilities', ask), ...quietly })
  const hosts = useQuery({ ...listQuery('hosts', ask), ...quietly })
  const packages = useQuery({ ...listQuery('packages', ask), ...quietly })
  const found = [cves, hosts, packages]
  const pages = on ? pagesFor(q, data) : []
  const results = useRef<HTMLDivElement>(null)
  const links = () => [...(results.current?.querySelectorAll<HTMLElement>('a[data-found]') ?? [])]
  /** Enter opens the first one, once the answer is about what is typed; the arrows go through them. */
  function fromField(e: KeyboardEvent) {
    if (e.key !== 'Enter' && e.key !== 'ArrowDown') return
    e.preventDefault()
    const [first] = links()
    if (e.key === 'ArrowDown') first?.focus()
    else if (q === text.trim() && found.every((f) => !f.isFetching)) first?.click()
  }
  function among(e: KeyboardEvent) {
    const all = links(), at = all.indexOf(e.target as HTMLElement)
    if (at < 0 || (e.key !== 'ArrowDown' && e.key !== 'ArrowUp')) return
    e.preventDefault()
    if (e.key === 'ArrowUp' && !at) document.querySelector<HTMLElement>('[data-slot=find] input')?.focus()
    else all[at + (e.key === 'ArrowDown' ? 1 : -1)]?.focus()
  }
  return (
    <div data-slot="find" className="grid max-h-[80dvh] grid-rows-[auto_minmax(0,1fr)] gap-3 p-5">
      <div className="grid gap-2">
        <h2 id="modal-title" className="text-lg font-semibold">{tr('Search')}</h2>
        <div className="relative">
          <Search aria-hidden="true" className="absolute top-2 left-2.5 size-4 text-faint" />
          <Input type="search" data-autofocus className="pl-8" aria-label={tr('Search vulnerabilities, hosts and packages')} placeholder={tr('CVE, host or package')} value={text} onChange={(e) => setText(e.target.value)} onKeyDown={fromField} />
        </div>
      </div>
      {/* The arrows go from link to link; each of them is reached with Tab too. */}
      {/* eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions */}
      <div ref={results} role="status" onKeyDown={among} className="grid min-h-40 content-start gap-3 overflow-auto">
        {!on ? (
          <p className="text-muted">{tr('Type at least two characters.')}</p>
        ) : !pages.length && found.every((f) => f.data?.total === 0) ? (
          <p className="text-muted">{rich('Nothing has “{q}” in its name. Search for a part of a CVE ID, of the name of a host or of a package.', { q })}</p>
        ) : (
          <>
            {pages.length > 0 && (
              <section aria-label={tr('Pages')}>
                <h3 className="border-b pb-1 font-semibold">{tr('Pages')}</h3>
                {pages.map(({ name, to }) => <a key={name} data-found className={row} href={to}>{name}</a>)}
              </section>
            )}
            <Group page="Vulnerabilities" name={tr('Vulnerabilities')} q={q} total={cves.data?.total}>
              {cves.data?.items.map((c) => <a key={c.id} data-found className={row} href={linkToCve(c.id)}><b className="shrink-0 font-semibold">{c.id}</b><span className="truncate text-muted">{c.pkg}</span></a>)}
            </Group>
            <Group page="Hosts" name={listName(kinds)} q={q} total={hosts.data?.total}>
              {hosts.data?.items.map((h) => <a key={h.id} data-found className={row} href={linkTo('Host', { id: h.id })}><b className="min-w-0 truncate font-semibold">{h.name}</b><span className="truncate text-muted">{h.os}</span></a>)}
            </Group>
            <Group page="Packages" name={tr('Packages')} q={q} total={packages.data?.total}>
              {packages.data?.items.map((p) => <a key={p.pkg} data-found className={row} href={linkTo('Vulnerabilities', { pkg: p.pkg })}><b className="min-w-0 truncate font-semibold">{p.pkg}</b><span className="shrink-0 text-muted">{plural(p.cves, 'CVE')}</span></a>)}
            </Group>
          </>
        )}
      </div>
    </div>
  )
}
function Group({ page, name, q, total, children }: { page: PageName; name: string; q: string; total?: number; children: ReactNode }) {
  if (!total) return null
  return (
    <section aria-label={name}>
      <h3 className="flex items-baseline justify-between gap-3 border-b pb-1 font-semibold">
        {name}
        <a className="text-[13px] font-normal text-action hover:underline" href={linkTo(page, { q })}>{rich('Show all {total}', { total: num(total) })}</a>
      </h3>
      {children}
    </section>
  )
}
