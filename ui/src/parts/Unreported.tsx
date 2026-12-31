import type { ReactNode } from 'react'
import { dialog } from '@/panels'
import { useData } from '@/queries'
import type { HostDetail } from '@/types'
import { filtersOf, noListsText, signedOut, tooMuch, unreportedOn } from '@/unreported'
import { num, plural } from '@/words'
import { Button } from './ui/button'
import { whyNotAll } from './whyOff'

function Bar({ children, buttons }: { children: ReactNode; buttons: ReactNode }) {
  const data = useData()
  return (
    <div data-slot="unreported" className="flex flex-wrap items-center gap-x-6 gap-y-2 border-t bg-raised px-(--edge) py-2">
      <p className="min-w-60 flex-1 text-[13px]">
        {children}
        {data.noLists && <span className="block text-warn">{noListsText(data.user.admin, data.listsWhy)}</span>}
      </p>
      <div className="flex flex-wrap gap-2">{buttons}</div>
    </div>
  )
}

/** Above a list that is narrowed to what nobody reports any more. */
export function UnreportedList({ params, some }: { params: Partial<Record<string, string>>; some: boolean }) {
  const off = whyNotAll(useData()) ?? (some ? undefined : 'Nothing is on this list')
  return (
    <Bar buttons={<Button data-action="check-lost" disabled={!!off} title={off} onClick={() => dialog.set({ kind: 'lost', list: filtersOf(params), where: 'on this list' })}>Mark as checked</Button>}>
      {params.why === tooMuch
        ? 'So much was gone at once that the scanner may have left it out. If it is really gone, mark it as checked.'
        : params.why === signedOut
        ? 'These programs are no longer in the lists of their hosts, but that does not show that they were removed: Wazuh can lose a part of a list, and it sees programs of a Windows user only while that user is signed in. Look at the hosts, narrow the list to what you have checked, and mark it as checked.'
        : 'No scanner reports these any more, but nothing proves a fix. They stay open until it is proven or someone has checked them.'}
    </Bar>
  )
}

/** On the page of a host. What is held because so much was gone at once can be confirmed by itself. */
export function UnreportedHere({ host }: { host: HostDetail }) {
  const data = useData()
  const off = whyNotAll(data)
  const { all, held, by } = unreportedOn(host, data)
  if (!all) return null
  const check = (why?: string) => dialog.set({ kind: 'lost', list: filtersOf({ state: 'open', host: host.id, unreported: 'yes', ...(why && { why }) }), where: 'on ' + host.name })
  return (
    <Bar
      buttons={
        <>
          {held > 0 && <Button data-action="confirm-gone" disabled={!!off} title={off} onClick={() => check(tooMuch)}>{held === 1 ? 'Confirm removal' : `Confirm removal of ${num(held)}`}</Button>}
          {all > held && <Button data-action="check-lost" disabled={!!off} title={off} onClick={() => check()}>{held ? `Mark all ${num(all)} as checked` : 'Mark as checked'}</Button>}
        </>
      }
    >
      {plural(all, 'open finding')} on this {host.kind} {all === 1 ? 'is' : 'are'} no longer reported, but nothing proves a fix.
      {held > 0 && ` ${held === all ? 'So' : `For ${num(held)} of them, so`} much was gone at once that ${by} may have left it out.`}
    </Bar>
  )
}
