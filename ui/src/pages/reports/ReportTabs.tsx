import { tr } from '@/lang'
import { useEffect } from 'react'
import { linkTo, type Params } from '@/address'
import { createStore } from '@/lib/store'
import { useShown } from '@/navigation'
import { tabList, tabLook } from '@/parts/tabs'

const tabs = [
  { page: 'Dashboard', name: tr('Figures') },
  { page: 'Summary', name: tr('Summary') },
  { page: 'Fixes', name: tr('Fixes') },
  { page: 'Evidence', name: tr('Evidence') },
] as const
const ofEvidence = ['period', 'from', 'to'], ofSummary = [...ofEvidence, 'team', 'group']
const kept = createStore<Params>({})
const pick = (params: Params, names: string[]): Params => Object.fromEntries(names.map((name) => [name, params[name]]))
/** The reports are tabs of one page; each keeps its own address. */
export function ReportTabs() {
  const { page, params } = useShown()
  // The time and the hosts that somebody has chosen stay while the tabs are changed.
  const own = { Summary: ofSummary, Evidence: ofEvidence, Fixes: ['team'] }[page as string]
  const chosen = own ? { ...kept.get(), ...pick(params, own) } : kept.get()
  useEffect(() => {
    if (own) kept.set(chosen)
  })
  return (
    <nav data-slot="tabs" aria-label={tr('Reports')} className={tabList}>
      {tabs.map((t) => (
        <a key={t.page} href={linkTo(t.page, t.page === 'Summary' ? chosen : t.page === 'Evidence' ? pick(chosen, ofEvidence) : t.page === 'Fixes' ? pick(chosen, ['team']) : {})} aria-current={t.page === page ? 'page' : undefined} className={tabLook}>
          {t.name}
        </a>
      ))}
    </nav>
  )
}
