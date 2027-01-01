import { tr } from '@/lang'
import { linkTo, type PageName, type Params } from '@/address'
import { useShown } from '@/navigation'
import { useCurrentInView } from '@/lib/useCurrentInView'
import { TabCount, tabList, tabLook } from '@/parts/tabs'
import { useData } from '@/queries'
import { num } from '@/words'
import { decisionTabs } from './tabs'

export const DecisionTabs = ({ page }: { page: PageName }) => {
  // What somebody looks for can be on another tab, so the search comes along.
  const { q, history } = useShown().params
  const isHere = (t: { page: PageName; params?: Params }) => t.page === page && !!t.params?.history === (page === 'Exceptions' && !!history)
  return (
  <nav ref={useCurrentInView<HTMLElement>(page)} data-slot="tabs" aria-label={tr('Decisions')} className={tabList}>
    {decisionTabs(useData(), page).map((t) => t.off ? (
      <span key={t.name} data-slot="tab-off" role="link" aria-disabled="true" title={t.off} className="flex h-9 shrink-0 items-center px-2.5 whitespace-nowrap text-muted opacity-60">{t.name}</span>
    ) : (
      <a key={t.name} href={linkTo(t.page, { ...(q && t.page !== 'Requests' && { q }), ...t.params })} aria-current={isHere(t) ? 'page' : undefined} className={tabLook}>
        {t.name}
        {!!t.count && (
          <TabCount late={t.page === 'Mine'} title={`${num(t.count)} ${t.what ?? ''}`}>
            {num(t.count) + (t.page === 'Mine' ? ' ' + tr('past due') : '')}
          </TabCount>
        )}
      </a>
    ))}
  </nav>
  )
}
