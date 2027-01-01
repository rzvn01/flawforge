import { rich } from '@/rich'
import { tr } from '@/lang'
import { useEffect, useState, type ComponentProps, type ReactNode } from 'react'
import { useSuspenseQuery } from '@tanstack/react-query'
import { linkTo, listKinds, type Params } from '@/address'
import { exportUrl, listUrl } from '@/api'
import { isNarrowed } from '@/filters'
import { useStore } from '@/lib/store'
import { correctAddress, go, turnTo, useShown, where } from '@/navigation'
import { listQuery } from '@/queries'
import type { ListKind } from '@/types'
import { ColumnsFilter, DropFilter, Filters, ResetButton, SearchBox } from './lists'
import { PageHeader } from './PageHeader'
import { Pager } from './Pager'
import { FileLinks } from '@/parts/FileLinks'
import { SaveViewButton } from '@/parts/shell/SavedViews'
import { noMatch, NoRows, Part } from './ui/table'

/** The rows for the address on screen. When it asks for a page past the end, the address follows to the last page. */
export function useList<Kind extends ListKind>(kind: Kind) {
  const { params, number, rows } = useShown()
  const { data: list } = useSuspenseQuery(listQuery(kind, { params, number, rows }))
  useEffect(() => {
    if (list.number !== number && where.get().number === number) correctAddress({ number: list.number })
  }, [list.number, number])
  return list
}
export function ListPager({ list }: { list: { total: number; number: number } }) {
  const asked = useStore(where).number
  return list.total > 0 && <Pager number={list.number} asked={asked} total={list.total} onTurn={turnTo} />
}
const given = (params: Params) => Object.fromEntries(Object.entries(params).map(([name, value]) => [name, value ?? '']))
/** The list as it is on screen, with its search and filters, as a file. */
export function ExportLink() {
  const { page, params } = useShown()
  return (
    <>
      <SaveViewButton />
      {(listKinds[page] ?? 'vulnerabilities') === 'vulnerabilities' && <FileLinks url={exportUrl('findings.csv', given(params))} label={tr('Findings')} title={tr('One row for each finding: a vulnerability on one host, with its dates and decision')} />}
      <FileLinks url={listUrl(listKinds[page] ?? 'vulnerabilities', given(params))} {...((listKinds[page] ?? 'vulnerabilities') === 'vulnerabilities' ? { label: tr('CVEs'), title: tr('One row for each CVE, with its number of hosts') } : { title: tr('All rows of this list, with its search and filters') })} />
    </>
  )
}

const searched = [['Vulnerabilities', tr('Vulnerabilities')], ['Hosts', tr('Hosts')], ['Packages', tr('Packages')]] as const
/** A search without a match: the same words may be a host, a package or a CVE, so the other lists are one click away. */
export function NoMatch() {
  const { page, params } = useShown()
  const [first, second, third] = searched.filter(([name]) => name !== page).map(([name, text]) => <a key={name} className="text-action underline underline-offset-3" href={linkTo(name, { q: params.q })}>{text}</a>)
  if (!params.q || third) return <NoRows>{noMatch}</NoRows>
  return <NoRows>{rich('{noMatch} Search for “{q}” in {first} or {second}.', { noMatch, q: params.q, first, second })}</NoRows>
}

interface Props {
  title: string
  /** The whole list, when this is a part of it with a title of its own. */
  from?: ComponentProps<typeof PageHeader>['from']
  about: string
  hint: string
  list: { total: number; number: number; items?: unknown[] }
  /** Why the list is empty when nothing narrows it, and what to do. */
  none?: string
  /** Parameters that do not count as a filter for that text. */
  loose?: string[]
  actions?: ReactNode
  /** What stands between the heading and the list. */
  above?: ReactNode
  filters?: ReactNode
  children: ReactNode
}
/** A page that is one list: heading, search, filters, rows and pager. The rows scroll, the rest stays in view. */
export function ListPage({ title, from, about, hint, list, none, loose = [], actions, above, filters, children }: Props) {
  const { page, params } = useShown()
  const [typed, setTyped] = useState('')
  const narrowed = isNarrowed(params, ['sort', 'direction', 'days', ...loose])
  return (
    <>
      <PageHeader title={title} from={from} about={about}>
        <ExportLink />
        {actions}
      </PageHeader>
      {above}
      <section data-slot="list" className="flex min-w-0 flex-col border-t desk:min-h-0">
        <Filters>
          <SearchBox hint={hint} onType={setTyped} />
          {filters}
          {params.host && <DropFilter names={['host', 'name']} text={params.name || tr('One host')} />}
          <ColumnsFilter />
          <ResetButton off={!typed && !isNarrowed(params)} onClick={() => go(page)} />
        </Filters>
        <div id="results" className="flex min-w-0 flex-col desk:min-h-0">
          {/* A filter in a heading that lets nothing through keeps the headings: that is where it is changed. */}
          {(list.total > 0 || params.columns) && <Part value={(list.items?.length ?? 0) < list.total ? 'page' : 'paged'}>{children}</Part>}
          {!list.total && (none && !narrowed ? <NoRows>{none}</NoRows> : <NoMatch />)}
          <ListPager list={list} />
        </div>
      </section>
    </>
  )
}
