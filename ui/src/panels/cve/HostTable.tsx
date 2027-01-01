import { rich, richMany } from '@/rich'
import { tr } from '@/lang'
import { ChevronRight } from 'lucide-react'
import { Fragment, useDeferredValue, useRef, useState } from 'react'
import { linkTo } from '@/address'
import { cn } from '@/lib/cn'
import { useStore } from '@/lib/store'
import { useTicks } from '@/lib/useTicks'
import { dialog } from '@/panels'
import { DueDay, DueCell, dueHeadShort, HostName, KindTag, Score } from '@/parts/cells'
import { DecisionCell, DecisionWord, togetherText } from '@/parts/DecisionCell'
import { HostMarks } from '@/parts/HostMarks'
import { Pager } from '@/parts/Pager'
import { Holder } from '@/parts/TakenMark'
import { Button } from '@/parts/ui/button'
import { Checkbox } from '@/parts/ui/form'
import { FilterState, ListHead, useListHeads } from '@/parts/ui/ListHead'
import { Cell, HeadCell, Part, noMatch, NoRows, Row, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { rowsPerPage } from '@/preferences'
import { useData } from '@/queries'
import { countKinds, hasSeveral, headOfOne, kindNames } from '@/scanners'
import type { CveDetail, Installed } from '@/types'
import { localDay, nameOf, personOf, shortDate } from '@/words'
import { versionsOf, type InstalledOn } from './hostColumns'
import type { HostList } from './hostList'
import { InstalledRow } from './InstalledRow'
import { whyNoReviewOf } from '@/parts/whyOff'

interface Props {
  cve: CveDetail
  list: HostList
  installed?: InstalledOn
}
/** The hosts of the CVE, with the decision that applies to each. */
export function HostTable({ cve, list, installed }: Props) {
  const data = useData()
  const rows = useStore(rowsPerPage)
  const range = useTicks()
  const box = useRef<HTMLDivElement>(null)
  const off = whyNoReviewOf(data, cve)
  const several = hasSeveral(data)
  // Why a host has it does not fit in a cell: who found what where, who says so, and what would close it.
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set())
  const toggle = (id: string) => setOpen(new Set(open.has(id) ? [...open].filter((o) => o !== id) : [...open, id]))
  const { head, menu } = useListHeads(list)
  const { visible, chosen, found } = list
  // With hundreds of rows a page the panel opens with the first ones, and the rest follows without holding it up.
  const isOpen = useDeferredValue(true, false)
  // A filter of a column is cleared where it was set, so its heading stays.
  if (!visible.length && !list.filtered)
    return (
      <div id="hosts">
        <NoRows>{list.listed.length ? noMatch : tr('Nothing on this CVE matches the filters of the list any more.')}</NoRows>
      </div>
    )
  const ids = visible.map((h) => h.id)
  const lost = found.filter((h) => h.lost).length
  const sets = [...new Map(found.flatMap((h) => (h.acceptedWith ? [[h.acceptedWith.id, h.acceptedWith] as const] : []))).values()]
  function turn(number: number) {
    list.turn(number)
    box.current?.querySelector('[data-slot=table-scroll]')?.scrollTo(0, 0)
  }
  return (
    <div id="hosts" ref={box} className="flex min-h-0 flex-1 flex-col border-t">
      {sets.map((s) => (
        <p key={s.id} data-slot="accepted-with" className="border-b px-(--edge) py-2 text-[13px] text-muted">{richMany(found.filter((h) => h.acceptedWith?.id === s.id).length, 'Accepted {s} on {n} host: {a}', 'Accepted {s} on {n} hosts: {a}', { s: togetherText(s), a: <a className="text-action underline underline-offset-3" href={linkTo('Many', { id: s.id })}>{s.text}</a> })}</p>
      ))}
      {lost > 0 && (
        <p data-slot="lost" className="border-b px-(--edge) py-2 text-[13px] text-muted">{richMany(lost, 'On {n} host no scanner reports this any more, but nothing proves a fix. It stays open there until a fix is proven, or until someone has checked it.', 'On {n} hosts no scanner reports this any more, but nothing proves a fix. It stays open there until a fix is proven, or until someone has checked it.', {  })}</p>
      )}
      <Part value="page"><Table>
        <TableHead>
          <HeadCell className="w-10 pr-0">
            <Checkbox data-pick-page aria-label={tr('Select all on this page')} disabled={!!off || !ids.length} title={off ?? tr('Select or clear this page')} checked={ids.length > 0 && ids.every((id) => chosen.has(id))} onChange={(e) => list.tick(ids, e.target.checked)} />
          </HeadCell>
          <ListHead {...head('name')} name={headOfOne(countKinds(list.listed))} />
          <ListHead {...head('severity')} name={tr('Severity')} className="w-22 max-sm:w-19 wide:w-33" />
          <ListHead {...head('installed')} name={tr('Installed')} className="w-36 max-sm:hidden wide:w-44" />
          {several ? <ListHead {...head('scanner')} name={tr('Scanner')} className="w-34 max-full:hidden" /> : <ListHead {...head('seen')} name={tr('First seen')} numeric className="w-30 max-full:hidden" />}
          <ListHead {...head('due')} name={tr('Due')} numeric tail="short" className={dueHeadShort} />
          <ListHead {...head('decision')} name={tr('Decision')} className="w-47 max-sm:hidden wide:w-52" />
          <HeadCell className="w-20 wide:w-24"><span className="sr-only">{tr('Review')}</span></HeadCell>
        </TableHead>
        <tbody>
          {(isOpen ? visible : visible.slice(0, 50)).map((h) => (
            <Fragment key={h.id}>
            <Row className={cn(chosen.has(h.id) && 'bg-action-soft hover:bg-action-soft')}>
              <Cell className="pr-0">
                <Checkbox data-pick={h.id} aria-label={tr('Select {name}', { name: h.name })} disabled={!!off} title={off} checked={chosen.has(h.id)} onChange={(e) => list.tick(range(h.id, ids), e.target.checked)} />
              </Cell>
              <Cell data-slot="host" title={[h.name, h.group, h.os].join(', ')}>
                {/* The group gives way before the name does: without room it wraps out of sight. */}
                <span className="flex h-lh flex-wrap items-baseline overflow-hidden">
                  <KindTag kind={h.kind} />
                  <strong className={cn('min-w-0 font-figures font-semibold', h.kind !== 'host' ? 'max-w-[calc(100%-54px)]' : 'max-w-full')}>
                    <a href={linkTo('Host', { id: h.id })} className="hover:text-action hover:underline"><HostName name={h.name} title={[h.name, h.group, h.os].join(', ')} /></a>
                  </strong>
                  <HostMarks host={h} />
                  {h.id === list.from && <small data-slot="this-host" className="ml-1.5 rounded-xs bg-action-soft px-1 text-xs font-medium text-action">{rich('This {kind}', { kind: tr(h.kind) })}</small>}
                  {h.taken && <span className="ml-1.5 inline-flex self-center"><Holder name={h.taken.name || h.taken.actor} mine={h.taken.actor === data.user.actor} text={h.taken.actor === data.user.actor ? tr('Assigned to you since {at}', { at: localDay(h.taken.at) }) : tr('Assigned to {who} since {at}', { who: personOf(h.taken), at: localDay(h.taken.at) })} /></span>}
                  <small data-cut className="ml-2 min-w-0 flex-[1_1_64px] truncate text-[13px] text-muted max-sm:hidden">{groupOf(h)}</small>
                </span>
                <SecondLine title={[h.name, h.group].join(', ')}>
                  {/* Beside the list of the workbench only, see layouts.css: there a key decides for those that await review. */}
                  <span data-slot="decided" className="hidden"><DecisionWord decision={h} />, </span>
                  {h.due && <DueDay due={h.due} late={h.overdue} />} <Versions id={h.id} name={h.name} found={installed?.[h.id]} open={open.has(h.id)} onToggle={toggle} /> {h.group}
                </SecondLine>
              </Cell>
              <Cell title={nameOf(h.severity) + (h.rated ? tr(', custom rating: {rated}', { rated: nameOf(h.rated) }) : '')}>
                <span className="inline-flex items-center gap-2">
                  <Score of={h} />
                  <span className="max-wide:sr-only">{nameOf(h.severity)}</span>
                  {h.rated && <span data-slot="own-rating" className="font-medium">{rich(', custom rating: {rated}', { rated: nameOf(h.rated) })}</span>}
                </span>
              </Cell>
              <Cell className="font-figures max-sm:hidden">
                <Versions id={h.id} name={h.name} found={installed?.[h.id]} open={open.has(h.id)} onToggle={toggle} />
              </Cell>
              {several ? (
                <Cell data-cut data-slot="found-by" className="text-muted max-full:hidden" title={h.scanners?.join(', ')}>{(h.scanners ?? []).join(', ')}</Cell>
              ) : (
                <Cell numeric className="max-full:hidden" title={tr('The deadline counts from this day')}>{h.seen ? shortDate(h.seen) : '–'}</Cell>
              )}
              <DueCell due={h.due} overdue={h.overdue} />
              <DecisionCell className="max-sm:hidden" decision={h} />
              <Cell className="text-right">
                <Button variant="link" data-review={h.id} aria-label={tr('Review {name}', { name: h.name })} disabled={!!off} title={off} onClick={() => dialog.set({ kind: 'review', cve, how: 'host', hosts: [h], rule: false })}>
                  {tr('Review')}
                </Button>
              </Cell>
            </Row>
            {open.has(h.id) && <InstalledRow cve={cve.id} host={h} />}
            </Fragment>
          ))}
        </tbody>
      </Table></Part>
      {list.filtered && <FilterState rows={found.length} of={list.searched.length} onClear={() => list.clearFilters()} />}
      {menu}
      {found.length > rows && <Pager number={list.number} total={found.length} onTurn={turn} />}
    </div>
  )
}

/** "Images" behind an image says nothing more and takes the room of its name. */
const groupOf = ({ kind, group }: CveDetail['hosts'][number]) => (kind !== 'host' && group === kindNames[kind][1] ? '' : group)

interface VersionsProps {
  id: string
  name: string
  found?: Installed[]
  open: boolean
  onToggle: (id: string) => void
}
/** The installed version as a button that shows under the row why the host has the CVE. */
function Versions({ id, name, found, open, onToggle }: VersionsProps) {
  const { teamReader } = useData().user
  const versions = versionsOf(found)
  const text = versions[0] ?? tr('Why?')
  const title = teamReader ? tr('Not shown to your role, because it can tell about hosts of other teams') : tr('Why is {name} affected?{x2}', { name, x2: versions.length ? ' ' + tr('Installed: {x1}', { x1: versions.join(', ') }) : '' })
  return (
    <button type="button" data-own data-versions={id} aria-expanded={open} disabled={teamReader} title={title} className="relative inline-flex max-w-full items-center gap-1 align-bottom enabled:hover:text-action disabled:cursor-default disabled:opacity-45" onClick={() => onToggle(id)}>
      <ChevronRight className={cn('size-3.5 shrink-0 text-faint', open && 'rotate-90')} />
      <span className="sr-only">{rich('Why {name} has it, installed:', { name })}{' '}</span>
      <span data-cut className="min-w-0 truncate" title={title}>{text}</span>
      {versions.length > 1 && <span className="shrink-0 text-xs text-muted max-sm:hidden">{'+' + String(versions.length - 1)}</span>}
    </button>
  )
}

