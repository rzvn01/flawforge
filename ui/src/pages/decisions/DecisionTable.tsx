import { tr } from '@/lang'
import { use } from 'react'
import type { ReactNode } from 'react'
import { linkTo, type PageName } from '@/address'
import { stateName } from '@/decisions'
import { cn } from '@/lib/cn'
import { dialog } from '@/panels'
import { CveLink, DueCell, dueHead } from '@/parts/cells'
import { Button } from '@/parts/ui/button'
import { SortCell } from '@/parts/lists'
import { Cell, HeadCell, Part, Row, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { useData } from '@/queries'
import { countOf, headOf, kindsOf, manyOf } from '@/scanners'
import type { DecisionRow } from '@/types'
import { localDay, momentWithYear, nameOf, num, personOf, plural, savedBy, shortDate } from '@/words'
import { useShown } from '@/navigation'
import { report } from '@/messages'
import { approveOne } from './approve'
import { emptySetText, emptyText } from './emptyText'
import { noteFor } from './note'
import { openText, scopeText } from './scopeText'
import { whyNoApproval, whyNoChange } from '@/parts/whyOff'

export function DecisionTable({ rows, page }: { rows: DecisionRow[]; page: PageName }) {
  const data = useData()
  const ending = page === 'Expiring'
  // Whoever looks for decisions that cover nothing wants the reason, and more than the note.
  const empty = useShown().params.covers === 'nothing'
  return (
    <Part value={use(Part) === 'page' ? 'page' : 'choice'}><Table>
      <TableHead>
        <SortCell column="cve" name={tr('Vulnerability')} className="sm:w-40 desk:w-43 wide:w-44" />
        <SortCell column="scope" name={tr('Scope')} className={cn('max-desk:hidden', empty && 'mid:w-41 wide:w-auto')} />
        <SortCell column="state" name={tr('Decision')} className="w-36 max-sm:hidden desk:w-41 wide:w-65" />
        <SortCell column="note" name={empty ? tr('Why it covers nothing') : tr('Note')} className={empty ? 'max-mid:hidden' : 'max-wide:hidden'} />
        <SortCell column="owner" name={tr('Owner')} className={cn('w-34 full:w-48', ending ? 'max-full:hidden' : 'max-desk:hidden')} />
        <SortCell column="saved" name={tr('Saved by')} className={cn('w-26 full:w-58', ending ? 'max-sm:hidden' : 'max-desk:hidden', ending || empty ? 'desk:w-43 mid:w-50 wide:w-46' : 'desk:w-34 mid:w-46')} />
        {/* Without a finding there are no hosts and no deadline, and the reason needs the room. */}
        {!empty && <SortCell column="hosts" name={headOf(data.kinds)} numeric className="w-17 max-sm:hidden wide:w-27 wide:whitespace-normal" />}
        {!empty && <SortCell column="due" name={tr('Due')} numeric tail className={cn(dueHead, ending && 'max-desk:hidden')} />}
        <SortCell column="expires" name={tr('Expires (UTC)')} className="w-29 max-sm:hidden wide:w-35" />
        <HeadCell className={ending ? 'w-46' : 'w-40'}>
          <span className="sr-only">{tr('Actions')}</span>
        </HeadCell>
      </TableHead>
      <tbody>
        {rows.map((e) => (
          <DecisionLine key={e.id} decision={e} ending={ending} empty={empty}>
            <Actions decision={e} page={page} />
          </DecisionLine>
        ))}
      </tbody>
    </Table></Part>
  )
}

/** The hosts a decision was saved for, by name. */
function hostNames({ hostNames: names = [], count = 0 }: DecisionRow) {
  return names.join(', ') + (count > names.length ? ' ' + tr('and {x1} more', { x1: num(count - names.length) }) : '')
}

/** With `ending` the end date is what the row is about, so a narrow window shows it in place of the due date. */
function DecisionLine({ decision: e, ending, empty, children }: { decision: DecisionRow; ending: boolean; empty: boolean; children: ReactNode }) {
  const data = useData()
  const { history } = useShown().params
  const why = !empty ? '' : e.empty ? emptyText(e.empty, data.kinds) : e.many ? emptySetText(e.many.findings) : ''
  const note = noteFor(e, data)
  const saved = savedBy(e)
  const who = saved.charAt(0).toUpperCase() + saved.slice(1)
  // A revocation or an approval is about another decision, so it has no hosts of its own.
  const own = !e.revokes && !e.approves
  const scope = scopeText(e, data.kinds)
  const open = openText(e)
  const short = open && tr('{x1} open', { x1: num(e.unreviewed ?? 0) })
  const day = localDay(e.at)
  const line = [why, e.expires && tr('Ends {expires}', { expires: shortDate(e.expires) }), stateName(e.state), day, personOf(e), scope, short].filter(Boolean).join(', ')
  const when = own ? tr(', {x1} when saved{x2}', { x1: countOf(e.count ?? 0, data.kinds), x2: e.future ? tr(', includes future {kinds}', { kinds: manyOf(data.kinds) }) : '' }) : ''
  const covered = e.many ? num(e.covered ?? 0) : e.active ? num(e.covered ?? 0) : e.waiting && !e.future ? num(e.count ?? 0) : '–'
  return (
    <Row>
      <Cell className="font-figures font-semibold" title={who}>
        {e.cve && (
          <CveLink id={e.cve} data-cve={e.cve} className="hover:text-action hover:underline">
            {e.cve}
          </CveLink>
        )}
        {e.many && (
          <a data-many={e.id} href={linkTo('Many', { id: e.id })} title={scope} className="block truncate font-text hover:text-action hover:underline">
            {plural(e.many.findings, 'finding')}
          </a>
        )}
        <SecondLine title={line}>{line}</SecondLine>
      </Cell>
      <Cell data-cut className="max-desk:hidden" title={[e.pkg, e.hostNames ? hostNames(e) : scope, open].filter(Boolean).join(', ') + when}>
        {/* The severity is never cut; the hosts have their full text as title. */}
        <span className="flex items-baseline gap-2">
          {/* With images and apps the words have no room here. They are in the title and in the head of the count. */}
          <span className="min-w-0 truncate">{e.value === '*' && open && kindsOf(data.kinds).length > 1 ? tr('{x1} of {x2}', { x1: num(e.holds ?? 0), x2: num(e.inScope ?? 0) }) : scope}</span>
          {/* What is left counts more than the severity, where there is no room for both. */}
          {open && (
            <small className="shrink-0 text-xs font-medium text-action">
              <span className="sr-only">{open}</span>
              <span aria-hidden="true">{short}</span>
            </small>
          )}
          {own && <small className={cn('shrink-0 text-xs text-muted', open && 'sr-only')}>{nameOf(e.severity ?? '')}</small>}
          {e.pkg && <small data-slot="package" className="min-w-0 shrink-[999] truncate text-xs text-muted">{e.pkg}</small>}
        </span>
      </Cell>
      <Cell data-cut className="max-sm:hidden" title={[stateName(e.state), note?.text, e.reason].filter(Boolean).join(', ')}>
        {stateName(e.state)}
        {note && <small className={cn('ml-2 text-xs text-muted', note.look === 'late' && 'text-late', note.look === 'waits' && 'text-action')}>{note.text}</small>}
      </Cell>
      {why ? (
        <Cell data-slot="empty" data-cut className="max-mid:hidden" title={[why, e.reason && tr('Note: {reason}', { reason: e.reason })].filter(Boolean).join('. ')}>{why}</Cell>
      ) : (
        <Cell data-cut className={cn('text-muted', empty ? 'max-mid:hidden' : 'max-wide:hidden')} title={e.reason}>{e.reason}</Cell>
      )}
      <Cell data-cut className={ending ? 'max-full:hidden' : 'max-desk:hidden'} title={e.owner}>{e.owner}</Cell>
      <Cell data-cut data-slot="saved-by" className={ending ? 'max-sm:hidden' : 'max-desk:hidden'} title={who + (e.owner ? tr('. Owner: {owner}', { owner: e.owner }) : '')}>
        {personOf(e)}
        <small className={cn('ml-2 text-xs text-muted full:hidden', !ending && !empty && !history && 'max-mid:hidden')}>{history ? momentWithYear(e.at) : day}</small>
        <small className="ml-2 text-xs text-muted max-full:hidden">{momentWithYear(e.at)}</small>
      </Cell>
      {!empty && <Cell numeric className="max-sm:hidden">{covered}</Cell>}
      {!empty && <DueCell due={e.due} overdue={e.overdue} className={cn(ending && 'max-desk:hidden')} />}
      <Cell className={cn('max-sm:hidden', e.expires ? 'font-figures' : 'text-muted')}>{e.expires ? shortDate(e.expires) : own ? tr('No end date') : '–'}</Cell>
      <Cell>
        <span className="flex justify-end gap-3">{children}</span>
      </Cell>
    </Row>
  )
}

/** What can be done with a decision. What this person may not do now is disabled and says why. */
function Actions({ decision: e, page }: { decision: DecisionRow; page: PageName }) {
  const data = useData()
  // Nobody approves or ends a long list from a row: its page shows what is on it.
  if (e.many)
    return (
      <Button asChild variant="link">
        <a data-open={e.id} href={linkTo('Many', { id: e.id })}>{e.mayApprove ? tr('Review and approve') : tr('Open#verb')}</a>
      </Button>
    )
  const revoke = () => dialog.set({ kind: 'revoke', decision: e })
  const change = (extend: boolean) => dialog.set({ kind: 'change', decision: e, extend })
  const off = whyNoChange(data, { byTeam: e.byTeam })
  const notEdit = whyNoChange(data, e)
  if (e.active)
    return (
      <>
        {page === 'Expiring' && e.expires && (
          <Button variant="link" data-extend={e.id} disabled={!!notEdit} title={notEdit} onClick={() => change(true)}>
            {tr('Extend')}
          </Button>
        )}
        <Button variant="link" data-edit={e.id} disabled={!!notEdit} title={notEdit} onClick={() => change(false)}>
          {tr('Edit')}
        </Button>
        <Button variant="link" data-revoke={e.id} disabled={!!off} title={off} onClick={revoke}>
          {tr('Revoke')}
        </Button>
      </>
    )
  if (!e.waiting) return null
  const notApprove = whyNoApproval(data, e)
  // One that is out of date can still be rejected.
  const notEnd = e.own ? off : whyNoApproval(data, { ...e, outdated: false })
  return (
    <>
      <Button variant="link" data-approve={e.id} disabled={!!notApprove} title={notApprove} onClick={() => void approveOne(e, data.kinds).catch(report)}>
        {tr('Approve')}
      </Button>
      <Button variant="link" data-revoke={e.id} disabled={!!notEnd} title={notEnd} onClick={revoke}>
        {e.own ? tr('Withdraw') : tr('Reject')}
      </Button>
    </>
  )
}
