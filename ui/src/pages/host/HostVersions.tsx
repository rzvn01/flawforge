import { rich } from '@/rich'
import { tr } from '@/lang'
import { linkTo } from '@/address'
import { go } from '@/navigation'
import { More } from '@/parts/More'
import { Cell, HeadCell, Row, RowLink, SecondLine, Table, TableHead } from '@/parts/ui/table'
import type { HostDetail } from '@/types'
import { stateOfVersion } from '@/versions'
import { num, shortDate } from '@/words'

/** The other versions of an image: which one is the newest, and what is left in each. */
export function HostVersions({ host: { id, image, versions = [] } }: { host: HostDetail }) {
  if (!image || versions.length < 2) return null
  return (
    <More id="versions" open title={tr('Versions of {name} ({length}{x3})', { name: image.name, length: num(versions.length), x3: versions.length === 100 ? '+' : '' })}>
      <Table>
        <TableHead>
          <HeadCell>{tr('Version')}</HeadCell>
          <HeadCell className="w-44 max-sm:hidden">{tr('State')}</HeadCell>
          <HeadCell className="w-44 max-desk:hidden">{tr('Built or pushed')}</HeadCell>
          <HeadCell numeric className="w-21">{tr('Open')}</HeadCell>
          <HeadCell numeric className="w-21 wide:w-28">{tr('Past due')}</HeadCell>
        </TableHead>
        <tbody>
          {versions.map((v) => {
            const tag = v.name.startsWith(image.name) ? v.name.slice(image.name.length).replace(/^:/, '') : v.name
            const state = stateOfVersion(v)
            return (
              <Row key={v.id} data-version={v.id} onClick={() => v.id !== id && go('Host', { id: v.id })}>
                <Cell className="font-figures font-medium">
                  {v.id === id ? <span data-cut className="block truncate" title={v.name}>{rich('{tag} (this one)', { tag })}</span> : <RowLink data-cut href={linkTo('Host', { id: v.id })} title={v.name}>{tag}</RowLink>}
                  <SecondLine title={state}>{state}</SecondLine>
                </Cell>
                <Cell className="max-sm:hidden" data-cut title={state}>{state}</Cell>
                <Cell value={v.at} className="text-muted max-desk:hidden">{v.dated ? shortDate(v.at.slice(0, 10)) : tr('Not known, seen {x1}', { x1: shortDate(v.at.slice(0, 10)) })}</Cell>
                <Cell numeric>{num(v.open)}</Cell>
                <Cell numeric className={v.overdue ? 'text-late' : undefined}>{num(v.overdue)}</Cell>
              </Row>
            )
          })}
        </tbody>
      </Table>
      <p className="pt-2 text-[13px] text-muted">{rich('A finding that the version before had keeps its first day and its deadline. It counts as fixed once, when no version in use has it and a newer one shows a fix: its package is gone or has a version without the flaw. Without that it stays open, or is gone with the new version when the scanner lists no packages.{x1}', { x1: image.as && ' ' + tr('This one is the same build as another tag.') })}</p>
    </More>
  )
}
