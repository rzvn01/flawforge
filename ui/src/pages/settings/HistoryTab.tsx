import { tr } from '@/lang'
import { Cell, HeadCell, NoRows, Row, SecondLine, Table, TableHead } from '@/parts/ui/table'
import type { Settings } from '@/types'
import { momentWithYear } from '@/words'
import { nameOfSetting } from './draft'

/** Who changed what, the latest first. */
export function HistoryTab({ history }: Pick<Settings, 'history'>) {
  return (
    <section data-slot="settings-history" className="border-t">
      {!history.length ? (
        <NoRows>{tr('No changes yet. Every setting comes from the configuration of the server.')}</NoRows>
      ) : (
        <Table>
          <TableHead>
            <HeadCell className="w-51">{tr('When')}</HeadCell>
            <HeadCell className="w-1/5 max-sm:hidden">{tr('Who')}</HeadCell>
            <HeadCell>{tr('Changed')}</HeadCell>
          </TableHead>
          <tbody>
            {history.map((h) => {
              return (
                <Row key={h.at}>
                  <Cell value={h.at}>
                    {momentWithYear(h.at)}
                    <SecondLine title={h.name}>{h.name}</SecondLine>
                  </Cell>
                  <Cell data-cut className="max-sm:hidden" title={h.name}>{h.name}</Cell>
                  <Cell className="py-1.5 wrap-anywhere whitespace-normal">{h.text || (h.changed ?? []).map(nameOfSetting).join(', ')}</Cell>
                </Row>
              )
            })}
          </tbody>
        </Table>
      )}
    </section>
  )
}
