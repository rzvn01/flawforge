import { tr } from '@/lang'
import { linkTo } from '@/address'
import { stateName } from '@/decisions'
import { useShown } from '@/navigation'
import { Cell, HeadCell, Row, Table, TableHead } from '@/parts/ui/table'
import { useData } from '@/queries'
import { levelName, levels, num, sum } from '@/words'

/** The findings of the list by decision and severity. Each number opens what it counts. */
export function StatusMatrix({ byStatus }: { byStatus: number[][] }) {
  const { states } = useData()
  const { params } = useShown()
  const shown = [4, 3, 2, 1, 0].filter((i) => i || byStatus.some((row) => row[i]))
  const link = (n: number, state?: string, severity?: string) =>
    n ? <a className="hover:text-action hover:underline" href={linkTo('Vulnerabilities', { ...params, state, severity })}>{num(n)}</a> : <span className="text-faint">0</span>
  return (
    <Table>
      <TableHead>
        <HeadCell>{tr('Status')}</HeadCell>
        {shown.map((i) => <HeadCell key={i} numeric className="w-28">{levelName(i)}</HeadCell>)}
        <HeadCell numeric className="w-32">{tr('All')}</HeadCell>
      </TableHead>
      <tbody>
        {states.map((state, at) => {
          const row = byStatus[at] ?? []
          return (
            <Row key={state}>
              <Cell>{stateName(state)}</Cell>
              {shown.map((i) => <Cell key={i} numeric>{link(row[i] ?? 0, state, levels[i])}</Cell>)}
              <Cell numeric className="font-semibold">{link(sum(row), state)}</Cell>
            </Row>
          )
        })}
      </tbody>
    </Table>
  )
}
