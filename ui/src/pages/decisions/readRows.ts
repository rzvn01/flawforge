import type { List } from '@/types'

/** The most that the server gives at once. */
const most = 500
/** Reads a list part by part until it ends, or until there is enough. An entry that moves on to the next part meanwhile counts once. */
export async function readRows<Row extends { id: string }>(ask: (offset: number, limit: number) => Promise<Pick<List<Row>, 'items' | 'total'>>, enough: (rows: Row[]) => boolean = () => false) {
  const rows = new Map<string, Row>()
  for (let offset = 0; ; offset += most) {
    const { items, total } = await ask(offset, most)
    for (const row of items) rows.set(row.id, row)
    const all = [...rows.values()]
    if (!items.length || offset + most >= total || enough(all)) return all
  }
}
