import { expect, it, vi } from 'vitest'
import { readRows } from './readRows'

const list = Array.from({ length: 1200 }, (_, i) => ({ id: String(i) }))
const ask = () => vi.fn((offset: number, limit: number) => Promise.resolve({ items: list.slice(offset, offset + limit), total: list.length }))

it('reads a list to its end', async () => {
  const get = ask()
  expect(await readRows(get)).toEqual(list)
  expect(get.mock.calls).toEqual([[0, 500], [500, 500], [1000, 500]])
})
it('stops when there is enough', async () => {
  const get = ask()
  await readRows(get, (rows) => rows.length > 600)
  expect(get).toHaveBeenCalledTimes(2)
})
it('has an entry once that moved on meanwhile, and ends when the list became shorter', async () => {
  const first = list.slice(0, 500)
  const moved = vi.fn().mockResolvedValueOnce({ items: first, total: 501 }).mockResolvedValueOnce({ items: [{ id: '499' }, { id: 'x' }], total: 502 })
  expect(await readRows(moved)).toEqual([...first, { id: 'x' }])
  const shorter = vi.fn().mockResolvedValueOnce({ items: first, total: 1100 }).mockResolvedValueOnce({ items: [], total: 1100 })
  expect(await readRows(shorter)).toEqual(first)
})
