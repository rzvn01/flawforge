import { expect, it } from 'vitest'
import { readColumns, writeColumns } from './columnFilters'

it('reads what it wrote', () => {
  const filters = { group: { text: 'web' }, os: { text: '', not: ['Debian 12'] }, team: { text: '', only: [] } }
  expect(readColumns({ columns: writeColumns(filters) })).toEqual({ group: { text: 'web' }, os: { text: '', not: ['Debian 12'] }, team: { text: '', only: [] } })
})
it('says nothing without a filter', () => {
  expect([writeColumns({}), writeColumns({ os: { text: '' } }), writeColumns({ os: { text: '', not: [] } })]).toEqual([undefined, undefined, undefined])
})
it('leaves out what an address may not say', () => {
  for (const columns of ['', 'x', '[]', '1', '{"os":1}', '{"os":{"only":"a"}}', '{"os":{"like":"a"}}']) expect(readColumns({ columns }), columns).toEqual({})
  expect(readColumns({ columns: '{"os":{"text":"a"},"other":{"text":"b"}}' }, ['os'])).toEqual({ os: { text: 'a' } })
})
