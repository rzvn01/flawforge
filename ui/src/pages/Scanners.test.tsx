import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { beforeEach, expect, it } from 'vitest'
import type { Params } from '@/address'
import { ShownProvider } from '@/navigation'
import { client, connectionsQuery, DataProvider, reportsQuery, sourcesQuery } from '@/queries'
import { summary } from '@/test/data'
import type { Reported as Row, Source, Sources, Summary } from '@/types'
import { Reported } from './Scanners'

beforeEach(() => client.clear())

const source = (scanner: string, old: number): Source => ({ scanner, read: false, assets: 5, findings: 9, last: '2026-12-22T10:00:00.000Z', old, stale: false, handed: { assets: 5, findings: 9, old } })
function show(params: Params, items: Source[], perhaps: number, change: Partial<Summary> = {}, rows: Partial<Row>[] = []) {
  const at = { params, number: 1, rows: 25 }
  client.setQueryData(sourcesQuery.queryKey, { items, days: 30, perhaps } as unknown as Sources)
  client.setQueryData(connectionsQuery.queryKey, { items: [], kinds: [], editing: { may: false, on: true, ignored: 0 } } as never)
  client.setQueryData(reportsQuery(at).queryKey, { total: rows.length, items: rows, limit: 25, offset: 0, number: 1 } as never)
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary(change)}>
        <ShownProvider value={{ page: 'Reported', ...at }}>
          <Reported />
        </ShownProvider>
      </DataProvider>
    </QueryClientProvider>,
  )
}

it('keeps filters of reports in sight that would list nothing', () => {
  show({}, [source('Trivy', 0)], 0)
  expect(screen.getByRole('button', { name: 'Only old ones (0)' })).toBeDisabled()
  expect(screen.getByRole('button', { name: 'Possible duplicate host (0)' })).toBeDisabled()
  expect(screen.getByRole('combobox', { name: 'Scanner' })).toBeDisabled()
  expect(screen.getByRole('combobox', { name: 'Kind' })).toHaveAttribute('title', 'All of them are of one kind')
})
it('says how many a filter gives only where it is known', () => {
  show({ scanner: 'Trivy' }, [source('Trivy', 2), source('Greenbone', 3)], 1)
  expect(screen.getByRole('link', { name: 'Only old ones (2)' })).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Possible duplicate host (1)' })).toBeInTheDocument()
  expect(screen.getByRole('combobox', { name: 'Scanner' })).toBeEnabled()
})
const asset: Partial<Row> = { id: '1', host: 'a', kind: 'host', name: 'web', shown: 'web', scanner: 'Trivy', findings: 1, scanned: '2026-12-22T10:00:00.000Z', old: true }
it('keeps the changes of an administrator in sight for everybody', () => {
  show({ old: 'yes' }, [source('Trivy', 1)], 0, {}, [asset])
  for (const name of ['Change web of Trivy', 'Remove this asset', 'Add a connection']) {
    expect(screen.getByRole('button', { name })).toBeDisabled()
    expect(screen.getByRole('button', { name }).title).toMatch(/^Only an administrator can/)
  }
})
it('removes old assets only from a list of old ones', () => {
  const admin = { user: { ...summary().user, admin: true } }
  show({}, [source('Trivy', 1)], 0, admin, [asset])
  expect(screen.getByRole('button', { name: 'Remove old assets' })).toBeDisabled()
  expect(screen.getByRole('button', { name: 'Remove old assets' }).title).toBe('Choose "Only old ones" first')
  expect(screen.getByRole('button', { name: 'Change web of Trivy' })).toBeEnabled()
  expect(screen.getByRole('button', { name: 'Add a connection' }).title).toBe('Changes on this page are switched off by the configuration of the server')
})
it('gives no number of old ones beside another filter', () => {
  show({ q: 'web' }, [source('Trivy', 2), source('Greenbone', 3)], 1)
  expect(screen.getByRole('link', { name: 'Only old ones' })).toHaveAttribute('href', '/scanners/reports?q=web&old=yes')
})
