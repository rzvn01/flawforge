import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { beforeEach, expect, it } from 'vitest'
import type { Params } from '@/address'
import { ShownProvider } from '@/navigation'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { Summary } from '@/types'
import { ScannerFilters } from './ScannerFilters'

beforeEach(() => client.clear())
const show = (change: Partial<Summary>, params: Params = {}) =>
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary(change)}>
        <ShownProvider value={{ page: 'Vulnerabilities', params, number: 1, rows: 25 }}>
          <ScannerFilters />
        </ShownProvider>
      </DataProvider>
    </QueryClientProvider>,
  )
const filter = (name: string) => screen.getByRole<HTMLSelectElement>('combobox', { name })

it('keeps the filters in sight where there is nothing to choose, and says why', () => {
  // The scanner in the address is from a time when there were several.
  show({}, { scanner: 'Wazuh', versions: 'newest' })
  const why = { Scanner: 'All findings are from one scanner', Kind: 'All of them are of one kind', 'Versions of images': 'Only images have versions' }
  for (const [name, reason] of Object.entries(why)) {
    expect(filter(name)).toBeDisabled()
    expect(filter(name).title).toBe(reason)
    expect(filter(name).value).toBe('')
  }
})
const several = { scanners: ['Wazuh', 'Trivy'], kinds: { host: 3, image: 2 } }
it('enables them where there is a choice', () => {
  show({ ...several, versions: { again: 2 } as Summary['versions'] }, { scanner: 'Trivy' })
  for (const name of ['Scanner', 'Kind', 'Versions of images']) expect(filter(name)).toBeEnabled()
  expect(filter('Scanner').value).toBe('Trivy')
})
it('has versions of images only for images that are there more than once', () => {
  show(several)
  expect(filter('Versions of images').title).toBe('No image is there in more than one version')
})
