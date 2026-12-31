import { render, screen } from '@testing-library/react'
import { expect, it } from 'vitest'
import { DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { HostDetail } from '@/types'
import { Facts } from './HostPage'

it('says where an image ran when it does not run any more', () => {
  const report = { id: '1', scanner: 'Trivy', name: 'web:1', used: ['shop/Pod/old/c'], stopped: '2026-12-22T10:00:00.000Z' }
  const page = (reports: object[]) => (
    <DataProvider value={summary()}>
      <Facts host={{ id: 'image:web:1', name: 'web:1', kind: 'image', cves: [], total: 0, pending: 0, critical: 0, reports } as unknown as HostDetail} />
    </DataProvider>
  )
  const { rerender } = render(page([report]))
  expect(screen.getByText('Ran in').nextSibling).toHaveTextContent('shop/Pod/old/c')
  rerender(page([report, { ...report, id: '2', used: ['shop/Pod/new/c'], stopped: undefined }]))
  expect(screen.getByText('Runs in').nextSibling?.textContent).toBe('shop/Pod/new/c')
})
