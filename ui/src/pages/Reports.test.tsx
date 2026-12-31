import { render, screen } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import { DataProvider } from '@/queries'
import { summary } from '@/test/data'
import { Reports } from './Reports'

vi.mock('@/parts/charts/SeverityChart', () => ({ SeverityChart: () => null }))
vi.mock('./reports/ReportTabs', () => ({ ReportTabs: () => null }))
vi.mock('@/parts/ReviewButton', () => ({ ReviewButton: () => null }))

it('lists what is past due without a severity, when there is something', () => {
  const page = (n: number) => <DataProvider value={summary({ openBySeverity: [n, 0, 0, 0, 0], overdueBySeverity: [n, 0, 0, 0, 0] })}><Reports /></DataProvider>
  const line = () => screen.queryAllByRole('link').filter((a) => a.getAttribute('href')?.includes('severity=unknown'))
  const { rerender } = render(page(0))
  expect(line()).toHaveLength(0)
  rerender(page(3))
  expect(line()[0]).toHaveTextContent('3')
})
