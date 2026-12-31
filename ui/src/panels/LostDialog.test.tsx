import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import { signedOut, tooMuch } from '@/unreported'
import { LostDialog } from './LostDialog'

vi.mock('@/api')

const about = (why: string) => (
  <QueryClientProvider client={client}>
    <DataProvider value={summary()}><LostDialog list={'unreported=yes&why=' + why} where="on this list" /></DataProvider>
  </QueryClientProvider>
)

it('says that all were gone at once only where that is the reason', () => {
  const { rerender } = render(about(signedOut))
  expect(screen.getByText('All open findings on this list that are no longer reported.')).toBeVisible()
  rerender(about(tooMuch))
  expect(screen.getByText('The open findings on this list that were gone all at once.')).toBeVisible()
})
