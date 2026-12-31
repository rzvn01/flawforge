import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { User } from '@/types'
import { Profile } from './Profile'

vi.mock('@/api')
beforeEach(() => {
  client.clear()
  vi.mocked(api.views).mockResolvedValue({ items: [], startPage: '/overview', total: 0, limit: 100, offset: 0 })
})

const page = (user: Partial<User>) => {
  const data = summary()
  return (
    <QueryClientProvider client={client}>
      <DataProvider value={{ ...data, user: { ...data.user, ...user } }}><Profile /></DataProvider>
    </QueryClientProvider>
  )
}

it('does not let somebody start on a page that is not for the role', () => {
  const { rerender } = render(page({}))
  expect(screen.getByRole('option', { name: 'Reports' })).toBeEnabled()
  rerender(page({ edit: false, teamReader: true }))
  expect(screen.getByRole('option', { name: 'Reports (not for your role)' })).toBeDisabled()
  expect(screen.getByRole('option', { name: 'Teams' })).toBeEnabled()
})
