import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Suspense } from 'react'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { client } from '@/queries'
import type { Settings } from '@/types'
import { TeamDialog } from './TeamDialog'

vi.mock('@/api')
beforeEach(() => client.clear())

it('loads and fails inside the dialog, and the page behind it stays', async () => {
  let fail: (why: Error) => void = () => undefined
  vi.mocked(api.settings).mockReturnValueOnce(new Promise((_, reject) => (fail = reject)))
  const done = vi.fn()
  render(
    <QueryClientProvider client={client}>
      <Suspense fallback="blank">
        <p>2 selected</p>
        <TeamDialog hosts={['web-1', 'web-2']} done={done} />
      </Suspense>
    </QueryClientProvider>,
  )
  expect(screen.getByText('2 selected')).toBeVisible()
  expect(screen.getByText('Loading the teams…')).toBeVisible()
  fail(new Error('No connection to the server'))
  expect(await screen.findByText('No connection to the server')).toBeVisible()
  expect(screen.getByText('2 selected')).toBeVisible()
  expect(done).not.toHaveBeenCalled()

  vi.mocked(api.settings).mockResolvedValueOnce({ values: { owners: { web: 'Web team' }, hostOwners: [] }, revision: 1 } as unknown as Settings)
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
  expect(await screen.findByRole('combobox')).toHaveFocus()
  expect(screen.getByRole('option', { name: 'Web team' })).toBeInTheDocument()
})
