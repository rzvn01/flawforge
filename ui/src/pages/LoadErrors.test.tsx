import { QueryClientProvider, useSuspenseQuery } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Suspense } from 'react'
import { expect, it, vi } from 'vitest'
import { client } from '@/queries'
import { LoadErrors } from './LoadErrors'

const read = vi.fn<() => Promise<string>>()
function Part({ name }: { name: string }) {
  return <p>{useSuspenseQuery({ queryKey: [name], queryFn: read }).data}</p>
}
const show = (name: string, part?: string) =>
  render(
    <QueryClientProvider client={client}>
      <p>The rest of the page</p>
      <LoadErrors part={part}>
        <Suspense>
          <Part name={name} />
        </Suspense>
      </LoadErrors>
    </QueryClientProvider>,
  )

it('says what failed, leaves the rest alone and tries again', async () => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  read.mockRejectedValueOnce(Error('Database unavailable')).mockResolvedValueOnce('The figures')
  show('page')
  expect(await screen.findByRole('heading', { name: 'This page could not be loaded' })).toBeVisible()
  expect(screen.getByText('Database unavailable')).toBeVisible()
  expect(screen.getByText('The rest of the page')).toBeVisible()
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
  expect(await screen.findByText('The figures')).toBeVisible()
})
it('names the part of a page that failed', async () => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  read.mockRejectedValueOnce(Error('Database unavailable'))
  show('part', 'Remediation')
  expect(await screen.findByRole('heading', { name: 'Remediation' })).toBeVisible()
  expect(screen.queryByRole('heading', { name: /could not be loaded/ })).toBeNull()
})
