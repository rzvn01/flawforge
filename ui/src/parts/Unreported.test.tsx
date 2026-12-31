import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it } from 'vitest'
import { dialog } from '@/panels'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { HostDetail, Summary } from '@/types'
import { UnreportedHere, UnreportedList } from './Unreported'

const lost = (why: string) => ({ since: '2026-12-01', sure: false, by: 'Trivy', why })
const row = (id: string, state: string, why?: string) => ({ id, state, ...(why && { lost: lost(why) }) })
const here = (...cves: object[]) => ({ id: 'image:a', kind: 'image', name: 'a', cves }) as unknown as HostDetail
const show = (what: React.ReactNode, data: Partial<Summary> = {}) =>
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary(data)}>{what}</DataProvider>
    </QueryClientProvider>,
  )
beforeEach(() => dialog.set(null))

it('confirms what the guard holds apart from the rest', async () => {
  show(<UnreportedHere host={here(row('1', 'needs-review', 'too-much-gone'), row('2', 'investigating', 'too-much-gone'), row('3', 'needs-review', 'same-build'), row('4', 'risk-accepted', 'same-build'), row('5', 'needs-review'))} />)
  expect(screen.getByText(/3 open findings on this image are no longer reported, but nothing proves a fix\. For 2 of them, so much was gone at once that Trivy may have left it out\./)).toBeTruthy()
  expect(screen.getByRole('button', { name: 'Mark all 3 as checked' })).toBeTruthy()
  await userEvent.setup().click(screen.getByRole('button', { name: 'Confirm removal of 2' }))
  expect(dialog.get()).toEqual({ kind: 'lost', list: 'state=open&host=image%3Aa&unreported=yes&why=too-much-gone', where: 'on a' })
})
it('says nothing when all is reported or decided', () => {
  const { container } = show(<UnreportedHere host={here(row('4', 'risk-accepted', 'same-build'), row('5', 'needs-review'))} />)
  expect(container.textContent).toBe('')
})
it('tells how to give the right when Wazuh shows no programs, and readers decide nothing', () => {
  const user = summary().user
  show(<UnreportedList params={{ unreported: 'yes' }} some />, { noLists: true, user: { ...user, admin: true } })
  expect(screen.getByText(/Give its user the right to read wazuh-states-inventory-packages-\*, then fixes are proven\./)).toBeTruthy()
  expect(screen.getByRole('button')).toBeTruthy()
})
it('has the button in sight when nothing is on the list', () => {
  show(<UnreportedList params={{ unreported: 'yes' }} some={false} />)
  expect(screen.getByRole('button', { name: 'Mark as checked' })).toBeDisabled()
})
it('says to readers why they cannot mark it as checked', () => {
  show(<UnreportedList params={{ unreported: 'yes' }} some />, { noLists: true, user: { ...summary().user, edit: false } })
  expect(screen.getByRole('button', { name: 'Mark as checked' })).toBeDisabled()
  expect(screen.getByRole('button').title).toMatch(/not decide/)
  expect(screen.queryByText(/Give its user/)).toBeNull()
})
