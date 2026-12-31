import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { client, DataProvider } from '@/queries'
import { AskDialog } from '@/parts/AskDialog'
import { summary } from '@/test/data'
import type { Account } from '@/types'
import { Users } from './Users'

vi.mock('@/api')
beforeEach(() => {
  client.clear()
  // jsdom has no dialogs.
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true
  }
  HTMLDialogElement.prototype.close = function () {
    this.open = false
  }
})

const account = (username: string, change: Partial<Account>) => ({ username, name: username, role: 'reader', groups: [], ...change }) as Account

it('says why the own account cannot be deleted, and that there are no teams', async () => {
  vi.mocked(api.users).mockResolvedValue({ items: [account('ada', {}), account('bob', {})], total: 2, limit: 100, offset: 0 })
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary({ owners: [], user: { ...summary().user, username: 'ada' } })}><Users /></DataProvider>
    </QueryClientProvider>,
  )
  const [own, other] = await screen.findAllByRole('button', { name: 'Delete' })
  expect(own).toBeDisabled()
  expect(own?.title).toBe('You cannot delete your own account')
  expect(other).toBeEnabled()
  for (const b of screen.getAllByRole('button', { name: 'Teams' })) expect(b.title).toBe('There is no owner team yet')
})
it('says why the own account cannot be reset, disabled or get another role', async () => {
  vi.mocked(api.users).mockResolvedValue({ items: [account('ada', { role: 'admin' }), account('bob', { role: 'admin' })], total: 2, limit: 100, offset: 0 })
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary({ user: { ...summary().user, admin: true, username: 'ada' } })}><Users /></DataProvider>
    </QueryClientProvider>,
  )
  const access = 'You cannot remove your own administrator access'
  for (const [name, why] of [['Reset password', 'You cannot reset your own password here. Change it in your profile'], ['Disable', access]] as const) {
    const [own, other] = await screen.findAllByRole('button', { name })
    expect(own).toBeDisabled()
    expect(own?.title).toBe(why)
    expect(other).toBeEnabled()
    expect(other?.title).toBe('')
  }
  const role = screen.getByRole('combobox', { name: 'Role of ada' })
  expect(role).toBeDisabled()
  expect(role.title).toBe(access)
  expect(screen.getByRole('combobox', { name: 'Role of bob' })).toBeEnabled()
})
it('sorts users by role, by hosts and by the real time of the last sign-in', async () => {
  vi.mocked(api.users).mockResolvedValue({
    items: [
      account('ada', { role: 'team-reader', lastLogin: '2026-12-02T08:00:00Z' }),
      account('bob', { role: 'admin' }),
      account('eve', { role: 'analyst', lastLogin: '2026-11-30T08:00:00Z' }),
    ],
    total: 3,
    limit: 100,
    offset: 0,
  })
  const { container } = render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary()}><Users /></DataProvider>
    </QueryClientProvider>,
  )
  const order = () => [...container.querySelectorAll<HTMLElement>('tr[data-user]')].map((tr) => tr.dataset.user)
  await userEvent.click(await screen.findByRole('button', { name: 'Role' }))
  expect(order()).toEqual(['bob', 'eve', 'ada'])
  await userEvent.click(screen.getByRole('button', { name: 'Hosts' }))
  expect(order()).toEqual(['bob', 'eve', 'ada'])
  await userEvent.click(screen.getByRole('button', { name: 'Hosts' }))
  expect(order()[0]).toBe('ada')
  await userEvent.click(screen.getByRole('button', { name: 'Last sign-in' }))
  expect(order()).toEqual(['eve', 'ada', 'bob'])
  expect(screen.getByRole('combobox', { name: 'Hosts of ada' })).toHaveDisplayValue('Own teams only')
})
it('asks before somebody becomes an administrator or is disabled, and shows a password only when there is one', async () => {
  vi.mocked(api.users).mockResolvedValue({ items: [account('ada', { role: 'admin' }), account('bob', {})], total: 2, limit: 100, offset: 0 })
  vi.mocked(api.changeUser).mockResolvedValue({ username: 'bob', role: 'admin' } as never)
  vi.mocked(api.resetPassword).mockResolvedValue({ password: 'four words make one' })
  const { container } = render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary({ user: { ...summary().user, admin: true, username: 'ada' } })}><Users /></DataProvider>
      <AskDialog />
    </QueryClientProvider>,
  )
  const ofBob = async (name: string) => within(await waitFor(() => container.querySelector<HTMLElement>('tr[data-user=bob]') ?? Promise.reject(Error('not there yet')))).getByRole('button', { name })
  const answer = async (name: string) => userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name }))
  const fresh = () => container.querySelector('[data-slot=shown-once]')?.textContent
  await userEvent.click(await ofBob('Reset password'))
  await answer('Reset password')
  await waitFor(() => expect(fresh()).toContain('four words make one'))
  const role = () => screen.getByRole('combobox', { name: 'Role of bob' })
  await userEvent.selectOptions(role(), 'admin')
  await answer('Cancel')
  expect(api.changeUser).not.toHaveBeenCalled()
  await userEvent.selectOptions(role(), 'admin')
  await answer('Make administrator')
  await waitFor(() => expect(api.changeUser).toHaveBeenCalledWith('bob', { role: 'admin' }))
  await userEvent.click(await ofBob('Disable'))
  await answer('Disable user')
  await waitFor(() => expect(api.changeUser).toHaveBeenCalledWith('bob', { disabled: true }))
  expect(fresh()).toContain('four words make one') // the one that nobody has written down yet
})
