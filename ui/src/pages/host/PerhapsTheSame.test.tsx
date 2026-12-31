import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { Double, HostDetail } from '@/types'
import { PerhapsTheSame } from './PerhapsTheSame'

vi.mock('@/api')
const double: Double = { assets: ['a', 'b'], host: 'host:web', name: 'web.example.org', other: '001@web', otherName: 'web', why: 'address', here: ['10.0.0.9'], there: ['10.0.0.1'], joined: false }
const page = (id: string, x: Double, admin = true) =>
  render(
    <QueryClientProvider client={client}><DataProvider value={{ ...summary(), demo: null, user: { ...summary().user, admin } }}>
      <PerhapsTheSame host={{ id, perhaps: [x] } as unknown as HostDetail} />
    </DataProvider></QueryClientProvider>,
  )

beforeEach(() => {
  vi.mocked(api.joinAsset).mockReset().mockResolvedValue(undefined)
  vi.mocked(api.separateAsset).mockReset().mockResolvedValue(undefined)
})

it('says on both hosts what contradicts, and joins all reports with one click', async () => {
  page('001@web', double)
  expect(screen.getByRole('link', { name: 'web.example.org' })).toBeVisible()
  expect(screen.getByText(/this one has the address 10.0.0.1 and the other 10.0.0.9/)).toBeVisible()
  await userEvent.click(screen.getByRole('button', { name: 'Join them' }))
  await waitFor(() => expect(vi.mocked(api.joinAsset).mock.calls).toEqual([['a', '001@web'], ['b', '001@web']]))
})

it('keeps two that an earlier version has joined until somebody says that they are two', async () => {
  page('001@web', { ...double, host: '001@web', other: '001@web', joined: true, assets: ['a'] })
  expect(screen.getByText(/An earlier version joined the report about web.example.org/)).toBeVisible()
  await userEvent.click(screen.getByRole('button', { name: 'Separate them' }))
  await waitFor(() => expect(api.separateAsset).toHaveBeenCalledWith('a'))
  expect(api.joinAsset).not.toHaveBeenCalled()
})

it('lets only administrators answer', () => {
  page('001@web', double, false)
  expect(screen.getByText(/may be the same machine/)).toBeVisible()
  for (const name of ['Join them', 'They are two']) {
    expect(screen.getByRole('button', { name })).toBeDisabled()
    expect(screen.getByRole('button', { name }).title).toBe('Only an administrator can answer this')
  }
})
