import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import { beforeEach, expect, it, vi } from 'vitest'
import * as api from '@/api'
import { ShownProvider } from '@/navigation'
import { client, DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { Token } from '@/types'
import { localDay } from '@/words'
import { Tokens } from './Tokens'

vi.mock('@/api')
beforeEach(() => client.clear())

const inDays = (days: number) => new Date(Date.now() + days * 86400000).toISOString()
const token = (name: string, change: Partial<Token>): Token => ({ id: name, name, kind: 'read', by: 'Kim', created: inDays(-200), expires: inDays(300), used: null, ended: false, ...change })
const maker = (last: number | null, suspends: number) => ({ last: last == null ? null : inDays(last), suspends: inDays(suspends), suspended: suspends <= 0 })

function show(items: Token[], signIn = { local: true, sso: true, tokenMakerDays: 90 }) {
  vi.mocked(api.tokens).mockResolvedValue({ items, total: items.length, limit: 100, offset: 0 })
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary({ signIn })}>
        <ShownProvider value={{ page: 'Settings', params: {}, number: 1, rows: 25 }}><Tokens /></ShownProvider>
      </DataProvider>
    </QueryClientProvider>,
  )
  /** The cell under Made by, and the one under Expires. */
  return async (name: string) => {
    const [, , by, , expires] = (await screen.findByTitle(name)).closest('tr')?.cells ?? []
    if (!by || !expires) throw new Error('No row for ' + name)
    return { by, expires }
  }
}

it('shows when the maker of a token signed in last, and marks a token that is suspended or will be', async () => {
  const cells = show([
    token('active', { makerSignIn: maker(-5, 85) }),
    token('soon', { makerSignIn: maker(-77, 13) }),
    token('later', { makerSignIn: maker(-75, 15) }),
    token('away', { makerSignIn: maker(-100, -10) }),
    token('never seen', { makerSignIn: maker(null, -110) }),
    token('local', {}),
  ])
  const active = await cells('active')
  expect(within(active.by).getByText('Last sign-in ' + localDay(inDays(-5)))).toBeVisible()
  expect(active.expires.textContent).toBe(localDay(inDays(300)))

  const soon = await cells('soon')
  expect(soon.expires.textContent).toBe(localDay(inDays(300)) + 'Suspended from ' + localDay(inDays(13)))
  expect(soon.expires.title).toBe(`It is suspended on ${localDay(inDays(13))}, unless the person who made it signs in before`)
  expect((await cells('later')).expires.textContent).toBe(localDay(inDays(300)))

  const away = await cells('away')
  expect(away.expires.textContent).toBe('SuspendedNo sign-in since ' + localDay(inDays(-100)) + 'Expires ' + localDay(inDays(300)))
  expect(away.expires.title).toContain('It works again when this person signs in as an administrator')
  expect(away.expires.dataset.value).toBe('')

  const never = await cells('never seen')
  expect(within(never.by).getByText('Last sign-in not known')).toBeVisible()
  expect(never.expires.textContent).toBe('SuspendedNo sign-in since ' + localDay(inDays(-200)) + 'Expires ' + localDay(inDays(300)))

  const local = await cells('local')
  expect(local.by.textContent).toBe('Kim')
  expect(screen.getByText(/it is suspended when that person has not signed in for 90 days\./)).toBeVisible()
})

it('says nothing about a suspension of a token that has ended or expires before', async () => {
  const cells = show([
    token('expires first', { expires: inDays(3), makerSignIn: maker(-80, 10) }),
    token('expired', { expires: inDays(-1), makerSignIn: maker(-100, -10) }),
    token('ended', { ended: true, makerSignIn: maker(-100, -10) }),
  ])
  expect((await cells('expires first')).expires.textContent).toBe(localDay(inDays(3)))
  expect((await cells('expired')).expires.textContent).toBe(localDay(inDays(-1)))
  const ended = await cells('ended')
  expect(ended.expires.textContent).toBe('Ended')
  expect(ended.expires.title).toBe('The account that made it is no administrator any more')
})

it('says that tokens end when single sign-on is switched off, and not what holds with it', async () => {
  const cells = show([token('script', { ended: true, makerSignIn: maker(-5, 85) })], { local: true, sso: false } as never)
  expect((await cells('script')).expires.title).toBe('Single sign-on is switched off, and someone who signed in with it made it')
  expect(screen.queryByText(/it is suspended when/)).toBeNull()
})
