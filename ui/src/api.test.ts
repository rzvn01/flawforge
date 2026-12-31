import { afterEach, expect, it, vi } from 'vitest'
import * as api from './api'

const said = (account: string, status = 200) => new Response(status === 204 ? null : '{}', { status, headers: { Account: account } })
afterEach(() => vi.unstubAllGlobals())

it('notices that somebody else signed in, and says whose page a change comes from', async () => {
  const fetched = vi.fn<typeof fetch>()
  vi.stubGlobal('fetch', fetched)
  fetched.mockResolvedValueOnce(said('ana'))
  await api.summary()
  fetched.mockResolvedValueOnce(said('ana', 204))
  await api.addComment('CVE-1', 'x')
  expect(fetched.mock.calls[1]?.[1]?.headers).toMatchObject({ Account: 'ana' })
  expect(api.otherAccount.get()).toBe(false)
  fetched.mockResolvedValueOnce(said('ben'))
  await api.summary()
  expect(api.otherAccount.get()).toBe(true)
  fetched.mockResolvedValueOnce(said('ben', 409))
  await expect(api.addComment('CVE-1', 'x')).rejects.toThrow()
  expect(fetched.mock.calls[3]?.[1]?.headers).toMatchObject({ Account: 'ana' })
})
