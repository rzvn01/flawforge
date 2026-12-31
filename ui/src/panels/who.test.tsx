import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { beforeEach, expect, it } from 'vitest'
import { client, DataProvider } from '@/queries'
import { cve, host, summary } from '@/test/data'
import { knowPeople } from '@/words'
import { RefuseDialog } from './RequestDialog'
import { Target } from './ReviewParts'

const show = (part: ReactNode) =>
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary()}>{part}</DataProvider>
    </QueryClientProvider>,
  )
beforeEach(() => knowPeople({ bob: 'bob.b@example.org' }))

it('names who asks for the approval with the username', () => {
  const web = host('web', { waiting: { state: 'risk-accepted', by: 'Bob', actor: 'bob', edit: false } })
  show(<Target review={{ kind: 'review', cve: cve([web]), how: 'host', hosts: [web], rule: false }} />)
  expect(screen.getByText('Risk accepted by Bob (bob.b) is awaiting approval.')).toBeInTheDocument()
})
it('names who requests an exception with the username', () => {
  show(<RefuseDialog request={{ id: 'r', at: '2026-12-22T10:00:00Z', cve: 'CVE-2027-1', hosts: [], reason: 'Later', until: '2027-01-05', actor: 'bob', name: 'Bob', answer: null }} />)
  expect(screen.getByText(/asked by Bob \(bob\.b\)\./)).toBeInTheDocument()
})
