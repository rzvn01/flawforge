import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { beforeEach, expect, it, vi } from 'vitest'
import { ShownProvider } from '@/navigation'
import { HostReports } from '@/pages/host/HostReports'
import { Configuration } from '@/pages/Configuration'
import { Choices } from '@/pages/plan/Choices'
import { TicketSystems } from '@/pages/settings/TicketSystems'
import { Vulnerabilities } from '@/pages/Vulnerabilities'
import { WithoutWazuh } from '@/parts/WazuhProblem'
import { DecideBar } from '@/panels/Keys'
import type { HostList } from '@/panels/cve/hostList'
import { client, connectionsQuery, DataProvider, listQuery, sourcesQuery, syncQuery, ticketSystemsQuery } from '@/queries'
import { cve, host, summary } from '@/test/data'
import type { HostDetail, Plan, Summary } from '@/types'
import { Welcome } from './Welcome'

const at = { params: {}, number: 1, rows: 25 }
const reader = { ...summary().user, edit: false }
beforeEach(() => {
  client.clear()
  HTMLElement.prototype.hidePopover = vi.fn() // jsdom has no popovers
  client.setQueryData(connectionsQuery.queryKey, { items: [], kinds: [], editing: { may: false, on: true, ignored: 0 } } as never)
  client.setQueryData(sourcesQuery.queryKey, { items: [], days: 30, perhaps: 0, example: 'curl' } as never)
})
function show(part: ReactNode, change: Partial<Summary> = {}, params = {}) {
  const data = summary(change)
  client.setQueryData(syncQuery.queryKey, data.sync)
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={data}>
        <ShownProvider value={{ page: 'Vulnerabilities', ...at, params }}>{part}</ShownProvider>
      </DataProvider>
    </QueryClientProvider>,
  )
}
function off(role: 'button' | 'combobox', name: string | RegExp, why: string | RegExp) {
  const el = screen.getByRole(role, { name })
  expect(el).toBeDisabled()
  expect(el.title).toMatch(why)
}

it('has the first steps in sight for a reader', () => {
  show(<Welcome />, { user: reader })
  off('button', 'Connect a scanner', /^Only an administrator can/)
  off('button', 'Choose files', /not upload reports\. Ask an analyst/)
})
it('has the next try to read Wazuh in sight for others', () => {
  show(<WithoutWazuh />, { sync: { ...summary().sync, missing: true, problem: { text: 'Nothing answers.', at: '2026-12-22T10:00:00Z' } } as Summary['sync'] })
  off('button', 'Try now', /^Only an administrator can/)
})
it('has the change of a report in sight for others', () => {
  show(<HostReports host={{ id: 'a', name: 'a', kind: 'host', reports: [{ id: '1', scanner: 'Trivy', name: 'a', scanned: '2026-12-22T10:00:00Z' }] } as unknown as HostDetail} />)
  off('button', 'Change the report of Trivy', /^Only an administrator can/)
})
it('has the actions of ticket systems in sight in the demo and where changes are switched off', () => {
  const system = { id: 'Lab', name: 'Lab', title: 'Jira', kind: 'jira', state: 'paused', teams: [], reads: true, configured: false, changed: 0 }
  client.setQueryData(ticketSystemsQuery.queryKey, { items: [system], kinds: [], editing: { may: false, on: false, ignored: 0 } } as never)
  show(<TicketSystems />, { live: true })
  off('button', 'Add a ticket system', /switched off/)
  off('button', 'Check the connection Lab', 'It is paused')
  expect(screen.getByRole('button', { name: 'Show Lab' })).toBeEnabled()
})
it('has the filter for checklists in sight with only one', () => {
  client.setQueryData(listQuery('checks', at).queryKey, { total: 0, items: [], limit: 25, offset: 0, number: 1 })
  show(<Configuration />, { checks: { enabled: true, policies: [{ id: 'a', name: 'A' }] } as never })
  off('combobox', 'Checklist', 'There is only one checklist')
})
it('has the choices of a plan in sight with hosts only', () => {
  show(<Choices plan={{ kind: 'host', kinds: { host: 3 }, windowNames: [] } as unknown as Plan} />)
  off('combobox', 'What to update', 'All of them are of one kind')
  off('combobox', 'Versions of images', 'Only images have versions')
  off('button', 'Reset', 'No filter is set')
})
it('says who uploads the list of exploited CVEs where it is missing', () => {
  const params = { kev: 'yes' }
  client.setQueryData(listQuery('vulnerabilities', { ...at, params }).queryKey, { total: 0, items: [], findings: 0, limit: 25, offset: 0, number: 1 })
  show(<Vulnerabilities />, { feeds: { ...summary().feeds, loaded: false } }, params)
  off('button', 'Upload the list manually', /^Only an administrator can/)
})
it('has the keys for a decision in sight for a reader', () => {
  const hosts = [host('a')]
  show(<DecideBar cve={cve(hosts)} list={{ found: hosts, chosen: new Set() } as unknown as HostList} />, { user: reader })
  off('button', /Investigating$/, /not decide/)
  expect(screen.getByText('Your role can view findings, but not decide on them. Ask an analyst or an administrator.')).toBeInTheDocument()
})
