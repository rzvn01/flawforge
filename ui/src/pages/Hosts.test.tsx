import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { beforeEach, expect, it } from 'vitest'
import type { Params } from '@/address'
import { ShownProvider } from '@/navigation'
import { client, DataProvider, listQuery } from '@/queries'
import { summary } from '@/test/data'
import type { HostRow, Summary } from '@/types'
import { Hosts } from './Hosts'

beforeEach(() => client.clear())

const row: HostRow = { id: 'a', kind: 'host', name: 'a', group: 'Web servers', os: 'Debian 13', total: 1, pending: 1, critical: 0, overdue: 0, unreported: 1 }
function show(params: Params, change: Partial<Summary> = {}) {
  const at = { params, number: 1, rows: 25 }
  client.setQueryData(listQuery('hosts', at).queryKey, { total: 1, items: [row], limit: 25, offset: 0, number: 1 })
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={summary(change)}>
        <ShownProvider value={{ page: 'Hosts', ...at }}>
          <Hosts />
        </ShownProvider>
      </DataProvider>
    </QueryClientProvider>,
  )
}
const filter = (name: string) => screen.getByRole('combobox', { name })

it('keeps every filter in sight and says why one has nothing to choose', () => {
  show({}, { hostRules: 0, contextRules: 0, agents: { total: 0, byStatus: {}, noData: 0, clean: 0 } })
  for (const name of ['Reported', 'Scanned', 'Host facts', 'Owner team']) {
    expect(filter(name), name).toBeDisabled()
    expect(filter(name).title, name).not.toBe('')
  }
  expect(filter('Reported')).toHaveDisplayValue('With findings no longer reported (0)')
  expect(filter('End of support')).toBeEnabled()
})
it('keeps what belongs to Wazuh in sight, and says why, for what other scanners report', () => {
  show({ kind: 'image' }, { agents: { total: 1, byStatus: { active: 1 }, noData: 0, clean: 0 }, kinds: { host: 1, image: 1 } })
  for (const name of ['Restart', 'Wazuh agent']) {
    expect(filter(name), name).toBeDisabled()
    expect(filter(name).title, name).toBe('Only hosts in Wazuh have this')
  }
})
it('does not name Wazuh where no Wazuh is connected', () => {
  show({}, { agents: null })
  expect(screen.queryByRole('combobox', { name: 'Wazuh agent' })).toBeNull()
  expect(screen.queryByRole('combobox', { name: 'Restart' })).toBeNull()
  expect(document.body.textContent).not.toMatch(/Wazuh/)
})
it('keeps the assignment to a team in sight for everybody', () => {
  show({})
  for (const el of [screen.getByRole('checkbox', { name: 'Select a' }), screen.getByRole('checkbox', { name: 'Select all on this page' }), screen.getByRole('button', { name: 'Assign to team' })]) {
    expect(el).toBeDisabled()
    expect(el.title).toBe('Only an administrator can assign hosts to a team')
  }
  expect(screen.getByRole('button', { name: 'Clear selection' })).toBeDisabled()
})
it('enables them where there is something to choose', () => {
  show({}, { unreported: 2, hostRules: 1, contextRules: 1, agents: { total: 1, byStatus: { active: 1 }, noData: 0, clean: 0 }, coverage: { days: 30, hosts: 3, scanned: 2, notScanned: 1, unknown: 0 } })
  for (const name of ['Reported', 'Scanned', 'Restart', 'Host facts', 'Wazuh agent', 'Owner team']) expect(filter(name), name).toBeEnabled()
  expect(screen.getByRole('option', { name: 'Incomplete list of programs (0)' })).toBeDisabled()
})
it('names the column of findings that nobody reports any more like everywhere else', () => {
  show({ unreported: 'yes' })
  expect(screen.getByRole('columnheader', { name: /No longer reported/ })).toBeInTheDocument()
})
