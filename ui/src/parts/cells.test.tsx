import { render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { expect, it } from 'vitest'
import { DataProvider } from '@/queries'
import { summary } from '@/test/data'
import type { PackageRow } from '@/types'
import { LastSeen } from './agents'
import { DueCell, FixVersion, HostName, HostsCell } from './cells'
import { DecisionCell } from './DecisionCell'

// The server leaves empty fields out instead of sending null, false or "".
const show = (cell: ReactNode) =>
  render(
    <DataProvider value={summary()}>
      <table>
        <tbody>
          <tr>{cell}</tr>
        </tbody>
      </table>
    </DataProvider>,
  )

it('shows a dash for a day that is missing or null', () => {
  show(
    <>
      <DueCell />
      <DueCell due={null} overdue={null} />
    </>,
  )
  for (const cell of screen.getAllByRole('cell')) expect(cell).toHaveTextContent('–')
})
it('shows a decision without owner, end date or justification', () => {
  show(<DecisionCell decision={{ state: 'investigating' }} />)
  expect(screen.getByRole('cell').textContent).toBe('Investigating')
})
it('shows a request as the state where nothing else is in force', () => {
  show(<DecisionCell decision={{ state: 'needs-review', waiting: { state: 'risk-accepted', by: 'Ada', actor: 'local:ada.l', edit: false } }} />)
  expect(screen.getByRole('cell').textContent).toBe('Awaiting approvalRisk accepted by Ada (ada.l)')
})
it('says so when Wazuh names no fixed version', () => {
  const row: PackageRow = { pkg: 'curl', cves: 2, hosts: 1, findings: 1, pending: 1, critical: 0, overdue: 0, kev: 0, severity: 'low', cvss: null, fixed: 0, noFix: 2, fixes: { pending: 0, critical: 0, overdue: 0 } }
  show(<FixVersion row={row} />)
  expect(screen.getByRole('cell')).toHaveTextContent('Unknown')
})
it('keeps the version of an image longest', () => {
  const parts = (name: string) => {
    const { container, unmount } = render(<HostName name={name} />)
    const texts = [...container.querySelectorAll('[data-cut]')].map((e) => [e.textContent, e.className.includes('shrink-0')])
    unmount()
    return texts
  }
  expect(parts('registry.example.org:5000/shop/web:2026.12.23-build4711')).toEqual([['registry.example.org:5000/shop', false], ['/web', false], [':2026.12.23-build4711', true]])
  expect(parts('shop/web')).toEqual([['shop', false], ['/web', false]])
  expect(parts('shop/web@sha256:abc')).toEqual([['shop', false], ['/web@sha256:abc', false]])
})
it('says of how many hosts it counts some', () => {
  show(
    <>
      <HostsCell n={52} all={64} />
      <HostsCell n={64} all={64} kinds={{ host: 63, image: 1 }} />
    </>,
  )
  const [some, all] = screen.getAllByRole('cell')
  expect(some).toHaveTextContent('52 of 64')
  expect(some).toHaveAttribute('title', '52 hosts here, 64 have it in all')
  expect(all?.textContent).toBe('64')
  expect(all).toHaveAttribute('title', '63 hosts and 1 image')
})
it('counts one day as a day', () => {
  show(<td><LastSeen at={new Date(Date.now() - 26 * 3_600_000).toISOString()} /></td>)
  expect(screen.getByRole('cell').textContent).toBe('1 day ago')
})

it('shows the beginning of a digest, and all of it on request', () => {
  const digest = '1234567890ab' + 'c'.repeat(52)
  render(<HostName name={'redis@sha256:' + digest} />)
  expect(screen.getByText('redis@sha256:1234567890ab…')).toHaveAttribute('title', 'redis@sha256:' + digest)
})
it('names the update of a Windows build beside the version, and says when it is not known', () => {
  const row = { fixVersions: { 'Microsoft Windows 10': '10.0.19045.9001' }, fixed: 2, cves: 2 }
  const { unmount } = show(<FixVersion row={row} />)
  expect(screen.getByRole('cell').textContent).toBe('10.0.19045.9001fixes 2 CVEs')
  unmount()
  const known = show(<FixVersion row={row} updates={{ 'Microsoft Windows 10': '9000001' }} />)
  expect(screen.getByRole('cell')).toHaveTextContent('10.0.19045.9001KB9000001 or a later cumulative update')
  known.unmount()
  const not = show(<FixVersion row={row} updates={{ 'Microsoft Windows 10': '' }} />)
  expect(screen.getByRole('cell')).toHaveTextContent('10.0.19045.9001the update is not known')
  not.unmount()
  show(<FixVersion row={{ ...row, fixVersions: { 'Microsoft Windows 10': '10.0.19045.9001', 'Microsoft Windows 11': '10.0.22631.9007' } }} updates={{ 'Microsoft Windows 10': '9000001', 'Microsoft Windows 11': '<b>7</b>' }} />)
  expect(screen.getByRole('cell')).toHaveAttribute('title', expect.stringContaining('Microsoft Windows 10: 10.0.19045.9001, KB9000001 or a later cumulative update; Microsoft Windows 11: 10.0.22631.9007, the update is not known. '))
})
