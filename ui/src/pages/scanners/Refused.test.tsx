import { render, screen } from '@testing-library/react'
import { expect, it } from 'vitest'
import { RefusedReports } from './Refused'

it('names the assets whose reports were refused, how often, and from when they work again', () => {
  render(<RefusedReports assets={[{ asset: 'build-agent', times: 8, last: '2026-12-25T09:00:00Z', until: '2026-12-26T00:00:00Z' }]} />)
  expect(screen.getByRole('heading', { name: 'Reports about 1 asset were refused today' })).toBeTruthy()
  const line = screen.getByText('build-agent').parentElement?.textContent
  expect(line).toMatch(/8 reports, the last one 25 Dec 2026/)
  expect(line).toMatch(/imported again from 2[56] Dec 2026/)
  expect(screen.getByRole('alert').textContent).toMatch(/Nothing of a refused report was stored: no finding counts as fixed/)
})
