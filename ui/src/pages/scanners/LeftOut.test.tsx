import { render, screen } from '@testing-library/react'
import { expect, it } from 'vitest'
import type { Reported } from '@/types'
import { LeftOut } from './LeftOut'

const report = (more: Partial<Reported>) => ({ id: 'r', name: 'web:1', scanner: 'Trivy', kind: 'image', findings: 1, host: 'h', ...more }) as Reported

it('names what the reports of a page left out because it has no CVE number', () => {
  const rows = [report({ id: 'a', skipped: 2, noCve: ['GHSA-aaaa-bbbb-cccc', '<b>x</b>'] }), report({ id: 'b', name: 'db', scanner: 'Greenbone', skipped: 1 }), report({ id: 'c', name: 'clean' })]
  const { container } = render(<LeftOut rows={rows} />)
  expect(screen.getByText('Left out without a CVE: 3 entries')).toBeTruthy()
  expect([...container.querySelectorAll('li')].map((line) => line.textContent)).toEqual([
    'web:1 (Trivy): 2 entries have no CVE number and are left out. They are called: GHSA-aaaa-bbbb-cccc, <b>x</b>.',
    'db (Greenbone): 1 entry has no CVE number and is left out. What it is called is not known: the report gives no name, or it was read before FlawForge kept the names.',
  ])
  expect(container.querySelector('b')).toBeNull()
})
it('shows nothing when no report left anything out', () => {
  expect(render(<LeftOut rows={[report({}), report({ id: 'z', skipped: 0 })]} />).container.innerHTML).toBe('')
})
