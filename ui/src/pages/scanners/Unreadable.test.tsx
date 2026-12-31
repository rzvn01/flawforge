import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, it, vi } from 'vitest'
import * as api from '@/api'
import { connectionState } from '@/connections'
import { question } from '@/messages'
import { UnreadableReports } from './Unreadable'

vi.mock('@/api')

it('says what cannot be read, since when, and removes it after a question', async () => {
  render(<UnreadableReports reports={[{ id: 'r1', name: 'web:1', scanner: 'trivy', cves: 12, since: '2026-12-22T10:00:00Z' }, { id: 'r2' }]} />)
  expect(screen.getByRole('heading', { name: '2 stored reports cannot be read' })).toBeTruthy()
  expect(screen.getByText('trivy: web:1').parentElement?.textContent).toMatch(/12 CVEs, since /)
  await userEvent.setup().click(screen.getByRole('button', { name: 'Remove Report r2' }))
  expect(api.removeAssets).not.toHaveBeenCalled()
  question.get()?.resolve({})
  await vi.waitFor(() => expect(api.removeAssets).toHaveBeenCalledWith(['r2']))
})
it('shows a connection with damaged settings as a problem', () => {
  expect(connectionState({ state: 'unreadable', running: false, configured: true })).toEqual({ text: 'Settings damaged', bad: true })
})
