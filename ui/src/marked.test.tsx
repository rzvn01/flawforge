import { QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { approvalNote, hintFor, stillInstalled } from './decisions'
import { DecisionCell } from './parts/DecisionCell'
import { client, DataProvider } from './queries'
import { summary } from './test/data'
import type { HostDecision, Lost } from './types'

const data = summary({ fixVerifyDays: 7 })
const lost: Lost = { since: '2026-12-01', sure: false, checked: true }
const there: Lost = { ...lost, sure: true, program: 'Tool A 7.0' }
const ann = { at: '2026-12-02T10:00:00Z', by: 'Ann', actor: 'local:ann1' }
function cell(decision: HostDecision) {
  render(
    <QueryClientProvider client={client}>
      <DataProvider value={data}>
        <table>
          <tbody>
            <tr>
              <DecisionCell decision={decision} />
            </tr>
          </tbody>
        </table>
      </DataProvider>
    </QueryClientProvider>,
  )
  return screen.getByRole('cell')
}

describe('marked as fixed, and nobody reports it any more', () => {
  it('names who said it, and does not wait for a scanner', () => {
    const c = cell({ state: 'fixed', markedBy: 'Ann', lost })
    expect(c.title).toBe('Marked as fixed by Ann; Wazuh no longer reports it')
    expect(c.textContent).not.toMatch(/confirm/)
  })
  it('names the scanner of a report', () => {
    expect(cell({ state: 'fixed', markedBy: 'Ann', lost: { ...lost, by: 'Trivy', why: 'fewer-rights' } }).title).toBe('Marked as fixed by Ann; Trivy no longer reports it')
  })
  it('says what is still installed', () => {
    expect(cell({ state: 'fixed', markedBy: 'Ann', lost: there }).title).toBe('Not in Wazuh since 1 Dec 2026, but Tool A 7.0 is still installed')
  })
  it('does not say that Wazuh reports it when it is not confirmed', () => {
    expect(cell({ state: 'needs-review', unconfirmed: ann, lost: { ...lost, checked: false, flawed: 'Tool A 7.0' } }).title).toBe('Marked as fixed by Ann (ann1). Not in Wazuh since 1 Dec 2026, but Tool A 7.0 was in the list of programs when FlawForge last saw it')
  })
  it('names who marked what is not confirmed', () => {
    const c = cell({ state: 'needs-review', unconfirmed: ann })
    expect(c.title).toBe('Marked as fixed by Ann (ann1), but Wazuh still reports it')
    expect(c.textContent).toContain('Fix not confirmedmarked by Ann (ann1), 2 Dec 2026')
  })
  it('names who asks beside a decision in force', () => {
    expect(cell({ state: 'investigating', waiting: { state: 'risk-accepted', by: '', actor: 'local:ann1', edit: true } }).textContent).toContain('Edit by ann1 awaiting approval')
  })
  it('waits for the scanner while that reports it', () => {
    expect(cell({ state: 'fixed' }).title).toBe('waiting for Wazuh to confirm')
    expect(hintFor(data, 'fixed')).toMatch(/^Stops the clock/)
  })
  it('warns before it is saved', () => {
    const advice = ' If the flaw does no harm there, choose "Not affected" or "Risk accepted".'
    expect(stillInstalled(data, 'fixed', [{ lost: there }])).toBe('The list of programs last showed Tool A 7.0, a version with the flaw. This finding is open again after 7 days when it has shown that again by then.' + advice)
    const some = [{ lost: { ...lost, checked: false, flawed: 'Tool A 7.0' } }, { lost }, {}, { lost: there }]
    expect(stillInstalled(data, 'fixed', some)).toBe('For 2 of these 4, the list of programs last showed a version with the flaw, such as Tool A 7.0. These findings are open again after 7 days when it has shown that again by then.' + advice)
    expect(stillInstalled(data, 'no-longer-reported', some)).toBe('For 2 of these 4, the list of programs last showed a version with the flaw, such as Tool A 7.0. These findings are open again as soon as it shows that again, within about 6 hours.' + advice)
    expect(stillInstalled(data, 'fixed', [{ lost }, {}])).toBe('')
    expect(stillInstalled(data, 'risk-accepted', [{ lost: there }])).toBe('')
  })
  it('needs a second person where decisions need one', () => {
    expect(approvalNote(summary({ approval: 'analyst' }), 'fixed', true)).toMatch(/^A colleague has to approve/)
    expect(approvalNote(summary({ approval: 'analyst' }), 'fixed')).toBe('')
    expect(approvalNote(summary({ approval: 'off' }), 'fixed', true)).toBe('')
  })
})

it('says that a fix came after the risk was accepted', () => {
  expect(cell({ state: 'needs-review', fixedLater: true }).textContent).toBe('Awaiting reviewA fix is available now; there was none when the risk was accepted')
})
