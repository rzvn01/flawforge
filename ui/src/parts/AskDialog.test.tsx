import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, expect, it } from 'vitest'
import { ask } from '@/messages'
import { mayCloseDialog } from '@/navigation'
import { filledIn } from '@/panels'
import { AskDialog } from './AskDialog'

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true
  }
  HTMLDialogElement.prototype.close = function () {
    this.open = false
  }
})

it('keeps what was filled in when Enter answers the question', async () => {
  filledIn.set(true)
  const answer = mayCloseDialog()
  render(<AskDialog />)
  expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus()
  await userEvent.keyboard('{Enter}')
  expect(await answer).toBe(false)
})
it('starts on the answer of any other question', () => {
  void ask({ title: 'Reset the demo?', ok: 'Reset' })
  render(<AskDialog />)
  expect(screen.getByRole('button', { name: 'Reset' })).toHaveFocus()
})
