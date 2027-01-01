import { tr } from '@/lang'
import { useLayoutEffect, type ReactNode, type Ref, type SyntheticEvent } from 'react'
import { closeDialog, filledIn } from '@/panels'
import { Button } from '@/parts/ui/button'
import { ErrorText } from '@/parts/ui/form'
import { isSending } from '@/queries'
import { messageOf } from '@/words'

interface Props {
  title: string
  /** What the dialog is about, above its fields. */
  about?: ReactNode
  children: ReactNode
  error?: unknown
  /** The text of the button that sends the form. */
  ok: string
  busy: boolean
  onSubmit: () => void
  button?: Ref<HTMLButtonElement>
  /** The form is filled in already: Enter goes on. */
  startAtButton?: boolean
}
/** Heading, subject, fields, error and buttons: the same in every decision dialog. */
export function DialogFrame({ title, about, children, error, ok, busy, onSubmit, button, startAtButton }: Props) {
  useLayoutEffect(() => () => filledIn.set(false), [])
  function submit(e: SyntheticEvent) {
    e.preventDefault()
    // A double click must not send twice. The button is not disabled for that: it would lose the keyboard.
    if (!busy && !isSending('decision')) onSubmit()
  }
  return (
    <div className="p-5">
      <h2 id="modal-title" className="text-lg font-semibold">{title}</h2>
      {about && <div data-slot="target" className="my-3 grid gap-0.5 rounded-control bg-raised px-3 py-2.5 text-[13px] wrap-anywhere">{about}</div>}
      <form className="grid gap-3" onSubmit={submit} onInput={() => filledIn.set(true)}>
        {children}
        <ErrorText>{error ? messageOf(error) : ''}</ErrorText>
        <div className="flex justify-end gap-2 pt-1">
          <Button data-action="cancel" onClick={closeDialog}>{tr('Cancel')}</Button>
          <Button ref={button} type="submit" data-autofocus={startAtButton || undefined} variant="primary" aria-disabled={busy || undefined}>{ok}</Button>
        </div>
      </form>
    </div>
  )
}
export const Impact = ({ children }: { children: ReactNode }) => (
  <div id="impact" role="status" className="grid gap-0.5 rounded-control border border-line-strong bg-raised px-3 py-2.5 text-[13px]">
    {children}
  </div>
)
