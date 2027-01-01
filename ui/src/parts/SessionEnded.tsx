import { tr } from '@/lang'
import { createPortal } from 'react-dom'
import { otherAccount, signedOut } from '@/api'
import { useStore } from '@/lib/store'
import { Button } from './ui/button'
import { openDialogs } from './ui/dialog'

/** Lies at the bottom of the page or of the dialog on top, so that it can be read and clicked while a form is open. */
export function SessionEnded() {
  const ended = useStore(signedOut)
  const other = useStore(otherAccount)
  const place = useStore(openDialogs).at(-1) ?? document.body
  if (!ended && !other) return null
  return createPortal(
    <div role="alert" className="fixed inset-x-0 bottom-0 z-40 flex items-center justify-center gap-4 border-t border-line-strong bg-warn-soft px-4 py-3 font-medium text-warn">
      {other ? tr('Another person has signed in in this browser. This page still shows what the person before saw, and saves nothing.') : tr('Your session has ended. Changes you have not saved are lost.')}
      <Button variant="primary" data-action="reload" onClick={() => location.reload()}>{other ? tr('Reload the page') : tr('Sign in again')}</Button>
    </div>,
    place,
  )
}
