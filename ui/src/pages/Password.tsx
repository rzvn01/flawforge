import { tr } from '@/lang'
import { useMutation } from '@tanstack/react-query'
import { useEffect, useRef, useState, type SyntheticEvent } from 'react'
import * as api from '@/api'
import { PageHeader } from '@/parts/PageHeader'
import { Button } from '@/parts/ui/button'
import { ErrorText, Field, Input } from '@/parts/ui/form'
import { isSending, useData } from '@/queries'
import { messageOf } from '@/words'

/** A person's own FlawForge password. With a temporary one this is the only page until it is replaced. */
export function Password() {
  const { user } = useData()
  const first = useRef<HTMLInputElement>(null)
  const [differ, setDiffer] = useState(false)
  const change = useMutation({ mutationKey: ['password'], mutationFn: ({ current, next }: { current: string; next: string }) => api.changePassword(current, next) })
  useEffect(() => first.current?.focus(), [])
  if (change.isSuccess)
    return (
      <>
        <PageHeader title={tr('Password changed')} about={tr('Sign in again with your new password.')} />
        <form action="/logout" method="post" className="px-(--edge)">
          <Button ref={(button) => button?.focus()} type="submit" variant="primary">
            {tr('Sign in again')}
          </Button>
        </form>
      </>
    )
  function submit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault()
    if (isSending('password')) return
    const form = new FormData(e.currentTarget)
    const text = (name: string) => {
      const value = form.get(name)
      return typeof value === 'string' ? value : ''
    }
    change.reset()
    const same = text('next') === text('again')
    setDiffer(!same)
    if (same) change.mutate({ current: text('current'), next: text('next') })
  }
  return (
    <>
      <PageHeader title={tr('Change password')} about={user.mustChange ? tr('Your password is temporary. Choose your own before you continue.') : tr('For your FlawForge account{x1}.', { x1: user.username ? ' ' + user.username : '' })} />
      <form id="pwform" className="grid gap-4 border-t px-(--edge) py-4 *:max-w-[420px]" onSubmit={submit}>
        <Field name={tr('Current password')}>
          <Input ref={first} type="password" name="current" autoComplete="current-password" required />
        </Field>
        <Field name={tr('New password')} hint={tr('At least 12 characters. A few words make a good one.')}>
          <Input type="password" name="next" autoComplete="new-password" minLength={12} maxLength={200} required />
        </Field>
        <Field name={tr('New password again')}>
          <Input type="password" name="again" autoComplete="new-password" required />
        </Field>
        <ErrorText>{differ ? tr('The new passwords are not the same.') : change.error ? messageOf(change.error) : ''}</ErrorText>
        <Button type="submit" variant="primary" className="justify-self-start" aria-disabled={change.isPending || undefined}>
          {tr('Change password')}
        </Button>
      </form>
    </>
  )
}
