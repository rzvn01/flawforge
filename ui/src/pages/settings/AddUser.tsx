import { tr } from '@/lang'
import { useMutation } from '@tanstack/react-query'
import { useLayoutEffect, useState, type SyntheticEvent } from 'react'
import type { createUser } from '@/api'
import { unsent } from '@/navigation'
import { Button } from '@/parts/ui/button'
import { ErrorText, Field, Input, Select } from '@/parts/ui/form'
import { isSending, useData } from '@/queries'
import { messageOf } from '@/words'
import { hostChoices, roles, roleWith, type Basic } from './roles'

type NewUser = Parameters<typeof createUser>[0]
export function AddUser({ onAdd }: { onAdd: (user: NewUser) => Promise<void> }) {
  const { owners } = useData()
  const [basic, setBasic] = useState<Basic>('reader')
  const add = useMutation({ mutationKey: ['user'], mutationFn: onAdd })
  useLayoutEffect(() => () => unsent.set(null), [])
  function submit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault()
    if (isSending('user')) return
    const form = e.currentTarget
    const data = new FormData(form)
    const sent = JSON.stringify([...data])
    const text = (value: FormDataEntryValue | null) => (typeof value === 'string' ? value.trim() : '')
    const request: NewUser = {
      username: text(data.get('username')).toLowerCase(),
      name: text(data.get('name')),
      role: roleWith(text(data.get('role')) as Basic, data.get('hosts') === 'own'),
      groups: data.getAll('groups').map(text),
    }
    add.mutate(request, {
      onSuccess: () => {
        // Whoever types the next user already keeps it.
        if (JSON.stringify([...new FormData(form)]) !== sent) return
        form.reset()
        setBasic('reader')
        unsent.set(null)
      },
    })
  }
  return (
    <form id="adduser" className="px-(--edge) pt-4" onSubmit={submit} onInput={() => unsent.set({ page: 'Settings', title: tr('Leave Settings?') })}>
      <h3 className="mb-2 font-semibold">{tr('Add a user')}</h3>
      <div className="flex flex-wrap items-start gap-3">
        <Field name={tr('User name')} className="w-56">
          <Input name="username" required maxLength={64} pattern="[A-Za-z0-9._@\-]+" autoComplete="off" />
        </Field>
        <Field name={tr('Name')} className="w-56">
          <Input name="name" maxLength={120} autoComplete="off" />
        </Field>
        <Field name={tr('Role')} className="w-40">
          <Select name="role" value={basic} onChange={(e) => setBasic(e.target.value as Basic)}>
            {roles.map(([role, name]) => (
              <option key={role} value={role}>
                {name}
              </option>
            ))}
          </Select>
        </Field>
        <Field name={tr('Hosts')} className="w-40">
          <Select name="hosts" defaultValue="all" disabled={basic === 'admin'}>
            {hostChoices.map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </Select>
        </Field>
        <Field name={tr('Owner teams')} className="w-64">
          <Select name="groups" multiple size={3} className="h-auto py-1">
            {owners.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </Select>
        </Field>
        <Button type="submit" variant="primary" className="mt-6" aria-disabled={add.isPending || undefined}>
          {tr('Add user')}
        </Button>
      </div>
      <ErrorText>{add.error ? messageOf(add.error) : ''}</ErrorText>
    </form>
  )
}
