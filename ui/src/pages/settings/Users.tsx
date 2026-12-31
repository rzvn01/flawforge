import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import * as api from '@/api'
import { ask, notify, report } from '@/messages'
import { dialog } from '@/panels'
import { Button } from '@/parts/ui/button'
import { ErrorText, Select } from '@/parts/ui/form'
import { Cell, HeadCell, Row, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { client, keepKeyboard, useData, usersQuery } from '@/queries'
import type { Account } from '@/types'
import { messageOf, moment } from '@/words'
import { AddUser } from './AddUser'
import { basicOf, hostChoices, isOwn, roles, roleWith, type Basic } from './roles'
import { ShownOnce } from './ShownOnce'

const statusOf = (u: Account) => (u.disabled ? 'Disabled' : u.locked ? 'Locked' : u.mustChange ? 'Temporary password' : 'Active')

/** FlawForge accounts: add people, set role and teams, reset passwords, disable or delete. */
export function Users() {
  const { signIn, user } = useData()
  const { data, error } = useQuery(usersQuery)
  const [fresh, setFresh] = useState<{ username: string; password: string } | null>(null)
  const [saving, setSaving] = useState('')
  /** Saves the change; a new or reset account comes back with its temporary password. */
  async function change(username: string, sent: Promise<unknown>, told: string) {
    setSaving(username)
    try {
      const answer = await sent
      const password = answer && typeof answer === 'object' && 'password' in answer ? answer.password : undefined
      // The last password stays until there is another one: nobody can read it anywhere else.
      if (typeof password === 'string' && password) setFresh({ username, password })
      notify(told)
    } finally {
      await client.invalidateQueries({ queryKey: usersQuery.queryKey }).finally(() => setSaving(''))
    }
  }
  /** Asks before somebody gets or loses all rights, or cannot sign in any more. */
  async function edit(u: Account, next: Parameters<typeof api.changeUser>[1], told: string) {
    const was = basicOf(u.role) === 'admin', will = next.role ? basicOf(next.role) === 'admin' : was
    if (will && !was && !(await ask({ title: `Make ${u.username} an administrator?`, text: 'Administrators see all hosts, change all settings and manage the accounts.', ok: 'Make administrator' }))) return
    if (was && !will && !(await ask({ title: `Take the administrator rights of ${u.username} away?`, text: 'API tokens they made stop working.', ok: 'Change role' }))) return
    if (next.disabled && !(await ask({ title: `Disable ${u.username}?`, text: 'They are signed out and cannot sign in. API tokens they made stop working until the account is enabled.', ok: 'Disable user' }))) return
    await keepKeyboard(() => change(u.username, api.changeUser(u.username, next), told))
  }
  async function reset(username: string) {
    if (await ask({ title: `Give ${username} a new temporary password?`, text: 'Their current password stops working.', ok: 'Reset password' })) await change(username, api.resetPassword(username), 'Password reset')
  }
  async function remove(username: string) {
    if (await ask({ title: `Delete ${username}?`, text: 'Their past decisions stay in the history. API tokens they made stop working.', ok: 'Delete user' })) {
      await keepKeyboard(() => change(username, api.deleteUser(username), 'User deleted'))
      setFresh((shown) => (shown?.username === username ? null : shown))
    }
  }
  return (
    <section id="users" className="border-t py-4">
      <div className="px-(--edge)">
        <h2 className="text-base font-semibold">Users</h2>
        <p className="mt-0.5 mb-3 max-w-[110ch] text-muted">
          FlawForge accounts for people who do not sign in with {signIn.sso ? 'single sign-on' : 'an identity provider'}. New and reset accounts get a temporary password that must be changed at the first sign-in. With Own teams only, someone sees only the hosts of the owner teams of the account, and an analyst decides only on these: <a className="text-action underline underline-offset-3" href="/settings/teams">check first which hosts those are</a>.
        </p>
        {fresh && <ShownOnce name={'Temporary password for ' + fresh.username} secret={fresh.password} note="Shown once. Pass it on securely; it must be changed at the first sign-in." />}
        <ErrorText>{error ? messageOf(error) : ''}</ErrorText>
      </div>
      {!!data?.items.length && (
        <div className="border-y">
          <Table>
            <TableHead>
              <HeadCell>User name</HeadCell>
              <HeadCell className="max-desk:hidden">Name</HeadCell>
              <HeadCell className="w-38">Role</HeadCell>
              <HeadCell className="w-42 max-sm:hidden">Hosts</HeadCell>
              <HeadCell className="max-desk:hidden">Owner teams</HeadCell>
              <HeadCell className="w-42 max-sm:hidden">Status</HeadCell>
              <HeadCell className="w-36 max-desk:hidden">Last sign-in</HeadCell>
              <HeadCell className="w-81 max-desk:w-42">
                <span className="sr-only">Actions</span>
              </HeadCell>
            </TableHead>
            <tbody>
              {data.items.map((u) => (
                <UserLine key={u.username} account={u} self={u.username === user.username} saving={saving === u.username} onReset={() => void reset(u.username).catch(report)} onRemove={() => void remove(u.username).catch(report)} onChange={(next, told) => void edit(u, next, told).catch(report)} />
              ))}
            </tbody>
          </Table>
        </div>
      )}
      <AddUser onAdd={(request) => change(request.username, api.createUser(request), 'User added')} />
    </section>
  )
}

interface LineProps {
  account: Account
  self: boolean
  /** A change of it is on its way. The next one is made from what the server has then. */
  saving: boolean
  onChange: (next: Parameters<typeof api.changeUser>[1], told: string) => void
  onReset: () => void
  onRemove: () => void
}
/** The server refuses it too: an only administrator could not get in again. */
const ownAccess = 'You cannot remove your own administrator access'
function UserLine({ account: u, self, saving, onChange, onReset, onRemove }: LineProps) {
  const { owners } = useData()
  const teams = (u.groups ?? []).map((g) => owners.find((o) => o.id === g)?.name ?? g).join(', ')
  return (
    <Row data-user={u.username}>
      <Cell data-cut className="font-semibold" title={u.username}>
        {u.username}
        <SecondLine title={statusOf(u)}>{statusOf(u)}</SecondLine>
      </Cell>
      <Cell data-cut className="max-desk:hidden" title={u.name}>{u.name}</Cell>
      <Cell>
        <Select name="role" aria-label={'Role of ' + u.username} className="h-7 w-full" disabled={self || saving} title={self ? ownAccess : undefined} value={basicOf(u.role)} onChange={(e) => onChange({ role: roleWith(e.target.value as Basic, isOwn(u.role)) }, 'Role changed')}>
          {roles.map(([role, name]) => (
            <option key={role} value={role}>
              {name}
            </option>
          ))}
        </Select>
      </Cell>
      <Cell className="max-sm:hidden">
        <Select name="hosts" aria-label={'Hosts of ' + u.username} className="h-7 w-full" disabled={saving || basicOf(u.role) === 'admin'} title={basicOf(u.role) === 'admin' ? 'Administrators see all hosts' : undefined} value={isOwn(u.role) ? 'own' : 'all'} onChange={(e) => onChange({ role: roleWith(basicOf(u.role), e.target.value === 'own') }, 'Hosts changed')}>
          {hostChoices.map(([id, name]) => (
            <option key={id} value={id}>
              {name}
            </option>
          ))}
        </Select>
      </Cell>
      <Cell data-cut className="max-desk:hidden" title={teams}>{teams || (isOwn(u.role) ? <span className="text-warn">None: sees no hosts</span> : '–')}</Cell>
      <Cell className={u.locked && !u.disabled ? 'text-late max-sm:hidden' : 'max-sm:hidden'} title={u.locked && !u.disabled ? 'Many wrong passwords. For now only browsers and addresses that were used before can sign in' : undefined}>{statusOf(u)}</Cell>
      <Cell value={u.lastLogin ?? ''} className="max-desk:hidden">{u.lastLogin ? moment(u.lastLogin) : 'Never'}</Cell>
      <Cell>
        <span className="flex flex-wrap justify-end gap-x-3">
          {u.locked && (
            <Button variant="link" data-user-act="unlock" onClick={() => onChange({ locked: false }, 'User unlocked')}>
              Unlock
            </Button>
          )}
          <Button variant="link" data-user-act="teams" disabled={!owners.length} title={owners.length ? undefined : 'There is no owner team yet'} onClick={() => dialog.set({ kind: 'userteams', username: u.username, groups: u.groups ?? [], save: (groups) => onChange({ groups }, 'Teams changed') })}>
            Teams
          </Button>
          <Button variant="link" data-user-act="reset" disabled={self} title={self ? 'You cannot reset your own password here. Change it in your profile' : undefined} onClick={onReset}>
            Reset password
          </Button>
          <Button variant="link" data-user-act={u.disabled ? 'enable' : 'disable'} disabled={self} title={self ? ownAccess : undefined} onClick={() => onChange({ disabled: !u.disabled }, u.disabled ? 'User enabled' : 'User disabled')}>
            {u.disabled ? 'Enable' : 'Disable'}
          </Button>
          <Button variant="link" data-user-act="delete" disabled={self} title={self ? 'You cannot delete your own account' : undefined} onClick={onRemove}>
            Delete
          </Button>
        </span>
      </Cell>
    </Row>
  )
}
