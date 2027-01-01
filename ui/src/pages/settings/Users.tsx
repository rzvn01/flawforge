import { tr } from '@/lang'
import { rich } from '@/rich'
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

const statusOf = (u: Account) => (u.disabled ? tr('Disabled') : u.locked ? tr('Locked') : u.mustChange ? tr('Temporary password') : tr('Active'))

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
    if (will && !was && !(await ask({ title: tr('Make {username} an administrator?', { username: u.username }), text: tr('Administrators see all hosts, change all settings and manage the accounts.'), ok: tr('Make administrator') }))) return
    if (was && !will && !(await ask({ title: tr('Take the administrator rights of {username} away?', { username: u.username }), text: tr('API tokens they made stop working.'), ok: tr('Change role') }))) return
    if (next.disabled && !(await ask({ title: tr('Disable {username}?', { username: u.username }), text: tr('They are signed out and cannot sign in. API tokens they made stop working until the account is enabled.'), ok: tr('Disable user') }))) return
    await keepKeyboard(() => change(u.username, api.changeUser(u.username, next), told))
  }
  async function reset(username: string) {
    if (await ask({ title: tr('Give {username} a new temporary password?', { username }), text: tr('Their current password stops working.'), ok: tr('Reset password') })) await change(username, api.resetPassword(username), tr('Password reset'))
  }
  async function remove(username: string) {
    if (await ask({ title: tr('Delete {username}?', { username }), text: tr('Their past decisions stay in the history. API tokens they made stop working.'), ok: tr('Delete user') })) {
      await keepKeyboard(() => change(username, api.deleteUser(username), tr('User deleted')))
      setFresh((shown) => (shown?.username === username ? null : shown))
    }
  }
  return (
    <section id="users" className="border-t py-4">
      <div className="px-(--edge)">
        <h2 className="text-base font-semibold">{tr('Users')}</h2>
        <p className="mt-0.5 mb-3 max-w-[110ch] text-muted">{rich('FlawForge accounts for people who do not sign in with {x1}. New and reset accounts get a temporary password that must be changed at the first sign-in. With Own teams only, someone sees only the hosts of the owner teams of the account, and an analyst decides only on these: <link>check first which hosts those are</link>.', { x1: signIn.sso ? tr('single sign-on') : tr('an identity provider'), link: (text) => <a className="text-action underline underline-offset-3" href="/settings/teams">{text}</a> })}</p>
        {fresh && <ShownOnce name={tr('Temporary password for') + ' ' + fresh.username} secret={fresh.password} note={tr('Shown once. Pass it on securely; it must be changed at the first sign-in.')} />}
        <ErrorText>{error ? messageOf(error) : ''}</ErrorText>
      </div>
      {!!data?.items.length && (
        <div className="border-y">
          <Table>
            <TableHead>
              <HeadCell>{tr('User name')}</HeadCell>
              <HeadCell className="max-desk:hidden">{tr('Name')}</HeadCell>
              <HeadCell className="w-38">{tr('Role')}</HeadCell>
              <HeadCell className="w-42 max-sm:hidden">{tr('Hosts')}</HeadCell>
              <HeadCell className="max-desk:hidden">{tr('Owner teams')}</HeadCell>
              <HeadCell className="w-42 max-sm:hidden">{tr('Status')}</HeadCell>
              <HeadCell className="w-36 max-desk:hidden">{tr('Last sign-in')}</HeadCell>
              <HeadCell className="w-81 max-desk:w-42">
                <span className="sr-only">{tr('Actions')}</span>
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
      <AddUser onAdd={(request) => change(request.username, api.createUser(request), tr('User added'))} />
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
const ownAccess = tr('You cannot remove your own administrator access')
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
        <Select name="role" aria-label={tr('Role of {username}', { username: u.username })} className="h-7 w-full" disabled={self || saving} title={self ? ownAccess : undefined} value={basicOf(u.role)} onChange={(e) => onChange({ role: roleWith(e.target.value as Basic, isOwn(u.role)) }, tr('Role changed'))}>
          {roles.map(([role, name]) => (
            <option key={role} value={role}>
              {name}
            </option>
          ))}
        </Select>
      </Cell>
      <Cell className="max-sm:hidden">
        <Select name="hosts" aria-label={tr('Hosts of {username}', { username: u.username })} className="h-7 w-full" disabled={saving || basicOf(u.role) === 'admin'} title={basicOf(u.role) === 'admin' ? tr('Administrators see all hosts') : undefined} value={isOwn(u.role) ? 'own' : 'all'} onChange={(e) => onChange({ role: roleWith(basicOf(u.role), e.target.value === 'own') }, tr('Hosts changed'))}>
          {hostChoices.map(([id, name]) => (
            <option key={id} value={id}>
              {name}
            </option>
          ))}
        </Select>
      </Cell>
      <Cell data-cut className="max-desk:hidden" title={teams}>{teams || (isOwn(u.role) ? <span className="text-warn">{tr('None: sees no hosts')}</span> : '–')}</Cell>
      <Cell className={u.locked && !u.disabled ? 'text-late max-sm:hidden' : 'max-sm:hidden'} title={u.locked && !u.disabled ? tr('Many wrong passwords. For now only browsers and addresses that were used before can sign in') : undefined}>{statusOf(u)}</Cell>
      <Cell value={u.lastLogin ?? ''} className="max-desk:hidden">{u.lastLogin ? moment(u.lastLogin) : tr('Never')}</Cell>
      <Cell>
        <span className="flex flex-wrap justify-end gap-x-3">
          {u.locked && (
            <Button variant="link" data-user-act="unlock" onClick={() => onChange({ locked: false }, tr('User unlocked'))}>
              {tr('Unlock')}
            </Button>
          )}
          <Button variant="link" data-user-act="teams" disabled={!owners.length} title={owners.length ? undefined : tr('There is no owner team yet')} onClick={() => dialog.set({ kind: 'userteams', username: u.username, groups: u.groups ?? [], save: (groups) => onChange({ groups }, tr('Teams changed')) })}>
            {tr('Teams')}
          </Button>
          <Button variant="link" data-user-act="reset" disabled={self} title={self ? tr('You cannot reset your own password here. Change it in your profile') : undefined} onClick={onReset}>
            {tr('Reset password')}
          </Button>
          <Button variant="link" data-user-act={u.disabled ? 'enable' : 'disable'} disabled={self} title={self ? ownAccess : undefined} onClick={() => onChange({ disabled: !u.disabled }, u.disabled ? tr('User enabled') : tr('User disabled'))}>
            {u.disabled ? tr('Enable') : tr('Disable')}
          </Button>
          <Button variant="link" data-user-act="delete" disabled={self} title={self ? tr('You cannot delete your own account') : undefined} onClick={onRemove}>
            {tr('Delete')}
          </Button>
        </span>
      </Cell>
    </Row>
  )
}
