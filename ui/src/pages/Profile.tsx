import { tr } from '@/lang'
import { rich } from '@/rich'
import { useMutation, useQuery } from '@tanstack/react-query'
import { KeyRound, Palette } from 'lucide-react'
import type { ReactNode } from 'react'
import { label, linkTo, type PageName } from '@/address'
import { isClosed } from '@/closed'
import { useStore } from '@/lib/store'
import { notify, report } from '@/messages'
import { FactList } from '@/parts/FactList'
import { PageHeader } from '@/parts/PageHeader'
import { roleName } from './settings/roles'
import { Button } from '@/parts/ui/button'
import { Field, Select } from '@/parts/ui/form'
import { rowChoices, rowsPerPage, setRowsPerPage } from '@/preferences'
import { useData, viewsQuery } from '@/queries'
import type { Summary, User } from '@/types'
import { chooseStart, startChoice } from '@/views'
import { decisionTabs } from './decisions/tabs'

/** Who is signed in, and the choices that are only this person's. */
export function Profile() {
  const data = useData()
  const { user } = data
  return (
    <>
      <PageHeader title={tr('Your profile')} about={tr('Your account and your preferences.')}>
        <Button asChild>
          <a href={linkTo('Appearance')}>
            <Palette />
            {tr('Appearance')}
          </a>
        </Button>
        {user.local && (
          <Button asChild>
            <a href="/profile/password">
              <KeyRound />
              {tr('Change password')}
            </a>
          </Button>
        )}
      </PageHeader>
      <div className="grid desk:grid-cols-2">
        <section className="min-w-0 border-t px-(--edge) py-4">
          <h2 className="mb-2 text-base font-semibold">{tr('Account')}</h2>
          <FactList facts={accountFacts(data)} />
        </section>
        <section className="min-w-0 border-t px-(--edge) py-4 desk:border-l">
          <h2 className="mb-2 text-base font-semibold">{tr('Preferences')}</h2>
          <Preferences />
        </section>
      </div>
    </>
  )
}
const mayDo = (user: User) => (user.admin ? tr('can save decisions and change settings') : user.edit ? tr('can save decisions') : user.teamDecides ? tr('sees only the hosts of the teams below, and can save decisions on them') : user.teamReader ? tr('sees only the hosts of the teams below') : tr('can view and export'))
function accountFacts({ user, owners, live }: Summary): [string, ReactNode][] {
  const teams = owners.filter((o) => user.groups?.includes(o.id)).map((o) => o.name)
  return [
    [tr('Name'), user.name],
    ...(user.username ? ([[tr('User name'), user.username]] as [string, string][]) : []),
    [tr('Role'), `${roleName(user)}: ${mayDo(user)}`],
    [tr('Teams'), teams.join(', ') || tr('None')],
    [tr('Sign-in'), user.local ? tr('FlawForge account') : live ? tr('Single sign-on. Your name, password and teams are managed there.') : tr('Demo')],
  ]
}

/** Everybody begins the review with what nobody has decided on yet. */
const pageAt = (page: PageName) => linkTo(page, page === 'Vulnerabilities' ? { state: 'needs-review' } : {})
function Preferences() {
  const data = useData()
  const { user } = data
  const { data: saved } = useQuery(viewsQuery)
  const start = useMutation({ mutationFn: chooseStart, onSuccess: () => notify(tr('Saved')), onError: report })
  const pages: PageName[] = ['Overview', 'Vulnerabilities', 'Packages', 'Hosts', ...(data.checks?.enabled ? (['Configuration'] as const) : []), ...decisionTabs(data, 'Profile').map((t) => t.page), 'Dashboard', 'Teams']
  return (
    <div data-slot="preferences" className="grid max-w-[420px] gap-4">
      <Field name={tr('Rows per page')} hint={tr('For this browser.')}>
        <Select
          name="rows"
          value={useStore(rowsPerPage)}
          onChange={(e) => {
            setRowsPerPage(Number(e.target.value))
            notify(tr('Saved'))
          }}
        >
          {rowChoices.map((n) => (
            <option key={n}>{n}</option>
          ))}
        </Select>
      </Field>
      <Field name={tr('Start page')} hint={tr('What opens first, on every device. Your saved views appear here too.')}>
        <Select name="start" value={start.isPending ? start.variables : startChoice(saved)} onChange={(e) => start.mutate(e.target.value)}>
          {pages.map((page) => (
            <option key={page} value={'page:' + pageAt(page)} disabled={isClosed(user, page)}>
              {isClosed(user, page) ? tr('{page} (not for your role)', { page: label(page) }) : label(page)}
            </option>
          ))}
          {saved?.items.map((v) => (
            <option key={v.id} value={'view:' + v.id}>{rich('Saved view: {name}', { name: v.name })}</option>
          ))}
        </Select>
      </Field>
    </div>
  )
}
