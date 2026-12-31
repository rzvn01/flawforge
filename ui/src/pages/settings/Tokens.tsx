import { useMutation, useQuery } from '@tanstack/react-query'
import { useLayoutEffect, useState, type SyntheticEvent } from 'react'
import * as api from '@/api'
import { ask, notify, report } from '@/messages'
import { unsent, useShown } from '@/navigation'
import { Button } from '@/parts/ui/button'
import { ErrorText, Field, Input, Select } from '@/parts/ui/form'
import { Cell, HeadCell, Row, SecondLine, Table, TableHead } from '@/parts/ui/table'
import { client, isSending, keepKeyboard, tokensQuery, useData } from '@/queries'
import type { Moment, Token, TokenKind } from '@/types'
import { isPast, localDay, messageOf, plural } from '@/words'
import { ShownOnce } from './ShownOnce'

const day = (at?: Moment | null) => (at ? localDay(at) : 'Never')
const reload = () => client.invalidateQueries({ queryKey: tokensQuery.queryKey })

async function remove({ id, name }: Token) {
  if (!(await ask({ title: `Delete the token "${name}"?`, text: 'Scripts that use it stop working at once.', ok: 'Delete token' }))) return
  await keepKeyboard(() => api.deleteToken(id).then(reload))
  notify('Token deleted')
}

const soon = 14 * 86400000
/** A token of somebody from single sign-on is suspended when this person does not sign in. It says so, and 14 days before. */
function suspension({ ended, created, expires, makerSignIn: maker }: Token) {
  if (!maker || ended || isPast(expires)) return undefined
  if (maker.suspended) {
    const since = localDay(maker.last ?? created)
    return { now: true, text: 'No sign-in since ' + since, title: `The person who made it has not signed in since ${since}. It works again when this person signs in as an administrator` }
  }
  const at = Date.parse(maker.suspends)
  if (at - Date.now() > soon || at > Date.parse(expires)) return undefined
  return { now: false, text: 'Suspended from ' + localDay(maker.suspends), title: `It is suspended on ${localDay(maker.suspends)}, unless the person who made it signs in before` }
}
const lastSignIn = ({ makerSignIn: maker }: Token) => maker && (maker.last ? 'Last sign-in ' + localDay(maker.last) : 'Last sign-in not known')

/** Why a token does not work any more. */
const endText = ({ ended, makerSignIn }: Token, sso: boolean) => (!ended ? undefined : makerSignIn && !sso ? 'Single sign-on is switched off, and someone who signed in with it made it' : 'The account that made it is no administrator any more')
const kindName = ({ kind }: Pick<Token, 'kind'>) => (kind === 'reports' ? 'Upload reports' : kind === 'decisions' ? 'Read and decide' : kind === 'calendar' ? 'Calendar' : 'Read')

/** API tokens for scripts: one kind reads, one only hands in reports, one reads and decides, one fetches the calendar. The token itself is shown once. */
export function Tokens() {
  const { signIn, owners } = useData()
  const { data, error } = useQuery(tokensQuery)
  const [name, setName] = useState('')
  const teamName = (id?: string) => (id ? (owners.find((o) => o.id === id)?.name ?? 'a team that is gone') : 'All teams')
  const [days, setDays] = useState('365')
  // The page "Hand in a report" leads here for a token that can do just that.
  const [kind, setKind] = useState<TokenKind>(useShown().params.token === 'reports' ? 'reports' : 'read')
  const [team, setTeam] = useState('')
  const create = useMutation({
    mutationKey: ['token'],
    mutationFn: () => api.createToken(name.trim(), Number(days), kind, kind === 'calendar' ? team : '').then(({ token }) => ({
      name: name.trim(),
      // A calendar program is given an address, not a token.
      calendar: kind === 'calendar',
      token: kind === 'calendar' ? new URL('api/v1/calendar.ics?token=' + token, document.baseURI).href : token,
    })),
    onSuccess: async () => {
      setName('')
      unsent.set(null)
      await reload()
    },
  })
  useLayoutEffect(() => () => unsent.set(null), [])
  function submit(e: SyntheticEvent) {
    e.preventDefault()
    if (!isSending('token')) create.mutate()
  }
  return (
    <section id="tokens" className="border-t py-4">
      <div className="px-(--edge)">
        <h2 className="text-base font-semibold">API tokens</h2>
        <p className="mt-0.5 mb-3 max-w-[110ch] text-muted">
          For scripts and dashboards: send <code>Authorization: Bearer &lt;token&gt;</code> with each request. A token that reads can ask for <code>/api/v1/vulnerabilities</code>, for example, or for any export; it cannot change anything or read settings and users. A token for reports can upload reports of scanners and read nothing. A token that decides reads too, and saves, edits and revokes decisions about one vulnerability at a time, as an analyst does; it cannot approve, mark anything as fixed or checked, or change anything else. A token ends when the FlawForge account that made it is deleted, disabled or no administrator any more.{signIn.tokenMakerDays && ` When someone from single sign-on made it, the role at the last sign-in counts, and it is suspended when that person has not signed in for ${plural(signIn.tokenMakerDays, 'day')}.`}
        </p>
        {create.data && (
          <ShownOnce
            name={(create.data.calendar ? 'Calendar address ' : 'Token ') + create.data.name}
            secret={create.data.token}
            note={create.data.calendar ? 'Shown once. Whoever has this address can read the calendar, so treat it like a password. In Outlook: Add calendar, Subscribe from web, paste the address. Other programs call it "subscribe by URL". The program decides how often it fetches it, often only every few hours.' : 'Shown once. Store it in a secret manager.'}
          />
        )}
        <ErrorText>{error ? messageOf(error) : ''}</ErrorText>
      </div>
      {!!data?.items.length && (
        <div className="border-y">
          <Table>
            <TableHead>
              <HeadCell>Name</HeadCell>
              <HeadCell className="w-36 max-sm:hidden">What it may do</HeadCell>
              <HeadCell className="max-desk:hidden">Made by</HeadCell>
              <HeadCell className="w-34 max-desk:hidden">Created</HeadCell>
              <HeadCell className="w-34">Expires</HeadCell>
              <HeadCell className="w-34 max-sm:hidden">Last used</HeadCell>
              <HeadCell className="w-25">
                <span className="sr-only">Actions</span>
              </HeadCell>
            </TableHead>
            <tbody>
              {data.items.map((t) => ({ t, stops: suspension(t) })).map(({ t, stops }) => (
                <Row key={t.id}>
                  <Cell className="font-semibold">
                    <span data-cut className="block truncate" title={t.name}>{t.name}</span>
                    <SecondLine title={kindName(t)}>{t.kind === 'calendar' ? `Calendar: ${teamName(t.team)}` : kindName(t)}</SecondLine>
                    {t.makerSignIn && <small className="block text-xs font-normal whitespace-normal text-muted desk:hidden">{`Made by ${t.by}. ${lastSignIn(t)}`}</small>}
                  </Cell>
                  <Cell className="max-sm:hidden">
                    {kindName(t)}
                    {t.kind === 'calendar' && <small className="block text-xs text-muted">{teamName(t.team)}</small>}
                  </Cell>
                  <Cell data-cut className="max-desk:hidden" title={[t.by, lastSignIn(t)].filter(Boolean).join('. ')}>
                    {t.by}
                    {t.makerSignIn && <small className="block truncate text-xs text-muted">{lastSignIn(t)}</small>}
                  </Cell>
                  <Cell value={t.created} className="max-desk:hidden">{day(t.created)}</Cell>
                  <Cell value={t.ended || stops?.now ? '' : t.expires} data-late={t.ended || stops?.now || isPast(t.expires) || undefined} className={t.ended || stops?.now || isPast(t.expires) ? 'text-late' : undefined} title={stops?.title ?? endText(t, signIn.sso)}>
                    {t.ended ? 'Ended' : stops?.now ? 'Suspended' : day(t.expires)}
                    {stops && <small className="block text-xs whitespace-normal text-late">{stops.text}</small>}
                    {stops?.now && <small className="block text-xs whitespace-normal text-muted">{'Expires ' + day(t.expires)}</small>}
                  </Cell>
                  <Cell value={t.used ?? ''} className="max-sm:hidden">{day(t.used)}</Cell>
                  <Cell className="text-right">
                    <Button variant="link" data-deltoken={t.id} aria-label={'Delete the token ' + t.name} onClick={() => void remove(t).catch(report)}>
                      Delete
                    </Button>
                  </Cell>
                </Row>
              ))}
            </tbody>
          </Table>
        </div>
      )}
      <form className="px-(--edge) pt-4" onSubmit={submit} onInput={() => unsent.set({ page: 'Settings', title: 'Leave Settings?' })}>
        <h3 className="mb-2 font-semibold">Create a token</h3>
        <div className="flex flex-wrap items-end gap-3">
          <Field name="Name" className="w-64">
            <Input name="name" required maxLength={60} autoComplete="off" placeholder="grafana" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field name="What it may do" className="w-64">
            <Select name="tokenkind" value={kind} onChange={(e) => setKind(e.target.value as TokenKind)}>
              <option value="read">Read findings and decisions</option>
              <option value="reports">Only upload scanner reports</option>
              <option value="decisions">Read, and decide on vulnerabilities</option>
              <option value="calendar">Only the calendar of deadlines</option>
            </Select>
          </Field>
          {kind === 'calendar' && (
            <Field name="Owner team" className="w-64">
              <Select name="tokenteam" value={team} onChange={(e) => setTeam(e.target.value)}>
                <option value="">All teams</option>
                {owners.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name}
                  </option>
                ))}
              </Select>
            </Field>
          )}
          <Field name="Valid for">
            <span className="flex items-center gap-2 font-normal text-muted">
              <Input type="number" name="days" min={1} max={730} required className="w-24" value={days} onChange={(e) => setDays(e.target.value)} />
              days
            </span>
          </Field>
          <Button type="submit" variant="primary" aria-disabled={create.isPending || undefined}>
            Create token
          </Button>
        </div>
        {kind === 'calendar' && (
          <p className="mt-2 max-w-[110ch] text-muted">
            A calendar shows for each day how many findings become due, by severity, and how many decisions end, up to 400 days ahead. What is past due stands on today. It names no host and no CVE, because calendar programs cannot sign in and many fetch a calendar from servers of their vendors: it has only numbers, the name of the team and links to FlawForge. Findings that are no longer reported and that are not proven to be fixed are not in it, nor are maintenance windows.
          </p>
        )}
        <ErrorText>{create.error ? messageOf(create.error) : ''}</ErrorText>
      </form>
    </section>
  )
}
