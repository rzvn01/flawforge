import { many, stop, tr } from '@/lang'
import { rich } from '@/rich'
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
import { isPast, localDay, messageOf } from '@/words'
import { ShownOnce } from './ShownOnce'

const day = (at?: Moment | null) => (at ? localDay(at) : tr('Never'))
const reload = () => client.invalidateQueries({ queryKey: tokensQuery.queryKey })

async function remove({ id, name }: Token) {
  if (!(await ask({ title: tr('Delete the token "{name}"?', { name }), text: tr('Scripts that use it stop working at once.'), ok: tr('Delete token') }))) return
  await keepKeyboard(() => api.deleteToken(id).then(reload))
  notify(tr('Token deleted'))
}

const soon = 14 * 86400000
/** A token of somebody from single sign-on is suspended when this person does not sign in. It says so, and 14 days before. */
function suspension({ ended, created, expires, makerSignIn: maker }: Token) {
  if (!maker || ended || isPast(expires)) return undefined
  if (maker.suspended) {
    const since = localDay(maker.last ?? created)
    return { now: true, text: tr('No sign-in since {since}', { since }), title: tr('The person who made it has not signed in since {since}. It works again when this person signs in as an administrator', { since }) }
  }
  const at = Date.parse(maker.suspends)
  if (at - Date.now() > soon || at > Date.parse(expires)) return undefined
  return { now: false, text: tr('Suspended from {suspends}', { suspends: localDay(maker.suspends) }), title: tr('It is suspended on {suspends}, unless the person who made it signs in before', { suspends: localDay(maker.suspends) }) }
}
const lastSignIn = ({ makerSignIn: maker }: Token) => maker && (maker.last ? tr('Last sign-in {last}', { last: localDay(maker.last) }) : tr('Last sign-in not known'))

/** Why a token does not work any more. */
const endText = ({ ended, makerSignIn }: Token, sso: boolean) => (!ended ? undefined : makerSignIn && !sso ? tr('Single sign-on is switched off, and someone who signed in with it made it') : tr('The account that made it is no administrator any more'))
const kindName = ({ kind }: Pick<Token, 'kind'>) => (kind === 'reports' ? tr('Upload reports') : kind === 'decisions' ? tr('Read and decide') : kind === 'calendar' ? tr('Calendar') : tr('Read'))

/** API tokens for scripts: one kind reads, one only hands in reports, one reads and decides, one fetches the calendar. The token itself is shown once. */
export function Tokens() {
  const { signIn, owners } = useData()
  const { data, error } = useQuery(tokensQuery)
  const [name, setName] = useState('')
  const teamName = (id?: string) => (id ? (owners.find((o) => o.id === id)?.name ?? tr('a team that is gone')) : tr('All teams'))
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
        <h2 className="text-base font-semibold">{tr('API tokens')}</h2>
        <p className="mt-0.5 mb-3 max-w-[110ch] text-muted">{rich('For scripts and dashboards: send {code} with each request. A token that reads can ask for {code1}, for example, or for any export; it cannot change anything or read settings and users. A token for reports can upload reports of scanners and read nothing. A token that decides reads too, and saves, edits and revokes decisions about one vulnerability at a time, as an analyst does; it cannot approve, mark anything as fixed or checked, or change anything else. A token ends when the FlawForge account that made it is deleted, disabled or no administrator any more.{x2}', { code: <code>{tr('Authorization: Bearer <token>')}</code>, code1: <code>/api/v1/vulnerabilities</code>, x2: signIn.tokenMakerDays && ' ' + many(signIn.tokenMakerDays, 'When someone from single sign-on made it, the role at the last sign-in counts, and it is suspended when that person has not signed in for {n} day.', 'When someone from single sign-on made it, the role at the last sign-in counts, and it is suspended when that person has not signed in for {n} days.') })}</p>
        {create.data && (
          <ShownOnce
            name={(create.data.calendar ? tr('Calendar address') + ' ' : tr('Token') + ' ') + create.data.name}
            secret={create.data.token}
            note={create.data.calendar ? tr('Shown once. Whoever has this address can read the calendar, so treat it like a password. In Outlook: Add calendar, Subscribe from web, paste the address. Other programs call it "subscribe by URL". The program decides how often it fetches it, often only every few hours.') : tr('Shown once. Store it in a secret manager.')}
          />
        )}
        <ErrorText>{error ? messageOf(error) : ''}</ErrorText>
      </div>
      {!!data?.items.length && (
        <div className="border-y">
          <Table>
            <TableHead>
              <HeadCell>{tr('Name')}</HeadCell>
              <HeadCell className="w-36 max-sm:hidden">{tr('What it may do')}</HeadCell>
              <HeadCell className="max-desk:hidden">{tr('Made by')}</HeadCell>
              <HeadCell className="w-34 max-desk:hidden">{tr('Created')}</HeadCell>
              <HeadCell className="w-34">{tr('Expires')}</HeadCell>
              <HeadCell className="w-34 max-sm:hidden">{tr('Last used')}</HeadCell>
              <HeadCell className="w-25">
                <span className="sr-only">{tr('Actions')}</span>
              </HeadCell>
            </TableHead>
            <tbody>
              {data.items.map((t) => ({ t, stops: suspension(t) })).map(({ t, stops }) => (
                <Row key={t.id}>
                  <Cell className="font-semibold">
                    <span data-cut className="block truncate" title={t.name}>{t.name}</span>
                    <SecondLine title={kindName(t)}>{t.kind === 'calendar' ? tr('Calendar: {team}', { team: teamName(t.team) }) : kindName(t)}</SecondLine>
                    {t.makerSignIn && <small className="block text-xs font-normal whitespace-normal text-muted desk:hidden">{tr('Made by {by}. {t}', { by: t.by, t: lastSignIn(t) })}</small>}
                  </Cell>
                  <Cell className="max-sm:hidden">
                    {kindName(t)}
                    {t.kind === 'calendar' && <small className="block text-xs text-muted">{teamName(t.team)}</small>}
                  </Cell>
                  <Cell data-cut className="max-desk:hidden" title={[t.by, lastSignIn(t)].filter(Boolean).join(stop())}>
                    {t.by}
                    {t.makerSignIn && <small className="block truncate text-xs text-muted">{lastSignIn(t)}</small>}
                  </Cell>
                  <Cell value={t.created} className="max-desk:hidden">{day(t.created)}</Cell>
                  <Cell value={t.ended || stops?.now ? '' : t.expires} data-late={t.ended || stops?.now || isPast(t.expires) || undefined} className={t.ended || stops?.now || isPast(t.expires) ? 'text-late' : undefined} title={stops?.title ?? endText(t, signIn.sso)}>
                    {t.ended ? tr('Ended') : stops?.now ? tr('Suspended') : day(t.expires)}
                    {stops && <small className="block text-xs whitespace-normal text-late">{stops.text}</small>}
                    {stops?.now && <small className="block text-xs whitespace-normal text-muted">{tr('Expires {expires}', { expires: day(t.expires) })}</small>}
                  </Cell>
                  <Cell value={t.used ?? ''} className="max-sm:hidden">{day(t.used)}</Cell>
                  <Cell className="text-right">
                    <Button variant="link" data-deltoken={t.id} aria-label={tr('Delete the token {name}', { name: t.name })} onClick={() => void remove(t).catch(report)}>
                      {tr('Delete')}
                    </Button>
                  </Cell>
                </Row>
              ))}
            </tbody>
          </Table>
        </div>
      )}
      <form className="px-(--edge) pt-4" onSubmit={submit} onInput={() => unsent.set({ page: 'Settings', title: tr('Leave Settings?') })}>
        <h3 className="mb-2 font-semibold">{tr('Create a token')}</h3>
        <div className="flex flex-wrap items-end gap-3">
          <Field name={tr('Name')} className="w-64">
            <Input name="name" required maxLength={60} autoComplete="off" placeholder="grafana" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field name={tr('What it may do')} className="w-64">
            <Select name="tokenkind" value={kind} onChange={(e) => setKind(e.target.value as TokenKind)}>
              <option value="read">{tr('Read findings and decisions')}</option>
              <option value="reports">{tr('Only upload scanner reports')}</option>
              <option value="decisions">{tr('Read, and decide on vulnerabilities')}</option>
              <option value="calendar">{tr('Only the calendar of deadlines')}</option>
            </Select>
          </Field>
          {kind === 'calendar' && (
            <Field name={tr('Owner team')} className="w-64">
              <Select name="tokenteam" value={team} onChange={(e) => setTeam(e.target.value)}>
                <option value="">{tr('All teams')}</option>
                {owners.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name}
                  </option>
                ))}
              </Select>
            </Field>
          )}
          <Field name={tr('Valid for')}>
            <span className="flex items-center gap-2 font-normal text-muted">
              <Input type="number" name="days" min={1} max={730} required className="w-24" value={days} onChange={(e) => setDays(e.target.value)} />
              {tr('days')}
            </span>
          </Field>
          <Button type="submit" variant="primary" aria-disabled={create.isPending || undefined}>
            {tr('Create token')}
          </Button>
        </div>
        {kind === 'calendar' && (
          <p className="mt-2 max-w-[110ch] text-muted">
            {tr('A calendar shows for each day how many findings become due, by severity, and how many decisions end, up to 400 days ahead. What is past due stands on today. It names no host and no CVE, because calendar programs cannot sign in and many fetch a calendar from servers of their vendors: it has only numbers, the name of the team and links to FlawForge. Findings that are no longer reported and that are not proven to be fixed are not in it, nor are maintenance windows.')}
          </p>
        )}
        <ErrorText>{create.error ? messageOf(create.error) : ''}</ErrorText>
      </form>
    </section>
  )
}
