import { inside, tr } from '@/lang'
import { rich } from '@/rich'
import { useMutation, useQuery, useSuspenseQuery } from '@tanstack/react-query'
import { useState, type ReactNode, type SyntheticEvent } from 'react'
import * as api from '@/api'
import { guideTo, startAgain, ticketGuide, shownValue, typedValue, valueText } from '@/connections'
import { closeDialog, filledIn } from '@/panels'
import { CheckText } from '@/pages/scanners/Connections'
import { More } from '@/parts/More'
import { Button } from '@/parts/ui/button'
import { switchedOff } from '@/parts/whyOff'
import { Checkbox, ErrorText, Input, Select, Textarea } from '@/parts/ui/form'
import { client, connectionQuery, connectionsQuery, refreshAndTell, syncQuery, ticketSystemsQuery, useData } from '@/queries'
import type { CheckResult, ConnectionDetail, ConnectionField, ConnectionKind, Connections, TicketSystems } from '@/types'
import { localDay, messageOf, momentWithYear, personOf } from '@/words'

type To = api.ConnectionsTo
/** What the two lists of connections have in common. */
type Lists = Pick<Connections | TicketSystems, 'kinds' | 'editing'>

/** To a scanner or to a ticket system. */
export function ConnectionDialog({ id, to }: { id?: string; to?: 'ticket-systems' }) {
  return to ? <OfTickets id={id} /> : <OfScanners id={id} />
}
const OfScanners = ({ id }: { id?: string }) => <Chosen id={id} to="connections" all={useSuspenseQuery(connectionsQuery).data} />
const OfTickets = ({ id }: { id?: string }) => <Chosen id={id} to="ticket-systems" all={useSuspenseQuery(ticketSystemsQuery).data} />

/** A new connection when there is no ID: first the kind, then its fields. */
function Chosen({ id, to, all }: { id?: string; to: To; all: Lists }) {
  const { data, error } = useQuery({ ...connectionQuery(id ?? '', to), enabled: !!id })
  const [kind, setKind] = useState(all.kinds[0]?.id ?? '')
  const of = all.kinds.find((k) => k.id === (id ? data?.connection.kind : kind))
  if (id && !data) return <div className="p-5"><h2 id="modal-title" className="text-lg font-semibold">{tr('Connection')}</h2><ErrorText>{error ? messageOf(error) : ''}</ErrorText></div>
  return (
    <div className="p-5">
      <h2 id="modal-title" className="text-lg font-semibold">{data ? data.connection.name : to === 'connections' ? tr('Add a connection') : tr('Add a ticket system')}</h2>
      {!id && (
        <label className="mt-3 grid gap-1 text-[13px] font-semibold">{rich('What to connect{select}', { select: <Select name="kind" className="w-full max-w-none font-normal" value={kind} onChange={(e) => setKind(e.target.value)}>
            {all.kinds.map((k) => (
              <option key={k.id} value={k.id}>{k.title}</option>
            ))}
          </Select> })}</label>
      )}
      {of ? <Form key={of.id + (data?.mark ?? '')} to={to} kind={of} detail={data} mayEdit={all.editing.may} hasKey={all.editing.key} /> : <Vanished to={to} detail={data} />}
    </div>
  )
}

type Typed = Record<string, unknown>
type Which = 'password' | 'second'
const noSecret = { text: '', back: false }
const same = (a: unknown, b: unknown) => valueText(a) === valueText(b)

function Form({ to, kind, detail, mayEdit, hasKey }: { to: To; kind: ConnectionKind; detail?: ConnectionDetail; mayEdit: boolean; hasKey: boolean }) {
  // Only what was changed here is sent, so that the rest follows the configuration. Null is "back to it".
  const [typed, setTyped] = useState<Typed>({})
  // The first password, and that of the second part of a source, such as the Wazuh API.
  const [secrets, setSecrets] = useState<Record<Which, { text: string; back: boolean }>>({ password: noSecret, second: noSecret })
  const [removing, setRemoving] = useState(false)
  const [missing, setMissing] = useState('')
  const configured = detail?.configuration
  const fields = (kind.fields ?? []).filter((f) => !(f.id === 'name' && configured))
  const now = (f: ConnectionField) => (f.id in typed ? (typed[f.id] ?? configured?.[f.id] ?? null) : (detail?.values[f.id] ?? null))
  // The password goes only where it was typed for. The server refuses it too.
  const movedFor = (secret: string) => !!detail && fields.some((f) => f.target && (!f.for || f.for === secret) && f.id in typed && !same(now(f), detail.values[f.id]))
  const { password, second } = secrets
  const settings = () => ({ values: typed, ...(password.text && { password: password.text }), ...(password.back && { back: true }), ...(second.text && { secondPassword: second.text }), ...(second.back && { secondBack: true }) })
  const change = (next: Typed) => {
    setTyped((before) => ({ ...before, ...next }))
    setMissing('')
    filledIn.set(true)
    check.reset()
  }
  const check = useMutation({ mutationFn: () => detail ? api.checkConnection(detail.connection.id, settings(), to) : api.checkConnection(undefined, { kind: kind.id, ...settings() }, to) })
  const done = async (text: string) => {
    closeDialog()
    await Promise.all((to === 'connections' ? [connectionsQuery, syncQuery] : [ticketSystemsQuery]).map(({ queryKey }) => client.invalidateQueries({ queryKey })))
    await refreshAndTell(text)
  }
  const save = useMutation({ mutationKey: ['decision'], mutationFn: () => (detail ? api.changeConnection(detail.connection.id, { mark: detail.mark, ...settings() }, to) : api.addConnection({ kind: kind.id, ...settings() }, to)), onSuccess: () => done((to === 'connections' ? tr('Connection') + ' ' : tr('Ticket system') + ' ') + (detail ? 'changed' : 'added')) })
  const set = useMutation({ mutationKey: ['decision'], mutationFn: (values: Typed) => api.changeConnection(detail?.connection.id ?? '', { mark: detail?.mark, values }, to), onSuccess: (_, values) => done(values.paused ? tr('Paused') : tr('Goes on')) })
  const reset = useMutation({ mutationKey: ['decision'], mutationFn: () => api.changeConnection(detail?.connection.id ?? '', { mark: detail?.mark, reset: true }, to), onSuccess: () => done(tr('Back to the configuration')) })
  if (removing && detail) return <Remove to={to} detail={detail} onBack={() => setRemoving(false)} onDone={() => void done(to === 'connections' ? tr('Connection removed') : tr('Ticket system removed'))} />
  const setSecret = (which: Which, text: string, back: boolean) => {
    setSecrets((before) => ({ ...before, [which]: { text, back } }))
    setMissing('')
    filledIn.set(true)
    check.reset()
  }
  // The second password is needed as soon as there is an address for it, and without one it goes nowhere.
  const unused = (f: ConnectionField) => f.id !== 'password' && !fields.some((t) => t.target && t.for === f.id && valueText(now(t)) !== valueText(null))
  const secret = (f: ConnectionField) => {
    const which: Which = f.id === 'password' ? 'password' : 'second'
    const { text, back } = secrets[which]
    return <SecretField key={f.id} field={which === 'password' ? f : { ...f, needed: !unused(f) }} state={which === 'password' ? detail?.password : detail?.secondPassword} value={text} moved={movedFor(f.id) && !unused(f)} back={back} hasKey={hasKey} mayEdit={mayEdit} onChange={(next) => setSecret(which, next, false)} onBack={() => setSecret(which, '', true)} />
  }
  const field = (f: ConnectionField) =>
    f.type === 'secret' ? secret(f) : (
      <ValueField key={f.id} field={f} value={now(f)} detail={detail} mayEdit={mayEdit} typed={f.id in typed} onChange={(value) => change({ [f.id]: value })} />
    )
  const error = save.error ?? check.error ?? set.error ?? reset.error
  const paused = detail?.connection.state === 'paused'
  const result: CheckResult | 'running' | undefined = check.isPending ? 'running' : check.data
  const off = mayEdit ? undefined : switchedOff
  const noReset = off ?? (detail && (Object.keys(detail.set).length > 0 || detail.connection.state === 'unreadable') ? undefined : tr('Nothing was changed on this page'))
  /** Our own words instead of those of the browser, which would lie over the explanation of the field. */
  function submit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault()
    const empty = [...e.currentTarget.elements].find((el): el is HTMLInputElement => el instanceof HTMLInputElement && !el.validity.valid)
    if (empty) {
      const name = labelOf(kind, empty.name)
      setMissing(!empty.validity.valueMissing ? `${name}: ${empty.validationMessage}` : (empty.name === 'password' ? detail?.password : empty.name === 'name' ? undefined : detail?.secondPassword)?.set && movedFor(empty.name) ? tr('Type the {x1} again: you changed where it goes.', { x1: inside(name) }) : tr('{name} is needed.', { name }))
      return empty.focus()
    }
    setMissing('')
    if (mayEdit && !save.isPending) save.mutate()
  }
  return (
    <form noValidate className="mt-3 grid gap-3" onSubmit={submit}>
      <p className="text-[13px] text-muted">
        {kind.about} <a className="text-action underline underline-offset-3" href={to === 'connections' ? guideTo(kind.id) : ticketGuide} target="_blank" rel="noreferrer">{rich('How to prepare {title}', { title: kind.title })}</a>
      </p>
      {configured && <p data-slot="configured" className="rounded-control bg-raised px-3 py-2 text-[13px]">{tr('Set by the configuration of the server. What you change here counts instead; everything else keeps following the configuration.')}</p>}
      {detail?.connection.problem && <p className="text-[13px] text-late">{[detail.connection.problem, detail.connection.do].filter(Boolean).join(' ')}</p>}
      {fields.filter((f) => !f.more).map(field)}
      <More id="connection-more" title={tr('More')} open={fields.some((f) => f.more && detail?.set[f.id])}>
        <div className="grid gap-3 pr-1">{fields.filter((f) => f.more).map(field)}</div>
      </More>
      {!!detail?.history.length && (
        <More id="connection-history" title={tr('Changes on this page')}>
          <ul className="grid gap-1.5 text-[13px]">
            {detail.history.map((h) => (
              <li key={h.at + h.action} className="wrap-anywhere">
                <span className="text-muted">{momentWithYear(h.at)}, {personOf(h)}: </span>
                {(h.changes ?? []).map((c) => (c.field === 'password' || c.field === 'secondPassword' ? (c.to ? tr('password typed') : tr('password taken away')) : tr('{kind} from {from} to {to}', { kind: labelOf(kind, c.field), from: valueText(c.from), to: valueText(c.to) }))).join('; ')}
              </li>
            ))}
          </ul>
        </More>
      )}
      {result && <CheckText result={result} />}
      <ErrorText>{missing || (error ? messageOf(error) : '')}</ErrorText>
      <div className="flex flex-wrap justify-end gap-2 pt-1">
        {detail && (
          <span className="flex basis-full flex-wrap items-center gap-4 pb-1">
            <Button variant="link" data-action="pause" disabled={!!off} title={off} onClick={() => set.mutate({ paused: paused ? (configured?.paused ? false : null) : true })}>{paused ? tr('Go on') : tr('Pause')}</Button>
            {!configured && <Button variant="link" data-action="remove" disabled={!!off} title={off} onClick={() => setRemoving(true)}>{tr('Remove')}</Button>}
            {configured && <Button variant="link" data-action="reset" disabled={!!noReset} title={noReset} onClick={() => reset.mutate()}>{tr('Everything back to the configuration')}</Button>}
          </span>
        )}
        <Button data-action="cancel" onClick={closeDialog}>{mayEdit ? tr('Cancel') : tr('Close')}</Button>
        <Button data-action="check" disabled={paused} title={paused ? tr('It is paused') : undefined} aria-disabled={check.isPending || undefined} onClick={() => check.isPending || check.mutate()}>{tr('Check the connection')}</Button>
        <Button type="submit" variant="primary" disabled={!!off} title={off} aria-disabled={save.isPending || undefined}>{detail ? tr('Save') : tr('Add')}</Button>
      </div>
    </form>
  )
}
const labelOf = (kind: ConnectionKind, field: string) => (field === 'paused' ? 'paused' : (kind.fields?.find((f) => f.id === field)?.label ?? field))

/** A label, the field, and below it the hint and where the value comes from. */
function Labelled({ id, label, hint, note, children }: { id: string; label: string; hint?: string; note?: ReactNode; children: ReactNode }) {
  return (
    <div data-field={id} className="grid min-w-0 gap-1 text-[13px]">
      <label className="font-semibold" htmlFor={'connection-' + id}>{label}</label>
      {children}
      {hint && <small className="text-xs text-muted">{hint}</small>}
      {note}
    </div>
  )
}

function ValueField({ field: f, value, detail, typed, mayEdit, onChange }: { field: ConnectionField; value: unknown; detail?: ConnectionDetail; typed: boolean; mayEdit: boolean; onChange: (value: unknown) => void }) {
  const own = { id: 'connection-' + f.id, name: f.id, disabled: !mayEdit, autoComplete: 'off' }
  const [text, setText] = useState(() => shownValue(value))
  const type = (next: string) => (setText(next), onChange(typedValue(f.type, next)))
  const who = detail?.set[f.id]
  const configured = detail?.configuration
  const note = configured && (who || typed) && !same(value, configured[f.id]) && (
    <small data-slot="overruled" className="text-xs text-warn">{rich('{x1}; the configuration says {x2}. <link>Back to the configuration</link>', { x1: who && !typed ? tr('Changed here on {at} by {by}', { at: localDay(who.at), by: who.by }) : tr('Changed here'), x2: valueText(configured[f.id]), link: (text) => <Button variant="link" className="text-xs" data-back={f.id} disabled={!mayEdit} title={mayEdit ? undefined : switchedOff} onClick={() => (setText(shownValue(configured[f.id])), onChange(null))}>{text}</Button> })}</small>
  )
  if (f.type === 'switch')
    return (
      <div data-field={f.id} className="grid gap-1 text-[13px]">
        <label className="flex items-center gap-2 font-semibold">
          <Checkbox {...own} checked={value === true} onChange={(e) => onChange(e.target.checked)} />
          {f.label}
        </label>
        {f.hint && <small className="text-xs text-muted">{f.hint}</small>}
        {note}
      </div>
    )
  if (f.type === 'teams') return <TeamsField field={f} value={value} disabled={!mayEdit} note={note} onChange={onChange} />
  return (
    <Labelled id={f.id} label={f.label + (f.needed ? '' : ' (optional)')} hint={f.hint} note={note}>
      {f.type === 'choice' ? (
        <Select {...own} className="w-full max-w-none" value={shownValue(value)} onChange={(e) => onChange(e.target.value || null)}>
          <option value="" />
          {f.choices?.map((c) => <option key={c}>{c}</option>)}
        </Select>
      ) : f.type === 'list' || f.type === 'certificate' ? (
        <Textarea {...own} rows={f.type === 'list' ? 2 : 4} spellCheck={false} placeholder={f.type === 'list' ? tr('One on each line') : '-----BEGIN CERTIFICATE-----'} value={text} onChange={(e) => type(e.target.value)} />
      ) : (
        <Input {...own} type={f.type === 'number' ? 'number' : 'text'} min={f.min} max={f.max} required={f.needed} placeholder={f.example} value={text} onChange={(e) => type(e.target.value)} />
      )}
    </Labelled>
  )
}

/** One box for each team. A team that is not there any more stays until somebody takes it out. */
function TeamsField({ field: f, value, disabled, note, onChange }: { field: ConnectionField; value: unknown; disabled: boolean; note: ReactNode; onChange: (value: unknown) => void }) {
  const { owners } = useData()
  const chosen = Array.isArray(value) ? value.map(String) : []
  const teams = [...owners, ...chosen.filter((id) => !owners.some((o) => o.id === id)).map((id) => ({ id, name: id }))]
  if (!teams.length) return null
  const toggle = (id: string, on: boolean) => {
    const next = on ? [...chosen, id] : chosen.filter((x) => x !== id)
    onChange(next.length ? next : null)
  }
  return (
    <fieldset data-field={f.id} className="grid gap-1 text-[13px]" disabled={disabled}>
      <legend className="mb-1 font-semibold">{rich('{label} (optional)', { label: f.label })}</legend>
      <div className="grid gap-1 sm:grid-cols-2">
        {teams.map((t) => (
          <label key={t.id} className="flex min-w-0 items-center gap-2">
            <Checkbox name={f.id} value={t.id} checked={chosen.includes(t.id)} onChange={(e) => toggle(t.id, e.target.checked)} />
            <span className="truncate" title={t.name}>{t.name}</span>
          </label>
        ))}
      </div>
      {f.hint && <small className="text-xs text-muted">{f.hint}</small>}
      {note}
    </fieldset>
  )
}

/** A password goes in and never comes out: the page only knows that there is one. */
function SecretField({ field: f, state: p, value, moved, back, hasKey, mayEdit, onChange, onBack }: { field: ConnectionField; state?: ConnectionDetail['password']; value: string; moved: boolean; back: boolean; hasKey: boolean; mayEdit: boolean; onChange: (text: string) => void; onBack: () => void }) {
  const state = back
    ? tr('The one of the configuration counts again after saving.')
    : p?.here && p.at
      ? tr('Set on {at} by {x2}. It cannot be shown.', { at: localDay(p.at), x2: p.by ?? tr('someone') })
      : p?.set
        ? tr('Set by the configuration of the server.')
        : ''
  return (
    <Labelled id={f.id} label={f.label + (f.needed ? '' : ' (optional)')} hint={f.hint}>
      {hasKey ? (
        <Input id={'connection-' + f.id} name={f.id} type="password" autoComplete="new-password" disabled={!mayEdit} required={(f.needed && !p?.set) || (moved && !!p?.set && !back)} placeholder={!p?.set ? '' : moved && !back ? tr('Type it again') : tr('Leave empty to keep it')} value={value} onChange={(e) => onChange(e.target.value)} />
      ) : (
        <p data-slot="no-key" className="rounded-control bg-raised px-3 py-2">{rich('A {x1} can only be stored here when the server has a key for it: set {code}, for example to the output of {code2}, and {startAgain}. Until then, set this connection in the configuration.', { x1: inside(f.label), code: <code>CONNECTIONS_KEY</code>, code2: <code>{tr('openssl rand -base64 32')}</code>, startAgain })}</p>
      )}
      {state && <small className="text-xs text-muted">{state}</small>}
      {moved && p?.set && !value && <small className="text-xs text-warn">{rich('You changed where it goes. Type the {x1} again: the stored one is not sent anywhere else.', { x1: inside(f.label) })}</small>}
      {p?.here && p.configured && !back && <small><Button variant="link" className="text-xs" data-back={f.id} disabled={!mayEdit} title={mayEdit ? undefined : switchedOff} onClick={onBack}>{tr('Back to the configuration')}</Button></small>}
    </Labelled>
  )
}

function Remove({ to, ...rest }: { to: To; detail: ConnectionDetail; onBack: () => void; onDone: () => void }) {
  return to === 'connections' ? <RemoveScanner {...rest} /> : <RemoveSystem {...rest} />
}

function RemoveSystem({ detail, onBack, onDone }: { detail: ConnectionDetail; onBack: () => void; onDone: () => void }) {
  const remove = useMutation({ mutationKey: ['decision'], mutationFn: () => api.removeConnection(detail.connection.id, { mark: detail.mark }, 'ticket-systems'), onSuccess: onDone })
  return (
    <div className="mt-3 grid gap-3">
      <p className="text-[13px]">{rich('FlawForge forgets the token of {name}. Its tickets stay there and in the list, but FlawForge no longer reads whether they are closed.', { name: detail.connection.name })}</p>
      <ErrorText>{remove.error ? messageOf(remove.error) : ''}</ErrorText>
      <div className="flex justify-end gap-2">
        <Button data-action="back" onClick={onBack}>{tr('Back')}</Button>
        <Button variant="primary" data-action="confirmremove" aria-disabled={remove.isPending || undefined} onClick={() => remove.isPending || remove.mutate()}>{tr('Remove')}</Button>
      </div>
    </div>
  )
}

function RemoveScanner({ detail, onBack, onDone }: { detail: ConnectionDetail; onBack: () => void; onDone: () => void }) {
  // The hosts of a Wazuh server exist only through it.
  const server = detail.connection.kind === 'wazuh'
  const [findings, setFindings] = useState<'keep' | 'forget' | ''>(server ? 'forget' : '')
  const [missing, setMissing] = useState('')
  const remove = useMutation({ mutationKey: ['decision'], mutationFn: (what: 'keep' | 'forget') => api.removeConnection(detail.connection.id, { mark: detail.mark, findings: what }), onSuccess: onDone })
  const choices = [
    ['keep', tr('Keep its findings'), tr('They stay as they were read last and are marked as old after a while. Someone has to remove them one day.')],
    ['forget', tr('Remove its findings'), tr('What only this connection found goes away. Decisions stay stored and apply again when it is back.')],
  ] as const
  return (
    <form
      className="mt-3 grid gap-3"
      onSubmit={(e) => {
        e.preventDefault()
        if (!findings) return setMissing(tr('Choose what happens with its findings.'))
        if (!remove.isPending) remove.mutate(findings)
      }}
    >
      {server ? (
        <p data-slot="server-leaves" className="text-[13px]">{rich('FlawForge does not read {name} any more and forgets its password. The hosts that only this server knows leave with all their findings, which is no fix. To keep them as they were read last, pause the connection instead.', { name: detail.connection.name })}</p>
      ) : <fieldset className="grid gap-3">
        <legend className="mb-2 text-sm font-semibold">{rich('FlawForge does not read {name} any more and forgets its password. Neither choice counts as fixed.', { name: detail.connection.name })}</legend>
        {choices.map(([value, title, text]) => (
          <label key={value} className="grid cursor-pointer grid-cols-[16px_minmax(0,1fr)] gap-x-2.5">
            <input type="radio" name="findings" value={value} className="mt-0.5 size-4 accent-action" checked={findings === value} onChange={() => (setFindings(value), setMissing(''))} />
            <span><strong className="font-semibold">{title}</strong><small className="block text-[13px] text-muted">{text}</small></span>
          </label>
        ))}
      </fieldset>}
      <ErrorText>{missing || (remove.error ? messageOf(remove.error) : '')}</ErrorText>
      <div className="flex justify-end gap-2">
        <Button data-action="back" onClick={onBack}>{tr('Back')}</Button>
        <Button type="submit" variant="primary" aria-disabled={remove.isPending || undefined}>{tr('Remove')}</Button>
      </div>
    </form>
  )
}

/** Changes to a connection that is not in the configuration any more, or of a kind that this version does not know. */
function Vanished({ to, detail }: { to: To; detail?: ConnectionDetail }) {
  const done = async () => {
    closeDialog()
    if (to === 'ticket-systems') await client.invalidateQueries({ queryKey: ticketSystemsQuery.queryKey })
    await refreshAndTell(tr('Removed'))
  }
  if (!detail) return null
  return <Remove to={to} detail={detail} onBack={closeDialog} onDone={() => void done()} />
}
