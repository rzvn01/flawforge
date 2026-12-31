import { useMutation, useQuery } from '@tanstack/react-query'
import { useDeferredValue, useState, type ReactNode } from 'react'
import * as api from '@/api'
import { go, where } from '@/navigation'
import { closeDialog, type AssetToChange } from '@/panels'
import { KindTag } from '@/parts/cells'
import { Input } from '@/parts/ui/form'
import { client, drawn, hostQuery, listQuery, refreshAndTell } from '@/queries'
import { kindNames } from '@/scanners'
import { messageOf } from '@/words'
import { DialogFrame } from './DialogFrame'

type Action = 'join' | 'separate' | 'remove'
const done: Record<Action, string> = { join: 'Joined', separate: 'Separated', remove: 'Removed' }
const verbs: Record<Action, string> = { join: 'Join', separate: 'Separate', remove: 'Remove' }

/** What happens to something that a scanner reported. Every choice says what it means for findings and decisions. */
export function AssetDialog({ asset }: { asset: AssetToChange }) {
  const { id, scanner, kind, name, joined, shown, host } = asset
  const one = kindNames[kind][0].toLowerCase()
  const [action, setAction] = useState<Action | null>(null)
  const [target, setTarget] = useState('')
  const [missing, setMissing] = useState('')
  const change = useMutation({
    mutationKey: ['decision'],
    mutationFn: (chosen: Action) => (chosen === 'remove' ? api.removeAssets([id]) : chosen === 'join' ? api.joinAsset(id, target) : api.separateAsset(id)),
    onSuccess: async (_, chosen) => {
      closeDialog()
      // Without another report or Wazuh the host is gone, and so is its page.
      if (chosen === 'remove' && !joined && where.get().page === 'Host') await leaveHost(host)
      await refreshAndTell(done[chosen])
    },
  })
  function submit() {
    if (!action) return setMissing('Choose what to do.')
    if (action === 'join' && !target) return setMissing(`Choose the ${one} it belongs to.`)
    setMissing('')
    change.mutate(action)
  }
  const choose = (next: Action) => {
    setAction(next)
    setMissing('')
  }
  const choice = { chosen: action, onChoose: choose }
  return (
    <DialogFrame
      title={`Change this ${one}`}
      about={
        <>
          <strong className="font-semibold"><KindTag kind={kind} />{name}</strong>
          <span>Reported by {scanner}.{joined && shown !== name && ` In the list of hosts it is ${shown}.`}</span>
        </>
      }
      ok={action ? verbs[action] : 'Change'}
      busy={change.isPending}
      error={missing || change.error}
      onSubmit={submit}
    >
      <fieldset className="grid gap-3">
        <legend className="sr-only">What to do</legend>
        <Choice {...choice} action="join" title={`Join with another ${one}`}>
          For the same {one} under two names. The two become one: what both scanners find counts once, and the decisions of both apply.
        </Choice>
        {action === 'join' && <Targets kind={kind} name={name} own={host} chosen={target} onChoose={(next) => (setTarget(next), setMissing(''))} />}
        {joined && (
          <Choice {...choice} action="separate" title="Separate">
            For two different {one}s that were taken for one. It becomes {one === 'host' ? 'a host' : `an ${one}`} of its own with the findings of {scanner}, and gets back the decisions it had before. FlawForge does not join it by itself again.
          </Choice>
        )}
        <Choice {...choice} action="remove" title="Remove">
          FlawForge forgets what {scanner} said about it. {joined ? 'What the others find stays. The findings that only ' + scanner + ' has go away' : 'Its findings go away'} and do not count as fixed. Decisions stay stored: they apply again when {scanner} uploads a new report.
        </Choice>
      </fieldset>
    </DialogFrame>
  )
}

/** Goes to the list and waits until nothing on screen asks for the host any more. */
async function leaveHost(id: string) {
  go('Reported')
  const { queryKey } = hostQuery(id)
  for (let i = 0; i < 40 && client.getQueryCache().find({ queryKey })?.isActive(); i++) await new Promise((next) => setTimeout(next, 50))
  await drawn()
}

function Choice({ action, title, chosen, onChoose, children }: { action: Action; title: string; chosen: Action | null; onChoose: (action: Action) => void; children: ReactNode }) {
  return (
    <label className="grid cursor-pointer grid-cols-[16px_minmax(0,1fr)] gap-x-2.5">
      <input type="radio" name="action" value={action} className="mt-0.5 size-4 accent-action" checked={chosen === action} onChange={() => onChoose(action)} />
      <span>
        <strong className="font-semibold">{title}</strong>
        <small className="block text-[13px] text-muted">{children}</small>
      </span>
    </label>
  )
}

const most = 8
/** The first part of a name finds the same machine under a longer or shorter one. */
export const guess = (name: string) => (name.includes('/') ? name.slice(name.lastIndexOf('/') + 1).split(/[:@]/)[0] : /^[\d.]+$/.test(name) || name.includes(':') ? name : name.split('.')[0]) ?? ''
function Targets({ kind, name, own, chosen, onChoose }: Pick<AssetToChange, 'kind' | 'name'> & { own: string; chosen: string; onChoose: (id: string) => void }) {
  const [text, setText] = useState(() => guess(name))
  const q = useDeferredValue(text.trim())
  // One more than is shown, because the asset itself can be among them.
  const { data, error } = useQuery({ ...listQuery('hosts', { params: { q, kind, sort: 'name', direction: 'asc' }, number: 1, rows: most + 2 }), meta: undefined, placeholderData: (before) => before })
  const found = (data?.items ?? []).filter((h) => h.id !== own).slice(0, most)
  const one = kindNames[kind][0].toLowerCase()
  return (
    <div data-slot="targets" className="ml-6.5 grid gap-1.5">
      <Input type="search" data-autofocus aria-label={`Find the ${one} it belongs to`} placeholder={`Find the ${one} it belongs to`} value={text} onChange={(e) => (setText(e.target.value), onChoose(''))} />
      <div role="radiogroup" aria-label={`The ${one} it belongs to`} className="grid max-h-60 overflow-auto rounded-control border">
        {found.map((h) => (
          <label key={h.id} className="flex cursor-pointer items-start gap-2.5 border-b px-2.5 py-1.5 last:border-b-0 hover:bg-hover">
            <input type="radio" name="target" value={h.id} className="mt-0.5 size-4 shrink-0 accent-action" checked={chosen === h.id} onChange={() => onChoose(h.id)} />
            <span className="min-w-0 wrap-anywhere">
              {h.name} <small className="text-[13px] text-muted">{[h.group, h.os !== 'Unknown' && h.os, h.scanners?.join(', ')].filter(Boolean).join(', ')}</small>
            </span>
          </label>
        ))}
        {data && !found.length && <p className="px-2.5 py-2 text-[13px] text-muted">No other {one} has this in its name, group or operating system.</p>}
        {error && <p className="px-2.5 py-2 text-[13px] text-late">{messageOf(error)}</p>}
      </div>
      {(data?.total ?? 0) > found.length + 1 && <small className="text-xs text-muted">There are more. Type more of the name.</small>}
    </div>
  )
}
