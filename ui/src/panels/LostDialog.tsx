import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import * as api from '@/api'
import { approvalNote, hintFor, newTerms, savedText, stateName, stillThere } from '@/decisions'
import { closeDialog } from '@/panels'
import { Field, FixedField, Textarea } from '@/parts/ui/form'
import { onCurrent, refreshAndTell, undoAction, useData } from '@/queries'
import { tooMuch, unreportedState as state } from '@/unreported'
import { num, plural } from '@/words'
import { OwnerField } from './DecisionFields'
import { DialogFrame, Impact } from './DialogFrame'
import { useInView } from './useInView'

type Request = Parameters<typeof api.checkLost>[0]

/** Somebody has looked at findings that nobody reports any more: one decision for each CVE. */
export function LostDialog({ list, where }: { list: string; where: string }) {
  const data = useData()
  const [{ owner, reason }, setTerms] = useState(() => newTerms(data, { owner: new URLSearchParams(list).get('team') ?? data.user.groups?.[0] }))
  const preview = useMutation({ mutationKey: ['decision'], mutationFn: (request: Request) => onCurrent(api.previewLost(request)) })
  const save = useMutation({
    mutationKey: ['decision'],
    mutationFn: (request: Request) => onCurrent(api.checkLost(request)),
    onSuccess: (saved) => {
      closeDialog()
      return refreshAndTell(savedText(saved), undoAction(saved.ids))
    },
    onError: () => preview.reset(),
  })
  const found = preview.data
  const note = approvalNote(data, state)
  const still = stillThere(data, state, found?.stillThere, found?.findings, found?.such)
  const button = useInView(found)
  function change(next: { owner?: string; reason?: string }) {
    setTerms((terms) => ({ ...terms, ...next }))
    preview.reset()
    save.reset()
  }
  function send() {
    // Exactly what was previewed, with its revision: the server refuses when something has changed after that.
    if (found) return save.mutate({ ...preview.variables, fingerprint: found.fingerprint })
    save.reset()
    preview.mutate({ list, owner, reason, revision: data.revision })
  }
  return (
    <DialogFrame
      title="Mark as checked"
      about={<span>{new URLSearchParams(list).get('why') === tooMuch ? `The open findings ${where} that were gone all at once.` : `All open findings ${where} that are no longer reported.`}</span>}
      ok={!found ? 'Preview impact' : note ? 'Send for approval' : 'Save ' + plural(found.cves, 'decision')}
      busy={preview.isPending || save.isPending}
      error={preview.error ?? save.error}
      onSubmit={send}
      button={button}
    >
      <div className="grid gap-3 sm:grid-cols-2">
        <FixedField name="Decision" value={stateName(state)} />
        <OwnerField owner={owner} onChange={(next) => change({ owner: next })} />
      </div>
      <p className="-mt-1 text-[13px] text-muted">{hintFor(data, state)}</p>
      <Field name="Note (optional)">
        <Textarea name="reason" maxLength={1000} placeholder="What you have looked at" value={reason} onChange={(e) => change({ reason: e.target.value })} />
      </Field>
      {found && (
        <Impact>
          <strong className="font-semibold">
            {plural(found.findings, 'finding')} of {plural(found.cves, 'CVE')} will be closed. This does not count as fixed.
          </strong>
          {found.leftCVEs > 0 && (
            <span>
              One save takes at most 1,000 CVEs or 100,000 findings, the most urgent first. {plural(found.leftFindings, 'finding')} of {num(found.leftCVEs)} more {found.leftCVEs === 1 ? 'CVE' : 'CVEs'} stay open; do it again for them.
            </span>
          )}
          {still && <span data-slot="still-installed" className="text-late">{still}</span>}
          {note && <span>{note}</span>}
        </Impact>
      )}
    </DialogFrame>
  )
}
