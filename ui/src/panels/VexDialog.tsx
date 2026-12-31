import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import * as api from '@/api'
import { approvalNote, newTerms, savedText, toSend, usualEnd, withState } from '@/decisions'
import { closeDialog } from '@/panels'
import { Button } from '@/parts/ui/button'
import { ErrorText, Field, Input } from '@/parts/ui/form'
import { onCurrent, refreshAndTell, undoAction, useData } from '@/queries'
import type { DecisionRequest, Terms, VexAnswer, VexStatement } from '@/types'
import { messageOf, num, plural } from '@/words'
import { DecisionFields } from './DecisionFields'
import { DialogFrame, Impact } from './DialogFrame'

const said: Record<string, string> = { not_affected: 'Not affected', affected: 'Affected', fixed: 'Fixed', under_investigation: 'Under investigation' }

/** The VEX file of a vendor: what it says, what it fits here, and decisions that the person makes of it one by one. */
export function VexDialog() {
  const read = useMutation({ mutationFn: api.readVex })
  const [chosen, setChosen] = useState<number>()
  const [done, setDone] = useState<Record<number, string>>({})
  const answer = read.data
  const statement = chosen === undefined ? undefined : answer?.statements[chosen]
  if (statement && chosen !== undefined)
    return (
      <Decide
        key={chosen}
        statement={statement}
        onBack={(said) => {
          if (said) setDone({ ...done, [chosen]: said })
          setChosen(undefined)
        }}
      />
    )
  return (
    <div className="grid gap-3 p-5">
      <h2 id="modal-title" className="text-lg font-semibold">Read a VEX file</h2>
      <p className="text-[13px] text-muted">
        The file of a vendor, as OpenVEX or CycloneDX, up to 5 MB. Nothing is decided by reading it, and the file is not kept. Only packages of a system (deb, rpm, apk) can be matched.
      </p>
      <Field name="File">
        <Input type="file" accept=".json,application/json" data-autofocus onChange={(e) => {
            const file = e.target.files?.[0]
            if (!file) return
            // What was decided belongs to the file before.
            setDone({})
            read.mutate(file)
          }}
        />
      </Field>
      <p role="status" className="text-[13px] text-muted">{read.isPending ? 'Reading the file…' : ''}</p>
      <ErrorText>{read.error ? messageOf(read.error) : ''}</ErrorText>
      {answer && <Statements answer={answer} done={done} onChoose={setChosen} />}
      <div className="flex justify-end pt-1">
        <Button onClick={closeDialog}>Close</Button>
      </div>
    </div>
  )
}

const mostShown = 100

function Statements({ answer, done, onChoose }: { answer: VexAnswer; done: Record<number, string>; onChoose: (n: number) => void }) {
  // Those with something here come first.
  const order = answer.statements.map((s, n) => ({ s, n })).sort((a, b) => Number(!a.s.hosts.length && !a.s.left.length) - Number(!b.s.hosts.length && !b.s.left.length))
  return (
    <>
      <p className="text-[13px] wrap-anywhere">
        {answer.format} of {answer.author || 'an author that the file does not name'}: {plural(answer.statements.length, 'statement')}. SHA-256 {answer.checksum}
      </p>
      <ul className="grid max-h-[50vh] gap-2 overflow-y-auto" aria-label="Statements of the file">
        {order.slice(0, mostShown).map(({ s, n }) => (
          <li key={n} className="grid gap-1 rounded-control border border-line px-3 py-2 text-[13px] wrap-anywhere">
            <strong className="font-semibold">
              {s.cve || 'No name'}: {said[s.status] ?? 'Unknown status'}
            </strong>
            <span className="text-muted">
              {s.products.join(', ') || 'No product'}
              {s.moreProducts > 0 && ` and ${num(s.moreProducts)} more`}
            </span>
            {s.note && <span>{s.note}</span>}
            {s.fixed.length > 0 && <span>The vendor says it is fixed in {s.fixed.join(', ')}. This is a hint: nothing is closed by it.</span>}
            {s.hosts.length > 0 && (
              <span>
                {s.status === 'fixed' ? 'Open here on' : 'Fits the open finding on'} {plural(s.hosts.length, 'host')}: {s.hosts.slice(0, 5).map((h) => h.name).join(', ')}
                {s.hosts.length > 5 && ' and more'}
              </span>
            )}
            {s.left.map((l) => (
              <span key={l.why} className="text-muted">
                Cannot be matched, {plural(l.count, 'finding')}: {l.why}.
              </span>
            ))}
            {!s.hosts.length && !s.left.length && <span className="text-muted">No open finding here that this statement is used for.</span>}
            {done[n] ? (
              <span>{done[n]}</span>
            ) : (
              s.reason && (
                <span>
                  <Button onClick={() => onChoose(n)}>
                    Decide: Not affected<span className="sr-only"> for {s.cve}</span>
                  </Button>
                </span>
              )
            )}
          </li>
        ))}
      </ul>
      {order.length > mostShown && <p className="text-[13px] text-muted">Only {num(mostShown)} of {num(order.length)} statements are shown, those with findings here first.</p>}
    </>
  )
}

/** The usual way of a decision: preview, then save, with approval where it is needed. */
function Decide({ statement, onBack }: { statement: VexStatement; onBack: (said?: string) => void }) {
  const data = useData()
  const [terms, setTerms] = useState<Terms>(() => {
    const start = newTerms(data, { owner: data.user.groups?.[0], reason: statement.reason, justification: statement.justification })
    const chosen = { ...start, ...withState(data, 'not-affected', start) }
    return { ...chosen, ...usualEnd(data, chosen.state, chosen) }
  })
  const preview = useMutation({ mutationKey: ['decision'], mutationFn: (request: DecisionRequest) => api.preview(request) })
  const save = useMutation({
    mutationKey: ['decision'],
    mutationFn: (request: DecisionRequest) => onCurrent(api.decide(request)),
    onSuccess: (saved) => {
      // The list says what happened: a decision that waits for approval is not in force.
      const said = saved.waiting ? `${statement.cve} sent for approval. In force once a colleague approves it.` : saved.ids.length ? `Decision on ${statement.cve} saved` : savedText(saved)
      onBack(said)
      return refreshAndTell(said, undoAction(saved.ids))
    },
    onError: () => preview.reset(),
  })
  const found = preview.data
  const note = approvalNote(data, terms.state, false)
  function change(next: Partial<Terms>) {
    setTerms({ ...terms, ...next })
    preview.reset()
    save.reset()
  }
  function send() {
    const request: DecisionRequest = { ...toSend(data, terms), cve: statement.cve, scope: 'selection', value: 'Selected hosts', severity: 'all', hosts: statement.hosts.map((h) => h.id), future: false, fingerprint: found?.fingerprint }
    if (found) return save.mutate(request)
    save.reset()
    preview.mutate(request)
  }
  return (
    <DialogFrame
      title={`Decide on ${statement.cve}`}
      about={<span>{plural(statement.hosts.length, 'host')}: {statement.hosts.slice(0, 25).map((h) => h.name).join(', ')}{statement.hosts.length > 25 && ' and more'}</span>}
      ok={!found ? 'Preview impact' : note ? 'Send for approval' : 'Save decision'}
      busy={preview.isPending || save.isPending}
      error={preview.error ?? save.error}
      onSubmit={send}
    >
      <DecisionFields terms={terms} onChange={change} />
      {found && (
        <Impact>
          <strong className="font-semibold">The decision covers {plural(found.count, 'host')}.</strong>
          {note && <span>{note}</span>}
        </Impact>
      )}
      <span>
        <Button onClick={() => onBack()}>Back to the file</Button>
      </span>
    </DialogFrame>
  )
}
