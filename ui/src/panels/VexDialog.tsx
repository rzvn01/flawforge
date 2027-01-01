import { tr } from '@/lang'
import { rich, richMany } from '@/rich'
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

const said: Record<string, string> = { not_affected: tr('Not affected'), affected: tr('Affected'), fixed: tr('Fixed'), under_investigation: tr('Under investigation') }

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
      <h2 id="modal-title" className="text-lg font-semibold">{tr('Read a VEX file')}</h2>
      <p className="text-[13px] text-muted">
        {tr('The file of a vendor, as OpenVEX or CycloneDX, up to 5 MB. Nothing is decided by reading it, and the file is not kept. Only packages of a system (deb, rpm, apk) can be matched.')}
      </p>
      <Field name={tr('File')}>
        <Input type="file" accept=".json,application/json" data-autofocus onChange={(e) => {
            const file = e.target.files?.[0]
            if (!file) return
            // What was decided belongs to the file before.
            setDone({})
            read.mutate(file)
          }}
        />
      </Field>
      <p role="status" className="text-[13px] text-muted">{read.isPending ? tr('Reading the file…') : ''}</p>
      <ErrorText>{read.error ? messageOf(read.error) : ''}</ErrorText>
      {answer && <Statements answer={answer} done={done} onChoose={setChosen} />}
      <div className="flex justify-end pt-1">
        <Button onClick={closeDialog}>{tr('Close')}</Button>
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
      <p className="text-[13px] wrap-anywhere">{richMany(answer.statements.length, '{format} of {x2}: {n} statement. SHA-256 {checksum}', '{format} of {x2}: {n} statements. SHA-256 {checksum}', { format: answer.format, x2: answer.author || tr('an author that the file does not name'), checksum: answer.checksum })}</p>
      <ul className="grid max-h-[50vh] gap-2 overflow-y-auto" aria-label={tr('Statements of the file')}>
        {order.slice(0, mostShown).map(({ s, n }) => (
          <li key={n} className="grid gap-1 rounded-control border border-line px-3 py-2 text-[13px] wrap-anywhere">
            <strong className="font-semibold">
              {s.cve || tr('No name')}: {said[s.status] ?? tr('Unknown status')}
            </strong>
            <span className="text-muted">
              {s.products.join(', ') || tr('No product')}
              {s.moreProducts > 0 && ' ' + tr('and {moreProducts} more', { moreProducts: num(s.moreProducts) })}
            </span>
            {s.note && <span>{s.note}</span>}
            {s.fixed.length > 0 && <span>{rich('The vendor says it is fixed in {x1}. This is a hint: nothing is closed by it.', { x1: s.fixed.join(', ') })}</span>}
            {s.hosts.length > 0 && (
              <span>
                {s.status === 'fixed' ? tr('Open here on') : tr('Fits the open finding on')} {plural(s.hosts.length, 'host')}: {s.hosts.slice(0, 5).map((h) => h.name).join(', ')}
                {s.hosts.length > 5 && ' ' + tr('and more')}
              </span>
            )}
            {s.left.map((l) => (
              <span key={l.why} className="text-muted">{richMany(l.count, 'Cannot be matched, {n} finding: {why}.', 'Cannot be matched, {n} findings: {why}.', { why: l.why })}</span>
            ))}
            {!s.hosts.length && !s.left.length && <span className="text-muted">{tr('No open finding here that this statement is used for.')}</span>}
            {done[n] ? (
              <span>{done[n]}</span>
            ) : (
              s.reason && (
                <span>
                  <Button onClick={() => onChoose(n)}>{rich('Decide: Not affected{span}', { span: <span className="sr-only">{' '}{rich('for {cve}', { cve: s.cve })}</span> })}</Button>
                </span>
              )
            )}
          </li>
        ))}
      </ul>
      {order.length > mostShown && <p className="text-[13px] text-muted">{rich('Only {mostShown} of {length} statements are shown, those with findings here first.', { mostShown: num(mostShown), length: num(order.length) })}</p>}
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
      const said = saved.waiting ? tr('{cve} sent for approval. In force once a colleague approves it.', { cve: statement.cve }) : saved.ids.length ? tr('Decision on {cve} saved', { cve: statement.cve }) : savedText(saved)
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
      title={tr('Decide on {cve}', { cve: statement.cve })}
      about={<span>{plural(statement.hosts.length, 'host')}: {statement.hosts.slice(0, 25).map((h) => h.name).join(', ')}{statement.hosts.length > 25 && ' ' + tr('and more')}</span>}
      ok={!found ? tr('Preview impact') : note ? tr('Send for approval') : tr('Save decision')}
      busy={preview.isPending || save.isPending}
      error={preview.error ?? save.error}
      onSubmit={send}
    >
      <DecisionFields terms={terms} onChange={change} />
      {found && (
        <Impact>
          <strong className="font-semibold">{richMany(found.count, 'The decision covers {n} host.', 'The decision covers {n} hosts.', {  })}</strong>
          {note && <span>{note}</span>}
        </Impact>
      )}
      <span>
        <Button onClick={() => onBack()}>{tr('Back to the file')}</Button>
      </span>
    </DialogFrame>
  )
}
