import { locale, many, tr } from '@/lang'
import { rich, richMany } from '@/rich'
import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import * as api from '@/api'
import { approvalNote, newTerms, savedText, stillInstalled, toSend, usualEnd } from '@/decisions'
import { closeDialog } from '@/panels'
import { onCurrent, refreshAndTell, undoAction, useData } from '@/queries'
import type { HostDetail, Terms } from '@/types'
import { nameOf } from '@/words'
import { DecisionFields } from './DecisionFields'
import { DialogFrame, Impact } from './DialogFrame'
import { useInView } from './useInView'
import { VersionField } from './VersionField'

/** Several CVEs on one host in one step. */
export function BulkDialog({ host, cves }: { host: HostDetail; cves: string[] }) {
  const data = useData()
  // How many of each severity: a number alone does not show that more is ticked than was meant.
  const severities = data.levels
    .toReversed()
    .map((level) => [host.cves.filter((c) => c.severity === level && cves.includes(c.id)).length, level] as const)
    .filter(([n]) => n > 0)
    .map(([n, level]) => n + ' ' + nameOf(level).toLocaleLowerCase(locale()))
    .join(', ')
  const [terms, setTerms] = useState(() => newTerms(data, { owner: host.team ?? data.user.groups?.[0] }))
  const preview = useMutation({ mutationKey: ['decision'], mutationFn: (request: Parameters<typeof api.previewBulk>[0]) => onCurrent(api.previewBulk(request)) })
  const save = useMutation({
    mutationKey: ['decision'],
    mutationFn: (request: Parameters<typeof api.decideBulk>[0]) => onCurrent(api.decideBulk(request)),
    onSuccess: (saved) => {
      closeDialog()
      return refreshAndTell(savedText(saved, ' ' + tr('on {name}', { name: host.name })), undoAction(saved.ids))
    },
    onError: () => preview.reset(),
  })
  const [any, setAny] = useState(true)
  const image = data.user.teamDecides ? undefined : host.image?.name
  const anyVersion = !!image && any && terms.state !== 'fixed'
  const found = preview.data
  const about = host.cves.filter((c) => cves.includes(c.id))
  const note = approvalNote(data, terms.state, !anyVersion && about.some((c) => c.lost))
  const still = stillInstalled(data, terms.state, about)
  const button = useInView(found)
  function change(next: Partial<Terms>) {
    setTerms({ ...terms, ...next, ...(image && any && usualEnd(data, next.state, terms)) })
    preview.reset()
    save.reset()
  }
  function send() {
    const request = { ...toSend(data, terms), host: host.id, ...(anyVersion && { anyVersion }), cves, severities: cves.map((id) => host.cves.find((c) => c.id === id)?.severity ?? ''), revision: data.revision }
    // Exactly what was previewed, with its revision and severities: the server refuses when one of them has changed.
    if (found) return save.mutate({ ...preview.variables, fingerprint: found.fingerprint })
    save.reset()
    preview.mutate(request)
  }
  return (
    <DialogFrame
      title={many(cves.length, 'Decide on {n} CVE', 'Decide on {n} CVEs')}
      about={
        <span>{rich('{strong}: {span}. One decision per CVE, each at the severity it has on this {kind}.', { strong: <strong className="font-semibold">{host.name}</strong>, span: <span data-slot="severities">{severities}</span>, kind: tr(host.kind) })}</span>
      }
      ok={!found ? tr('Preview impact') : note ? tr('Send for approval') : many(found.count, 'Save {n} decision', 'Save {n} decisions')}
      busy={preview.isPending || save.isPending}
      error={preview.error ?? save.error}
      onSubmit={send}
      button={button}
    >
      {image && (
        <VersionField
          these={tr('This version only')}
          any={any}
          fixed={terms.state === 'fixed'}
          onChange={(next) => {
            setAny(next)
            change({})
          }}
        />
      )}
      <DecisionFields terms={terms} onChange={change} severe={host.cves.some((c) => cves.includes(c.id) && (c.kev || c.severity === 'critical'))} gone={!anyVersion && cves.every((id) => host.cves.some((c) => c.id === id && c.lost))} />
      {found && (
        <Impact>
          <strong className="font-semibold">{richMany(found.count, '{n} decision will be saved {x1}.', '{n} decisions will be saved {x1}.', { x1: anyVersion ? tr('for any version of {image}', { image }) : tr('on {name}', { name: host.name }) })}</strong>
          {found.replaced > 0 && (
            <span>{richMany(found.replaced, '{n} CVE already has a decision; {x1}', '{n} CVEs already have a decision; {x1}', { x1: anyVersion ? tr('one that is for this version only stays in force here.') : tr('the new one takes over for this {kind}.', { kind: tr(host.kind) }) })}</span>
          )}
          {still && <span data-slot="still-installed" className="text-late">{still}</span>}
          {note && <span>{note}</span>}
        </Impact>
      )}
    </DialogFrame>
  )
}
