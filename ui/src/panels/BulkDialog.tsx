import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import * as api from '@/api'
import { approvalNote, newTerms, savedText, stillInstalled, toSend, usualEnd } from '@/decisions'
import { closeDialog } from '@/panels'
import { onCurrent, refreshAndTell, undoAction, useData } from '@/queries'
import type { HostDetail, Terms } from '@/types'
import { nameOf, plural } from '@/words'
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
    .map(([n, level]) => n + ' ' + nameOf(level).toLowerCase())
    .join(', ')
  const [terms, setTerms] = useState(() => newTerms(data, { owner: host.team ?? data.user.groups?.[0] }))
  const preview = useMutation({ mutationKey: ['decision'], mutationFn: (request: Parameters<typeof api.previewBulk>[0]) => onCurrent(api.previewBulk(request)) })
  const save = useMutation({
    mutationKey: ['decision'],
    mutationFn: (request: Parameters<typeof api.decideBulk>[0]) => onCurrent(api.decideBulk(request)),
    onSuccess: (saved) => {
      closeDialog()
      return refreshAndTell(savedText(saved, ' on ' + host.name), undoAction(saved.ids))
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
      title={`Decide on ${plural(cves.length, 'CVE')}`}
      about={
        <span>
          <strong className="font-semibold">{host.name}</strong>: <span data-slot="severities">{severities}</span>. One decision per CVE, each at the severity it has on this {host.kind}.
        </span>
      }
      ok={!found ? 'Preview impact' : note ? 'Send for approval' : 'Save ' + plural(found.count, 'decision')}
      busy={preview.isPending || save.isPending}
      error={preview.error ?? save.error}
      onSubmit={send}
      button={button}
    >
      {image && (
        <VersionField
          these={'This version only'}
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
          <strong className="font-semibold">{plural(found.count, 'decision')} will be saved {anyVersion ? `for any version of ${image}` : `on ${host.name}`}.</strong>
          {found.replaced > 0 && (
            <span>
              {plural(found.replaced, 'CVE')} {found.replaced === 1 ? 'already has' : 'already have'} a decision; {anyVersion ? 'one that is for this version only stays in force here.' : `the new one takes over for this ${host.kind}.`}
            </span>
          )}
          {still && <span data-slot="still-installed" className="text-late">{still}</span>}
          {note && <span>{note}</span>}
        </Impact>
      )}
    </DialogFrame>
  )
}
