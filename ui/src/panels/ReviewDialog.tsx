import { tr } from '@/lang'
import { rich } from '@/rich'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import * as api from '@/api'
import { approvalNote, expiryRule, isNew, isUndecided, newTerms, noEnd, openDecisions, savedText, stillInstalled, toSend, usualEnd, withState } from '@/decisions'
import { useShown } from '@/navigation'
import { closeDialog, type Review } from '@/panels'
import { Checkbox, FixedField } from '@/parts/ui/form'
import { detailQuery, onCurrent, refresh, refreshAndTell, undoAction, useData } from '@/queries'
import { countKinds, countOf, manyOf, oneOf } from '@/scanners'
import type { CveDetail, CveHost, DecisionRequest, Preview, Summary, Terms } from '@/types'
import { sameImage } from '@/versions'
import { levelName, num, severityOf } from '@/words'
import { DecisionFields } from './DecisionFields'
import { DialogFrame } from './DialogFrame'
import { ReviewImpact, ScopeFields, Target } from './ReviewParts'
import { matching, scopeFor, sharedTeam, type Scope } from './scope'
import { useInView } from './useInView'
import { VersionField } from './VersionField'

function firstTerms(data: Summary, { how, hosts, cve, rule, state: asked, terms: start }: Review, scope: Scope) {
  const [host] = hosts
  // Reviewing a host again starts from its current decision instead of a blank form.
  const current = how === 'host' && host && !isUndecided(data, host.state) && !host.unconfirmed ? host.state : undefined
  const state = asked ?? start?.state ?? current ?? (rule ? 'risk-accepted' : 'investigating')
  const terms = newTerms(data, { owner: (current ? data.owners.find((o) => o.name === host?.owner)?.id : undefined) ?? sharedTeam(how === 'scope' ? matching(cve.hosts, scope) : hosts) ?? data.user.groups?.[0] })
  // So does its end: a decision without one does not get one because somebody looks at it again.
  const end = current && state === current && expiryRule(data, state) !== 'none' ? { expires: host?.expires || (state === 'risk-accepted' ? noEnd : '') } : {}
  return { ...terms, ...withState(data, state, { ...terms, ...start }), ...end, ...start }
}
function targetOf({ how, hosts, cve }: Review, scope: Scope) {
  const [host] = hosts
  if (how === 'host' && host) return { scope: 'host', value: host.id, severity: host.severity }
  // The highest one on screen, not 'all': the server refuses when a host was rated higher meanwhile.
  if (how === 'selection') return { scope: 'selection', value: 'Selected hosts', severity: highestOf(hosts), hosts: hosts.map((h) => h.id) }
  // The same for a scope: hosts that were rated higher meanwhile stay in review.
  return scope.severity === 'all' ? { ...scope, severity: highestOf(matching(cve.hosts, scope)) } : scope
}
/** The hosts that a key was pressed for and that nobody has decided on since. */
function stillOpen(data: Summary, { hosts }: Review, now: CveDetail) {
  const wanted = new Set(hosts.map((h) => h.id))
  return now.hosts.filter((h) => wanted.has(h.id) && isUndecided(data, h.state))
}
const isPlain = (p: Preview) => p.count === 1 && !p.previous && !p.protectedCount
const manyHosts = 25
const highestOf = (hosts: CveHost[]) => hosts.toSorted((a, b) => severityOf(b) - severityOf(a))[0]?.severity ?? 'all'
function severityText(hosts: CveHost[], one: boolean) {
  const counts = [4, 3, 2, 1, 0].map((i) => ({ name: levelName(i), n: hosts.filter((h) => severityOf(h) === i).length })).filter(({ n }) => n)
  return counts.map(({ name, n }) => (one ? name : `${name} ${n}`)).join(', ')
}
/** Decide on one CVE. */
export function ReviewDialog({ review: asked }: { review: Review }) {
  const data = useData()
  // What is on the page now: after somebody else decided, it was read again under this form.
  const { data: now } = useQuery({ ...detailQuery(asked.cve.id, useShown()), enabled: false })
  const review = useMemo(() => (asked.onlyOpen && now ? { ...asked, cve: now, hosts: stillOpen(data, asked, now) } : asked), [asked, now, data])
  const { cve, how, hosts } = review
  const { page, params } = useShown()
  // Start with the group the list is filtered to.
  const [scope, setScope] = useState(() => scopeFor(cve.hosts, 'group', page === 'Vulnerabilities' ? params.group : undefined))
  const [rule, setRule] = useState(review.rule)
  const [terms, setTerms] = useState(() => firstTerms(data, review, scope))
  const [ownerChosen, setOwnerChosen] = useState(false)
  const [failed, setFailed] = useState(false)
  // One image can be decided on for all of its versions. A decision that this one version has already would stay in force.
  const image = how === 'scope' || data.user.teamDecides ? undefined : sameImage(hosts)
  const [first] = hosts
  const versions = image ? cve.hosts.filter((h) => h.image?.name === image) : []
  const [anyChosen, setAny] = useState<boolean>()
  const any = anyChosen ?? (review.onlyOpen ? versions.every((h) => isUndecided(data, h.state)) : !(how === 'host' && first && !isUndecided(data, first.state) && !first.rule))
  const anyVersion = how === 'scope' ? scope.scope === 'image' : !!image && any && terms.state !== 'fixed'
  const forRule = how === 'scope' && rule && !anyVersion
  const kinds = countKinds(how === 'scope' ? matching(cve.hosts, scope) : anyVersion ? versions : hosts)
  // A key closed many findings at once: that wants a second look.
  const many = !!review.state && hosts.length > manyHosts && !openDecisions.includes(terms.state)

  const preview = useMutation({
    mutationKey: ['decision'],
    async mutationFn(request: DecisionRequest) {
      const found = await api.preview(request)
      if (!review.onlyOpen || !found.previous || anyChosen) return found
      // Somebody was faster, and this page did not know it yet.
      await refresh()
      throw Error(tr('Another person decided on some of them meanwhile. These are left out now. Look at it again, then preview.'))
    },
  })
  const save = useMutation({
    mutationKey: ['decision'],
    mutationFn: (request: DecisionRequest) => onCurrent(api.decide(request)),
    onSuccess: (saved) => {
      closeDialog()
      const { waiting, ids } = saved
      review.saved?.(ids[0] ?? saved.same)
      return refreshAndTell(!ids.length ? savedText(saved) : waiting ? tr('{id} sent for approval. In force once a colleague approves it.', { id: cve.id }) : tr('Decision on {id} saved', { id: cve.id }), undoAction(ids)).then(review.then)
    },
    // Something changed meanwhile: the preview has to be asked for again.
    onError: () => {
      preview.reset()
      setFailed(true)
    },
  })
  // Any change makes the preview wrong, also one that is still on its way.
  function change(next: Partial<Terms>) {
    if ('owner' in next) setOwnerChosen(true)
    setTerms({ ...terms, ...next, ...(any && (image ?? anyVersion) && usualEnd(data, next.state, terms)) })
    preview.reset()
    save.reset()
  }
  function changeScope(next: Scope) {
    setScope(next)
    const team = sharedTeam(matching(cve.hosts, next))
    const fix = next.scope === 'image' && terms.state === 'fixed' ? withState(data, 'investigating', terms) : {}
    if (team && !ownerChosen && data.owners.length) setTerms({ ...terms, ...fix, owner: team })
    else setTerms({ ...terms, ...fix })
    preview.reset()
    save.reset()
  }
  function changeRule(on: boolean) {
    setRule(on)
    const allowed = !on || data.ruleStates.includes(terms.state)
    change(allowed ? {} : withState(data, 'risk-accepted', terms))
  }

  const found = preview.data
  const about = how === 'scope' ? matching(cve.hosts, scope) : hosts
  const note = approvalNote(data, terms.state, !anyVersion && about.some((h) => h.lost))
  const still = stillInstalled(data, terms.state, about)
  const atOnce = how !== 'scope' && hosts.length === 1 && !!first && isNew(data, first) && !anyVersion && !note && !still && !review.state && !review.saved && !failed
  const shown = found && atOnce && isPlain(found) ? undefined : found
  const button = useInView(shown)
  function send() {
    const request: DecisionRequest = { ...toSend(data, terms), ...(image && anyVersion ? { scope: 'image', value: image, severity: highestOf(hosts) } : targetOf(review, scope)), cve: cve.id, future: forRule || anyVersion, fingerprint: found?.fingerprint }
    if (found) return save.mutate(request)
    save.reset()
    preview.mutate(request, { onSuccess: (now) => atOnce && isPlain(now) && save.mutate({ ...request, fingerprint: now.fingerprint }) })
  }
  if (review.onlyOpen && !first)
    return (
      <DialogFrame title={tr('Review findings')} about={tr('{id}: another person decided on all of them meanwhile.', { id: cve.id })} ok={tr('Close')} busy={preview.isPending || save.isPending} onSubmit={closeDialog} startAtButton>
        <p>{tr('There is nothing left to decide here. To change a decision, tick its host first.')}</p>
      </DialogFrame>
    )
  return (
    <DialogFrame
      title={forRule ? tr('Create rule') : how === 'scope' ? tr('Decide for many {x1}', { x1: manyOf(countKinds(cve.hosts)) }) : tr('Review findings')}
      about={<Target review={review} />}
      ok={atOnce ? tr('Save decision') : !found ? tr('Preview impact') : note ? tr('Send for approval') : forRule ? tr('Save rule') : review.state && found.count > 1 ? tr('Save for {count}', { count: countOf(found.count, kinds) }) : tr('Save decision')}
      busy={preview.isPending || save.isPending}
      error={preview.error ?? save.error}
      onSubmit={send}
      button={button}
      startAtButton={!!review.state}
    >
      {how === 'scope' ? (
        <ScopeFields hosts={cve.hosts} scope={scope} onChange={changeScope} rule={rule} onRule={changeRule} />
      ) : (
        <div className="grid gap-3 sm:grid-cols-2">
          {image ? (
            <VersionField
              these={how === 'host' ? tr('This version only') : tr('Only the {length} selected', { length: num(hosts.length) })}
              count={versions.length}
              any={any}
              fixed={terms.state === 'fixed'}
              onChange={(next) => {
                setAny(next)
                change({})
              }}
            />
          ) : (
            <FixedField name={tr('Applies to')} value={how === 'host' ? tr('This {kinds}:', { kinds: oneOf(kinds) }) + ' ' + (hosts[0]?.name ?? '') : countOf(hosts.length, kinds, (v) => tr('{n} selected {kinds}', v))} />
          )}
          <FixedField name={tr('Severity')} value={severityText(hosts, how === 'host')} />
        </div>
      )}
      <DecisionFields terms={terms} onChange={change} forRule={forRule} severe={!!cve.kev || targetOf(review, scope).severity === 'critical'} noFix={how === 'scope' && anyVersion} gone={!forRule && !anyVersion && about.every((h) => h.lost)} />
      {shown && <ReviewImpact still={still} found={shown} kinds={kinds} forRule={forRule} anyVersion={anyVersion} note={note} />}
      {found && many && (
        <label className="flex min-h-8 items-center gap-2 font-medium">{rich('{checkbox}Yes, this closes {id} on {count}', { checkbox: <Checkbox name="sure" required />, id: cve.id, count: countOf(found.count, kinds) })}</label>
      )}
    </DialogFrame>
  )
}
