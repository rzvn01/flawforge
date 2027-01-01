import { tr } from '@/lang'
import { rich } from '@/rich'
import { Fragment, useState, type SyntheticEvent } from 'react'
import { handInAgain, isUnderWay, progressText, sent, type Sent } from '@/handIn'
import { cn } from '@/lib/cn'
import { linkTo } from '@/address'
import { aroundHostName, HostName, KindTag } from '@/parts/cells'
import { Button } from '@/parts/ui/button'
import { Input } from '@/parts/ui/form'
import { Cell, HeadCell, Row, SecondLine, Table, TableHead, WideCell } from '@/parts/ui/table'
import { asksForName, asksIfComplete, withoutAdvice } from '@/scanners'
import type { Taken } from '@/types'
import { num, plural } from '@/words'
import { leavesText, leftText, noCveText, partialText, signInText } from './texts'

const states: Record<Sent['state'], string> = {
  waiting: tr('Waiting'),
  sending: tr('Sending'),
  reading: tr('FlawForge reads it'),
  resting: tr('Goes on in a minute: the server takes only some files a minute from one person'),
  done: tr('Imported'),
  failed: tr('Not imported'),
}
const stateOf = ({ state, assets }: Sent) => (state === 'done' && assets.some((a) => a.refused) ? tr('Partly imported') : states[state])

/** What became of each file and of each asset in it. */
export function Results({ files }: { files: Sent[] }) {
  const busy = files.some(isUnderWay)
  return (
    <section data-slot="results" aria-labelledby="results-title" className="border-t py-3">
      <div className="flex flex-wrap items-baseline gap-x-4 px-(--edge) pb-2">
        <h2 id="results-title" className="text-base font-semibold">{tr('Result')}</h2>
        <p role="status" className="text-muted">{progressText(files)}</p>
        {!busy && (
          <Button variant="link" data-action="clear-results" className="ml-auto" onClick={() => (sent.set([]), document.querySelector('main')?.focus())}>
            {tr('Clear')}
          </Button>
        )}
      </div>
      <Table>
        <TableHead>
          <HeadCell>{tr('File and what it is about')}</HeadCell>
          <HeadCell className="w-28 max-sm:hidden">{tr('Scanner')}</HeadCell>
          <HeadCell numeric className="w-23 max-sm:hidden">{tr('Findings')}</HeadCell>
          <HeadCell numeric className="w-18" title={tr('Findings that the last report of this scanner did not have')}>{tr('New')}</HeadCell>
          <HeadCell numeric className="w-18" title={tr('Findings that the last report had and this one does not have')}>{tr('Gone')}</HeadCell>
          <HeadCell numeric className="w-23 max-sm:hidden" title={tr('Entries without a CVE number are not counted')}>{tr('Skipped')}</HeadCell>
        </TableHead>
        <tbody>
          {files.map((s) => (
            <Fragment key={s.key}>
              <FileRow sent={s} />
              {s.assets.map((a, i) => (
                <AssetRows key={i} asset={a} />
              ))}
            </Fragment>
          ))}
        </tbody>
      </Table>
    </section>
  )
}

function FileRow({ sent: s }: { sent: Sent }) {
  return (
    <Row data-slot="file" data-state={s.state} className="bg-raised hover:bg-raised">
      <WideCell className="py-1.5">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <strong className="min-w-0 font-semibold wrap-anywhere">{s.file.name}</strong>
          <span className={cn('text-[13px] text-muted', s.state === 'failed' && 'text-late')}>{stateOf(s)}</span>
          {s.state === 'sending' && <progress className="h-1.5 w-32 accent-action" value={s.part} max={1} aria-label={tr('Sent of {name}', { name: s.file.name })} />}
          {s.state === 'failed' && !s.final && (
            <Button variant="link" className="text-[13px]" aria-label={tr('Try again with {name}', { name: s.file.name })} onClick={() => handInAgain(s)}>
              {tr('Try again')}
            </Button>
          )}
        </div>
        {s.error && <p data-slot="why" className="mt-0.5 text-[13px] text-late">{withoutAdvice(s.error)}</p>}
        {asksForName(s.error) && <NameForm sent={s} />}
        {s.state === 'done' && !s.names.name && s.assets.some((a) => asksForName(a.partial)) && (
          <>
            <p className="mt-1 text-[13px] text-muted">{tr('Give the name of the image if you know that the file is about it. Then the file can also prove fixes.')}</p>
            <NameForm sent={s} />
          </>
        )}
        {s.state === 'done' && s.assets.some((a) => asksIfComplete(a.partial) || (!!a.critical && !s.names.complete)) && (
          <p data-slot="complete" className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-muted">
            <Button size="small" data-action="complete" aria-label={tr('Send {name} again as complete', { name: s.file.name })} onClick={() => handInAgain(s, { complete: true })}>
              {tr('Send again as complete')}
            </Button>
            <span className="min-w-0 flex-[1_1_260px]">{rich('Only when nothing was filtered out. A finding that is not in the file then counts as fixed when its repair is proven.{assets}', { assets: leavesText(s.assets) })}</span>
          </p>
        )}
      </WideCell>
    </Row>
  )
}

/** The report does not say what was scanned: the person does, and the same file goes again. */
function NameForm({ sent: s }: { sent: Sent }) {
  const [name, setName] = useState('')
  const [group, setGroup] = useState(s.names.group)
  function submit(e: SyntheticEvent) {
    e.preventDefault()
    if (name.trim()) handInAgain(s, { name: name.trim(), group: group.trim() })
  }
  return (
    <form data-slot="name-form" className="mt-1.5 flex flex-wrap gap-2 pb-1" onSubmit={submit}>
      <Input name="again-name" className="w-64 max-sm:w-full" required maxLength={300} autoComplete="off" aria-label={tr('Name for {name}', { name: s.file.name })} placeholder={tr('Name of the host, image or app')} value={name} onChange={(e) => setName(e.target.value)} />
      <Input name="again-group" className="w-56 max-sm:w-full" list="report-groups" maxLength={60} autoComplete="off" aria-label={tr('Host group for {name}', { name: s.file.name })} placeholder={tr('Host group (optional)')} value={group} onChange={(e) => setGroup(e.target.value)} />
      <Button type="submit">{tr('Send again')}</Button>
    </form>
  )
}

function AssetRows({ asset: a }: { asset: Taken }) {
  const why = a.refused ? tr('Refused: {refused}', { refused: withoutAdvice(a.refused) }) : a.partial ? partialText(a.partial, a.kept) : a.noSignIn ? signInText(a.noSignIn, a.kept) : [leftText(a), a.stays && a.stays + '.'].filter(Boolean).join(' ')
  const line = [a.scanner, !a.refused && plural(a.findings, 'finding'), !!a.skipped && tr('{skipped} skipped', { skipped: num(a.skipped) })].filter(Boolean).join(', ')
  const noCve = a.refused ? '' : noCveText(a.skipped, a.noCve)
  const below = why || noCve
  const count = (n: number) => (a.refused ? '–' : num(n))
  return (
    <>
      <Row data-slot="taken" data-name={a.name}>
        <Cell className={cn('pl-[calc(var(--edge)+12px)] first:pl-[calc(var(--edge)+12px)]', below && 'border-b-0')}>
          <span className="flex items-center">
            <KindTag kind={a.kind} />
            {a.host ? (
              <a className={cn('min-w-0 font-semibold hover:text-action hover:underline', aroundHostName)} href={linkTo('Host', { id: a.host })}>
                <HostName name={a.name} />
              </a>
            ) : (
              <span className={cn('min-w-0 font-semibold', aroundHostName)}>
                <HostName name={a.name || tr('Without a name')} />
              </span>
            )}
          </span>
          <SecondLine title={line}>{line}</SecondLine>
        </Cell>
        <Cell data-cut className={cn('max-sm:hidden', below && 'border-b-0')} title={a.scanner}>{a.scanner}</Cell>
        <Cell numeric className={cn('max-sm:hidden', below && 'border-b-0')}>{count(a.findings)}</Cell>
        <Cell numeric className={cn(below && 'border-b-0')}>{count(a.new)}</Cell>
        <Cell numeric className={cn(below && 'border-b-0')}>{count(a.gone)}</Cell>
        <Cell numeric className={cn('max-sm:hidden', below && 'border-b-0')}>{count(a.skipped)}</Cell>
      </Row>
      {why && (
        <Row data-slot="why">
          <WideCell className={cn('pb-2.5 pl-[calc(var(--edge)+12px)] text-[13px]', noCve && 'border-b-0 pb-1', a.refused ? 'text-late' : a.partial ? 'text-warn' : 'text-muted')}>{why}</WideCell>
        </Row>
      )}
      {noCve && (
        <Row data-slot="no-cve">
          <WideCell className="pb-2.5 pl-[calc(var(--edge)+12px)] text-[13px] text-muted">{noCve}</WideCell>
        </Row>
      )}
    </>
  )
}
