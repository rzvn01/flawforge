import { tr } from '@/lang'
import { rich } from '@/rich'
import { useSuspenseQuery } from '@tanstack/react-query'
import { Upload } from 'lucide-react'
import { useEffect, useEffectEvent, useRef, useState } from 'react'
import { handIn, isUnderWay, sent } from '@/handIn'
import { cn } from '@/lib/cn'
import { useStore } from '@/lib/store'
import { go, where } from '@/navigation'
import { PageHeader } from '@/parts/PageHeader'
import { Button } from '@/parts/ui/button'
import { ErrorText, Field, Input } from '@/parts/ui/form'
import { sourcesQuery, useData } from '@/queries'
import type { Summary } from '@/types'
import { FromScript } from './FromScript'
import { Results } from './Results'

/** The public demo takes no files, and a reader changes nothing. */
export const mayHandIn = ({ user, demo }: Pick<Summary, 'user' | 'demo'>) => user.edit && !demo

/** Upload reports by hand; beside it how a script does the same. */
export function HandIn() {
  return (
    <>
      <PageHeader title={tr('Upload a report')} from={{ page: 'Scanners', name: tr('Scanners') }} about={tr('Run a scanner, save its report to a file and upload it. FlawForge detects the scanner, and which host or image the report is about.')} />
      <HandInParts />
    </>
  )
}

export function HandInParts() {
  const data = useData()
  const off = data.demo ? tr('Uploading reports is off in this demo') : tr('You can look at everything here, but not upload reports. Ask an analyst or an administrator')
  const { data: sources } = useSuspenseQuery(sourcesQuery)
  const files = useStore(sent)
  return (
    <>
      {files.length > 0 && <Results files={files} />}
      <div className="grid border-t desk:grid-cols-2 desk:[&>*+*]:border-l">
        <section aria-labelledby="by-hand" className="min-w-0 px-(--edge) py-4">
          <h2 id="by-hand" className="mb-2 text-base font-semibold">{tr('Manual upload')}</h2>
          {mayHandIn(data) ? <Files /> : (
            <>
              <Button variant="primary" data-action="choose" disabled title={off}>
                <Upload />
                {tr('Choose files')}
              </Button>
              <p className="mt-2 text-muted">{off}.</p>
            </>
          )}
        </section>
        <FromScript sources={sources} />
      </div>
    </>
  )
}

const hasFiles = (e: DragEvent) => !!e.dataTransfer?.types.includes(tr('Files'))
/** Files dropped anywhere on the page count: beside a small target the browser would open them and leave the app. */
function useDrop(onFiles: (files: File[]) => void) {
  const [over, setOver] = useState(false)
  const drop = useEffectEvent(onFiles)
  useEffect(() => {
    const move = (e: DragEvent) => {
      if (!hasFiles(e)) return
      e.preventDefault()
      setOver(true)
    }
    const leave = (e: DragEvent) => {
      if (!e.relatedTarget) setOver(false)
    }
    const end = (e: DragEvent) => {
      if (!hasFiles(e)) return
      e.preventDefault()
      setOver(false)
      drop([...(e.dataTransfer?.files ?? [])])
    }
    document.addEventListener('dragover', move)
    document.addEventListener('dragleave', leave)
    document.addEventListener('drop', end)
    return () => {
      document.removeEventListener('dragover', move)
      document.removeEventListener('dragleave', leave)
      document.removeEventListener('drop', end)
    }
  }, [])
  return over
}

function Files() {
  const { groups } = useData()
  const input = useRef<HTMLInputElement>(null)
  const [name, setName] = useState('')
  const [group, setGroup] = useState('')
  const [problem, setProblem] = useState('')
  const busy = useStore(sent).some(isUnderWay)
  function take(files: File[]) {
    if (!files.length) return
    if (name.trim() && files.length > 1) return setProblem(tr('A name fits one file only. Choose one file, or leave the name empty.'))
    setProblem('')
    setName('')
    handIn(files, { name: name.trim(), group: group.trim() })
    // The first page of an empty installation goes away with the first report; its result is shown here.
    if (where.get().page !== 'HandIn') go('HandIn')
  }
  const over = useDrop(take)
  return (
    <>
      <div data-slot="drop" className={cn('grid justify-items-center gap-2 rounded-control border border-dashed border-line-strong px-4 py-7 text-center', over && 'border-action bg-action-soft')}>
        <Button variant="primary" data-action="choose" onClick={() => input.current?.click()}>
          <Upload />
          {tr('Choose files')}
        </Button>
        <p className="text-muted">{rich('or drop them here. Up to 32 MB each, also compressed with gzip.{x1}', { x1: busy && ' ' + tr('More files wait their turn.') })}</p>
        <input
          ref={input}
          id="reportfile"
          type="file"
          multiple
          hidden
          aria-label={tr('Reports of scanners')}
          onChange={(e) => {
            take([...(e.target.files ?? [])])
            e.target.value = ''
          }}
        />
      </div>
      <ErrorText>{problem}</ErrorText>
      <div className="mt-3 grid gap-3 sm:grid-cols-2">
        <Field name={tr('Host group (optional)')} hint={tr('Applies to everything in the file, until you choose another one.')}>
          <Input name="group" list="report-groups" maxLength={60} autoComplete="off" value={group} onChange={(e) => setGroup(e.target.value)} />
        </Field>
        <Field name={tr('Name (optional)')} hint={tr('For a report about one asset, when the scanner does not know its name, for example a folder. Or for an image that gets a new name with every version: under one name it stays one asset.')}>
          <Input name="name" maxLength={300} autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <datalist id="report-groups">
          {groups.map((g) => (
            <option key={g} value={g} />
          ))}
        </datalist>
      </div>
    </>
  )
}
