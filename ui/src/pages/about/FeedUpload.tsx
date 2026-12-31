import { useMutation } from '@tanstack/react-query'
import { Download, Upload } from 'lucide-react'
import { useRef } from 'react'
import * as api from '@/api'
import { notify } from '@/messages'
import { Button } from '@/parts/ui/button'
import { ErrorText } from '@/parts/ui/form'
import { refresh } from '@/queries'
import type { About } from '@/types'
import { messageOf, plural } from '@/words'

const largest = 32e6
/** Sends the files one after the other. One that fails stops the rest; what was loaded before it counts. */
async function sendAll(files: File[]) {
  const loaded: string[] = []
  let failed: unknown = null
  try {
    for (const file of files) {
      if (file.size > largest) throw Error(file.name + ' is larger than 32 MB.')
      const answer = await api.uploadFeed(file)
      loaded.push(...answer.loaded.map((p) => plural(p.count, p.kind === 'epss' ? 'EPSS score' : 'known exploited CVE')))
    }
  } catch (e) {
    failed = e
  }
  if (loaded.length) {
    await refresh()
    notify(`Loaded ${loaded.join(' and ')}.`)
  }
  if (failed) throw failed instanceof Error ? failed : Error(messageOf(failed))
}

/** The lists of exploited CVEs by hand, for a server that cannot reach the internet. */
export function FeedUpload({ links, lists, why }: Pick<About['feeds'], 'links' | 'lists'> & { /** Why this person cannot upload them. */ why?: string }) {
  const input = useRef<HTMLInputElement>(null)
  const send = useMutation({
    mutationFn: sendAll,
    onSettled: () => {
      if (input.current) input.current.value = ''
    },
  })
  return (
    <div className="pt-4">
      <h3 className="font-semibold">Upload manually</h3>
      <p className="mb-2 text-muted">Download the files in your browser, then upload them as they are or together in one zip.</p>
      <div className="flex flex-wrap gap-2">
        <Button asChild>
          <a href={links.kev} target="_blank" rel="noreferrer" download>
            <Download />
            KEV file
          </a>
        </Button>
        {lists !== 'cisa' && (
          <Button asChild>
            <a href={links.eu} target="_blank" rel="noreferrer" download>
              <Download />
              EU file
            </a>
          </Button>
        )}
        <Button asChild>
          <a href={links.epss} target="_blank" rel="noreferrer" download>
            <Download />
            EPSS file
          </a>
        </Button>
        <Button variant="primary" data-action="feedfile" disabled={!!why} title={why} aria-disabled={send.isPending || undefined} onClick={() => send.isPending || input.current?.click()}>
          <Upload />
          Upload files
        </Button>
        <input
          ref={input}
          id="feedfile"
          type="file"
          accept=".zip,.json,.csv,.gz"
          multiple
          hidden
          aria-label="Files with exploit data"
          onChange={(e) => {
            const files = [...(e.target.files ?? [])]
            if (files.length) send.mutate(files)
          }}
        />
      </div>
      <ErrorText id="feederror">{send.error ? messageOf(send.error) : ''}</ErrorText>
    </div>
  )
}
