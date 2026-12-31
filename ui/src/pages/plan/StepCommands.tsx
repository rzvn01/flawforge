import { useQuery } from '@tanstack/react-query'
import { ClipboardCopy, Download } from 'lucide-react'
import { planCommands } from '@/api'
import { Quiet } from '@/parts/More'
import { Button } from '@/parts/ui/button'
import { ErrorText } from '@/parts/ui/form'
import { messageOf, num, plural } from '@/words'
import { copyText } from './copyText'
import { leftOutText, saveText } from './commandsText'

/** The commands and the playbook for the hosts of a step. People run them; FlawForge does not. */
export function StepCommands({ step, query }: { /** One update; without it all of them. */ step?: string; query: Record<string, string> }) {
  const { data, error } = useQuery({ queryKey: ['planstep', 'commands', query, step], queryFn: () => planCommands({ ...query, ...(step && { update: step }) }) })
  return (
    <section data-slot="step-commands" aria-label="Commands" className="grid min-w-0 gap-2 px-(--edge) text-[13px]">
      {data?.blocks.length !== 0 && <p>
        FlawForge runs nothing itself. Read these, then run them yourself or with Ansible. The names are those of the scanners: a package of a programming language is not a package of the system. The commands install the newest version that a
        system offers, so check that it is at least the one named.
      </p>}
      {!data ? (
        error ? (
          <ErrorText>{messageOf(error)}</ErrorText>
        ) : (
          <Quiet>Writing the commands…</Quiet>
        )
      ) : (
        <>
          {!data.blocks.length && <p className="font-semibold">No command can be written for {step ? 'this update' : 'these updates'}. The hosts and the versions to install are in the list of each update and in the export.</p>}
          {data.blocks.map((b, i) => (
            <div key={i} className="grid min-w-0 gap-1">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold">
                  {b.manager}, {plural(b.hosts.length, 'host')}
                </span>
                <Button data-action="copycommands" aria-label={`Copy the ${b.manager} commands for ${num(b.hosts.length)} hosts`} onClick={() => void copyText(b.text)}>
                  <ClipboardCopy />
                  Copy
                </Button>
              </div>
              <pre className="min-w-0 border bg-pane p-2 font-mono text-[12px] whitespace-pre-wrap wrap-anywhere">
                {b.text}
              </pre>
            </div>
          ))}
          {data.leftOut.length > 0 && (
            <details open>
              <summary className="text-action hover:underline">What is left out, and why</summary>
              {data.leftOut.map((l) => (
                <p key={l.why} className="mt-1 wrap-anywhere">
                  {leftOutText(l)}
                </p>
              ))}
            </details>
          )}
          {data.playbook && (
            <div>
              <Button data-action="playbook" onClick={() => saveText('flawforge-update.yml', data.playbook)}>
                <Download />
                Download Ansible playbook
              </Button>
            </div>
          )}
        </>
      )}
    </section>
  )
}
