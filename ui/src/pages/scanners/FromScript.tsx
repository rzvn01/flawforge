import { CopyBox } from '@/parts/CopyBox'
import { More } from '@/parts/More'
import { useData } from '@/queries'
import type { Sources } from '@/types'

/** How each scanner writes a report that FlawForge reads. The documentation has more: docs, "Other scanners". */
const commands: [scanner: string, about: string, command?: string][] = [
  ['Trivy', 'An image', 'trivy image --format json --output report.json registry.example.org/shop/web:1.0'],
  ['Grype', 'An image', 'grype registry.example.org/shop/web:1.0 --output json --file report.json'],
  ['Vuls', 'A server, after vuls scan. Upload results/TIME/SERVER.json.', 'vuls report'],
  ['OSV-Scanner', 'A folder with lock files. Add ?name= to the address in step 3, because the report does not say what was scanned.', 'osv-scanner scan source --recursive --format json --output-file report.json .'],
  ['Greenbone', 'Open the report of a scan, choose Download, and take the format XML.'],
  ['Nessus', 'Open the scan, choose Export, and take the format Nessus (a .nessus file).'],
  ['Another tool', 'Any tool that writes CycloneDX as JSON with vulnerabilities in it.'],
]

/** The same from a script or a pipeline: a token and one command. */
export function FromScript({ sources: { example, days } }: { sources: Sources }) {
  const { user, demo } = useData()
  return (
    <section aria-labelledby="by-script" className="min-w-0 px-(--edge) py-4">
      <h2 id="by-script" className="mb-2 text-base font-semibold">From a script</h2>
      <ol className="grid list-decimal gap-3 pl-5 [&>li]:pl-1">
        <li>
          {demo ? (
            'Create an API token that can only upload reports. Tokens are off in this demo.'
          ) : user.admin ? (
            <>
              <a className="text-action underline underline-offset-3" href="/settings/access?token=reports">Create an API token</a> that can only upload reports.
            </>
          ) : (
            'Ask an administrator for an API token that can only upload reports.'
          )}{' '}
          Keep it as a secret of your pipeline and give it to the script as <code>TOKEN</code>.
        </li>
        <li>Let the scanner write its report to <code>report.json</code>.</li>
        <li className="[&>div]:mt-1.5">
          Send the file:
          <CopyBox name="the command that sends the report" text={example} />
          <p className="mt-1.5 text-muted">When FlawForge is busy or restarts, curl tries again up to five times. Another tool should do the same after the answers 429 and 503, and wait as long as their header Retry-After says.</p>
        </li>
      </ol>
      <p className="mt-3 text-muted">Do this after every scan, best once a day. After {days} days without a report FlawForge marks the asset as old.</p>
      <div className="mt-3 border-b">
        <More id="make-report" title="How to make the report">
          <dl className="grid gap-2.5">
            {commands.map(([scanner, about, command]) => (
              <div key={scanner}>
                <dt className="font-semibold">{scanner}</dt>
                <dd className="grid gap-1 text-muted">
                  {about}
                  {command && <CopyBox name={'the command for ' + scanner} text={command} />}
                </dd>
              </div>
            ))}
          </dl>
        </More>
      </div>
    </section>
  )
}
