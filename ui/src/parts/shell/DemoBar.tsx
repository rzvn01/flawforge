import { rich } from '@/rich'
import { tr } from '@/lang'
import { useEffect, useLayoutEffect, useRef } from 'react'
import * as api from '@/api'
import { useStore } from '@/lib/store'
import { ask, notify, report } from '@/messages'
import { client, drawn, startFresh, summaryQuery, useData } from '@/queries'
import { startTour } from '@/tour/start'
import { Button } from '../ui/button'

/** The own copy went away because somebody wanted it to, or the form that found out says so itself. */
let known = false

/** Forgets the copy that is gone and reads everything again. */
function fresh() {
  api.usedCopy.set(null)
  return startFresh()
}

async function startOver(copy: string | null) {
  if (!copy) return notify(tr('You have not changed anything yet.'))
  if (!(await ask({ title: tr('Reset the demo?'), text: tr('All your changes in this demo will be lost.'), ok: tr('Reset') }))) return
  known = true
  await api.startOver()
  await fresh()
  await drawn()
  notify(tr('The demo has been reset.'))
}

/** The line at the top of the public demo. It also notices when the own copy of the visitor is gone. */
export function DemoBar({ copy }: { copy: string | null }) {
  const before = useRef(copy)
  const gone = useStore(api.copyGone)
  const used = useStore(api.usedCopy)
  useEffect(() => {
    if (used) client.setQueryData(summaryQuery.queryKey, (data) => data && { ...data, demo: { copy: used } })
  }, [used])
  // The server refuses a change that was made for another copy than the one there is.
  useLayoutEffect(() => api.shownCopy.set(copy), [copy])
  useEffect(() => {
    if (!gone) return
    known = true
    void fresh().catch(report)
  }, [gone])
  useEffect(() => {
    const was = before.current
    before.current = copy
    if (!was || was === copy) return
    if (!known) {
      void fresh().catch(report)
      notify(tr('This demo started fresh: your copy of it ended, so everything is as at the start.'), { label: 'OK', run: () => undefined })
    }
    known = false
  }, [copy])
  return (
    <p data-slot="demo" className="flex flex-wrap items-center gap-x-4 gap-y-0.5 border-b px-(--edge) py-1 text-muted">{rich('<link>Start tour</link>Demo with made-up data. Only you see your changes; they are deleted after an hour.{span}', { link: (text) => <Button variant="primary" data-action="tour" onClick={startTour}>{text}</Button>, span: <span className="flex items-center gap-4">
        <Button variant="link" data-action="startover" onClick={() => void startOver(copy).catch(report)}>
          {tr('Reset demo')}
        </Button>
        <a className="text-action underline underline-offset-3" href="https://flawforge.org" target="_blank" rel="noreferrer">
          {tr('flawforge.org')}
        </a>
      </span> })}</p>
  )
}

/** True in the public demo, where nothing leaves the server. */
export const useDemo = () => useData().demo != null
