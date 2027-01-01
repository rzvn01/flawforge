import { rich } from '@/rich'
import { tr } from '@/lang'
import { RefreshCw } from 'lucide-react'
import { linkTo } from '@/address'
import { useData } from '@/queries'
import { startSync, useSync } from '@/sync'
import type { WazuhTrouble } from '@/types'
import { clock, lately } from '@/words'
import { Button } from './ui/button'

/** "Tried at 10:02. The next attempt is at 10:04." */
export const attempts = ({ at, next }: Pick<WazuhTrouble, 'at' | 'next'>) => tr('Tried last at {at}. {x2}', { at: lately(at), x2: next ? tr('The next attempt is at {next}.', { next: clock(next) }) : tr('It is tried again in a moment.') })

/** On top of every page while nothing of Wazuh can be shown: why, what to do, and what can be used meanwhile. */
export function WithoutWazuh() {
  const { user, hosts } = useData()
  const { missing, problem, reading } = useSync()
  if (!missing) return null
  const meanwhile = hosts ? tr('You see only what other scanners report.') : ''
  if (!problem)
    return (
      <p role="status" data-slot="without-wazuh" className="border-b bg-raised px-(--edge) py-2">{rich('Wazuh is being read. {meanwhile} Its findings appear here when that is done.', { meanwhile })}</p>
    )
  return (
    <section role="status" data-slot="without-wazuh" className="flex flex-wrap items-center gap-x-6 gap-y-3 border-b bg-warn-soft px-(--edge) py-3">
      <div className="min-w-60 flex-1 wrap-anywhere">
        <h2 className="font-semibold text-warn">{user.admin ? tr('Wazuh cannot be read') : tr('The findings of Wazuh are missing')}</h2>
        <p>{problem.text}</p>
        {problem.do && <p>{problem.do}</p>}
        <p className="text-[13px] text-muted">
          {attempts(problem)} {meanwhile}
          {!hosts && user.admin && <>{' '}{rich('Other scanners can be used without Wazuh: see <link>Scanners</link>.', { link: (text) => <a className="text-action underline" href={linkTo('Scanners')}>{text}</a> })}</>}
        </p>
      </div>
      <Button data-action="try-wazuh" disabled={!user.admin} title={user.admin ? undefined : tr('Only an administrator can try it now')} aria-disabled={reading || undefined} onClick={() => reading || void startSync()}>
        <RefreshCw className={reading ? 'animate-spin' : undefined} />
        {reading ? tr('Trying') : tr('Try now')}
      </Button>
    </section>
  )
}
