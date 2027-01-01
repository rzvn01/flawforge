import { tr } from '@/lang'
import { RefreshCw } from 'lucide-react'
import { cn } from '@/lib/cn'
import { useData } from '@/queries'
import { startSync, useSync } from '@/sync'
import { clock } from '@/words'
import { Button } from '../ui/button'

export function SyncButton({ short, why }: { short: boolean; /** Why it cannot be used. */ why?: string }) {
  const { live, wazuh } = useData()
  const { reading: running, next, connections } = useSync()
  const source = !live ? tr('the demo') : wazuh && connections < 2 ? 'Wazuh' : connections > 1 ? tr('all connections') : tr('the connection')
  const title = why ? why : running ? tr('New data is being read from {source}. You can keep working.', { source }) : tr('Read new data from {source} now. {x2}', { source, x2: next ? tr('The next automatic read is at {next}.', { next: clock(next) }) : '' })
  return (
    <Button variant="ghost" data-action="sync" className={cn('px-2.5', short && 'desk:w-full')} disabled={!!why} aria-disabled={running || undefined} title={title} onClick={() => running || void startSync()}>
      <RefreshCw className={running ? 'animate-spin' : undefined} />
      <span className={cn(short && 'desk:sr-only', 'max-sm:sr-only')}>{running ? tr('Syncing') : tr('Sync')}</span>
    </Button>
  )
}
