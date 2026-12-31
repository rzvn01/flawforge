import { RefreshCw } from 'lucide-react'
import { cn } from '@/lib/cn'
import { useData } from '@/queries'
import { startSync, useSync } from '@/sync'
import { clock } from '@/words'
import { Button } from '../ui/button'

export function SyncButton({ short, why }: { short: boolean; /** Why it cannot be used. */ why?: string }) {
  const { live, wazuh } = useData()
  const { reading: running, next, connections } = useSync()
  const source = !live ? 'the demo' : wazuh && connections < 2 ? 'Wazuh' : connections > 1 ? 'all connections' : 'the connection'
  const title = why ? why : running ? `New data is being read from ${source}. You can keep working.` : `Read new data from ${source} now. ${next ? `The next automatic read is at ${clock(next)}.` : ''}`
  return (
    <Button variant="ghost" data-action="sync" className={cn('px-2.5', short && 'desk:w-full')} disabled={!!why} aria-disabled={running || undefined} title={title} onClick={() => running || void startSync()}>
      <RefreshCw className={running ? 'animate-spin' : undefined} />
      <span className={cn(short && 'desk:sr-only', 'max-sm:sr-only')}>{running ? 'Syncing' : 'Sync'}</span>
    </Button>
  )
}
