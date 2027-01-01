// What somebody does not get who sees only the hosts of the own teams. The server refuses it; this only keeps the pages
// from offering it. internal/server/api.go says for each address what this role gets.
import { tr } from '@/lang'
import type { PageName } from './address'
import type { Own } from './pages/overview/blocks'
import type { User } from './types'

const pages: PageName[] = ['Scanners', 'Reported', 'HandIn', 'Tickets', 'Dashboard', 'Summary', 'Evidence', 'Fixes', 'Settings', 'Many']
const blocks: Own[] = ['trend', 'scanners']
type Who = Pick<User, 'teamReader' | 'groups'>

export const isClosed = ({ teamReader }: Who, page: PageName) => !!teamReader && pages.includes(page)
export const isClosedBlock = ({ teamReader }: Who, name: string) => !!teamReader && (blocks as string[]).includes(name)

/** Changes when somebody sees other hosts from now on. */
export const sightOf = ({ teamReader, groups }: Pick<User, 'teamReader' | 'groups'>) => (teamReader ? tr('teams {x1}', { x1: (groups ?? []).toSorted().join(' ') }) : 'all')
