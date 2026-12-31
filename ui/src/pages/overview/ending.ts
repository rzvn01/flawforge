import * as api from '@/api'
import type { User } from '@/types'
import { readRows } from '../decisions/readRows'

/** The next decisions of a person and of the own teams that end within 30 days. The list has those of everybody, the first to end first. */
export async function endingFor({ actor, groups = [] }: Pick<User, 'actor' | 'groups'>, most: number) {
  const own = (rows: Awaited<ReturnType<typeof api.list<'expiring'>>>['items']) => rows.filter((e) => e.actor === actor || (!!e.ownerGroup && groups.includes(e.ownerGroup))).slice(0, most)
  return own(await readRows((offset, limit) => api.list('expiring', { days: '30' }, offset, limit), (rows) => own(rows).length === most))
}
