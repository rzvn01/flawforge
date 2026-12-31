import type { Params } from '@/address'
import { matchAfter, risks } from '@/risks'

/** What another value of a filter changes in the address. */
export const changeTo = (params: Params, name: string, value: string): Params => ({
  [name]: value,
  // "My teams' hosts" and one team are two answers to the same question.
  ...(name === 'mine' && { team: undefined }),
  ...(risks.includes(name) && { match: matchAfter(params, !!value) }),
})
