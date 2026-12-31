import type { Params } from './address'

/** The filters of the group Risk. A finding has to fit all that are set, unless somebody asks for any of them. */
export const risks = ['kev', 'overdue', 'mine']
export const risksSet = (params: Params) => risks.filter((name) => params[name] === 'yes')
export const isAny = (params: Params) => risksSet(params).length > 1 && params.match === 'any'
/** What was chosen stays while there are two or more of them. */
export const matchAfter = (params: Params, on: boolean) => (risksSet(params).length + (on ? 1 : -1) > 1 ? params.match : undefined)
