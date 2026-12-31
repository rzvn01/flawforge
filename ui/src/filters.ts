// What the controls above and beside a list do to its address.
import { useEffect } from 'react'
import type { Params } from './address'
import { correctAddress, go, useShown, where } from './navigation'

/** What was typed in the search box and is not in the address yet: the list follows when the typing pauses. */
let typed: { q: string } | null = null
let timer: ReturnType<typeof setTimeout> | undefined
export const typedText = () => typed?.q
export function typeSearch(q: string) {
  typed = { q }
  clearTimeout(timer)
  timer = setTimeout(() => filterInPlace({}), 170)
}
/** What is typed counts at once, before something else is opened over the list. */
export const takeTypedNow = () => typed && filterInPlace({})
/** A click on another filter takes the typed text along. */
function takeTyped(): Params {
  const taken = typed ? { q: typed.q || undefined } : {}
  forgetTyped()
  return taken
}
export function forgetTyped() {
  typed = null
  clearTimeout(timer)
}

/** Another set of filters: a step in the history, from the first page of the list. Nothing in `changes` removes a filter. */
export function filterBy(changes: Params) {
  const { page, params, part } = where.get()
  go(page, { ...params, part, ...takeTyped(), ...changes })
}
/** Set filters without a step in the history; the list starts at its first page again. */
export function filterInPlace(changes: Params) {
  correctAddress({ params: { ...where.get().params, ...takeTyped(), ...changes }, number: 1 }, { list: 0 })
}
/** A filter from an old bookmark that names something there is not any more is dropped. The answer is what counts. */
export function useKnown(name: string, known: readonly string[]) {
  const value = useShown().params[name] ?? ''
  const isKnown = !value || known.includes(value)
  useEffect(() => {
    const { params } = where.get()
    if (!isKnown && params[name] === value) correctAddress({ params: { ...params, [name]: undefined }, number: 1 })
  }, [name, value, isKnown])
  return isKnown ? value : ''
}
export const isNarrowed = (params: Params, except: string[] = []) => Object.entries(params).some(([name, value]) => value && !except.includes(name))

const fromAToZ = ['id', 'pkg', 'due', 'name', 'group', 'os', 'team', 'agent', 'scanner', 'version', 'check', 'policy', 'compliance', 'cve', 'scope', 'state', 'note', 'owner', 'saved', 'expires', 'ticket', 'title', 'by', 'address', 'report', 'kind', 'host']
/** A click on a column: names start at A and figures at the largest; a second click turns the order round. */
export function sortBy(column: string) {
  const { sort, direction } = where.get().params
  const turned = direction === 'asc' ? 'desc' : 'asc'
  filterBy({ sort: column, direction: sort === column ? turned : fromAToZ.includes(column) ? 'asc' : 'desc' })
}
