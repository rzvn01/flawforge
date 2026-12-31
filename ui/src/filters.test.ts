import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { PageName, Params } from './address'
import { filterBy, filterInPlace, isNarrowed, sortBy, typedText, typeSearch } from './filters'
import { correctAddress, where } from './navigation'

vi.mock('./navigation', async (original) => {
  const real = await original<typeof import('./navigation')>()
  // Without a page on screen a new address is taken as it is.
  return { ...real, go: (page: PageName, params: Params) => real.where.set({ page, params, number: 1, scroll: {} }) }
})
const params = () => where.get().params
beforeEach(() => correctAddress({ page: 'Vulnerabilities', params: { state: 'needs-review' }, number: 4 }))

describe('filters', () => {
  it('add to the others and start at the first page', () => {
    filterBy({ kev: 'yes' })
    expect(params()).toEqual({ state: 'needs-review', kev: 'yes' })
    expect(where.get().number).toBe(1)
  })
  it('go away one by one', () => {
    filterBy({ kev: 'yes', team: 'g-web' })
    filterBy({ team: undefined })
    expect(params()).toEqual({ state: 'needs-review', kev: 'yes', team: undefined })
    expect(location.search).not.toContain('team')
  })
  it('take along what is typed and not in the address yet', () => {
    typeSearch('openssl')
    filterBy({ kev: 'yes' })
    expect(params().q).toBe('openssl')
    expect(typedText()).toBeUndefined()
  })
  it('follow the typing after a pause, with the last text only', () => {
    vi.useFakeTimers()
    typeSearch('op')
    vi.advanceTimersByTime(100)
    typeSearch('openssl')
    vi.advanceTimersByTime(100)
    expect(params().q).toBeUndefined()
    vi.advanceTimersByTime(100)
    expect(params().q).toBe('openssl')
    expect(location.pathname + location.search).toBe('/vulnerabilities?state=needs-review&q=openssl')
    vi.useRealTimers()
  })
  it('do not make a step in the history when they change in place', () => {
    const steps = history.length
    filterInPlace({ days: '30' })
    expect(history.length).toBe(steps)
    expect(location.search).toContain('days=30')
  })
})
describe('sorting', () => {
  it('starts names at A and figures at the largest, then turns round', () => {
    sortBy('pkg')
    expect(params()).toMatchObject({ sort: 'pkg', direction: 'asc' })
    sortBy('pkg')
    expect(params().direction).toBe('desc')
    sortBy('score')
    expect(params()).toMatchObject({ sort: 'score', direction: 'desc' })
  })
})
it('tells whether a list is narrowed', () => {
  expect(isNarrowed({ state: '', q: undefined })).toBe(false)
  expect(isNarrowed({ sort: 'pkg' }, ['sort'])).toBe(false)
  expect(isNarrowed({ kev: 'yes' })).toBe(true)
})
