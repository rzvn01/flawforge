import { describe, expect, it } from 'vitest'
import type { Params } from '@/address'
import { host, summary } from '@/test/data'
import { inList } from './cve/hostList'
import { matching, scopeFor, severitiesUpTo, sharedTeam } from './scope'

const hosts = [host('a', { team: 'g-web' }), host('b', { group: 'Kiosks', severity: 'high', team: 'g-ot' }), host('c', { team: 'g-web', os: 'Unknown', overdue: true, state: 'investigating' })]

describe('the scope of a decision', () => {
  it('starts with the filtered group, else with the largest', () => {
    expect(scopeFor(hosts, 'group', 'Kiosks').value).toBe('Kiosks')
    expect(scopeFor(hosts, 'group', 'Gone').value).toBe('Web servers')
    expect(scopeFor(hosts, 'all')).toEqual({ scope: 'all', value: '*', severity: 'all' })
  })
  it('does not offer an unknown operating system', () => {
    expect(matching(hosts, scopeFor(hosts, 'os')).map((h) => h.id)).toEqual(['a', 'b'])
  })
  it('offers "up to" only below the highest severity', () => {
    expect(severitiesUpTo(hosts)).toEqual([{ severity: 3, n: 1 }])
    expect(severitiesUpTo([host('a')])).toEqual([])
    expect(severitiesUpTo([...hosts, host('d', { severity: 'low' }), host('e', { severity: 'unknown' })])).toEqual([{ severity: 3, n: 2 }, { severity: 1, n: 1 }, { severity: 0, n: 1 }])
  })
  it('suggests a team only when all hosts share it', () => {
    expect(sharedTeam(hosts)).toBeUndefined()
    expect(sharedTeam(matching(hosts, scopeFor(hosts, 'group')))).toBe('g-web')
    expect(sharedTeam([host('a')])).toBeUndefined()
  })
})

describe('the hosts a row counts', () => {
  const listed = (params: Params, severity: number | null = null) => hosts.filter((h) => inList(h, severity, { page: 'Vulnerabilities', params, number: 1 }, summary())).map((h) => h.id)
  it('follow the filters of the list', () => {
    expect(listed({ state: 'needs-review' })).toEqual(['a', 'b'])
    expect(listed({ state: 'open' })).toEqual(['a', 'b', 'c'])
    expect(listed({ state: 'in-progress' })).toEqual(['c'])
    expect(listed({ overdue: 'yes' })).toEqual(['c'])
    expect(listed({ mine: 'yes' })).toEqual(['a', 'c'])
    expect(listed({ severity: 'high' })).toEqual(['b'])
  })
  it('follow the severity that was clicked', () => expect(listed({}, 3)).toEqual(['b']))
  it('take a host without a team as one without an owner', () => {
    expect(inList(host('d'), null, { page: 'Vulnerabilities', params: { team: 'none' }, number: 1 }, summary())).toBe(true)
  })
})
