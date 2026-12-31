import { describe, expect, it } from 'vitest'
import { isOurs, linkTo, linkToCve, readAddress, readCve, segment, tidy, writeAddress } from './address'

describe('tidy', () => {
  it('leaves out what a list does not know, and nothing else', () => {
    expect(tidy('/vulnerabilities?state=open,whatever&severity=worst&sort=zzz&utm_source=mail&q=a+b&kev=true')).toBe('/vulnerabilities?state=open&q=a+b&kev=yes')
    expect(tidy('/hosts?agent=xx&group=Kiosks&kev=yes')).toBe('/hosts?group=Kiosks')
    expect(tidy('/decisions/expiring?days=x&page=2')).toBe('/decisions/expiring?page=2')
    for (const text of ['/', '/overview', '/vulnerabilities/CVE-2027-1?state=needs-review&level=critical&hosts=all', '/hosts/demo-1?severity=high', '/plan?take=90%25&step=x', '/reports/summary?period=month', '/packages?q=a%26b']) expect(tidy(text)).toBe(text)
  })
})

describe('addresses', () => {
  it('read the page, its filters and the page of the list', () => {
    expect(readAddress('/vulnerabilities?state=needs-review&kev=yes&page=3')).toEqual({ page: 'Vulnerabilities', params: { state: 'needs-review', kev: 'yes' }, number: 3 })
    expect(readAddress('/decisions/my-teams?work=overdue')).toEqual({ page: 'Mine', params: { work: 'overdue' }, number: 1 })
    expect(readAddress('/').page).toBe('Overview')
  })
  it('have an ID or a tab as a part of the path', () => {
    expect(readAddress('/hosts/001@web-1?state=fixed')).toEqual({ page: 'Host', params: { id: '001@web-1', state: 'fixed' }, number: 1 })
    expect(readAddress('/teams/g-ot').params).toEqual({ id: 'g-ot' })
    expect(readAddress('/decisions/many/0a-1')).toEqual({ page: 'Many', params: { id: '0a-1' }, number: 1 })
    expect(readAddress('/decisions/many').page).toBe('Many')
    expect(linkTo('Many', { id: '0a-1' })).toBe('/decisions/many/0a-1')
    expect([isOurs('/decisions/many/0a-1'), isOurs('/decisions/many/a/b')]).toEqual([true, false])
    expect(readAddress('/settings/host-facts').params).toEqual({ tab: 'host-facts' })
    expect(linkTo('Settings', { tab: 'general' })).toBe('/settings')
    expect(linkTo('Teams', { id: 'none' })).toBe('/teams/none')
    // Many proxies refuse an encoded slash.
    for (const id of ['image:registry.example.org/shop/web:3.4', 'app:https://example.org/a~1b?c#d', '~0/', 'a b%']) {
      expect(segment(id)).not.toMatch(/%2F/i)
      expect(readAddress(linkTo('Host', { id })).params.id).toBe(id)
    }
    expect(readAddress('/hosts/image:a%2Fb').params.id).toBe('image:a/b')
    expect(readAddress('/hosts/%zz').params.id).toBe('%zz')
  })
  it('take a page number that makes no sense as the first page', () => {
    for (const page of ['0', '-2', 'x', '']) expect(readAddress('/hosts?page=' + page).number).toBe(1)
  })
  it('write what they read', () => {
    for (const text of [
      '/vulnerabilities?q=a%26b+c&page=2', '/vulnerabilities?severity=critical,high', '/vulnerabilities?host=001%40web', '/hosts?agent=no-data&page=3', '/hosts/image:a~1b:1?page=2', '/hosts/001@web?state=false-positive',
      '/scanners/reports?scanner=Trivy&old=yes', '/decisions?history=yes', '/decisions/approvals?approvable=yes', '/decisions/my-teams?work=overdue', '/teams/g-ot', '/settings/access', '/plan?take=75%25&kind=image', '/reports/summary?period=month&team=none',
    ])
      expect(writeAddress(readAddress(text))).toBe(text)
  })
  it('keep the open CVE apart from the filters', () => {
    const text = '/vulnerabilities/CVE-2027-1?state=open&page=2&level=high&hosts=all'
    expect(readAddress(text)).toEqual({ page: 'Vulnerabilities', params: { state: 'open' }, number: 2 })
    expect(readCve(text)).toEqual({ id: 'CVE-2027-1', severity: 3, all: true })
    expect(writeAddress(readAddress(text), readCve(text))).toBe(text)
    expect(linkToCve('CVE-2027-1')).toBe('/vulnerabilities/CVE-2027-1')
    // Over another page it is a parameter.
    expect(readCve('/hosts?cve=CVE-2027-1&level=x')).toEqual({ id: 'CVE-2027-1', severity: null, all: false })
    expect(writeAddress(readAddress('/hosts/a'), { id: 'CVE-2027-1', severity: 4, all: false })).toBe('/hosts/a?cve=CVE-2027-1&level=critical')
    expect(readCve('/vulnerabilities?state=open')).toBeNull()
    expect(readCve('/hosts/a')).toBeNull()
  })
  it('leave out filters that are empty, and words that nobody knows', () => {
    expect(linkTo('Vulnerabilities', { state: '', team: undefined })).toBe('/vulnerabilities')
    expect(readAddress('/vulnerabilities?state=needs-review,nonsense&severity=worst').params).toEqual({ state: 'needs-review' })
  })
  it('are ours only when there is such a page', () => {
    for (const path of ['/', '/hosts', '/hosts/a', '/settings/access', '/vulnerabilities/CVE-1']) expect(isOurs(path)).toBe(true)
    for (const path of ['/logout', '/api/v1/hosts', '/hosts/a/b', '/settings/x', '/licenses.txt']) expect(isOurs(path)).toBe(false)
  })
})
