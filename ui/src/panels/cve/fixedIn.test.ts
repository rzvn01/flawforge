import { expect, it } from 'vitest'
import type { Installed } from '@/types'
import { fixedIn } from './fixedIn'

/** One host for each version. */
function versions(n: number) {
  const hosts = Array.from({ length: n }, (_, i) => ({ id: 'h' + i }))
  const installed: Record<string, Installed[]> = {}
  hosts.forEach((h, i) => (installed[h.id] = [{ pkg: 'openssl', version: '1.0', scanner: 'Wazuh', fix: { version: '3.' + i, exact: true } }]))
  return fixedIn(hosts, installed)
}

it('names three fixed versions and says how many more there are', () => {
  expect(versions(0)).toBe('')
  expect(versions(3)).toBe('openssl 3.0; openssl 3.1; openssl 3.2')
  expect(versions(4)).toBe('openssl 3.0; openssl 3.1; openssl 3.2 and 1 more')
  expect(versions(20)).toBe('openssl 3.0; openssl 3.1; openssl 3.2 and 17 more')
})
it('names the update of a Windows build only where the list of Windows updates says something', () => {
  const one = (windowsUpdate?: string) => fixedIn([{ id: 'h' }], { h: [{ pkg: 'Windows 10', version: '10.0.19045.9000', scanner: 'Wazuh', fix: { version: '10.0.19045.9001', exact: true }, windowsUpdate }] })
  expect(one()).toBe('Windows 10 10.0.19045.9001')
  expect(one('9000001')).toBe('Windows 10 10.0.19045.9001 (KB9000001 or a later cumulative update)')
  expect(one('')).toBe('Windows 10 10.0.19045.9001 (the update is not known)')
  expect(one('<b>1</b>')).toBe('Windows 10 10.0.19045.9001 (the update is not known)')
})
