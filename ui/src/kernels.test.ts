import { expect, test } from 'vitest'
import { kernelMarkNames, markOf, markOfFinding, restartText, runningText } from './kernels'

const old = { pkg: 'kernel-core', version: '5.14.0-687.65.1.el9_8' }
const next = { pkg: 'kernel-core', version: '5.14.0-741.29.1.el9_9' }

test('each version of a kernel has its own mark', () => {
  const marks = { [old.pkg + ' ' + old.version]: 'running', [next.pkg + ' ' + next.version]: 'not-running' } as const
  expect(markOf(marks, old)).toBe('running')
  expect(markOf(marks, next)).toBe('not-running')
  expect(markOf(marks, { pkg: 'openssl', version: '3' })).toBeUndefined()
  expect(markOf(undefined, old)).toBeUndefined()
})
test('a finding in several installed kernels is about the one that runs', () => {
  const key = (p: typeof old) => p.pkg + ' ' + p.version
  expect(markOfFinding({ [key(old)]: 'running', [key(next)]: 'not-running' }, [next, old])).toBe('running')
  expect(markOfFinding({ [key(old)]: 'not-running', [key(next)]: 'not-running' }, [old, next])).toBe('not-running')
  expect(markOfFinding({ [key(old)]: 'not-running', [key(next)]: 'unknown' }, [old, next])).toBe('unknown')
})
test('no kernel, or no answer of the scanner yet: no mark', () => {
  expect(markOfFinding({}, [{ pkg: 'openssl', version: '3' }])).toBeUndefined()
  expect(markOfFinding(undefined, undefined)).toBeUndefined()
})
test('a finding that waits for the restart is about the running kernel', () => {
  expect(markOfFinding(undefined, undefined, true)).toBe('running')
})
test('the words of the marks', () => {
  expect(kernelMarkNames.running).toBe('the running kernel')
  expect(kernelMarkNames['not-running']).toBe('installed, not the running kernel')
  expect(kernelMarkNames.unknown).toContain('not known')
  expect(runningText('')).toBe('not known')
  expect(runningText('6.1.0-50-amd64')).toBe('6.1.0-50-amd64')
})
test('the page says that it only shows the restart', () => {
  const text = restartText({ running: '6.1.0-50-amd64', restart: ['CVE-1', 'CVE-2', 'CVE-3', 'CVE-4', 'CVE-5', 'CVE-6', 'CVE-7'] })
  expect(text).toContain('still runs kernel 6.1.0-50-amd64')
  expect(text).toContain('7 findings stay open: CVE-1, CVE-2, CVE-3, CVE-4, CVE-5 and 2 more.')
  expect(text).toContain('It never restarts anything.')
  expect(restartText({ running: '', restart: ['CVE-1'] })).toContain('still runs the one before. Until a restart, 1 finding stays open: CVE-1.')
})
