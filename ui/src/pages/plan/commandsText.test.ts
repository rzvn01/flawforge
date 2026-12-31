import { expect, test } from 'vitest'
import { leftOutText } from './commandsText'

test('what is left out is counted, named and explained', () => {
  expect(leftOutText({ why: 'package-name', count: 3, names: ['a b', 'x$(y)'] })).toBe('Left out, 3 packages (not package names that the command can take: update them by hand): a b, x$(y) and 1 more')
  expect(leftOutText({ why: 'windows', count: 1, names: ['pc-1'] })).toBe('Left out, 1 host (Windows: the command is not known): pc-1')
  expect(leftOutText({ why: 'no-package', count: 2, names: ['a', 'b'] })).toBe('Left out, 2 hosts (their packages there are not known): a, b')
})
