import { tr } from '@/lang'
import type { NotWritten } from '@/types'
import { num, plural } from '@/words'
import { plain } from './planText'

const reasons: Record<string, [string, string, string]> = {
  windows: ['host', tr('Windows: the command is not known'), tr('Windows: the commands are not known')],
  system: ['host', tr('a system whose command is not known'), tr('systems whose command is not known')],
  'host-name': ['host', tr('a name that cannot be written safely'), tr('names that cannot be written safely')],
  'no-package': ['host', tr('its package there is not known'), tr('their packages there are not known')],
  'nothing-left': ['host', tr('all it needs is left out for the reasons named here'), tr('all they need is left out for the reasons named here')],
  'package-name': ['package', tr('not a package name that the command can take: update it by hand'), tr('not package names that the command can take: update them by hand')],
  'version-text': ['package', tr('a version that cannot be written safely'), tr('versions that cannot be written safely')],
  'no-version': ['package', tr('no known version that fixes it on some host'), tr('no known version that fixes them on some host')],
  'not-of-system': ['package', tr('its version is not one of a system package, so it can belong to npm, Python or another language'), tr('their versions are not those of system packages, so they can belong to npm, Python or another language')],
  kernel: ['package', tr('a kernel: a newer one has another name'), tr('kernels: newer ones have other names')],
}

/** What is not in the commands, and why. */
export function leftOutText({ why, count, names }: NotWritten) {
  const [what, one, many] = reasons[why] ?? ['name', why, why]
  const more = count > names.length ? ' ' + tr('and {x1} more', { x1: num(count - names.length) }) : ''
  return tr('Left out, {count} ({x2}): {x3}{more}', { count: plural(count, what), x2: count === 1 ? one : many, x3: names.map(plain).join(', '), more })
}

/** Has the browser save a text as a file. */
export function saveText(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/yaml' }))
  const link = Object.assign(document.createElement('a'), { href: url, download: name })
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}
