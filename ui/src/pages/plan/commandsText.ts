import type { NotWritten } from '@/types'
import { num, plural } from '@/words'
import { plain } from './planText'

const reasons: Record<string, [string, string, string]> = {
  windows: ['host', 'Windows: the command is not known', 'Windows: the commands are not known'],
  system: ['host', 'a system whose command is not known', 'systems whose command is not known'],
  'host-name': ['host', 'a name that cannot be written safely', 'names that cannot be written safely'],
  'no-package': ['host', 'its package there is not known', 'their packages there are not known'],
  'nothing-left': ['host', 'all it needs is left out for the reasons named here', 'all they need is left out for the reasons named here'],
  'package-name': ['package', 'not a package name that the command can take: update it by hand', 'not package names that the command can take: update them by hand'],
  'version-text': ['package', 'a version that cannot be written safely', 'versions that cannot be written safely'],
  'no-version': ['package', 'no known version that fixes it on some host', 'no known version that fixes them on some host'],
  'not-of-system': ['package', 'its version is not one of a system package, so it can belong to npm, Python or another language', 'their versions are not those of system packages, so they can belong to npm, Python or another language'],
  kernel: ['package', 'a kernel: a newer one has another name', 'kernels: newer ones have other names'],
}

/** What is not in the commands, and why. */
export function leftOutText({ why, count, names }: NotWritten) {
  const [what, one, many] = reasons[why] ?? ['name', why, why]
  const more = count > names.length ? ` and ${num(count - names.length)} more` : ''
  return `Left out, ${plural(count, what)} (${count === 1 ? one : many}): ${names.map(plain).join(', ')}${more}`
}

/** Has the browser save a text as a file. */
export function saveText(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/yaml' }))
  const link = Object.assign(document.createElement('a'), { href: url, download: name })
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}
