// Several kernels can be installed, and only one of them runs. These are the words for it. FlawForge only shows which
// one runs and where a restart is needed: it never restarts anything.
import type { Installed } from './types'
import { plural } from './words'

/** What a version of a kernel package is to the kernel that its host runs. */
export type KernelMark = 'running' | 'not-running' | 'unknown'
export type KernelMarks = Partial<Record<string, KernelMark>>

export const kernelMarkNames: Record<KernelMark, string> = {
  running: 'the running kernel',
  'not-running': 'installed, not the running kernel',
  unknown: 'running kernel not known',
}
export const neverRestarts = 'FlawForge only shows this. It never restarts anything.'
export const restartNeeded = 'Restart needed'
export const restartAbout = 'The fixed kernel is installed, and the host still runs the one before. ' + neverRestarts

export const markOf = (marks: KernelMarks | undefined, { pkg, version }: Pick<Installed, 'pkg' | 'version'>) => marks?.[pkg + ' ' + version]

/**
 * One mark for a finding with several versions of a kernel: the one that runs counts first, then what nobody knows.
 * A finding that is only open because the kernel before still runs is about the running kernel.
 */
export function markOfFinding(marks: KernelMarks | undefined, found: Pick<Installed, 'pkg' | 'version'>[] = [], stillRuns = false): KernelMark | undefined {
  if (stillRuns) return 'running'
  const all = found.map((p) => markOf(marks, p))
  return (['running', 'unknown', 'not-running'] as const).find((mark) => all.includes(mark))
}

/** "Running kernel" on the page of a host. */
export const runningText = (running: string) => running || 'not known'

/** What the page of a host says when only a restart removes findings. */
export function restartText({ running, restart }: { running: string; restart: string[] }, kind = 'host') {
  const few = restart.slice(0, 5).join(', ') + (restart.length > 5 ? ` and ${restart.length - 5} more` : '')
  return `${restartNeeded}: the fixed kernel is installed, and this ${kind} still runs ${running ? 'kernel ' + running : 'the one before'}. Until a restart, ${plural(restart.length, 'finding')} ${restart.length === 1 ? 'stays' : 'stay'} open: ${few}. ${neverRestarts}`
}

/** For the title of a version: " (the running kernel)", and nothing for a package that is no kernel. */
export function markWords(marks: KernelMarks | undefined, p: Pick<Installed, 'pkg' | 'version'>) {
  const mark = markOf(marks, p)
  return mark ? ` (${kernelMarkNames[mark]})` : ''
}
/** Above the list of hosts, when only those are listed that need a restart. */
export const restartListAbout = 'Hosts where the fixed kernel is installed and the one before still runs. ' + neverRestarts
