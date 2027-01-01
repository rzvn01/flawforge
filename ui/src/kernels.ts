// Several kernels can be installed, and only one of them runs. These are the words for it. FlawForge only shows which
// one runs and where a restart is needed: it never restarts anything.
import { many, tr } from '@/lang'
import type { Installed } from './types'

/** What a version of a kernel package is to the kernel that its host runs. */
export type KernelMark = 'running' | 'not-running' | 'unknown'
export type KernelMarks = Partial<Record<string, KernelMark>>

export const kernelMarkNames: Record<KernelMark, string> = {
  running: tr('the running kernel'),
  'not-running': tr('installed, not the running kernel'),
  unknown: tr('running kernel not known'),
}
export const neverRestarts = tr('FlawForge only shows this. It never restarts anything.')
export const restartNeeded = tr('Restart needed')
export const restartAbout = tr('The fixed kernel is installed, and the host still runs the one before. {neverRestarts}', { neverRestarts })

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
export const runningText = (running: string) => running || tr('not known')

/** What the page of a host says when only a restart removes findings. */
export function restartText({ running, restart }: { running: string; restart: string[] }, kind = 'host') {
  const few = restart.slice(0, 5).join(', ') + (restart.length > 5 ? ' ' + tr('and {x1} more', { x1: restart.length - 5 }) : '')
  return many(restart.length, '{restartNeeded}: the fixed kernel is installed, and this {kind} still runs {x3}. Until a restart, {n} finding stays open: {few}. {neverRestarts}', '{restartNeeded}: the fixed kernel is installed, and this {kind} still runs {x3}. Until a restart, {n} findings stay open: {few}. {neverRestarts}', { restartNeeded, kind: tr(kind), x3: running ? tr('kernel {running}', { running }) : tr('the one before'), few, neverRestarts })
}

/** For the title of a version: " (the running kernel)", and nothing for a package that is no kernel. */
export function markWords(marks: KernelMarks | undefined, p: Pick<Installed, 'pkg' | 'version'>) {
  const mark = markOf(marks, p)
  return mark ? ` (${kernelMarkNames[mark]})` : ''
}
/** Above the list of hosts, when only those are listed that need a restart. */
export const restartListAbout = tr('Hosts where the fixed kernel is installed and the one before still runs. {neverRestarts}', { neverRestarts })
