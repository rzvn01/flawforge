import type { Change, NotFixed } from './types'
import { num } from './words'

/** Why something that nobody reports any more does not count as fixed. */
const reasons: Record<string, string> = {
  ignored: 'the scanner was told to leave it out',
  'same-version': 'the package is there in the same version',
  updated: 'the package was updated, but it is not confirmed that the new version fixes it',
  'perhaps-left-out': 'no longer found in the new version, but nothing shows that the scan looked for all that it did before',
  'no-list-of-all': 'critical, known exploited or unrated, and no longer found in the new version. The last report has no list of all packages, so nothing proves a fix. A report of the same scanner with one helps (Trivy: --list-all-pkgs, OSV-Scanner: --all-packages), or a person who may close it',
  'same-build': 'the image is the same',
  'other-platform': 'the image is for another processor',
  'other-settings': 'the scan looked for other things than before',
  settings: 'the connection reads less than before, so its reports cannot show a fix',
  'before-proof': 'from before the app asked for a proof',
  unproven: 'nothing shows that anything has changed',
  'still-flawed': 'the package is there in another version that has the flaw too',
  unclear: 'it is not known whether the version that is there now has the flaw',
  'older-build': 'what does not have it is older',
  'too-much-gone': 'so much is gone at once that the scanner may have left it out',
  'names-itself': 'only the file itself says what was scanned',
  'other-build': 'that report is about another build',
  'other-machine': 'another machine may answer at this address',
  'port-closed': 'the service in which it was found did not answer, or the report does not say so',
  'check-unknown': 'nothing shows that the scanner still has the check that found it',
  'fewer-rights': 'the scan could see less than before',
  'not-looked': 'the scan did not finish, did not reach the host, or does not say so',
  'no-list': 'there is no list of the packages',
  'no-package': 'the finding does not say in which package it is',
  'package-not-noted':
    'an earlier version of FlawForge did not note its package, or whether it had one. So nothing in the list of this host proves a fix, and someone has to check it',
  'versions-not-noted': 'not all versions that had it were noted, so it is not known whether the installed one is among them',
  'just-missing': 'its earlier version is missing in the list of this host, and has to be for a day before that proves something',
  'only-while-signed-in': 'That does not show that it was removed: Wazuh can lose a part of a list, and it sees programs of a Windows user only while that user is signed in',
  'another-main-version': 'its program is no longer in the list, but another main version of it is',
  'list-in-part': 'the list of installed programs of this host may not be complete, so what is missing in it proves nothing. Someone who has looked at the host can mark it as checked',
  'list-of-wazuh-five': 'Wazuh 5 lists the program differently, not at all, or in several versions, and FlawForge does not count that as a fix yet',
  'not-listed': 'the package is not in the list, which may not have all. Someone who has looked can mark it as checked',
  earlier: 'the report is from before it was missing',
  'old-kernel-runs': 'the fixed kernel is installed, and the host still runs the one before',
  'agent-gone': 'the agent that was reported with it has left its Wazuh server, and only that server could show a fix. The machine goes on at another one',
  'kernel-not-seen': 'the fixed kernel is installed, but FlawForge cannot see whether the host runs it',
  'not-found-again': 'several complete scans over a long time did not find it again',
  'new-version': 'no longer found in the new version, which does not prove a fix',
}

export const whyText = (why?: string) => reasons[why ?? ''] ?? ''

export const foundText = ({ by }: Pick<Change, 'by'>) => (by ? 'found again by ' + by : '')

const notCounted: Partial<Record<Change['kind'], string>> = { 'found-again': 'found again later', 'no-record': 'no record of what was seen' }
/** Why a change is not a fix, in words. */
export const reasonOf = ({ kind, why }: Pick<Change, 'kind' | 'why'>) => notCounted[kind] ?? whyText(why)

/** The fixes that do not count, or nothing. */
export const notFixedText = ({ cameBack, unproven }: NotFixed) =>
  [cameBack && `${num(cameBack)} found again later`, unproven && `${num(unproven)} without a record of what was seen`].filter(Boolean).join(', ')

export function changeName(x: Pick<Change, 'kind' | 'why'>) {
  if (x.kind === 'fixed') return 'Fixed'
  if (x.kind === 'reopened') return 'Reopened'
  if (x.kind === 'restored') return 'Open again'
  if (notCounted[x.kind]) return 'Not counted as fixed'
  return x.why === 'new-version' ? 'Gone with the new version' : 'No longer reported'
}
