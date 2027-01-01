import { tr } from '@/lang'
import type { Change, NotFixed } from './types'
import { num } from './words'

/** Why something that nobody reports any more does not count as fixed. */
const reasons: Record<string, string> = {
  ignored: tr('the scanner was told to leave it out'),
  'same-version': tr('the package is there in the same version'),
  updated: tr('the package was updated, but it is not confirmed that the new version fixes it'),
  'perhaps-left-out': tr('no longer found in the new version, but nothing shows that the scan looked for all that it did before'),
  'no-list-of-all': tr('critical, known exploited or unrated, and no longer found in the new version. The last report has no list of all packages, so nothing proves a fix. A report of the same scanner with one helps (Trivy: --list-all-pkgs, OSV-Scanner: --all-packages), or a person who may close it'),
  'same-build': tr('the image is the same'),
  'other-platform': tr('the image is for another processor'),
  'other-settings': tr('the scan looked for other things than before'),
  settings: tr('the connection reads less than before, so its reports cannot show a fix'),
  'before-proof': tr('from before the app asked for a proof'),
  unproven: tr('nothing shows that anything has changed'),
  'still-flawed': tr('the package is there in another version that has the flaw too'),
  unclear: tr('it is not known whether the version that is there now has the flaw'),
  'older-build': tr('what does not have it is older'),
  'too-much-gone': tr('so much is gone at once that the scanner may have left it out'),
  'names-itself': tr('only the file itself says what was scanned'),
  'other-build': tr('that report is about another build'),
  'other-machine': tr('another machine may answer at this address'),
  'port-closed': tr('the service in which it was found did not answer, or the report does not say so'),
  'check-unknown': tr('nothing shows that the scanner still has the check that found it'),
  'fewer-rights': tr('the scan could see less than before'),
  'not-looked': tr('the scan did not finish, did not reach the host, or does not say so'),
  'no-list': tr('there is no list of the packages'),
  'no-package': tr('the finding does not say in which package it is'),
  'package-not-noted':
    tr('an earlier version of FlawForge did not note its package, or whether it had one. So nothing in the list of this host proves a fix, and someone has to check it'),
  'versions-not-noted': tr('not all versions that had it were noted, so it is not known whether the installed one is among them'),
  'just-missing': tr('its earlier version is missing in the list of this host, and has to be for a day before that proves something'),
  'only-while-signed-in': tr('That does not show that it was removed: Wazuh can lose a part of a list, and it sees programs of a Windows user only while that user is signed in'),
  'another-main-version': tr('its program is no longer in the list, but another main version of it is'),
  'list-in-part': tr('the list of installed programs of this host may not be complete, so what is missing in it proves nothing. Someone who has looked at the host can mark it as checked'),
  'list-of-wazuh-five': tr('Wazuh 5 lists the program differently, not at all, or in several versions, and FlawForge does not count that as a fix yet'),
  'not-listed': tr('the package is not in the list, which may not have all. Someone who has looked can mark it as checked'),
  earlier: tr('the report is from before it was missing'),
  'old-kernel-runs': tr('the fixed kernel is installed, and the host still runs the one before'),
  'agent-gone': tr('the agent that was reported with it has left its Wazuh server, and only that server could show a fix. The machine goes on at another one'),
  'kernel-not-seen': tr('the fixed kernel is installed, but FlawForge cannot see whether the host runs it'),
  'not-found-again': tr('several complete scans over a long time did not find it again'),
  'new-version': tr('no longer found in the new version, which does not prove a fix'),
}

export const whyText = (why?: string) => reasons[why ?? ''] ?? ''

export const foundText = ({ by }: Pick<Change, 'by'>) => (by ? tr('found again by {by}', { by }) : '')

const notCounted: Partial<Record<Change['kind'], string>> = { 'found-again': tr('found again later'), 'no-record': tr('no record of what was seen') }
/** Why a change is not a fix, in words. */
export const reasonOf = ({ kind, why }: Pick<Change, 'kind' | 'why'>) => notCounted[kind] ?? whyText(why)

/** The fixes that do not count, or nothing. */
export const notFixedText = ({ cameBack, unproven }: NotFixed) =>
  [cameBack && tr('{cameBack} found again later', { cameBack: num(cameBack) }), unproven && tr('{unproven} without a record of what was seen', { unproven: num(unproven) })].filter(Boolean).join(', ')

export function changeName(x: Pick<Change, 'kind' | 'why'>) {
  if (x.kind === 'fixed') return tr('Fixed')
  if (x.kind === 'reopened') return tr('Reopened')
  if (x.kind === 'restored') return tr('Open again')
  if (notCounted[x.kind]) return tr('Not counted as fixed')
  return x.why === 'new-version' ? tr('Gone with the new version') : tr('No longer reported')
}
