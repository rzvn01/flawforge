// What nobody reports any more, although nothing proves that it was fixed.
import { tr } from '@/lang'
import type { Params } from './address'
import { whyText } from './changes'
import type { HostDetail, Summary } from './types'
import { openDecisions } from './decisions'

export const unreportedState = 'no-longer-reported'
/** So much was gone at once that the scanner may have left it out. */
export const tooMuch = 'too-much-gone'

/** The program is missing in the list of its host. The word is from the time when this was only so on Windows. */
export const signedOut = 'only-while-signed-in'
/** The reasons that a list can be narrowed to, in a few words. */
const whyNames: Partial<Record<string, string>> = { [tooMuch]: tr('Gone all at once'), [signedOut]: tr('Program not in the list') }
export const whyTitle = (why?: string) => whyNames[why ?? ''] ?? tr('No longer reported')
export const whyName = (why: string) => whyNames[why] ?? (upperFirst(whyText(why)) || whyTitle())
const upperFirst = (text: string) => text.slice(0, 1).toUpperCase() + text.slice(1)

/** The same words as on the page Scanners. */
export const noListsText = (admin: boolean, why?: string) =>
  why
    ? tr('FlawForge cannot read the installed programs in Wazuh any more, so nothing proves that something was fixed: what is no longer reported stays open. {why}', { why })
    : tr('FlawForge sees no installed programs in Wazuh, so nothing proves that something was fixed: what is no longer reported stays open.{x1}', { x1: admin ? ' ' + tr('Give its user the right to read wazuh-states-inventory-packages-*, then fixes are proven.') : '' })

/** The filters of a list as the server takes them: how it is sorted does not matter. */
export const filtersOf = (params: Params) => new URLSearchParams(Object.entries(params).filter((e): e is [string, string] => !!e[1] && e[0] !== 'sort' && e[0] !== 'direction')).toString()

/** What of a host is open and not reported any more, and how much of that is held because so much was gone at once. */
export function unreportedOn({ cves }: Pick<HostDetail, 'cves'>, data: Pick<Summary, 'states'>) {
  const open = [data.states[0], ...openDecisions]
  const all = cves.filter((c) => c.lost && open.includes(c.state))
  const held = all.filter((c) => c.lost?.why === tooMuch)
  return { all: all.length, held: held.length, by: held[0]?.lost?.by ?? tr('the scanner') }
}
