// An image across its versions: registry.example.org/shop/web:1.4.1 and :1.4.2 are versions of registry.example.org/shop/web.
import type { Host, ImageVersion, Versions } from './types'
import { num, plural } from './words'

/** The image that all these are versions of, when there is one. */
export function sameImage(hosts: Pick<Host, 'image'>[]) {
  const [name, ...others] = new Set(hosts.map((h) => h.image?.name))
  return others.length ? undefined : name
}
/** Whether lists with the newest versions only leave it out. */
export const isRepeated = ({ image }: Pick<Host, 'image'>) => !!image && (image.older || !!image.as)
/** What a list says about a version that is not simply the newest one. */
export const versionMark = ({ image }: Pick<Host, 'image'>) => (image?.older ? 'older version' : image && !image.newest ? (image.runs ? 'older version, still runs' : 'older version, with findings not confirmed as fixed') : image?.as ? 'same build as another tag' : '')

export function stateOfVersion({ newest, runs, same, unproven }: Pick<ImageVersion, 'newest' | 'runs' | 'same' | 'unproven'>) {
  const states = [newest ? 'Newest' : 'Older', runs && 'runs', same && 'same build', unproven && num(unproven) + ' not confirmed as fixed']
  return states.filter(Boolean).join(', ')
}

/** What the figures count more than once. Empty when there is nothing. */
export const repeatText = ({ again, open, overdue }: Versions) =>
  again ? `Each version of an image counts. ${plural(open, 'open finding')}, ${num(overdue)} past due, ${open === 1 ? 'is' : 'are'} on older versions or on other tags of the same build (${plural(again, 'image')}).` : ''
