// An image across its versions: registry.example.org/shop/web:1.4.1 and :1.4.2 are versions of registry.example.org/shop/web.
import { many, tr } from '@/lang'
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
export const versionMark = ({ image }: Pick<Host, 'image'>) => (image?.older ? tr('older version') : image && !image.newest ? (image.runs ? tr('older version, still runs') : tr('older version, with findings not confirmed as fixed')) : image?.as ? tr('same build as another tag') : '')

export function stateOfVersion({ newest, runs, same, unproven }: Pick<ImageVersion, 'newest' | 'runs' | 'same' | 'unproven'>) {
  const states = [newest ? tr('Newest') : tr('Older'), runs && tr('runs'), same && tr('same build'), unproven && tr('{unproven} not confirmed as fixed', { unproven: num(unproven) })]
  return states.filter(Boolean).join(', ')
}

/** What the figures count more than once. Empty when there is nothing. */
export const repeatText = ({ again, open, overdue }: Versions) =>
  again ? many(open, 'Each version of an image counts. {n} open finding, {overdue} past due, is on older versions or on other tags of the same build ({images}).', 'Each version of an image counts. {n} open findings, {overdue} past due, are on older versions or on other tags of the same build ({images}).', { overdue: num(overdue), images: plural(again, 'image') }) : ''
