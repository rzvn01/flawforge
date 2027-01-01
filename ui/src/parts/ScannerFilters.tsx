import { tr } from '@/lang'
import type { Params } from '@/address'
import { useShown } from '@/navigation'
import { useData } from '@/queries'
import { hasSeveral, kindNames, kindsOf } from '@/scanners'
import { BarFilter } from '@/pages/vulnerabilities/BarFilter'
import { KindSelect } from './lists'

/** Leaves out versions of images that a newer one has replaced. */
export function VersionFilter({ images = true }: { /** Whether the list can have images. */ images?: boolean }) {
  const again = !!useData().versions?.again
  const unusable = !images ? tr('Only images have versions') : !again && tr('No image is there in more than one version')
  return <BarFilter name="versions" label={tr('Versions of images')} first={tr('All versions of images')} options={unusable ? [] : [['newest', tr('Newest versions only')]]} unusable={unusable} />
}

/** Which scanner found it and whether it is a host, an image or an app. A filter with nothing to choose is disabled, and a link that
 * sets it, from a time when there was a choice, opens the whole list. */
export function ScannerFilters() {
  const data = useData()
  const scanners = hasSeveral(data) ? data.scanners : []
  const kinds = kindsOf(data.kinds)
  const choices = kinds.length > 1 ? kinds : []
  const { kind } = useShown().params
  return (
    <>
      <BarFilter name="scanner" label={tr('Scanner')} first={tr('All scanners')} options={scanners.map((name) => [name, name] as const)} unusable={!scanners.length && tr('All findings are from one scanner')} />
      <KindSelect options={choices.map((kind) => [kind, kindNames[kind][1]] as const)} unusable={!choices.length && tr('All of them are of one kind')} />
      <VersionFilter images={!!data.kinds.image && (!kind || kind === 'image')} />
    </>
  )
}
/** The part of an address that keeps these filters when a row leads to another list. */
export const scannerParams = ({ scanner, kind, versions }: Params): Params => ({ ...(scanner && { scanner }), ...(kind && { kind }), ...(versions && { versions }) })
