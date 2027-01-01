// Cells that more than one table shows.
import { tr } from '@/lang'
import { rich } from '@/rich'
import { hasNumber, noNumber } from '@/noCve'
import type { ComponentProps } from 'react'
import { cn } from '@/lib/cn'
import { openCve, useData } from '@/queries'
import { aScanner, kindNames, kindsText } from '@/scanners'
import { linkToCve } from '@/address'
import type { AssetKind, Day, Kinds, Level, PackageRow, Rated } from '@/types'
import { levelName, nameOf, num, plural, scoreText, severityOf, shortDate, shortName } from '@/words'
import { windowsUpdateText } from '@/windowsUpdate'
import { Cell, isPlain, Tail } from './ui/table'

const address = /[-_. ]?\d{1,3}(?:\.\d{1,3}){3}$/
/** How wide digits, dots and the rest of an address are, in the width of a "0", and never too little. */
function widthOf(end: string) {
  const narrow = end.replace(/[^. ]/g, '').length
  return narrow * 0.43 + (end.length - narrow) * 1.03
}
/**
 * A host name that has no room is cut before the address at its end, because the address tells such hosts apart. What
 * is around it takes the class below, or its own "…" would lie over the address.
 */
export function HostName({ name: full, title = full }: { name: string; title?: string }) {
  const name = shortName(full)
  const slash = name.lastIndexOf('/')
  // Images: the version tells them apart, so the registry in front gives way first and then the name. A long version is
  // cut at its beginning, because builds differ at the end. A digest is too long for that.
  if (slash > 0) {
    const colon = name.indexOf(':', slash)
    const tag = colon > 0 && !name.includes('@', slash) ? colon : name.length
    return (
      <span className="inline-flex max-w-full min-w-0 align-bottom whitespace-nowrap" title={title}>
        <span data-cut title={title} className="min-w-0 shrink-[9999] truncate">{name.slice(0, slash)}</span>
        <span data-cut title={title} className="min-w-0 shrink truncate">{name.slice(slash, tag)}</span>
        {tag < name.length && (
          <span data-cut title={title} dir="rtl" className="max-w-[65%] shrink-0 truncate">
            <bdi dir="ltr">{name.slice(tag)}</bdi>
          </span>
        )}
      </span>
    )
  }
  const end = address.exec(name)?.[0] ?? ''
  return (
    <span className="whitespace-nowrap" title={title}>
      <span data-cut title={title} className="inline-block truncate align-bottom" style={{ maxWidth: end ? `calc(100% - ${widthOf(end).toFixed(2)}ch)` : '100%' }}>
        {name.slice(0, name.length - end.length)}
      </span>
      {end}
      {/* Room for what the width above is too large, or a name that fits would be cut. */}
      {end && <span aria-hidden="true" className="inline-block w-[1ch]" />}
    </span>
  )
}

export const aroundHostName = 'overflow-hidden text-clip'

/** What is not a host says so in front of its name. */
export const KindTag = ({ kind }: { kind?: AssetKind }) =>
  kind && kind !== 'host' ? (
    <span data-slot="kind" className="mr-1.5 inline-block shrink-0 rounded-xs border border-line-strong px-1 align-[1px] font-text text-[11px] leading-4 font-medium text-muted">{kindNames[kind][0]}</span>
  ) : null
/** Who has found it, in a column of its own. It is there only where several scanners report. */
export const scannerHead = 'w-40 max-desk:hidden'
export const ScannerCell = ({ names = [], className }: { names?: string[]; className?: string }) => <Cell data-slot="found-by" className={cn('text-muted max-desk:hidden', className)} title={names.join(', ') || undefined}>{names.length ? names.join(', ') : '–'}</Cell>

export const KevTag = ({ children = 'KEV' }: { children?: string }) => (
  <span data-slot="kev" className="ml-1 rounded-xs border border-line-strong px-1 align-[1px] sm:ml-2 sm:px-1.5 text-[11px] leading-4 font-medium text-muted" title={tr('On a list of known exploited vulnerabilities')}>
    {children}
  </span>
)
/** Beside a CVE that somebody rated higher than the scanners do. */
export const RatedTag = ({ level }: { level?: Level }) =>
  level ? (
    <span data-slot="rated" className="ml-1 rounded-xs border border-line-strong px-1 align-[1px] sm:ml-2 sm:px-1.5 text-[11px] leading-4 font-medium whitespace-nowrap text-muted" title={tr('Custom rating: {level}. It is higher than the rating of the scanner, and the deadline follows it.', { level: nameOf(level) })}>
      {tr('Rated')}
    </span>
  ) : null
/** Beside the name of a flaw that has no CVE number yet. */
export const NoCveTag = ({ id }: { id: string }) =>
  hasNumber(id) ? null : (
    <span data-slot="no-cve" className="ml-1 rounded-xs border border-dashed border-line-strong px-1 align-[1px] sm:ml-2 sm:px-1.5 text-[11px] leading-4 font-medium whitespace-nowrap text-muted" title={noNumber}>
      {tr('No CVE')}
    </span>
  )
const tones = ['bg-unknown', 'bg-low', 'bg-medium', 'bg-high', 'bg-critical']
/** The severity as a word. */
export function Severity({ of }: { of: Pick<Rated, 'severity'> }) {
  const severity = severityOf(of)
  return (
    <span className="inline-flex items-center gap-2">
      <i aria-hidden="true" data-slot="dot" className={cn('size-2 rounded-full', tones[severity])} />
      {levelName(severity)}
    </span>
  )
}
export const Score = ({ of }: { of: Rated }) => <span>{scoreText(of)}</span>
/** Opens a CVE over the page. In another tab it lies over the list of vulnerabilities. */
export const CveLink = ({ id, severity = null, children, ...rest }: { id: string; severity?: number | null } & Omit<ComponentProps<'a'>, 'id'>) => (
  <a
    {...rest}
    href={linkToCve(id, severity)}
    onClick={(e) => {
      if (!isPlain(e)) return
      e.preventDefault()
      void openCve(id, severity)
    }}
  >
    {children}
  </a>
)

/**
 * How many hosts a row counts. When filters or decisions leave some out it says of how many, because the same CVE has
 * another number elsewhere. A phone has no room for that; there it is in the panel of the CVE.
 */
export function HostsCell({ n, all, kinds }: { n: number; all: number; kinds?: Kinds }) {
  const what = kinds?.image || kinds?.app ? kindsText(kinds) : plural(n, 'host')
  return (
    <Cell numeric data-slot="host-count" title={n < all ? tr('{what} here, {all} have it in all', { what, all: num(all) }) : what}>
      {num(n)}
      {n < all && <small className="text-xs text-muted max-sm:sr-only">{' '}{rich('of {all}', { all: num(all) })}</small>}
    </Cell>
  )
}

/** The width of the column for DueCell, with a count behind the day or with "Past due" only. */
export const dueHead = 'w-31 max-sm:hidden wide:w-56'
export const dueHeadShort = 'w-31 max-sm:hidden wide:w-46'
/** A due day where nothing beside it says that it is past. */
export const DueDay = ({ due, late }: { due: Day; late: boolean }) => (
  <span data-late={late || undefined} className={late ? 'text-late' : undefined}>
    {late && <span className="sr-only">{tr('Past due')}{' '}</span>}
    {shortDate(due)}
  </span>
)
/** The day, and behind it how many findings are past it; the days stay in line either way. `overdue` is true for a row that is one finding. */
export function DueCell({ due, overdue, className }: { due?: Day | null; overdue?: number | boolean | null; className?: string }) {
  return (
    <Cell numeric data-slot="due" className={cn('max-sm:hidden', className)}>
      {due ? <span data-late={overdue ? true : undefined} className={overdue ? 'text-late' : undefined}>{shortDate(due)}</span> : '–'}
      <Tail className={cn('text-late', typeof overdue === 'boolean' && 'w-14')}>{overdue ? (overdue === true ? tr('Past due') : tr('{overdue} past due', { overdue: num(overdue) })) : null}</Tail>
    </Cell>
  )
}

/** What an update to the shown version does. */
type Fixing = Pick<PackageRow, 'fixVersions' | 'fixed' | 'cves'>
const fixShare = ({ fixed, cves }: Fixing) => (fixed < cves ? tr('fixes {fixed} of {cves} CVEs', { fixed: num(fixed), cves: num(cves) }) : cves === 1 ? tr('fixes 1 CVE') : tr('fixes {cves} CVEs', { cves: num(cves) }))
/** The versions to update to, per operating system. Package managers write "0:" in front of most; it says nothing to the reader. */
export const releasesOf = ({ fixVersions }: Pick<PackageRow, 'fixVersions'>) => Object.entries(fixVersions ?? {}).map(([os, version]) => ({ os: os || tr('Any'), version: version.replace(/^0:/, '') }))
/** The same in one line, for a phone. */
export function fixLine(row: PackageRow) {
  const [first, ...others] = releasesOf(row)
  if (!first) return tr('Unknown')
  return `${others.every((r) => r.version === first.version) ? first.version : tr('Depends on the OS')} ${fixShare(row)}`
}
/** The version to update a package to. The same package can have another fixed version per operating system. */
export function FixVersion({ row, className, updates }: { row: Fixing; className?: string; updates?: Record<string, string> }) {
  const releases = releasesOf(row)
  const from = aScanner(useData())
  const noFix = from === 'a scanner' ? tr('No scanner gives an exact fixed version') : tr('{from} gives no exact fixed version', { from })
  const [first] = releases
  if (!first)
    return (
      <Cell className={cn('text-muted', className)} title={noFix}>
        {tr('Unknown')}
      </Cell>
    )
  const share = fixShare(row)
  const known = tr('This version or a newer one {share}.{x2}', { share, x2: row.fixed < row.cves ? ' ' + tr('{noFix} for the others.', { noFix }) : '' })
  // The same version on every release is one answer, not "depends".
  const same = releases.every((r) => r.version === first.version)
  // The update of Windows that brings the build, where the list of Windows updates says something about it.
  const update = (os: string) => (updates && os in updates ? windowsUpdateText(updates[os] ?? '') : '')
  const one = same && releases.every((r) => update(r.os) === update(first.os)) ? update(first.os) : ''
  return (
    <Cell className={className} title={(same && !one ? '' : releases.map((r) => r.os + ': ' + r.version + (update(r.os) && ', ' + update(r.os))).join('; ') + '. ') + known}>
      {same ? <span className="font-figures">{first.version}</span> : tr('Depends on the OS')}
      {one && <span className="ml-2">{one}</span>}
      <small className="ml-2 text-xs text-muted max-wide:sr-only">{share}</small>
    </Cell>
  )
}
