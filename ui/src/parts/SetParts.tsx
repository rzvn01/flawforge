import { rich, richMany } from '@/rich'
import { tr } from '@/lang'
import { linkTo, linkToCve } from '@/address'
import { leftFilters, leftWords, type Choice } from '@/many'
import type { SetPreview } from '@/types'
import { levelName, levels, num } from '@/words'

/** What belongs to a choice and is not on its list. It stays open, or keeps its decision. */
export function LeftOut({ left, choice }: { left: SetPreview['leftOut']; choice: Choice }) {
  if (!left.length) return <span data-slot="left-out">{tr('Nothing was left out.')}</span>
  return (
    <span data-slot="left-out">{rich('Left out, and not accepted: {x1}.', { x1: left.map(({ why, count }, i) => {
        const to = leftFilters(why, choice)
        const text = `${num(count)} ${leftWords(why, count)}`
        return (
          <span key={why}>
            {i > 0 && ', '}
            {to ? <a className="underline underline-offset-3 hover:text-action" target="_blank" rel="noreferrer" href={linkTo('Vulnerabilities', to)}>{text}</a> : text}
          </span>
        )
      }) })}</span>
  )
}

/** The CVEs with the highest rating and the hosts with the most findings, by name. */
export function SetCves({ top, more, on, moreHosts }: { top: SetPreview['top']; more: number; on: SetPreview['topHosts']; moreHosts: number }) {
  return (
    <details>
      <summary className="cursor-pointer text-action">{tr('The CVEs with the highest rating, and the hosts with the most')}</summary>
      <div className="grid gap-x-6 gap-y-2 pt-1.5 sm:grid-cols-2">
        <ul>
          {top.map((c) => (
            <li key={c.id} className="flex justify-between gap-3">
              <a className="font-figures underline-offset-3 hover:underline" target="_blank" rel="noreferrer" href={linkToCve(c.id)}>{c.id}</a>
              <span className="text-muted">{levelName(levels.indexOf(c.severity))}, {num(c.hosts)}</span>
            </li>
          ))}
          {more > 0 && <li className="text-muted">{richMany(more, 'and {n} more CVE', 'and {n} more CVEs', {  })}</li>}
        </ul>
        <ul>
          {on.map((h) => (
            <li key={h.id} className="flex justify-between gap-3">
              <span className="min-w-0 wrap-anywhere">{h.name}</span>
              <span className="shrink-0 text-muted">{num(h.count)}</span>
            </li>
          ))}
          {moreHosts > 0 && <li className="text-muted">{rich('and {moreHosts} more', { moreHosts: num(moreHosts) })}</li>}
        </ul>
      </div>
    </details>
  )
}
