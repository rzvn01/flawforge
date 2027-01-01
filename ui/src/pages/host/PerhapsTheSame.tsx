import { tr } from '@/lang'
import { rich } from '@/rich'
import { useMutation } from '@tanstack/react-query'
import * as api from '@/api'
import { linkTo } from '@/address'
import { go } from '@/navigation'
import { Button } from '@/parts/ui/button'
import { whyNotAdmin } from '@/parts/whyOff'
import { refreshAndTell, useData } from '@/queries'
import type { Double, HostDetail } from '@/types'
import { messageOf } from '@/words'

const listed = (list: string[]) => list.slice(0, 3).join(', ') + (list.length > 3 ? ' ' + tr('and {x1} more', { x1: list.length - 3 }) : '')

/** What is the same about the two, and what is not: first what is said about this one. */
function contradicts({ why, joined }: Double, mine: string[], other: string[]) {
  const [one, two] = joined ? [tr('the report'), tr('the rest')] : [tr('this one'), tr('the other')]
  return why === 'address' ? tr('The name is the same, but {one} has the address {mine} and {two} {other}.', { one, mine: listed(mine), two, other: listed(other) }) : tr('The address is the same, but {one} has the name {mine} and {two} {other}.', { one, mine: listed(mine), two, other: listed(other) })
}

/** Hosts that may be the same machine. FlawForge does not join them by itself, because something contradicts. */
export function PerhapsTheSame({ host }: { host: HostDetail }) {
  return host.perhaps?.map((x) => <Question key={x.assets.join()} host={host} about={x} />)
}

function Question({ host, about: x }: { host: HostDetail; about: Double }) {
  const off = whyNotAdmin(useData(), tr('answer this'))
  const answer = useMutation({
    mutationKey: ['decision'],
    mutationFn: async (same: boolean) => {
      for (const id of x.assets) await (same ? api.joinAsset(id, x.other) : api.separateAsset(id))
    },
    onSuccess: async (_, same) => {
      // The host of the reports is gone then, and so is its page.
      if (same && !x.joined && host.id === x.host) go('Host', { id: x.other })
      await refreshAndTell(same ? (x.joined ? tr('Noted: they are the same') : tr('Joined')) : x.joined ? tr('Separated') : tr('Noted: they are two hosts'))
    },
  })
  const own = host.id === x.host
  const [id, name] = own ? [x.other, x.otherName] : [x.host, x.name]
  const but = own ? contradicts(x, x.here, x.there) : contradicts(x, x.there, x.here)
  return (
    <div data-slot="perhaps-the-same" className="flex flex-wrap items-center gap-x-4 gap-y-2 border-t bg-warn-soft px-(--edge) py-2 text-warn">
      <p className="min-w-0 flex-[1_1_320px] wrap-anywhere">
        {x.joined ? (
          <>{rich('An earlier version joined the report about {name} with this host, and they may be two machines. {but} Decisions about this host count for both.', { name: x.name, but })}</>
        ) : (
          <>{rich('This may be the same machine as {a}. {but} Until an administrator joins them, they are two hosts, each with its own findings and decisions.', { a: <a className="font-semibold underline" href={linkTo('Host', { id })}>{name}</a>, but })}</>
        )}
      </p>
      <span className="flex flex-wrap gap-2">
        <Button size="small" data-action="same" disabled={!!off || answer.isPending} title={off} onClick={() => answer.mutate(true)}>{x.joined ? tr('They are the same') : tr('Join them')}</Button>
        <Button size="small" data-action="two" disabled={!!off || answer.isPending} title={off} onClick={() => answer.mutate(false)}>{x.joined ? tr('Separate them') : tr('They are two')}</Button>
      </span>
      {answer.error && <p role="alert" className="basis-full text-late">{messageOf(answer.error)}</p>}
    </div>
  )
}
