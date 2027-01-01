import { tr } from '@/lang'
import { notify, report } from '@/messages'
import { Button } from '@/parts/ui/button'

/** A password or token that the server will not show again. */
export const ShownOnce = ({ name, secret, note }: { name: string; secret: string; note: string }) => (
  <div role="status" data-slot="shown-once" className="mb-3 flex flex-wrap items-center gap-3 rounded-control border border-line-strong bg-raised px-3 py-2.5">
    <strong className="font-semibold">{name}</strong>
    <code className="rounded-control bg-pane px-2 py-1 select-all">{secret}</code>
    <Button size="small" onClick={() => void navigator.clipboard.writeText(secret).then(() => notify(tr('Copied')), report)}>
      {tr('Copy')}
    </Button>
    <small className="basis-full text-[13px] text-muted">{note}</small>
  </div>
)
