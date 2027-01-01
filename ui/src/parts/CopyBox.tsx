import { tr } from '@/lang'
import { Copy } from 'lucide-react'
import { notify, report } from '@/messages'
import { Button } from './ui/button'

/** A command to copy. It breaks into lines, so that nothing of it is hidden. */
export const CopyBox = ({ text, name }: { text: string; name: string }) => (
  <div data-slot="command" className="flex items-start gap-2 rounded-control border bg-raised p-2">
    <code className="min-w-0 flex-1 py-1 text-[13px] leading-5 wrap-anywhere whitespace-pre-wrap">{text}</code>
    <Button size="small" className="bg-pane" aria-label={tr('Copy {name}', { name })} onClick={() => void navigator.clipboard.writeText(text).then(() => notify(tr('Copied')), report)}>
      <Copy />
      {tr('Copy')}
    </Button>
  </div>
)
