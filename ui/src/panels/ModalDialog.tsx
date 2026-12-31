import { useStore } from '@/lib/store'
import { cn } from '@/lib/cn'
import { report } from '@/messages'
import { mayCloseDialog } from '@/navigation'
import { closeDialog, dialog, filledIn, type DialogContent } from '@/panels'
import { Dialog } from '@/parts/ui/dialog'
import type { SyntheticEvent } from 'react'
import { AssetDialog } from './AssetDialog'
import { BulkDialog } from './BulkDialog'
import { TeamDialog } from './TeamDialog'
import { UserTeamsDialog } from './UserTeamsDialog'
import { ChangeDialog } from './ChangeDialog'
import { CheckDialog } from './CheckDialog'
import { ConnectionDialog } from './ConnectionDialog'
import { EndSetDialog } from './EndSetDialog'
import { FindDialog } from './FindDialog'
import { LostDialog } from './LostDialog'
import { ManyDialog } from './ManyDialog'
import { MarkDialog } from './MarkDialog'
import { ReviewDialog } from './ReviewDialog'
import { RefuseDialog, RequestDialog } from './RequestDialog'
import { RevokeDialog } from './RevokeDialog'
import { TicketDialog } from './TicketDialog'
import { VexDialog } from './VexDialog'

/** Escape asks before something filled in is lost, like Back. */
function pressEscape(e: SyntheticEvent<HTMLDialogElement>) {
  if (e.target !== e.currentTarget || !filledIn.get()) return
  e.preventDefault()
  void mayCloseDialog().then((yes) => yes && closeDialog(), report)
}

/** The one dialog above the page or above the CVE panel. It is named by the heading of what is in it. */
export function ModalDialog() {
  const content = useStore(dialog)
  return (
    content && (
      <Dialog id="modal" aria-labelledby="modal-title" className={cn('rounded-control', (content.kind === 'check' || content.kind === 'vex' || content.kind === 'find') && 'max-w-[760px]')} onClose={closeDialog} onCancel={pressEscape}>
        <Content content={content} />
      </Dialog>
    )
  )
}
function Content({ content }: { content: DialogContent }) {
  switch (content.kind) {
    case 'review':
      return <ReviewDialog review={content} />
    case 'change':
      return <ChangeDialog {...content} />
    case 'revoke':
      return <RevokeDialog {...content} />
    case 'bulk':
      return <BulkDialog {...content} />
    case 'userteams':
      return <UserTeamsDialog {...content} />
    case 'team':
      return <TeamDialog {...content} />
    case 'mark':
      return <MarkDialog {...content} />
    case 'lost':
      return <LostDialog {...content} />
    case 'many':
      return <ManyDialog {...content} />
    case 'endset':
      return <EndSetDialog {...content} />
    case 'asset':
      return <AssetDialog {...content} />
    case 'connection':
      return <ConnectionDialog {...content} />
    case 'find':
      return <FindDialog {...content} />
    case 'vex':
      return <VexDialog />
    case 'ticket':
      return <TicketDialog {...content} />
    case 'check':
      return <CheckDialog {...content} />
    case 'request':
      return <RequestDialog {...content} />
    case 'refuse':
      return <RefuseDialog {...content} />
  }
}
