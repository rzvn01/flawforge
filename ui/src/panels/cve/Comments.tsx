import { rich } from '@/rich'
import { tr } from '@/lang'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useState, type SyntheticEvent } from 'react'
import * as api from '@/api'
import { ask, report } from '@/messages'
import { Button } from '@/parts/ui/button'
import { ErrorText, OffFields, Textarea } from '@/parts/ui/form'
import { whyNotAnalyst } from '@/parts/whyOff'
import { client, commentsQuery, isSending, keepKeyboard, useData } from '@/queries'
import { messageOf, momentWithYear, personOf } from '@/words'
import { More, Quiet } from '@/parts/More'
import { NotLoaded } from './NotLoaded'

/** A discussion that stays when decisions change. */
export function Comments({ id }: { id: string }) {
  const data = useData()
  // Once it has failed the section is open, and it stays open for what comes with the next try.
  const { data: found, error, errorUpdateCount, refetch } = useQuery(commentsQuery(id))
  const comments = found?.items ?? []
  const off = whyNotAnalyst(data, tr('add comments'))
  const [text, setText] = useState('')
  const reload = () => client.invalidateQueries({ queryKey: commentsQuery(id).queryKey })
  const add = useMutation({
    mutationKey: ['comment'],
    mutationFn: () => api.addComment(id, text.trim()),
    onSuccess: async () => {
      setText('')
      await reload()
    },
  })
  async function remove(comment: string) {
    if (!(await ask({ title: tr('Delete this comment?'), text: tr('The text is deleted permanently. The audit trail keeps who deleted it.'), ok: tr('Delete comment') }))) return
    await keepKeyboard(() => api.deleteComment(id, comment).then(reload))
  }
  function submit(e: SyntheticEvent) {
    e.preventDefault()
    if (text.trim() && !isSending('comment')) add.mutate()
  }
  return (
    <More id="comments" title={tr('Comments{x1}', { x1: (found ? ` (${comments.filter((c) => !c.deleted).length})` : '') })} open={comments.length > 0 || errorUpdateCount > 0}>
      {!found && error && <NotLoaded what={tr('Comments')} error={error} again={refetch} />}
      {found && !comments.length && <Quiet>{tr('No comments yet.')}</Quiet>}
      {comments.map((c) => c.deleted ? (
        <p key={c.id} data-slot="deleted-comment" className="border-b py-2 text-[13px] text-muted">{rich('Comment of {c} deleted by {deleted} on {at}', { c: personOf(c), deleted: personOf(c.deleted), at: momentWithYear(c.deleted.at) })}</p>
      ) : (
        <article key={c.id} className="border-b py-2 first:pt-0">
          <p className="flex justify-between gap-4">
            <strong className="font-semibold">{personOf(c)}</strong>
            <small className="flex gap-3 text-xs text-muted">
              {momentWithYear(c.at)}
              <Button variant="link" className="text-xs" data-delcomment={c.id} disabled={!c.own && !data.user.admin} title={c.own || data.user.admin ? undefined : tr('Only its author or an administrator can delete it')} onClick={() => void remove(c.id).catch(report)}>
                {tr('Delete')}
              </Button>
            </small>
          </p>
          <p data-slot="comment" className="break-words whitespace-pre-wrap">{c.text}</p>
        </article>
      ))}
      <form data-slot="comment-form" className="mt-2" onSubmit={submit}>
        <OffFields why={off}>
          <Textarea name="text" maxLength={2000} rows={2} aria-label={tr('Add a comment')} placeholder={tr('Add a comment for your colleagues')} value={text} onChange={(e) => setText(e.target.value)} />
          <ErrorText>{add.error ? messageOf(add.error) : ''}</ErrorText>
          <Button type="submit" className="justify-self-end" aria-disabled={add.isPending || undefined}>
            {tr('Add comment')}
          </Button>
        </OffFields>
      </form>
    </More>
  )
}
