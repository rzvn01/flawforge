import { tr } from '@/lang'
import { useState } from 'react'
import { closeDialog } from '@/panels'
import { Checkbox } from '@/parts/ui/form'
import { useData } from '@/queries'
import { DialogFrame } from './DialogFrame'

/** The owner teams that somebody with a FlawForge account is in. */
export function UserTeamsDialog({ username, groups, save }: { username: string; groups: string[]; save: (groups: string[]) => void }) {
  const { owners } = useData()
  // A team that was removed from the settings meanwhile cannot be saved again.
  const [chosen, setChosen] = useState(() => groups.filter((g) => owners.some((o) => o.id === g)))
  function send() {
    closeDialog()
    save(chosen)
  }
  return (
    <DialogFrame title={tr('Owner teams')} about={username} ok={tr('Save')} busy={false} onSubmit={send}>
      <div className="grid gap-1">
        {owners.map((o) => (
          <label key={o.id} className="flex h-8 cursor-pointer items-center gap-2.5 rounded-control px-2 hover:bg-hover">
            <Checkbox checked={chosen.includes(o.id)} onChange={(e) => setChosen(e.target.checked ? [...chosen, o.id] : chosen.filter((g) => g !== o.id))} />
            {o.name}
          </label>
        ))}
      </div>
    </DialogFrame>
  )
}
