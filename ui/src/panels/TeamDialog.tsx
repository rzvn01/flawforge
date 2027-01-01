import { rich } from '@/rich'
import { many, tr } from '@/lang'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import * as api from '@/api'
import { notify, report } from '@/messages'
import { closeDialog } from '@/panels'
import { Quiet } from '@/parts/More'
import { Field, Select } from '@/parts/ui/form'
import { client, refresh, settingsQuery, teamCheckQuery } from '@/queries'
import { assign } from '@/teams'
import type { Settings } from '@/types'
import { DialogFrame } from './DialogFrame'

interface Props {
  hosts: string[]
  done: () => void
}
const title = tr('Assign to team')
/** No ID of a team has a space at its end. */
const nobody = 'none '
const About = ({ hosts }: Pick<Props, 'hosts'>) => <span className="line-clamp-4">{hosts.join(', ')}</span>
/** It comes after the dialog has opened, and the keyboard belongs there. */
const takeKeyboard = (field: HTMLSelectElement | null) => field?.focus()

/** Which team sees and owns the selected hosts. The teams are asked for in the dialog, so the page and its ticks stay whatever happens. */
export function TeamDialog(props: Props) {
  const { data: settings, error, refetch } = useQuery({ ...settingsQuery, meta: undefined })
  if (settings) return <Choice {...props} settings={settings} />
  return (
    <DialogFrame title={title} about={<About hosts={props.hosts} />} ok={error ? tr('Try again') : tr('Save')} busy={!error} error={error} onSubmit={() => void refetch()}>
      {!error && <Quiet>{tr('Loading the teams…')}</Quiet>}
    </DialogFrame>
  )
}

function Choice({ hosts, done, settings }: Props & { settings: Settings }) {
  const { owners, hostOwners } = settings.values
  const teams = Object.entries(owners)
  const [team, setTeam] = useState('')
  const save = useMutation({
    mutationKey: ['decision'],
    mutationFn: () => api.saveSettings({ hostOwners: assign(hostOwners, hosts, team === nobody ? '' : team) }, settings.revision),
    onSuccess: async () => {
      closeDialog()
      done()
      await Promise.all([refresh(), client.invalidateQueries({ queryKey: settingsQuery.queryKey }), client.invalidateQueries({ queryKey: teamCheckQuery.queryKey })])
      const before = hostOwners
      const undo = async () => {
        const now = await client.query({ ...settingsQuery, staleTime: 0 })
        await api.saveSettings({ hostOwners: before }, now.revision)
        await Promise.all([refresh(), client.invalidateQueries({ queryKey: settingsQuery.queryKey })])
        notify(tr('Undone'))
      }
      notify(team !== nobody ? many(hosts.length, '{n} host assigned to {x1}', '{n} hosts assigned to {x1}', { x1: owners[team] ?? team }) : many(hosts.length, '{n} host taken out of the team', '{n} hosts taken out of the team'), { label: tr('Undo'), run: () => void undo().catch(report) })
    },
    onError: () => client.invalidateQueries({ queryKey: settingsQuery.queryKey }),
  })
  const pattern = team === nobody && hostOwners.some((r) => !hosts.includes(r.match))
  return (
    <DialogFrame title={title} about={<About hosts={hosts} />} ok={teams.length ? tr('Save') : tr('Close')} busy={save.isPending} error={save.error} onSubmit={() => (teams.length ? save.mutate() : closeDialog())}>
      {teams.length ? (
        <Field name={tr('Team')} hint={pattern ? tr('A rule for a host group or a name with * under Settings, Teams can still give them to a team.') : team && team !== nobody ? tr('People limited to this team see these hosts. A host belongs to one team.') : undefined}>
          <Select ref={takeKeyboard} name="team" required value={team} onChange={(e) => setTeam(e.target.value)}>
            <option value="" disabled>{tr('Choose a team')}</option>
            {teams.map(([id, name]) => (
              <option key={id} value={id}>{name}</option>
            ))}
            <option value={nobody}>{tr('No team')}</option>
          </Select>
        </Field>
      ) : (
        <p>{rich('There are no teams yet. Add the names of the groups under <link>Settings, Teams</link> first.', { link: (text) => <a className="text-action underline underline-offset-3" href="/settings/teams">{text}</a> })}</p>
      )}
    </DialogFrame>
  )
}
