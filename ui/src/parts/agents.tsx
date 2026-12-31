// What is known about the Wazuh agent of a host.
import type { Agent, Moment } from '@/types'
import { agentNames, momentWithYear, plural } from '@/words'

export const AgentState = ({ agent }: { agent?: Agent | null }) => (agent?.status ? <span className={agent.status === 'active' ? undefined : 'text-late'}>{agentNames[agent.status] ?? agent.status}</span> : '–')

function ago(at: Moment) {
  const minutes = (Date.now() - Date.parse(at)) / 60000
  if (minutes < 60) return 'Within the hour'
  return minutes < 1440 ? `${Math.round(minutes / 60)} h ago` : plural(Math.floor(minutes / 1440), 'day') + ' ago'
}
export const LastSeen = ({ at }: { at?: Moment }) => (at ? <span title={momentWithYear(at)}>{ago(at)}</span> : '–')
