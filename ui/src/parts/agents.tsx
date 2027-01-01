// What is known about the Wazuh agent of a host.
import { many, tr } from '@/lang'
import type { Agent, Moment } from '@/types'
import { agentNames, momentWithYear } from '@/words'

export const AgentState = ({ agent }: { agent?: Agent | null }) => (agent?.status ? <span className={agent.status === 'active' ? undefined : 'text-late'}>{agentNames[agent.status] ?? agent.status}</span> : '–')

function ago(at: Moment) {
  const minutes = (Date.now() - Date.parse(at)) / 60000
  if (minutes < 60) return tr('Within the hour')
  return minutes < 1440 ? tr('{x1} h ago', { x1: Math.round(minutes / 60) }) : many(Math.floor(minutes / 1440), '{n} day ago', '{n} days ago')
}
export const LastSeen = ({ at }: { at?: Moment }) => (at ? <span title={momentWithYear(at)}>{ago(at)}</span> : '–')
