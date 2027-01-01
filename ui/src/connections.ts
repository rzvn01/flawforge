// The connections to scanners that FlawForge reads by itself, Wazuh among them, in words.
import { tr } from '@/lang'
import type { Connection, SyncState } from './types'
import { lately, num } from './words'

export const documentation = 'https://flawforge.org/docs/'
/** Where the documentation says how to set up a kind. */
export const guideTo = (kind: string) => documentation + 'connections#' + kind
/** What to do after an environment variable was changed. A restart alone does not read the file of Docker Compose again. */
export const startAgain = tr('start FlawForge again (with Docker Compose: docker compose up -d)')
/** What each ticket system needs, with the smallest rights of a token. */
export const ticketGuide = 'https://github.com/rzvn01/flawforge/blob/main/docs/settings.md#ticket-systems'

/** The state of a connection in a few words. `bad` ones ask for somebody. */
export function connectionState({ state, since, running, configured }: Pick<Connection, 'state' | 'since' | 'running' | 'configured'>): { text: string; bad?: boolean; quiet?: boolean } {
  if (state === 'paused') return { text: tr('Paused'), quiet: true }
  if (state === 'vanished') return { text: tr('No longer in the configuration'), bad: true }
  if (state === 'ignored') return { text: tr('Ignored: only the configuration counts'), quiet: true }
  if (state === 'unreadable') return { text: since ? tr('Settings damaged since {since}', { since: lately(since) }) : tr('Settings damaged'), bad: true }
  if (state === 'waits') return { text: configured ? tr('Waits for a password') : tr('Waits for you'), bad: true }
  if (state === 'problem') return { text: since ? tr('Cannot be read since {since}', { since: lately(since) }) : tr('Cannot be read'), bad: true }
  if (running) return { text: tr('Being read') }
  return state === 'new' ? { text: tr('Not read yet'), quiet: true } : { text: tr('Connected') }
}

/** What stands on top of every page about all connections. With Wazuh alone the page has its own words. */
export function connectionsLine({ failing, connections, synced }: Pick<SyncState, 'failing' | 'connections' | 'synced'>): { text: string; bad: boolean } {
  const [first] = failing
  if (!first) return { text: synced ? tr('Synced {synced}', { synced: lately(synced) }) : tr('Not read yet'), bad: false }
  if (failing.length === 1) return { text: first.name + (first.since ? ' ' + tr('could not be read since {since}', { since: lately(first.since) }) : ' ' + tr('cannot be read')), bad: true }
  return { text: tr('{length} of {connections} connections cannot be read', { length: num(failing.length), connections: num(connections) }), bad: true }
}

const plain = (value: unknown): string => (typeof value === 'string' ? value : JSON.stringify(value))
/** A value of a setting as text, for the history and for what the configuration says. */
export function valueText(value: unknown): string {
  if (value === null || value === undefined || value === '' || (Array.isArray(value) && !value.length)) return tr('nothing')
  if (typeof value === 'boolean') return value ? tr('on#setting') : tr('off#setting')
  if (Array.isArray(value)) return value.map(plain).join(', ')
  const text = plain(value)
  return text.startsWith('-----BEGIN') ? tr('a certificate') : text
}
/** What a person typed, as the server takes it. Nothing typed is no value. */
export function typedValue(type: string, text: string): unknown {
  if (type === 'list' || type === 'teams') {
    const list = text.split(/[\n,]/).map((s) => s.trim()).filter(Boolean)
    return list.length ? list : null
  }
  if (!text.trim()) return null
  return type === 'number' ? Number(text) : text.trim()
}
export const shownValue = (value: unknown): string => (value === null || value === undefined ? '' : Array.isArray(value) ? value.map(plain).join('\n') : plain(value))
