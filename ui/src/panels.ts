// What lies over the page: the CVE panel, and one dialog above it.
import { createStore } from '@/lib/store'
import type { Params } from './address'
import type { Choice } from './many'
import type { SetToEnd } from './panels/EndSetDialog'
import type { CheckDetail, CveDetail, CveHost, Decision, DecisionRow, ExceptionRequest, HostDetail, AssetKind, PlanStep, Reported, Terms } from './types'

export interface CvePanel {
  id: string
  /** Opened from one severity of a row: only the hosts of that severity. */
  severity: number | null
  /** All hosts of the CVE, not only those the filters of the list let through. */
  all: boolean
}
export const cvePanel = createStore<CvePanel | null>(null)

/** Decide on one CVE. */
export interface Review {
  kind: 'review'
  cve: CveDetail
  /** For one host, for the ticked hosts, or for a scope such as a host group. */
  how: 'host' | 'selection' | 'scope'
  hosts: CveHost[]
  /** Start as a rule, which also covers hosts that appear later. */
  rule: boolean
  /** Start with this decision, and with the keyboard on the button: a key of the workbench chose it. */
  state?: string
  /** Nobody ticked these hosts: one that gets a decision meanwhile keeps it and is left out. */
  onlyOpen?: boolean
  /** What comes after it was saved. */
  then?: () => void
  /** Start with these, which somebody asked for. */
  terms?: Partial<Terms>
  /** Gets the decision that was saved, or the same one that was there already. */
  saved?: (id: string | undefined) => void
}
export type DialogContent =
  | Review
  /** Edit or extend a decision in force. */
  | { kind: 'change'; decision: DecisionRow; extend: boolean }
  /** Take back a decision, or a request for one. */
  | { kind: 'revoke'; decision: Decision & { waiting?: boolean; own?: boolean; many?: unknown } }
  /** The teams of an account. */
  | { kind: 'userteams'; username: string; groups: string[]; save: (groups: string[]) => void }
  /** Put hosts into a team, or take them out. */
  | { kind: 'team'; hosts: string[]; done: () => void }
  /** Several CVEs on one host in one step. */
  | { kind: 'bulk'; host: HostDetail; cves: string[] }
  /** What a step of the patch plan removes is to be remediated. */
  | { kind: 'mark'; step: PlanStep; /** What it is installed on. */ of: AssetKind; plan: Params }
  /** Somebody has looked at what nobody reports any more: the filters of a list, and where that is in words. */
  | { kind: 'lost'; list: string; where: string }
  /** One decision for many findings: what it starts with, and which one it goes on from. */
  | { kind: 'many'; choice?: Choice; again?: string; reason?: string }
  /** Take such a decision back, or a request for one. */
  | { kind: 'endset'; set: SetToEnd }
  | { kind: 'check'; check: CheckDetail }
  /** What a scanner reported: join it with a host, separate it again, or remove it. */
  | { kind: 'asset'; asset: AssetToChange }
  /** A connection to a scanner; without an ID a new one. */
  | { kind: 'connection'; id?: string; /** Scanners when nothing is said. */ to?: 'ticket-systems' }
  /** Somebody who can only read asks for an exception on a CVE. */
  | { kind: 'request'; cve: CveDetail }
  /** Somebody who decides refuses such a request. */
  | { kind: 'refuse'; request: ExceptionRequest }
  /** A ticket for a step of the patch plan. */
  | { kind: 'ticket'; step: PlanStep; of: AssetKind; plan: Params }
  /** The search over everything. */
  | { kind: 'find'; text?: string }
  /** The VEX file of a vendor. */
  | { kind: 'vex' }
export type AssetToChange = Pick<Reported, 'id' | 'scanner' | 'kind' | 'name' | 'host' | 'shown' | 'joined'>
export const dialog = createStore<DialogContent | null>(null)
export const closeDialog = () => dialog.set(null)
/** Something was filled in in the dialog that is open. */
export const filledIn = createStore(false)
/** A comment, a reason for a rating or a note for a ticket in the CVE panel that is not sent. */
export const halfWritten = () => [...document.querySelectorAll<HTMLTextAreaElement>('#drawer :is([data-slot=comment-form], [data-slot=ticket-form], [data-slot=rating-form]) textarea')].some((t) => t.value.trim())

export function closePanels() {
  cvePanel.set(null)
  closeDialog()
}
