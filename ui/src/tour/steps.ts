import { tr } from '@/lang'
import { linkTo, linkToCve } from '@/address'
import { choices } from '@/looks'
import type { Summary } from '@/types'

export interface Step {
  title: string
  text: string
  /** The page it is about. Null when the demo has nothing to show for it. */
  address: (data: Summary) => string | null
  /** The part that is marked: the first of these that is on screen. */
  target: string
  /** Opened first, one after the other. Each only opens something; none saves. */
  open?: string[]
  /** Switched while the step is shown, and put back after it. */
  looks?: Partial<Record<keyof typeof choices, string>>[]
}

const cve = (data: Summary) => (data.priority[0] ? linkToCve(data.priority[0].id) : null)

export const steps: Step[] = [
  {
    title: tr('What to do first'),
    text: tr('The overview starts with the work that waits: what is past its deadline and what needs a decision.'),
    address: () => linkTo('Overview'),
    target: '[data-block=todo], [data-block=figures]',
  },
  {
    title: tr('Why this CVE is first'),
    text: tr('Known exploited comes first, then what is critical on the most hosts. Due is the deadline.'),
    address: () => linkTo('Overview'),
    target: '[data-block=next] tbody tr',
  },
  {
    title: tr('Hosts of this CVE'),
    text: tr('Every host that has this flaw, with its version, deadline and decision.'),
    address: cve,
    target: '#drawer [data-slot=cve-hosts]',
  },
  {
    title: tr('Why this server?'),
    text: tr('A click on the version shows which installed program put the host on the list.'),
    address: cve,
    open: ['#drawer [data-versions]'],
    target: '#drawer [data-slot=installed]',
  },
  {
    title: tr('Assign to me'),
    text: tr('One click shows others that you are working on a finding. Status and deadline do not change.'),
    address: () => linkTo('Vulnerabilities'),
    target: '#results tbody tr:has([data-take])',
  },
  {
    title: tr('Reason and end date'),
    text: tr('To accept a risk you say why and until when. After that day it comes back. What can never be updated can be accepted without an end date. The tour saves nothing.'),
    address: cve,
    open: ['#drawer [data-action=rule]'],
    target: '#modal form',
  },
  {
    title: tr('Packages'),
    text: tr('Packages puts the findings together by program, so you see which update closes the most.'),
    address: () => linkTo('Packages'),
    target: '#results, main table',
  },
  {
    title: tr('One host'),
    text: tr('What is open on this host, when it can be patched, and until when its system gets security updates.'),
    address: (data) => (data.topHosts[0] ? linkTo('Host', { id: data.topHosts[0].id }) : null),
    target: 'main [data-slot=facts]',
  },
  {
    title: tr('Fixed needs a proof'),
    text: tr('A fix counts only when it is proven. A finding that a scanner just stops reporting stays open.'),
    address: cve,
    open: ['#drawer #cvechanges:not([open]) summary'],
    target: '#drawer #cvechanges',
  },
  {
    title: tr('Fixes'),
    text: tr('How much was fixed and how fast, and what came back. Only proven fixes that lasted count.'),
    address: () => linkTo('Fixes'),
    target: '#remediation > div',
  },
  {
    title: tr('Updates'),
    text: tr('Which updates to install first, and how much of what is exploited or past due they remove.'),
    address: () => linkTo('Plan'),
    target: 'main [data-slot=figures]',
  },
  {
    title: tr('Scanners and connections'),
    text: tr('Findings are read from connections or uploaded as reports. The same finding from two scanners counts once.'),
    address: () => linkTo('Scanners'),
    target: '[data-slot=connections]',
  },
  {
    title: tr('Tickets'),
    text: tr('A ticket can be created from a CVE. It shows how many of its hosts are still left.'),
    address: cve,
    open: ['#drawer #tickets:not([open]) summary'],
    target: '#drawer #tickets',
  },
  {
    title: tr('Evidence'),
    text: tr('One file for a period: what was scanned, found and fixed, and who decided what and why.'),
    address: () => linkTo('Evidence'),
    target: '[data-slot=evidence]',
  },
  {
    title: tr('Layouts and looks'),
    text: tr('Each person chooses layout, look, and light or dark. The tour switches a few now and puts yours back afterwards.'),
    address: () => linkTo('Appearance'),
    target: 'main [data-slot=look]',
    looks: [{ look: 'blue' }, { mode: 'dark' }, { layout: 'dashboard' }],
  },
]
