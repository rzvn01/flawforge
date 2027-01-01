// The keyboard of the workbench: through the list, and one key for each decision. The keys stand on the screen.
import { many, tr } from '@/lang'
import { rich } from '@/rich'
import { useEffect, useLayoutEffect, type ReactNode } from 'react'
import { isUndecided, stateName } from '@/decisions'
import { useLayout } from '@/layout'
import { cn } from '@/lib/cn'
import { createStore, useStore } from '@/lib/store'
import { notify, question } from '@/messages'
import { closeCve, mayLeaveCve, useShown } from '@/navigation'
import { cvePanel, dialog, halfWritten } from '@/panels'
import { Button } from '@/parts/ui/button'
import { Checkbox } from '@/parts/ui/form'
import { whyNoReviewOf } from '@/parts/whyOff'
import { keysOn, setKeysOn } from '@/preferences'
import { openCve, useData } from '@/queries'
import type { CveDetail } from '@/types'
import { countKinds, countOf } from '@/scanners'
import { num } from '@/words'
import type { HostList } from './cve/hostList'

const decisionKeys: Partial<Record<string, string>> = { investigating: 'i', 'remediation-required': 'r', 'risk-accepted': 'a', 'not-affected': 'n', 'false-positive': 'f', fixed: 'm', duplicate: 'd' }
/** The bar is narrow, so two names are shorter there; "?" has them in full. */
const shortNames: Partial<Record<string, string>> = { 'remediation-required': tr('Remediate'), 'risk-accepted': tr('Accept') }
/** The server takes no more hosts one by one; a rule covers any number. */
const mostHosts = 5000

const Key = ({ children }: { children: ReactNode }) => <kbd className="inline-grid h-5 min-w-5 place-items-center rounded-xs border border-line-strong bg-pane px-1 font-text text-xs font-medium text-ink">{children}</kbd>

const isTyping = (el: Element) => !!el.closest('input:not([type=checkbox], [type=radio]), textarea, select, [contenteditable]')
/** Something lies over the list and the finding, and has the keys. */
const isCovered = () => !!dialog.get() || !!question.get() || !!document.querySelector('[role=menu], [popover]:popover-open')
/**
 * The letter that was pressed, where a key may do something: nobody types, nothing else is open, and no key is held down
 * that browsers and screen readers use with letters. A keyboard with other letters, such as Cyrillic ones, counts by place.
 */
function letterOf(e: KeyboardEvent) {
  if (e.defaultPrevented || e.isComposing || e.ctrlKey || e.metaKey || e.altKey || e.shiftKey || e.getModifierState('AltGraph')) return ''
  if (isCovered()) return ''
  if (e.target instanceof Element && isTyping(e.target)) return ''
  if (e.key.length > 1) return e.key
  const placed = /^Key([A-Z])$/.exec(e.code)?.[1]
  return e.key.charCodeAt(0) > 127 && placed ? placed.toLowerCase() : e.key.toLowerCase()
}
function useKeys(on: boolean, press: (letter: string, e: KeyboardEvent) => boolean) {
  useEffect(() => {
    if (!on) return
    const listen = (e: KeyboardEvent) => {
      const letter = letterOf(e)
      if (letter && press(letter, e)) e.preventDefault()
    }
    addEventListener('keydown', listen)
    return () => removeEventListener('keydown', listen)
  })
}

const rowOf = (el: Element | null) => el?.closest<HTMLTableRowElement>('main tr') ?? null
const rowLinks = () => [...document.querySelectorAll<HTMLElement>('main tr :is(a, button)[data-row]')].filter((el) => el.checkVisibility())
/** The CVE whose row holds the keyboard. */
const chosen = createStore<string | null>(null)

/** The open finding follows the list when somebody stays on a row for a moment, so nobody decides on another one than they look at. */
let timer: ReturnType<typeof setTimeout> | undefined
function follow(id: string | undefined) {
  clearTimeout(timer)
  if (!id || !cvePanel.get()) return
  timer = setTimeout(() => {
    const open = cvePanel.get()
    if (open && open.id !== id && chosen.get() === id && !halfWritten() && !dialog.get()) void openCve(id)
  }, 300)
}
function moveBy(step: number) {
  const links = rowLinks()
  const row = rowOf(document.activeElement)
  const at = links.findIndex((el) => (row ? rowOf(el) === row : rowOf(el)?.dataset.open))
  const next = links[at < 0 ? 0 : Math.min(links.length - 1, Math.max(0, at + step))]
  next?.focus()
  follow(rowOf(next ?? null)?.dataset.cve)
}
/** The list as it was when the first CVE of it was opened: a decision can move that one, or take it off the list, and "next" still means the next one. */
let walk: string[] = []
export const endWalk = () => (walk = [])
/** The CVE above or below the open one in the list behind it. */
export function neighbour(id: string, step: 1 | -1) {
  if (!walk.includes(id)) walk = [...document.querySelectorAll<HTMLElement>('main tr[data-cve]')].flatMap((row) => (row.hidden || !row.dataset.cve ? [] : [row.dataset.cve]))
  const at = walk.indexOf(id)
  return at < 0 ? undefined : walk[at + step]
}

/** The CVE under the open one, to go on with after the decision; at the end of the list the one above it. */
function nextAfter(id: string) {
  const rows = [...document.querySelectorAll<HTMLElement>('main tr[data-cve]')]
  const at = rows.findIndex((row) => row.dataset.cve === id)
  return at < 0 ? undefined : (rows[at + 1] ?? rows[at - 1])?.dataset.cve
}

/** Escape closes the finding, as in the other layouts, and the keyboard goes back to its row. Something half written is asked about. */
function escape(e: KeyboardEvent) {
  const at = e.target as Element
  const inside = !!at.closest('#drawer')
  if (e.key !== 'Escape' || e.defaultPrevented || e.isComposing || !cvePanel.get() || (!inside && isTyping(at)) || isCovered()) return
  // The browser empties a search box first.
  if (at instanceof HTMLInputElement && at.type === 'search' && at.value) return
  e.preventDefault()
  const row = document.querySelector<HTMLElement>('main tr[data-open] a[data-row]')
  void mayLeaveCve().then((yes) => {
    if (!yes) return
    if (inside) row?.focus()
    closeCve()
  })
}

/** Goes through the rows of the page, in the workbench. */
export function ListKeys() {
  const on = useLayout() === 'workbench'
  const keys = useStore(keysOn)
  useEffect(() => {
    if (!on) return
    const see = () => chosen.set(rowOf(document.activeElement)?.dataset.cve ?? null)
    see()
    document.addEventListener('focusin', see)
    addEventListener('keydown', escape)
    return () => {
      removeEventListener('keydown', escape)
      document.removeEventListener('focusin', see)
      chosen.set(null)
    }
  }, [on])
  useKeys(on && keys, (letter, e) => {
    const inRow = !!rowOf(e.target as Element)
    if (letter === 'j' || (inRow && letter === 'ArrowDown')) moveBy(1)
    else if (letter === 'k' || (inRow && letter === 'ArrowUp')) moveBy(-1)
    else if (letter === '/') document.querySelector<HTMLElement>('main input[type=search]')?.focus()
    else return false
    return true
  })
  const open = useStore(cvePanel)
  return on && <p role="status" className="sr-only">{open && tr('{id} is open beside the list.', { id: open.id })}</p>
}

/** What the open CVE can be decided with, and for which hosts: those that are ticked, or else those of the list. */
export function DecideBar({ cve, list }: { cve: CveDetail; list: HostList }) {
  const data = useData()
  const { page, params } = useShown()
  const off = whyNoReviewOf(data, cve)
  const ticked = list.chosen.size > 0
  // On the page of a host, a key never decides for others. And it never changes a decision, except on hosts that somebody ticked.
  const listed = page === 'Host' ? cve.hosts.filter((h) => h.id === params.id) : list.found
  const undecided = listed.filter((h) => isUndecided(data, h.state))
  const some = undecided.length < listed.length
  const hosts = ticked ? cve.hosts.filter((h) => list.chosen.has(h.id)) : undecided
  const [decided] = listed
  const nothing = !decided
    ? tr('Nothing is listed to decide on.')
    : listed.length === 1
      ? tr('{name} has a decision. Tick it if you want to change it.', { name: decided.name })
      : tr('All {length} have a decision. Tick those that you want to change.', { length: countOf(listed.length, countKinds(listed)) })
  const [first] = hosts
  const kinds = countKinds(hosts)
  const states = data.states.filter((s) => decisionKeys[s])
  const other = useStore(chosen)
  /** The keyboard is on another row: a key must not decide on what somebody has just left. */
  const elsewhere = other !== null && other !== cve.id
  const usable = !!first && hosts.length <= mostHosts
  const all = !ticked && hosts.length > 1

  function decide(state: string) {
    const next = nextAfter(cve.id)
    dialog.set({
      kind: 'review', cve, how: hosts.length === 1 ? 'host' : 'selection', hosts, rule: false, state, onlyOpen: !ticked,
      then: () => {
        if (cvePanel.get()?.id !== cve.id) return
        if (next && next !== cve.id) void openCve(next)
      },
    })
  }
  useKeys(useStore(keysOn) && !off, (letter, e) => {
    const state = states.find((s) => decisionKeys[s] === letter)
    if (!state) return false
    if (e.repeat) return true
    if (elsewhere) notify(tr('{other} is chosen in the list, and {id} is open. Press Enter to open the chosen one.', { other, id: cve.id }))
    else if (usable) decide(state)
    else if (!first) notify(nothing)
    return true
  })
  return (
    <section data-slot="decide" aria-label={tr('Decide')} className="grid shrink-0 gap-1.5 border-t bg-raised px-(--edge) py-2">
      <p data-slot="decide-on" className={cn('-mx-2 rounded-control px-2 py-0.5 text-[13px]', all && !off ? 'bg-warn-soft text-warn' : 'text-muted')}>
        {off ? (
          off + '.'
        ) : !first ? (
          nothing
        ) : hosts.length > mostHosts ? (
          tr('More than {mostHosts} are listed: tick some of them, or create a rule.', { mostHosts: num(mostHosts) })
        ) : (
          <>{rich('A key decides for {strong}. You see the effect before it is saved.', { strong: <strong className="font-semibold">{ticked ? countOf(hosts.length, kinds, (v) => tr('{n} ticked {kinds}', v)) : !all && !some ? first.name : some ? many(hosts.length, 'the {length} that awaits review', 'the {length} that await review', { length: countOf(hosts.length, kinds) }) : tr('all {length} listed', { length: countOf(hosts.length, kinds) })}</strong> })}</>
        )}
      </p>
      <div className="flex flex-wrap items-center gap-0.5">
        {states.map((state) => (
          <button key={state} type="button" data-decide={state} aria-keyshortcuts={decisionKeys[state]} disabled={!!off || !usable} title={off} className="flex h-7 shrink-0 items-center gap-1.5 rounded-control px-1.5 text-[13px] enabled:hover:bg-hover disabled:opacity-45" onClick={() => decide(state)}>
            <Key>{decisionKeys[state]?.toUpperCase()}</Key>
            {shortNames[state] ?? stateName(state)}
          </button>
        ))}
        <KeysButton states={off ? [] : states} />
      </div>
    </section>
  )
}

const listKeys: [string[], string][] = [
  [['J', '↓'], tr('Next row; a finding that is open follows')],
  [['K', '↑'], tr('Previous row')],
  [[tr('Enter')], tr('Open the row')],
  [['/'], tr('Search the list')],
  [[tr('Esc')], tr('Close the finding')],
]
/** All the keys, and the way to turn them off, for people whose own tools use letters. */
function KeysButton({ states }: { states: string[] }) {
  const on = useStore(keysOn)
  // The browser closes it when the workbench goes away; the button must not stay pressed then.
  useLayoutEffect(() => () => document.getElementById('all-keys')?.hidePopover(), [])
  return (
    <>
      <Button variant="ghost" size="small" data-action="keys" className="ml-auto" popoverTarget="all-keys" aria-label={tr('All keys')} title={tr('All keys')}>
        <Key>?</Key>
      </Button>
      <div id="all-keys" popover="auto" role="group" aria-label={tr('Keys')} className="fixed inset-auto right-3 bottom-32 m-0 w-88 rounded-control border border-line-strong bg-pane p-4 text-ink shadow-lg">
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] items-center gap-x-4 gap-y-1.5 text-[13px]">
          {listKeys.map(([keys, text]) => (
            <KeyLine key={text} keys={keys} text={text} />
          ))}
          {states.map((state) => (
            <KeyLine key={state} keys={[decisionKeys[state]?.toUpperCase() ?? '']} text={stateName(state)} />
          ))}
        </dl>
        <label className="mt-3 flex items-center gap-2 border-t pt-3">
          <Checkbox name="keys" checked={on} onChange={(e) => setKeysOn(e.target.checked)} />
          {tr('Use these keys in this browser')}
        </label>
      </div>
    </>
  )
}
const KeyLine = ({ keys, text }: { keys: string[]; text: string }) => (
  <>
    <dt className="flex gap-1">{keys.map((key) => <Key key={key}>{key}</Key>)}</dt>
    <dd>{text}</dd>
  </>
)

/** The third column while no finding is open. */
export function NothingOpen() {
  const { page } = useShown()
  if (page !== 'Vulnerabilities') return null
  return (
    <aside data-slot="nothing-open" aria-label={tr('Open finding')} className="hidden grid-rows-[minmax(0,1fr)_auto] border-l desk:grid">
      <div className="grid place-content-center gap-1 px-8 text-center text-muted">
        <strong className="font-semibold text-ink">{tr('No finding is open')}</strong>
        <p className="max-w-[46ch]">{tr('Choose one in the list, with the mouse or with J, K and Enter. After a decision the next one opens.')}</p>
      </div>
      <div className="flex border-t bg-raised px-(--edge) py-2"><KeysButton states={[]} /></div>
    </aside>
  )
}
