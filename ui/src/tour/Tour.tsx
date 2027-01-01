import { tr } from '@/lang'
import { X } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { linkTo } from '@/address'
import { cn } from '@/lib/cn'
import { useStore } from '@/lib/store'
import { useLatest } from './useLatest'
import { tryOn } from '@/looks'
import { closeCve, follow } from '@/navigation'
import { question } from '@/messages'
import { closeDialog, cvePanel, dialog, filledIn } from '@/panels'
import { openDialogs } from '@/parts/ui/dialog'
import { Button } from '@/parts/ui/button'
import { client, summaryQuery } from '@/queries'
import { calm, glide, goAndPress, nearer, pace, pointer, speed, wait, type Box } from './pointer'
import { touring } from './start'
import { steps } from './steps'

const phone = () => innerWidth < 761
/** How long a step stays: long enough to read it. The tests make it shorter. */
const time = (text: string) => Math.min(10_000, 3000 + text.length * 45) * pace()
const here = () => location.pathname + location.search
const card = () => document.querySelector<HTMLElement>('[data-slot=tour]')
const onScreen = (selector: string) =>
  [...document.querySelectorAll<HTMLElement>(selector)].find((el) => {
    const { width, height } = el.getBoundingClientRect()
    return width > 0 && height > 0
  })
/** The popover is on top of everything, also of the dialog it stands in. */
const onTop = (el: HTMLElement | null) => {
  if (el?.isConnected && !el.matches(':popover-open')) el.showPopover()
}

/** Scrolls what holds the part until its beginning is in view, above the card of a phone. */
function bring(el: HTMLElement) {
  const room = innerHeight - (phone() ? (card()?.offsetHeight ?? 0) + 16 : 0)
  const { top, height } = el.getBoundingClientRect()
  const wanted = height < room - 120 ? (room - height) / 2 : phone() ? 12 : 70
  let box = el.parentElement
  while (box && !(box.scrollHeight > box.clientHeight + 1 && /auto|scroll/.test(getComputedStyle(box).overflowY))) box = box.parentElement
  const behavior = calm() ? 'auto' : 'smooth'
  if (box && box !== document.body && box !== document.documentElement) box.scrollBy({ top: top - Math.max(wanted, box.getBoundingClientRect().top + 8), behavior })
  else scrollBy({ top: top - wanted, behavior })
}

/** What leads to an address on the page that is on screen: a link in it, the entry of the menu for it or for the pages above it, or the menu of the account. */
function wayTo(address: string) {
  const [path = ''] = address.split('?')
  const links = [...document.querySelectorAll<HTMLAnchorElement>('main a[href], #side a[href]')].filter((a) => a.checkVisibility() && a.getBoundingClientRect().width > 0)
  // Over a CVE that is open nothing else can be pressed: it is closed first.
  const close = document.querySelector<HTMLElement>('#drawer [data-action=close]')
  if (close?.checkVisibility()) return close
  const above = links.filter((a) => a.closest('#side') && (a.pathname === path || path.startsWith(a.pathname + '/'))).sort((a, b) => b.pathname.length - a.pathname.length)
  return links.find((a) => a.pathname + a.search === address) ?? above[0] ?? (path.startsWith('/profile') ? onScreen('[data-slot=user-button]') : undefined)
}

/** Where the mark and the card are on their way. */
interface Moving {
  mark?: Box
  card?: Box
}
/** Puts the mark around the part, and moves the card where it hides the least. While the pointer is on its way nothing is marked. */
function place(el: HTMLElement | undefined, mark: HTMLElement | null, middle: boolean, moving: Moving, passed: number) {
  const box = card()
  if (!box) return
  const { offsetWidth: width, offsetHeight: height } = box
  const r = el?.getBoundingClientRect()
  let left = 8
  let top = innerHeight - height - 8
  if (!phone()) {
    const right = innerWidth - width - 16
    const low = innerHeight - height - 16
    const hidden = ([x, y]: [number, number]) => (r ? Math.max(0, Math.min(r.right, x + width) - Math.max(r.left, x)) * Math.max(0, Math.min(r.bottom, y + height) - Math.max(r.top, y)) : 0)
    const corners: [number, number][] = [[right, low], [16, low], [right, 60], [16, 60]]
    // With nothing to mark it waits in a corner, out of the way of a question; only the end stands in the middle.
    if (middle) [left, top] = [(innerWidth - width) / 2, (innerHeight - height) / 2]
    else [left, top] = r ? corners.reduce((best, next) => (hidden(next) < hidden(best) ? next : best)) : [right, low]
  }
  // Without a part it stays where it is: a card that goes away and comes back is one more thing to follow.
  const wanted: Box = r || middle || !moving.card ? [left, top, 0, 0] : moving.card
  moving.card = nearer(moving.card, wanted, passed)
  box.style.left = `${moving.card[0]}px`
  box.style.top = `${moving.card[1]}px`
  if (!mark) return
  const y = r ? Math.max(2, r.top - 4) : 0
  const bottom = r ? Math.min(r.bottom + 4, phone() ? top - 6 : innerHeight - 2) : 0
  const x = r ? Math.max(2, r.left - 4) : 0
  const part: Box | undefined = r && bottom > y ? [x, y, Math.min(r.right + 4, innerWidth - 2) - x, bottom - y] : undefined
  mark.toggleAttribute('data-shown', !!part)
  if (!part) {
    // It fades out where it is, and comes back around the next part.
    mark.removeAttribute('data-there')
    moving.mark = undefined
    return
  }
  moving.mark = nearer(moving.mark, part, passed)
  const [atX, atY, wide, high] = moving.mark
  mark.toggleAttribute('data-there', moving.mark.every((n, i) => n === part[i]))
  Object.assign(mark.style, { left: `${atX}px`, top: `${atY}px`, width: `${wide}px`, height: `${high}px` })
}

interface At {
  index: number
  /** Which way, for a step that has nothing to show. */
  way: 1 | -1
  /** Counts up so that the same step can be entered again. */
  turn: number
}

/**
 * Shows the program by itself: goes from page to page, marks one part of each and says what it is. It changes nothing
 * that is kept, and it stops as soon as somebody uses the page.
 */
export function Tour() {
  const [at, setAt] = useState<At>({ index: 0, way: 1, turn: 0 })
  const [paused, setPaused] = useState(false)
  /** Somebody used the page: the mark goes away, and the keys are theirs again. */
  const [away, setAway] = useState(false)
  /** The entry of a step that is on screen; another one is still loading. */
  const [shown, setShown] = useState(-1)
  const ready = shown === at.turn
  const [said, setSaid] = useState('')
  const [still] = useState(calm)
  const end = at.index >= steps.length
  const step = steps[at.index]
  // The words of the part that the pointer has left stay until it has arrived at the next one.
  const [told, setTold] = useState(at.index)
  if (ready && told !== at.index) setTold(at.index)
  const words = steps[told]
  const title = words?.title ?? tr('Your turn')
  const text = words?.text ?? tr('Everything here is yours to try. Only you see your changes, and Reset demo undoes them.')

  const dialogs = useStore(openDialogs)
  const container = dialogs.at(-1) ?? document.body

  const mark = useRef<HTMLDivElement>(null)
  const bar = useRef<HTMLDivElement>(null)
  const arrow = useRef<HTMLDivElement>(null)
  const moving = useRef<Moving>({})
  const spent = useRef(0)
  const start = useRef(here())
  const touched = useRef(false)
  /** How many of the looks of the step are shown. */
  const switched = useRef(0)
  /** What puts back the step on screen: the looks, and what it opened. */
  const undo = useRef<(() => void)[]>([])
  /** The look that is being pressed, and the part it stands in. It ends with what is put back. */
  const pressing = useRef<object>(undefined)
  const marked = useRef<string>(undefined)
  const putBack = useCallback(() => {
    pressing.current = marked.current = undefined
    for (const back of undo.current.splice(0).reverse()) back()
  }, [])

  const move = useCallback((way: -1 | 0 | 1) => {
    setAway(false)
    touched.current = false
    setAt(({ index, turn }) => ({ index: Math.max(0, Math.min(steps.length, index + way)), way: way || 1, turn: turn + 1 }))
  }, [])
  const goOn = () => {
    setPaused(false)
    // The page may be another one by now.
    if (away) move(0)
  }
  const leave = useCallback(
    (to: string | null) => {
      putBack()
      if (to && to !== here()) follow(to)
      else if (to && cvePanel.get()) closeCve()
      touring.set(0)
      // Back to where the keyboard came from.
      setTimeout(() => (document.querySelector<HTMLElement>('[data-action=tour]') ?? document.querySelector<HTMLElement>('main h1'))?.focus({ preventScroll: true }), 300)
    },
    [putBack],
  )
  const stop = useCallback(() => leave(touched.current ? null : start.current), [leave])

  // The page of the step, then what it opens, then the mark.
  useEffect(() => {
    let over = false
    const left = () => over
    const found = async (selector: string, patience: number) => {
      for (const until = Date.now() + patience; !over; await wait(50)) {
        const el = !document.querySelector('main[aria-busy], #drawer [data-slot=sheet][aria-busy]') && onScreen(selector)
        if (el) return el
        if (Date.now() > until) return undefined
      }
      return undefined
    }
    async function enter() {
      spent.current = 0
      switched.current = 0
      if (bar.current) bar.current.style.width = '0'
      const data = client.getQueryData(summaryQuery.queryKey)
      if (!step || !data) return setShown(at.turn)
      const address = step.address(data)
      const skip = () => move(at.index ? at.way : 1)
      if (address == null) return skip()
      if (here() !== address) {
        const way = wayTo(address)
        if (way) await goAndPress(way, () => arrow.current, left)
        if (left()) return
        follow(address)
        await wait(100)
        if (!calm()) document.querySelector('main')?.animate([{ opacity: 0.25 }, { opacity: 1 }], { duration: 320 * speed(), easing: 'ease-out' })
      } else await wait(100)
      // Something of the visitor's is not saved, and the page asks about it: the tour waits for the answer.
      while (question.get() && !left()) await wait(200)
      if (left()) return
      if (here() !== address) {
        setPaused(true)
        setAway(true)
        return setShown(at.turn)
      }
      for (const selector of step.open ?? []) {
        const button = await found(selector, 4000)
        if (over) return
        // A click that opens nothing new, such as on a line that is open, is left out.
        if (button) {
          await goAndPress(button, () => arrow.current, left)
          if (left()) return
          button.click()
          const line = button.closest('details')
          undo.current.push(() => {
            if (line?.open) line.open = false
            else if (button.getAttribute('aria-expanded') === 'true' && button.isConnected) button.click()
          })
          if (dialog.get()) {
            const mine = dialog.get()
            undo.current.push(() => {
              if (dialog.get() === mine && !filledIn.get()) closeDialog()
            })
          }
        }
      }
      const el = await found(step.target, 5000)
      if (over) return
      if (!el) return skip()
      bring(el)
      // Where nothing runs by itself, the first looks show at once.
      if (calm()) for (const look of step.looks?.slice(0, 2) ?? []) undo.current.push(tryOn(look))
      // The pointer goes there with its light, while the page scrolls. The light opens and the words change when it arrives. It
      // stands at the lower edge of the part, so that it covers nothing that the text is about.
      await glide(() => {
        const r = (el.isConnected ? el : (onScreen(step.target) ?? el)).getBoundingClientRect()
        return [r.left + r.width * 0.4, Math.min(innerHeight - 34, Math.max(40, r.bottom - 5))]
      })
      if (!left()) setShown(at.turn)
    }
    void enter()
    return () => {
      over = true
      putBack()
    }
  }, [at, step, move, putBack])

  /** Goes to the choice of a look and presses it, as somebody would. The time of the step waits meanwhile. */
  const choose = useCallback(async (look: NonNullable<(typeof steps)[number]['looks']>[number]) => {
    const mine = (pressing.current = {})
    const over = () => pressing.current !== mine
    const [name, value] = Object.entries(look)[0] ?? []
    const choice = document.querySelector(`main input[name="${name}"][value="${value}"]`)?.closest('label')
    if (choice) {
      marked.current = `main [data-slot=${name}]`
      await goAndPress(choice, () => arrow.current, over)
    }
    if (over()) return
    undo.current.push(tryOn(look))
    pressing.current = undefined
  }, [])

  // The mark follows its part, and the time runs while nothing holds it.
  const now = useLatest({ ready, paused, away, step, text, move })
  useEffect(() => {
    let frame = 0
    let before = performance.now()
    const tick = (stamp: number) => {
      const { ready, paused, away, step, text, move } = now.current
      const passed = Math.min(100, stamp - before)
      before = stamp
      const el = ready && !away && step ? onScreen(marked.current ?? step.target) : undefined
      place(el, mark.current, !step, moving.current, passed)
      if (arrow.current) arrow.current.style.transform = `translate(${pointer.x}px, ${pointer.y}px)`
      if (ready && !paused && !away && step && !still && !pressing.current) {
        spent.current += passed
        const share = Math.min(1, spent.current / time(text))
        if (bar.current) bar.current.style.width = `${share * 100}%`
        const looks = step.looks ?? []
        const look = looks[switched.current]
        if (look && share >= (switched.current + 1) / (looks.length + 1)) {
          switched.current++
          void choose(look)
        }
        if (share >= 1) {
          spent.current = 0
          move(1)
        }
      }
      frame = requestAnimationFrame(tick)
    }
    frame = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(frame)
  }, [now, still, choose])

  // A phone has the card at the bottom: the page gets room below, so that its end can stand above the card.
  useEffect(() => {
    if (!phone()) return
    const parts = [...document.querySelectorAll<HTMLElement>('main, #drawer, #modal')]
    const room = `${(card()?.offsetHeight ?? 200) + 24}px`
    for (const part of parts) part.style.paddingBottom = room
    return () => {
      for (const part of parts) part.style.paddingBottom = ''
    }
  }, [container, ready])

  // A click or a key in the page: it is theirs, and the tour waits. Keys of the tour itself are taken before the page.
  useEffect(() => {
    const inCard = (e: Event) => e.target instanceof Node && !!card()?.contains(e.target)
    const theirs = () => {
      // Their look is back before their click or key does anything with it.
      if (step?.looks) putBack()
      touched.current = true
      setPaused(true)
      setAway(true)
    }
    const press = (e: Event) => {
      if (!inCard(e)) theirs()
    }
    const key = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey || ['Shift', 'Control', 'Alt', 'Meta'].includes(e.key)) return
      const onPage = e.target === document.body || e.target instanceof HTMLHeadingElement || e.target instanceof HTMLDialogElement
      if (!inCard(e) && !(onPage && !touched.current)) return theirs()
      // Space on a button presses that button.
      if (e.key === ' ' && e.target instanceof HTMLButtonElement) return
      const act = e.key === 'Escape' ? stop : e.key === 'ArrowRight' ? () => move(1) : e.key === 'ArrowLeft' ? () => move(-1) : e.key === ' ' ? () => setPaused((p) => !p) : null
      if (!act) return
      e.preventDefault()
      e.stopPropagation()
      act()
    }
    addEventListener('pointerdown', press, true)
    addEventListener('keydown', key, true)
    addEventListener('popstate', theirs)
    return () => {
      removeEventListener('pointerdown', press, true)
      removeEventListener('keydown', key, true)
      removeEventListener('popstate', theirs)
    }
  }, [move, stop, step, putBack])

  // The keyboard goes to the card, also when the card moves into a dialog. A screen reader hears each step once.
  useEffect(() => {
    if (!ready || touched.current) return
    if (!card()?.contains(document.activeElement)) card()?.focus({ preventScroll: true })
  }, [ready, container])
  useEffect(() => {
    if (!ready) return
    const timer = setTimeout(() => setSaid(`${end ? '' : tr('Step {step} of {all}. ', { step: String(at.index + 1), all: String(steps.length) })}${title}. ${text}`), 150)
    return () => clearTimeout(timer)
  }, [ready, container, at, end, title, text])

  const reset = 'fixed inset-auto m-0 overflow-visible'
  return createPortal(
    <>
      {!end && !away && <div ref={(el) => { mark.current = el; onTop(el) }} popover="manual" data-slot="tour-mark" aria-hidden="true" className={cn(reset, 'pointer-events-none rounded-xl border-0 bg-transparent p-0 opacity-0 shadow-[0_0_0_200vmax_rgb(0_0_0/0.3)] outline-2 outline-action transition-opacity duration-200 data-shown:opacity-100')} />}
      {/* The page stays a little dark on the way, so that it does not flash between two parts. */}
      {!end && !away && <div ref={onTop} popover="manual" data-slot="tour-dim" aria-hidden="true" className={cn(reset, 'pointer-events-none inset-0 h-full w-full max-w-none border-0 bg-[rgb(0_0_0/0.3)] p-0 transition-opacity duration-200', ready && 'opacity-0')} />}
      <div ref={onTop} popover="manual" data-slot="tour" data-step={end ? 'end' : at.index + 1} data-ready={ready || undefined} data-paused={paused || undefined} role="dialog" aria-labelledby="tour-title" aria-describedby="tour-text" tabIndex={-1} className={cn(reset, 'w-[min(520px,calc(100vw-16px))] rounded-xl border-0 bg-pane p-5 text-ink shadow-[0_12px_40px_rgb(0_0_0/0.28)]')}>
        <div className="flex items-center gap-2">
          <p className="text-xs text-muted">{end ? tr('End of the tour') : tr('{n} of {all}', { n: Math.min(told, steps.length - 1) + 1, all: steps.length })}{paused && !end && !still && ' · ' + tr('Paused')}</p>
          <Button variant="ghost" size="icon" className="ml-auto" data-tour="stop" aria-label={tr('Stop the tour')} title={tr('Stop the tour (Escape)')} onClick={stop}>
            <X />
          </Button>
        </div>
        <div key={told} className="motion-safe:animate-[tour-in_0.3s_ease-out_both]">
          <h2 id="tour-title" className="text-base font-semibold">{title}</h2>
          <p id="tour-text" className="mt-1">{text}</p>
        </div>
        {!end && !still && (
          <div aria-hidden="true" className="mt-3 h-0.5 bg-line">
            <div ref={bar} data-slot="tour-progress" className="h-full bg-action" />
          </div>
        )}
        <div className="mt-3 flex flex-wrap items-center gap-2">
          {end ? (
            <>
              <Button variant="primary" data-tour="explore" onClick={() => leave(linkTo('Overview'))}>{tr('Start exploring')}</Button>
              <Button variant="ghost" data-tour="again" onClick={() => { setPaused(false); setAt(({ turn }) => ({ index: 0, way: 1, turn: turn + 1 })) }}>{tr('Watch again')}</Button>
            </>
          ) : (
            <>
              <Button variant="ghost" data-tour="back" disabled={at.index === 0} onClick={() => move(-1)}>
                {tr('Back')}
              </Button>
              {!still && (
                <Button variant="ghost" data-tour="pause" onClick={() => (paused ? goOn() : setPaused(true))}>
                  {paused ? tr('Go on') : tr('Pause#tour')}
                </Button>
              )}
              <Button variant="primary" data-tour="next" className="ml-auto" onClick={() => move(1)}>
                {tr('Next')}
              </Button>
            </>
          )}
        </div>
        <p role="status" className="sr-only">{said}</p>
      </div>
      {!end && !away && !still && (
        <div ref={(el) => { arrow.current = el; onTop(el) }} popover="manual" data-slot="tour-pointer" aria-hidden="true" className={cn(reset, 'pointer-events-none top-0 left-0 border-0 bg-transparent p-0')}>
          <svg viewBox="0 0 24 24" className="relative size-7 origin-top-left drop-shadow-md" aria-hidden="true">
            <path d="M2 2 L2 19 L6.8 14.9 L9.9 21.6 L12.9 20.3 L9.8 13.7 L16 13.2 Z" fill="#111" stroke="#fff" strokeWidth="1.6" strokeLinejoin="round" />
            <path data-pulse d="M2 2 L2 19 L6.8 14.9 L9.9 21.6 L12.9 20.3 L9.8 13.7 L16 13.2 Z" className="fill-action" stroke="#fff" strokeWidth="1.6" strokeLinejoin="round" opacity="0" />
          </svg>
        </div>
      )}
    </>,
    container,
  )
}
