import { useEffect, useState } from 'react'
import { createPortal } from 'react-dom'
import { useStore } from '@/lib/store'
import { openDialogs } from './ui/dialog'

const isCut = (el: Element) => el.scrollWidth > el.clientWidth + 1
interface Shown {
  texts: string[]
  left: number
  top: number
}
/** The cut texts in the row that holds the keyboard. */
function cutTextsAt(target: Element): Shown | null {
  const row = target.closest('tr')
  if (!row || !target.matches(':focus-visible')) return null
  const cells = [...row.querySelectorAll<HTMLElement>('[data-cut]')].filter(isCut)
  const [first] = cells
  if (!first) return null
  return { texts: cells.map((cell) => cell.title || cell.innerText), left: first.getBoundingClientRect().left, top: row.getBoundingClientRect().bottom }
}

/**
 * Long names are cut in tables. The mouse gets the full text from the browser; for the keyboard it stands under the row
 * that has the focus. Screen readers read the full text from the table itself.
 */
export function CutTexts() {
  const [shown, setShown] = useState<Shown | null>(null)
  const place = useStore(openDialogs).at(-1) ?? document.body
  useEffect(() => {
    const focus = (e: FocusEvent) => setShown(e.target instanceof Element ? cutTextsAt(e.target) : null)
    const hide = () => setShown(null)
    // Reaching a row with the keyboard can scroll the table.
    const follow = () => setShown(document.activeElement && cutTextsAt(document.activeElement))
    document.addEventListener('focusin', focus)
    document.addEventListener('focusout', hide)
    document.addEventListener('scroll', follow, true)
    return () => {
      document.removeEventListener('focusin', focus)
      document.removeEventListener('focusout', hide)
      document.removeEventListener('scroll', follow, true)
    }
  }, [])
  if (!shown) return null
  return createPortal(
    <div data-slot="cut-text" aria-hidden="true" className="pointer-events-none fixed z-40 grid max-w-[min(90ch,calc(100vw-24px))] gap-0.5 rounded-control bg-ink px-2.5 py-1.5 text-[13px] text-pane shadow-lg" style={{ left: Math.min(shown.left, innerWidth - 320), top: shown.top + 2 }}>
      {shown.texts.map((text, i) => (
        <span key={i}>{text}</span>
      ))}
    </div>,
    place,
  )
}
