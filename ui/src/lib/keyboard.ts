/** What tells a control apart from the others in its row. */
const nameOf = (el: Element) => [...el.attributes].find(({ name }) => name.startsWith('data-') && name !== 'data-slot')?.name

/**
 * Remembers which control holds the keyboard. The answer gives it back after the rows were read again: to the same
 * control, to the row that took the place of its row, or to the search box of what is open.
 */
export function placeOfKeyboard() {
  const el = document.activeElement
  const row = el?.closest('tr')
  const table = row?.closest('tbody')
  const at = row && table ? [...table.rows].indexOf(row) : -1
  const name = el && nameOf(el)
  return () => {
    const now = document.activeElement
    if (now && now !== document.body && now.isConnected && !(now instanceof HTMLDialogElement)) return
    const place = at >= 0 && table?.isConnected ? table.rows[Math.min(at, table.rows.length - 1)] : undefined
    const next = (name && place?.querySelector<HTMLElement>(`[${name}]`)) || place?.querySelector<HTMLElement>('a[data-row], button') || document.querySelector<HTMLElement>('dialog[open] input[type=search]') || document.querySelector('main')
    next?.focus({ preventScroll: true })
  }
}
