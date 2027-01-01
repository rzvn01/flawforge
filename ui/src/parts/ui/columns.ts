// How wide the columns of a table are. By itself each is as wide as its longest text, up to a limit, and the columns
// without a width of their own share what is left. Whoever drags the edge of a heading decides for all columns of that
// table, in this browser. The widths are CSS variables that count on screen only, so paper keeps its own layout.

const place = 'flawforge.columns'
const mostTables = 80
const longest = 420
const shortest = 44
/** The name of a row is never narrower than this while other columns have room to give. */
const leastName = 160
type Widths = Partial<Record<string, number>>

function read(): Partial<Record<string, Widths>> {
  try {
    const kept: unknown = JSON.parse(localStorage.getItem(place) ?? '{}')
    return kept && typeof kept === 'object' ? kept : {}
  } catch {
    return {}
  }
}
function write(key: string, widths: Widths | undefined) {
  const all = Object.entries(read()).filter(([name]) => name !== key).slice(-mostTables + 1)
  try {
    localStorage.setItem(place, JSON.stringify(Object.fromEntries(widths ? [...all, [key, widths]] : all)))
  } catch {
    // Without a place to keep them, they hold until the page is left.
  }
}

const headsOf = (table: HTMLTableElement) => [...(table.tHead?.rows[0]?.cells ?? [])]
const isShown = (cell: Element) => getComputedStyle(cell).display !== 'none'
const nameOf = (th: HTMLElement, i: number) => th.textContent.trim() || String(i)
/** Tables with the same headings share their widths. */
const keyOf = (table: HTMLTableElement) => headsOf(table).map(nameOf).join('|')
/** A heading without a width in its classes: names and texts, which take the room that is left. */
const isFlexible = (th: Element) => !/(^|\s)((sm|desk|mid|wide|full):)?w-/.test(th.className)

/** A heading that stands over the numbers, and not over the small text behind them, has a margin beside it. */
const marginOf = (cell: Element) => (cell.firstElementChild instanceof HTMLSpanElement ? parseFloat(getComputedStyle(cell.firstElementChild).marginRight) || 0 : 0)
/** The room of the signs for order and filter in a heading. */
const signs = (th: Element) => {
  if (marginOf(th)) return 0 // this heading ends at a margin and cannot push its signs out on the left
  const filter = th.querySelector('[data-column-filter]')
  const alone = [...th.querySelectorAll('svg')].filter((x) => !filter?.contains(x))
  // The edge of the filter button lies in the gap before it and in the space beside the heading.
  return [...alone, ...(filter ? [filter] : [])].reduce((sum, x) => sum + x.getBoundingClientRect().width, 0) + (filter?.getBoundingClientRect().width ? -6 : 0)
}
/** The boxes of what a cell shows: its letters and the boxes around them, like the frame of a mark. What only a screen reader
 * says has letters too, but nobody sees them, so they take no room.
 * Neither does the second line of a short row: it is cut to the width of the first, and has its whole text as a title. */
function shown(cell: Element, range: Range): DOMRect[] {
  const boxes: DOMRect[] = []
  const take = (node: Node) => {
    if (node instanceof Element) {
      if (node.hasAttribute('data-second') || getComputedStyle(node).clipPath !== 'none') return
      boxes.push(...node.getClientRects())
      node.childNodes.forEach(take)
    } else if (node.nodeType === Node.TEXT_NODE) {
      range.selectNodeContents(node)
      boxes.push(...range.getClientRects())
    }
  }
  if (cell.querySelector('[class*="sr-only"], [data-second]')) cell.childNodes.forEach(take)
  else {
    range.selectNodeContents(cell)
    boxes.push(...range.getClientRects())
  }
  return boxes.filter((r) => r.width > 0)
}
/** The width that the letters of a heading need, with its edges: it can lose the room of its signs, never a letter. */
function letters(th: Element, range: Range) {
  const texts = document.createTreeWalker(th, NodeFilter.SHOW_TEXT)
  let left = Infinity, right = -Infinity
  for (let node = texts.nextNode(); node; node = texts.nextNode()) {
    if (!node.nodeValue?.trim() || node.parentElement?.closest('[class*="sr-only"]')) continue
    range.selectNodeContents(node)
    for (const r of range.getClientRects()) {
      left = Math.min(left, r.left)
      right = Math.max(right, r.right)
    }
  }
  const { paddingLeft, paddingRight } = getComputedStyle(th)
  return right > left ? Math.ceil(right - left + parseFloat(paddingLeft) + parseFloat(paddingRight) + marginOf(th)) + 2 : 0
}
/**
 * What each column needs: `widths` for its longest text, `cells` for its rows alone, `words` for the letters of its
 * heading, and `signs`, the room of the signs for order and filter beside them. All of it is measured with the table set
 * free, and not as it is drawn: a heading that is short of room squeezes its signs, and would then say that it has none
 * to give, so the same window could end with two different tables. Every figure is in whole pixels: half a pixel of a
 * frame in one look must not move a column. A need has two pixels of air, so rounding down never cuts a letter.
 */
function needs(table: HTMLTableElement, heads: HTMLElement[]) {
  table.dataset.measure = ''
  const range = document.createRange()
  const need = (cell: Element) => {
    const { paddingLeft, paddingRight } = getComputedStyle(cell)
    const beside = marginOf(cell)
    // An empty box behind a text keeps its place too, but the box around everything leaves it out.
    const boxes = shown(cell, range)
    const width = boxes.length ? Math.max(...boxes.map((r) => r.right)) - Math.min(...boxes.map((r) => r.left)) : 0
    return width + parseFloat(paddingLeft) + parseFloat(paddingRight) + beside + 2
  }
  const at = headsOf(table)
  const out = new Map(heads.map((th) => [th, need(th)]))
  const rows = new Map<HTMLElement, number>()
  const words = heads.map((th) => letters(th, range))
  const beside = heads.map(signs)
  for (const row of table.tBodies[0]?.rows ?? []) {
    if (row.cells.length !== at.length) continue
    at.forEach((th, i) => {
      const cell = row.cells[i]
      const before = out.get(th)
      if (!cell || before == null || before >= longest) return
      const width = need(cell)
      out.set(th, Math.max(before, width))
      rows.set(th, Math.max(rows.get(th) ?? 0, width))
    })
  }
  delete table.dataset.measure
  return {
    widths: heads.map((th) => Math.ceil(Math.min(longest, Math.max(shortest, out.get(th) ?? shortest)))),
    cells: heads.map((th) => Math.floor(Math.min(longest, rows.get(th) ?? 0))),
    words,
    signs: beside.map(Math.floor),
  }
}

function put(table: HTMLTableElement, heads: HTMLElement[], widths: number[]) {
  heads.forEach((th, i) => {
    th.dataset.w = ''
    th.style.setProperty('--w', (widths[i] ?? shortest) + 'px')
  })
  table.dataset.w = ''
  table.style.setProperty('--w', widths.reduce((a, b) => a + b, 0) + 'px')
}
export function clearWidths(table: HTMLTableElement) {
  for (const x of [table, ...headsOf(table)]) {
    delete x.dataset.w
    x.style.removeProperty('--w')
  }
}

/** Gives the columns their widths. It tells whether somebody has set them, and how much wider than its room the table still is. */
function lay(table: HTMLTableElement, room: number) {
  const heads = headsOf(table).filter(isShown)
  if (heads.length < 2 || !room) return { own: false, over: 0 }
  const own = read()[keyOf(table)]
  const { widths, cells, words, signs: beside } = needs(table, heads)
  const total = () => widths.reduce((a, b) => a + b, 0)
  if (own) {
    heads.forEach((th, i) => (widths[i] = own[nameOf(th, headsOf(table).indexOf(th))] ?? widths[i] ?? shortest))
    widths[widths.length - 1] = Math.max(widths.at(-1) ?? 0, (widths.at(-1) ?? 0) + room - total())
  } else {
    const flexible = heads.flatMap((th, i) => (isFlexible(th) ? [i] : []))
    // Spare room goes to all columns alike, so that no gap stands behind the names. What is too much comes off the long
    // texts first, but they stay readable; then the table scrolls. A box to tick and a button keep their size.
    // So does a number in front of each row.
    const isCount = (th: Element, i: number) => th.textContent.trim().length <= 3 && (widths[i] ?? 0) < 90 && getComputedStyle(th).textAlign !== 'right'
    const worded = heads.flatMap((th, i) => (th.textContent.trim() && !th.querySelector('.sr-only, input') && !isCount(th, i) ? [i] : []))
    // Too much: first goes the room beside the words of a heading, which its two small signs have. The first
    // column is the name of the row, with its marks, and stays whole.
    for (const i of worded.slice(1)) {
      const over = total() - room, width = widths[i] ?? 0
      if (over <= 0) break
      widths[i] = Math.min(width, Math.max(width - (beside[i] ?? 0), words[i] ?? 0, cells[i] ?? 0, width - over))
    }
    const left = room - total()
    const share = worded.length ? worded : flexible.length ? flexible : [heads.length - 1]
    if (left > 0) for (const i of share) widths[i] = Math.floor((widths[i] ?? 0) + left / share.length)
    // Still too much: the widest texts give way, a little each, before the last column leaves the page. A short text like a
    // status is as wide as the others only at the end, so it stays whole as long as a long name beside it can be cut.
    const texts = worded.slice(1).filter((i) => heads[i] && getComputedStyle(heads[i]).textAlign !== 'right')
    // The text of a row can be cut, it has a title. The heading over it stays whole.
    const shorten = (floor: number) => {
      const least = (i: number) => Math.max(floor, words[i] ?? 0)
      for (let over = total() - room; over > 0; over = total() - room) {
        const able = texts.filter((i) => (widths[i] ?? 0) > least(i))
        const widest = able.reduce((a, b) => ((widths[b] ?? 0) > (widths[a] ?? 0) ? b : a), able[0] ?? -1)
        if (widest < 0) break
        widths[widest] = Math.max(least(widest), (widths[widest] ?? 0) - Math.min(over, 10))
      }
    }
    shorten(110)
    // Then the name of the row gives way: a name that is cut can still be read, a column outside of the box cannot be seen.
    // An ID has a width of its own and stays whole: half a CVE ID says nothing.
    const name = worded[0], named = name == null ? undefined : heads[name]
    if (name != null && named && isFlexible(named) && total() > room) widths[name] = Math.max(Math.min(widths[name] ?? 0, leastName), (widths[name] ?? 0) - (total() - room))
    // Long dates and headings of some languages need the last of it.
    shorten(80)
    const rest = room - total()
    if (rest > 0) widths[share[0] ?? 0] = (widths[share[0] ?? 0] ?? 0) + rest
  }
  put(table, heads, widths)
  return { own: !!own, over: total() - room }
}

/**
 * What a table leaves out when it has no room, in this order: the columns that only the widest windows show, then those
 * of wide windows with the small texts behind numbers. Which columns a table shows depends on the window, but its room
 * also on what stands beside it, like open filters, and on how long its numbers are. See `data-tight` in app.css.
 */
const steps = [
  ['1', '.max-full\\:hidden'],
  ['2', '.max-wide\\:hidden, .max-wide\\:sr-only'],
] as const
/** Whether the heading or the first row still shows any of these. */
const shows = (table: HTMLTableElement, what: string) =>
  [table.tHead, table.tBodies[0]?.rows[0]].some((part) => [...(part?.querySelectorAll(what) ?? [])].some((x) => (x.matches('th, td') ? isShown(x) : getComputedStyle(x).clipPath === 'none')))

/** Gives the columns their widths, and tells whether somebody has set them. */
export function fitColumns(table: HTMLTableElement, room: number) {
  delete table.dataset.tight
  let now = lay(table, room)
  for (const [step, what] of steps) {
    if (now.own || now.over < 1) break
    if (!shows(table, what)) continue
    table.dataset.tight = step
    now = lay(table, room)
  }
  return now.own
}

/** Follows the pointer from the edge of a heading. The other columns keep their widths, as in a spreadsheet. */
export function dragColumn(th: HTMLTableCellElement, startX: number, done: () => void) {
  const table = th.closest('table')
  if (!table) return
  const heads = headsOf(table).filter(isShown)
  const widths = heads.map((x) => x.getBoundingClientRect().width)
  const at = heads.indexOf(th)
  const start = widths[at] ?? shortest
  let moved = false
  const move = (e: PointerEvent) => {
    moved ||= Math.abs(e.clientX - startX) > 2
    if (!moved) return
    widths[at] = Math.round(Math.max(shortest, start + e.clientX - startX))
    put(table, heads, widths)
  }
  const end = () => {
    removeEventListener('pointermove', move)
    removeEventListener('pointerup', end)
    removeEventListener('pointercancel', end)
    document.documentElement.style.cursor = ''
    if (moved) keep(table, heads, widths)
    done()
  }
  document.documentElement.style.cursor = 'col-resize'
  addEventListener('pointermove', move)
  addEventListener('pointerup', end)
  addEventListener('pointercancel', end)
}
function keep(table: HTMLTableElement, heads: HTMLTableCellElement[], widths: number[]) {
  const all = headsOf(table)
  write(keyOf(table), Object.fromEntries(heads.map((th, i) => [nameOf(th, all.indexOf(th)), widths[i] ?? shortest])))
}
/** A double click on the edge: as wide as the longest text. */
export function fitColumn(th: HTMLTableCellElement) {
  const table = th.closest('table')
  if (!table) return
  const heads = headsOf(table).filter(isShown)
  const widths = heads.map((x) => x.getBoundingClientRect().width)
  widths[heads.indexOf(th)] = needs(table, heads).widths[heads.indexOf(th)] ?? shortest
  put(table, heads, widths)
  keep(table, heads, widths)
}
export const forgetColumns = (table: HTMLTableElement) => write(keyOf(table), undefined)
