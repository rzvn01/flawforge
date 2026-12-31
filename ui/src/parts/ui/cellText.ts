// What a cell counts as when its table is sorted and filtered.

/** Not a part of what the cell says: the second line of a short row, which repeats other columns, and the titles of pictures. */
const beside = '[data-second], svg'

/**
 * The text of a cell, with a space wherever the eye sees a gap. It is the same for a row on another page: those are not
 * drawn, and `innerText` runs all their texts together, with those that the window has no room for.
 */
export const textOf = (cell: HTMLTableCellElement) => (cell.childElementCount ? wordsIn(cell) : cell.textContent).replace(/\s+/g, ' ').trim()

function wordsIn(box: Element): string {
  const { display, flexDirection, columnGap } = getComputedStyle(box)
  const flex = display.includes('flex')
  const spaced = flex && (flexDirection.startsWith('column') || parseFloat(columnGap) > 0)
  const words = [...box.childNodes].map((node) => {
    if (node instanceof Text) return node.data
    if (!(node instanceof Element) || node.matches(beside)) return ''
    // Of a list to choose from only what is chosen, not everything that could be.
    if (node instanceof HTMLSelectElement) return ` ${[...node.selectedOptions].map((o) => o.text).join(', ')} `
    const style = getComputedStyle(node)
    if (style.display === 'none') return ''
    // The parts of a cut name touch each other, and stay one word.
    const block = !flex && !style.display.startsWith('inline')
    const apart = spaced || block || node.matches('small') || !!parseFloat(style.marginLeft) || !!parseFloat(style.marginRight)
    return apart ? ` ${wordsIn(node)} ` : wordsIn(node)
  })
  return words.join('')
}
