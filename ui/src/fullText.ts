// A text that is cut says all of it when the pointer rests on it. That is worked out at that moment, because only then it
// is known what is cut: the columns have other widths in each window.
const given = new WeakMap<HTMLElement, { own: string; ours: string }>()

const isCut = (e: HTMLElement) => e.scrollWidth > e.clientWidth + 1 && /hidden|clip/.test(getComputedStyle(e).overflowX)

export function showFullTexts() {
  document.addEventListener('pointerover', (event) => {
    let at = event.target instanceof Element ? event.target : null
    for (let steps = 0; at && steps < 5; steps++, at = at.parentElement) {
      if (!(at instanceof HTMLElement)) continue
      const before = given.get(at)
      if (before && at.title === before.ours) at.title = before.own
      const inCell = /^(TD|TH)$/.test(at.tagName) && [...at.querySelectorAll<HTMLElement>('.truncate, [data-cut]')].some(isCut)
      if (isCut(at) || inCell) {
        const text = at.innerText.replace(/\s+/g, ' ').trim()
        const own = at.title
        // What a title says beside the text stays, on a line of its own.
        const ours = !own || text.includes(own) ? text : own.includes(text) ? own : text + '\n' + own
        given.set(at, { own, ours })
        at.title = ours
        return
      }
      if (/^(TD|TH|TR|MAIN|DIALOG)$/.test(at.tagName)) return
    }
  }, { passive: true })
}
