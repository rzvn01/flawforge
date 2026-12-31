// The pointer of the tour: it goes to what is pressed next, as a hand would, so that nobody wonders why the page changes.

export const calm = () => matchMedia('(prefers-reduced-motion: reduce)').matches
/** The tests make the tour shorter, or let each step stay for long. */
export const pace = () => (window as { tourPace?: number }).tourPace ?? 1
/** What moves is never slower than usual. */
export const speed = () => Math.min(1, pace())
export const wait = (ms: number) => new Promise((done) => setTimeout(done, ms))

/** Where it is. The loop of the tour draws it there, also when it stands in another dialog a moment later. */
export const pointer = { x: innerWidth / 2, y: innerHeight / 2 }
const soft = (t: number) => (t < 0.5 ? 4 * t ** 3 : 1 - (-2 * t + 2) ** 3 / 2)

let latest = 0
/** Goes there in a slight curve, longer ways a little slower, also when the page still scrolls on the way. A newer way ends this one. */
export function glide(to: () => [x: number, y: number]) {
  const mine = ++latest
  const from = { ...pointer }
  const [x, y] = to()
  const far = Math.hypot(x - from.x, y - from.y)
  if (calm() || far < 2) {
    Object.assign(pointer, { x, y })
    return Promise.resolve()
  }
  const long = Math.min(900, 320 + far * 0.55) * speed()
  // The curve leans to one side by a part of the way.
  const lean = Math.min(60, far * 0.12)
  const side = { x: ((y - from.y) / far) * lean, y: (-(x - from.x) / far) * lean }
  const began = performance.now()
  return new Promise<void>((done) => {
    const next = (now: number) => {
      if (mine !== latest) return done()
      const t = Math.min(1, (now - began) / Math.max(1, long)), way = soft(t), bend = Math.sin(Math.PI * way)
      const [endX, endY] = to()
      pointer.x = from.x + (endX - from.x) * way + side.x * bend
      pointer.y = from.y + (endY - from.y) * way + side.y * bend
      if (t < 1) requestAnimationFrame(next)
      else done()
    }
    requestAnimationFrame(next)
  })
}

/** Shows a press: the arrow gives way for a moment and lights up in the colour of what can be pressed. */
export async function press(arrow: HTMLElement | null) {
  if (calm() || !arrow) return
  const long = 460 * speed()
  arrow.querySelector('svg')?.animate([{ transform: 'scale(1)' }, { transform: 'scale(0.8)' }, { transform: 'scale(1)' }], { duration: long, easing: 'ease-out' })
  arrow.querySelector('[data-pulse]')?.animate([{ opacity: 0 }, { opacity: 1, offset: 0.35 }, { opacity: 1, offset: 0.6 }, { opacity: 0 }], { duration: long, easing: 'ease-in-out' })
  await wait(long * 0.55)
}

/** Goes to a part of the page and presses it. It scrolls there first when it is out of sight. */
export async function goAndPress(el: HTMLElement, arrow: () => HTMLElement | null, left: () => boolean) {
  if (calm()) return
  const { top, bottom } = el.getBoundingClientRect()
  if (top < 0 || bottom > innerHeight) {
    el.scrollIntoView({ block: 'center', behavior: 'smooth' })
    await wait(350 * speed())
  }
  if (left() || !el.isConnected) return
  await glide(() => {
    const r = el.getBoundingClientRect()
    return [r.left + Math.min(r.width / 2, 70), r.top + r.height / 2]
  })
  if (!left()) await press(arrow())
}

/** The rectangle of the mark or the place of the card, on its way to where it belongs. It follows a page that scrolls. */
export type Box = [left: number, top: number, width: number, height: number]
export function nearer(now: Box | undefined, goal: Box, passed: number): Box {
  if (!now || calm()) return goal
  const part = 1 - Math.exp(-passed / (95 * Math.max(0.05, speed())))
  return now.map((n, i) => {
    const to = goal[i] ?? n
    return Math.abs(to - n) < 0.6 ? to : n + (to - n) * part
  }) as Box
}
