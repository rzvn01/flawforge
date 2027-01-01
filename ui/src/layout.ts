// How the app is arranged. The words are those of public/theme.js and internal/config: classic, dashboard, workbench.
// A layout changes the frame and never the address, so a link opens in the layout of whoever follows it. A window without
// room for the menu beside the page has one arrangement only, and so has paper.
import { tr } from '@/lang'
import { useEffect } from 'react'
import { createStore, useStore } from './lib/store'
import { useNarrow } from './lib/useNarrow'
import { shownLook } from './looks'
import { notify } from './messages'
import { benchMenuCollapsed, menuCollapsed, toggleBenchMenu, toggleMenu } from './preferences'

export type Layout = 'classic' | 'dashboard' | 'workbench'

let told = false
/** Somebody chose the workbench and has a window without room for it: that is said once, except on a phone. */
export function useTooNarrow() {
  const { layout } = useStore(shownLook)
  const narrow = useNarrow()
  useEffect(() => {
    if (layout !== 'workbench' || !narrow || told || innerWidth < 761) return
    told = true
    notify(tr('This window is too narrow for the Workbench, so it looks as in Classic. The Workbench needs 1,281 pixels.'))
  }, [layout, narrow])
}

/** The layout on screen. */
export function useLayout(): Layout {
  const { layout } = useStore(shownLook)
  return useNarrow() ? 'classic' : (layout as Layout)
}

/** Whether the menu beside the page shows icons only, and the way to change it. */
export function useMenuCollapsed(): [boolean, () => void] {
  const layout = useLayout()
  const usual = useStore(menuCollapsed)
  const inBench = useStore(benchMenuCollapsed)
  if (layout === 'dashboard') return [false, () => undefined]
  if (layout === 'classic') return [usual, toggleMenu]
  return [inBench, toggleBenchMenu]
}
/** The page on screen as the path in the bar of the dashboard layout names it, when it belongs to a list. */
export const pathEnd = createStore('')
