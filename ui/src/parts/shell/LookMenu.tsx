import { tr } from '@/lang'
import { useStore } from '@/lib/store'
import { choices, chooseLook, shownLook } from '@/looks'
import { MenuChoice, MenuOption } from '../ui/menu'

/** Light or dark for this person, which changes with the time of day. Everything else is on the page Appearance. */
export function LookMenu() {
  const { mode } = useStore(shownLook)
  return (
    <MenuChoice name={tr('Light or dark')} value={mode} onChange={(value) => void chooseLook({ mode: value })} className="mx-2.5 mt-1.5 mb-1 flex overflow-hidden rounded-control border border-line-strong">
      {choices.mode.map(([value, text]) => (
        <MenuOption key={value} value={value} className="flex h-7 flex-1 cursor-pointer items-center justify-center border-line-strong px-2 text-[13px] outline-none not-first:border-l data-highlighted:bg-hover data-[state=checked]:bg-action-soft data-[state=checked]:font-semibold data-[state=checked]:text-action">
          {text}
        </MenuOption>
      ))}
    </MenuChoice>
  )
}
