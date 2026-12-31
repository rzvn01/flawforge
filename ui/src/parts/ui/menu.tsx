import { DropdownMenu } from 'radix-ui'
import type { ReactNode } from 'react'

/**
 * A button that opens a short list of links. It is not modal: the page behind it stays usable, and Radix then adds no
 * style element, which the server's Content-Security-Policy would block.
 */
export function Menu({ button, children }: { button: ReactNode; children: ReactNode }) {
  return (
    <DropdownMenu.Root modal={false}>
      <DropdownMenu.Trigger asChild>{button}</DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content align="end" sideOffset={6} collisionPadding={8} className="z-30 grid max-h-(--radix-dropdown-menu-content-available-height) w-68 overflow-auto rounded-control border border-line-strong bg-pane p-1.5 text-ink shadow-lg">
          {children}
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  )
}
export const MenuItem = ({ disabled, children }: { disabled?: boolean; children: ReactNode }) => (
  <DropdownMenu.Item asChild disabled={disabled} className="flex w-full items-center data-disabled:opacity-60 gap-2.5 rounded-control px-2.5 py-2 text-left text-sm outline-none data-highlighted:bg-hover aria-[current=page]:bg-action-soft [&_svg]:size-4 [&_svg]:text-muted">
    {children}
  </DropdownMenu.Item>
)

/** One of a few: the menu stays open, so that the page behind it shows what the choice does. */
export function MenuChoice({ name, value, onChange, children, className }: { name: string; value: string; onChange: (value: string) => void; children: ReactNode; className?: string }) {
  return (
    <DropdownMenu.RadioGroup value={value} onValueChange={onChange} aria-label={name} className={className}>
      {children}
    </DropdownMenu.RadioGroup>
  )
}
export const MenuOption = ({ value, disabled, title, className, children }: { value: string; disabled?: boolean; title?: string; className: string; children: ReactNode }) => (
  <DropdownMenu.RadioItem value={value} disabled={disabled} title={title} data-option={value} onSelect={(e) => e.preventDefault()} className={className}>
    {children}
  </DropdownMenu.RadioItem>
)
