import { cva, type VariantProps } from 'class-variance-authority'
import { Slot } from 'radix-ui'
import type { ComponentProps, ReactNode } from 'react'
import { cn } from '@/lib/cn'

const look = cva(
  "inline-flex shrink-0 items-center justify-center gap-2 rounded-control text-sm font-medium whitespace-nowrap disabled:cursor-default disabled:opacity-45 aria-disabled:cursor-default aria-disabled:opacity-45 [&_svg]:size-4 [&_svg]:shrink-0 [&_svg]:stroke-[1.8]",
  {
    variants: {
      variant: {
        primary: 'bg-action text-action-ink enabled:hover:opacity-90 [a]:hover:opacity-90',
        outline: 'border border-line-strong text-ink enabled:hover:bg-hover [a]:hover:bg-hover',
        ghost: 'text-muted enabled:hover:bg-hover enabled:hover:text-ink',
        link: 'text-action underline-offset-3 enabled:hover:underline',
      },
      size: { normal: 'h-8 px-3', small: 'h-7 px-2', icon: 'size-8', inline: 'h-auto p-0' },
    },
    defaultVariants: { variant: 'outline', size: 'normal' },
  },
)

/** A button that leads to another page. A link cannot be disabled, so it is a button that says `why` while it cannot be used. */
export function LinkButton({ why, href, children, 'data-action': action, ...look }: Pick<ComponentProps<typeof Button>, 'variant' | 'size'> & { why?: string; href: string; children: ReactNode; 'data-action'?: string }) {
  if (why) return <Button {...look} data-action={action} disabled title={why}>{children}</Button>
  return (
    <Button {...look} asChild>
      <a data-action={action} href={href}>{children}</a>
    </Button>
  )
}
/** With `asChild` the child, for example a link, takes the look of the button. */
export function Button({ className, variant, size, asChild, ...rest }: ComponentProps<'button'> & VariantProps<typeof look> & { asChild?: boolean }) {
  const Part = asChild ? Slot.Root : 'button'
  return <Part type={asChild ? undefined : 'button'} data-button={variant ?? 'outline'} {...rest} className={cn(look({ variant, size: size ?? (variant === 'link' ? 'inline' : undefined) }), className)} />
}
