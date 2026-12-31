import { useEffect, useRef } from 'react'

/** On a short screen the preview pushes the button down; this keeps it in view. */
export function useInView(shown: unknown) {
  const button = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    if (shown) button.current?.scrollIntoView({ block: 'nearest' })
  }, [shown])
  return button
}
