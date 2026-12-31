import { useLayoutEffect, useRef } from 'react'

/** The newest values, for a loop that runs beside React. */
export function useLatest<T>(value: T) {
  const ref = useRef(value)
  useLayoutEffect(() => {
    ref.current = value
  })
  return ref
}
