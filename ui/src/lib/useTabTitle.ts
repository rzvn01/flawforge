import { useEffect } from 'react'
import { useShown } from '@/navigation'

/** The browser tab names what the page is about, for example one host. src/navigation.ts names every page first. */
export function useTabTitle(name: string) {
  const shown = useShown()
  useEffect(() => {
    document.title = name + ' - FlawForge'
  }, [name, shown])
}
