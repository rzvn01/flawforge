import { useEffect, useState, type ComponentType } from 'react'
import { useStore } from '@/lib/store'
import { report } from '@/messages'
import { pageFile } from '@/newVersion'
import { touring } from './start'

/** Fetches the tour when somebody asks for it. It is in the page in the public demo only. */
export function TourHost() {
  const on = useStore(touring)
  const [Tour, setTour] = useState<ComponentType>()
  useEffect(() => {
    if (!on || Tour) return
    pageFile(() => import('./Tour').then((m) => m.Tour)).then(
      (found) => setTour(() => found),
      (e: unknown) => {
        touring.set(0)
        report(e)
      },
    )
  }, [on, Tour])
  return on && Tour ? <Tour key={on} /> : null
}
