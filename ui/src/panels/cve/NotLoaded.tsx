import { RefreshCw } from 'lucide-react'
import { Button } from '@/parts/ui/button'
import { ErrorText } from '@/parts/ui/form'
import { keepKeyboard } from '@/queries'
import { messageOf } from '@/words'

/** In the place of a section whose request failed. */
export const NotLoaded = ({ what, error, again }: { what: string; error: Error; again: () => Promise<unknown> }) => (
  <div data-slot="not-loaded" className="flex flex-wrap items-center gap-x-3 gap-y-1 py-1">
    <ErrorText>{`${what} could not be loaded. ${messageOf(error)}`}</ErrorText>
    <Button size="small" onClick={() => void keepKeyboard(again)}>
      <RefreshCw />
      Try again
    </Button>
  </div>
)
