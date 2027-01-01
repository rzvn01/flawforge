import { tr } from '@/lang'
import { ListChecks } from 'lucide-react'
import { linkTo, type Params } from '@/address'
import { Button } from './ui/button'

/** To what waits for review, everywhere or for the filters given. */
export const ReviewButton = ({ filters }: { filters?: Params }) => (
  <Button asChild variant="primary">
    <a data-action="queue" href={linkTo('Vulnerabilities', { state: 'needs-review', ...filters })}>
      <ListChecks />
      {tr('Review vulnerabilities')}
    </a>
  </Button>
)
