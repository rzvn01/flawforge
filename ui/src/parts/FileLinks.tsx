import { rich } from '@/rich'
import { tr } from '@/lang'
import { Download } from 'lucide-react'
import { cn } from '@/lib/cn'
import { Button } from '@/parts/ui/button'

/**
 * The rows of a list as a file, in both forms that there are: one button in two halves, or two links in a line of text.
 * `url` is the address of the CSV file.
 */
export function FileLinks({ url, label = tr('Export'), title, id, link }: { url: string; label?: string; title?: string; id?: string; link?: boolean }) {
  return (
    <span role="group" aria-label={tr('As a file')} className={cn('inline-flex items-center', link && 'gap-1.5')}>
      <Button asChild variant={link ? 'link' : 'outline'} className={cn(!link && 'rounded-r-none')}>
        <a data-export="xlsx" download href={url.replace('.csv', '.xlsx')} title={title}>{rich('{download}{label} Excel', { download: <Download />, label })}</a>
      </Button>
      {link && <span aria-hidden>·</span>}
      <Button asChild variant={link ? 'link' : 'outline'} className={cn(!link && '-ml-px rounded-l-none')}>
        <a data-export="csv" id={id} download href={url} title={title} aria-label={`${label} CSV`}>
          CSV
        </a>
      </Button>
    </span>
  )
}
