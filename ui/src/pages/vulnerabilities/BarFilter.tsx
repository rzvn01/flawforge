import { tr } from '@/lang'
import { filterBy, useKnown } from '@/filters'
import { cn } from '@/lib/cn'
import { useShown } from '@/navigation'
import { Select } from '@/parts/ui/form'
import { changeTo } from './change'

export type Option = readonly [value: string, text: string, /** It would list nothing. */ none?: boolean]
interface Props {
  name: string
  label: string
  /** The text for "no filter". */
  first: string
  options: readonly Option[]
  /** How many a filter with one answer lists, where that is known. */
  count?: number | null
  /** Why there is nothing to choose. */
  unusable?: string | false
  className?: string
}
/**
 * A filter in the line above a list that can have nothing to list. It stays in sight then, disabled, and so do its answers.
 * One that is set can always be taken away.
 */
export function BarFilter({ name, label, first, options, count, unusable, className }: Props) {
  const { params } = useShown()
  const value = useKnown(name, options.map(([value]) => value))
  const nothing = !value && (count === 0 || !!unusable)
  const [only] = options.length === 1 ? options : []
  return (
    <Select name={name} aria-label={label} disabled={nothing} title={nothing ? unusable || tr('Nothing matches this filter') : undefined} className={cn(value && 'border-action', className)} value={value} onChange={(e) => filterBy(changeTo(params, name, e.target.value))}>
      <option value="">{nothing && count === 0 && only ? only[1] + ' (0)' : first}</option>
      {options.map(([id, text, none]) => (
        <option key={id} value={id} disabled={none && id !== value}>{none ? text + ' (0)' : text}</option>
      ))}
    </Select>
  )
}
