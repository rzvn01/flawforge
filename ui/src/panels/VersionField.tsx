import { rich } from '@/rich'
import { tr } from '@/lang'
import { Field, Select } from '@/parts/ui/form'
import { num } from '@/words'

interface Props {
  /** What is chosen on screen: the name of one version, or how many. */
  these: string
  /** How many versions of it have the finding now. */
  count?: number
  any: boolean
  /** A fix is in one build, so it cannot be for any version. */
  fixed: boolean
  onChange: (any: boolean) => void
}
/** Whether a decision is for any version of an image or only for what is on screen. */
export function VersionField({ these, count, any, fixed, onChange }: Props) {
  const hint = fixed ? tr('A fix is in one version. When a later one still has the finding, it awaits review again.') : any ? tr('Versions that come later are covered too, up to this severity. Choose the other one when the reason is only true for this build.') : tr('The next version awaits review again.')
  return (
    <Field name={tr('Applies to')} hint={hint}>
      <Select name="versions" value={any && !fixed ? 'any' : 'this'} onChange={(e) => onChange(e.target.value === 'any')}>
        <option value="any" disabled={fixed}>{rich('Any version of the image{x1}', { x1: count ? tr(' ({count} now)', { count: num(count) }) : '' })}</option>
        <option value="this">{these}</option>
      </Select>
    </Field>
  )
}
