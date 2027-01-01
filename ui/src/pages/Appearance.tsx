import { checked, language as spoken, tr } from '@/lang'
import { rich } from '@/rich'
import type { ReactNode } from 'react'
import { useStore } from '@/lib/store'
import { choices, chooseLook, shownLook, type Choice as Name } from '@/looks'
import { LookPicture } from '@/parts/LookPicture'
import { PageHeader } from '@/parts/PageHeader'
import { Button } from '@/parts/ui/button'
import { Field, Select } from '@/parts/ui/form'

/** How the pages look for this person. Every choice shows at once and is kept with the account. */
export function Appearance() {
  const { own, ...shown } = useStore(shownLook)
  const chose = Object.keys(own).some((name) => name in choices)
  const theme = shown.mode === 'system' ? systemTheme() : shown.mode === 'dark' ? 'dark' : 'light'
  const now = { look: shown.look, density: shown.density, layout: shown.layout, theme } as const
  return (
    <>
      <PageHeader title={tr('Appearance')} about={tr('Applies only to you, on all your devices. Changes apply immediately.')}>
        <Button data-action="resetlook" disabled={!chose} title={chose ? undefined : tr('You use the default')} onClick={() => void chooseLook({ look: null, mode: null, density: null, layout: null, language: null })}>
          {tr('Use the default')}
        </Button>
      </PageHeader>
      <Language />
      <Choice name="layout" title={tr('Layout')} picture={(layout) => <LookPicture {...now} layout={layout} />} />
      <Choice name="look" title={tr('Look')} picture={(look) => <LookPicture {...now} look={look} />} />
      <Choice name="mode" title={tr('Light or dark')} picture={(mode) => <LookPicture {...now} theme={mode === 'system' ? systemTheme() : mode === 'dark' ? 'dark' : 'light'} />} />
      <Choice name="density" title={tr('Density')} picture={(density) => <LookPicture {...now} density={density} />} />
    </>
  )
}
/** In its own words, so that everybody finds the own one. */
function Language() {
  const { language } = useStore(shownLook)
  return (
    <section className="border-t px-(--edge) py-4">
      <Field name={tr('Language')} hint={tr('Descriptions of scanners stay in their own language.')} className="w-64">
        <Select name="language" value={language} onChange={(e) => void chooseLook({ language: e.target.value })}>
          {choices.language.map(([value, text]) => (
            <option key={value} value={value} lang={value === 'auto' ? undefined : value}>{text}</option>
          ))}
        </Select>
      </Field>
      {!checked.includes(spoken()) && (
        <p data-slot="unchecked" className="mt-2 max-w-[110ch] text-[13px] text-muted">
          {rich('This translation was made by a machine, and no native speaker has checked it yet. Corrections are welcome: <link>how to send one</link>.', { link: (words) => <a className="text-action underline" href="https://github.com/rzvn01/flawforge/blob/main/CONTRIBUTING.md#translations" target="_blank" rel="noreferrer">{words}</a> })}
        </p>
      )}
    </section>
  )
}
const systemTheme = () => (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')

function Choice({ name, title, picture }: { name: Name; title: string; picture: (value: string) => ReactNode }) {
  const chosen = useStore(shownLook)[name]
  const all = choices[name]
  if (all.length < 2) return null
  return (
    <section className="border-t px-(--edge) py-4">
      <fieldset data-slot={name}>
        <legend className="mb-3 text-base font-semibold">{title}</legend>
        <div className="grid grid-cols-[repeat(auto-fill,minmax(210px,264px))] gap-x-4 gap-y-5">
          {all.map(([value, text, about]) => (
            <label key={value} className="grid cursor-pointer content-start gap-2">
              <span className="overflow-hidden rounded-control border border-line-strong outline-offset-2 has-[+*_:checked]:outline-2 has-[+*_:checked]:outline-action">{picture(value)}</span>
              <span className="flex gap-2">
                <input type="radio" name={name} value={value} checked={chosen === value} onChange={() => void chooseLook({ [name]: value })} className="mt-0.5 size-4 shrink-0 accent-action" />
                <span className="grid">
                  <span className="font-medium">{text}</span>
                  {about && <small className="text-[13px] text-muted">{about}</small>}
                </span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>
    </section>
  )
}
