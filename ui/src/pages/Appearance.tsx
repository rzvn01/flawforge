import type { ReactNode } from 'react'
import { useStore } from '@/lib/store'
import { choices, chooseLook, shownLook, type Choice as Name } from '@/looks'
import { LookPicture } from '@/parts/LookPicture'
import { PageHeader } from '@/parts/PageHeader'
import { Button } from '@/parts/ui/button'

/** How the pages look for this person. Every choice shows at once and is kept with the account. */
export function Appearance() {
  const { own, ...shown } = useStore(shownLook)
  const chose = Object.keys(own).some((name) => name in choices)
  const theme = shown.mode === 'system' ? systemTheme() : shown.mode === 'dark' ? 'dark' : 'light'
  const now = { look: shown.look, density: shown.density, layout: shown.layout, theme } as const
  return (
    <>
      <PageHeader title="Appearance" about="Applies only to you, on all your devices. Changes apply immediately.">
        <Button data-action="resetlook" disabled={!chose} title={chose ? undefined : 'You use the default'} onClick={() => void chooseLook({ look: null, mode: null, density: null, layout: null })}>
          Use the default
        </Button>
      </PageHeader>
      <Choice name="layout" title="Layout" picture={(layout) => <LookPicture {...now} layout={layout} />} />
      <Choice name="look" title="Look" picture={(look) => <LookPicture {...now} look={look} />} />
      <Choice name="mode" title="Light or dark" picture={(mode) => <LookPicture {...now} theme={mode === 'system' ? systemTheme() : mode === 'dark' ? 'dark' : 'light'} />} />
      <Choice name="density" title="Density" picture={(density) => <LookPicture {...now} density={density} />} />
    </>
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
