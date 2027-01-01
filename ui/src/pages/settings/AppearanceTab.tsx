import { tr } from '@/lang'
import { useMutation } from '@tanstack/react-query'
import { Upload } from 'lucide-react'
import { useRef } from 'react'
import * as api from '@/api'
import { useStore } from '@/lib/store'
import { choices, readLook, shownLook } from '@/looks'
import { notify } from '@/messages'
import { useDemo } from '@/parts/shell/DemoBar'
import { Button } from '@/parts/ui/button'
import { ErrorText, Field, Input, Select } from '@/parts/ui/form'
import { refresh } from '@/queries'
import type { Appearance } from '@/types'
import { messageOf } from '@/words'
import type { PartProps } from './draft'
import { Section } from './parts'

const fields = [['look', tr('Look')], ['mode', tr('Light or dark')], ['density', tr('Density')], ['layout', tr('Layout')], ['language', tr('Language')]] as const
/** What the browser's own field for colours shows while there is none. */
const noColour = '#076457'
const enough = 4.5

/** How the pages look for everybody who has not chosen for themselves, and whose FlawForge it is. */
export function AppearanceTab({ settings, draft: { appearance }, onChange, onReset }: PartProps) {
  const common = { settings, onReset }
  const change = (next: Partial<Appearance>) => onChange({ appearance: { ...appearance, ...next } })
  const accent = appearance.accent.trim().toLowerCase()
  return (
    <>
      <Section {...common} title={tr('Organization default')} keys={['appearance']} about={tr('For the sign-in page, and for all users who have not chosen their own appearance in the menu under their name.')}>
        <div className="flex flex-wrap gap-x-4 gap-y-3">
          {fields.filter(([name]) => choices[name].length > 1).map(([name, title]) => (
            <Field key={name} name={title} hint={choices[name].find(([value]) => value === appearance[name])?.[2]} className="w-64">
              <Select name={name} value={appearance[name]} onChange={(e) => change({ [name]: e.target.value })}>
                {choices[name].map(([value, text]) => (
                  <option key={value} value={value}>
                    {text}
                  </option>
                ))}
              </Select>
            </Field>
          ))}
        </div>
      </Section>
      <section className="border-t px-(--edge) py-4">
        <h2 className="text-base font-semibold">{tr('Your organization')}</h2>
        <p className="mt-0.5 mb-3 max-w-[110ch] text-muted">{tr('Shown beside the name of FlawForge, also on the sign-in page.')}</p>
        <div className="flex flex-wrap gap-x-4 gap-y-3">
          <Field name={tr('Name')} className="w-64">
            <Input name="organization" maxLength={60} value={appearance.organization} onChange={(e) => change({ organization: e.target.value })} />
          </Field>
          <div className="grid content-start gap-1">
            <Field name={tr('Accent colour')} hint={accentHint(accent)} className="w-64">
              <Input name="accent" maxLength={7} placeholder={tr('Colour of the look')} spellCheck={false} value={appearance.accent} onChange={(e) => change({ accent: e.target.value })} />
            </Field>
          </div>
          <input type="color" aria-label={tr('Pick the accent colour')} className="mt-5.5 h-8 w-12 cursor-pointer rounded-control border border-line-strong bg-pane p-1" value={isColour(accent) ? accent : noColour} onChange={(e) => change({ accent: e.target.value })} />
        </div>
        <p className="mt-2 max-w-[110ch] text-[13px] text-muted">{tr('The accent is for links and buttons. Red, orange and yellow mean severity here, so another colour is easier to understand. High contrast keeps its own.')}</p>
        <Logo />
      </section>
    </>
  )
}
const isColour = (text: string) => /^#[0-9a-f]{6}$/.test(text)
function accentHint(accent: string) {
  if (!accent) return tr('Such as #0b5fa5. Empty: the colour of the look.')
  if (!isColour(accent)) return tr('Write it like #0b5fa5.')
  const n = Math.floor(contrast(accent, '#ffffff') * 10) / 10
  return tr('Contrast {n1} to 1{x2}', { n1: n, x2: (n < enough ? tr(': too light, it needs {enough} to 1.', { enough }) : '.') })
}

const largest = 100_000
/** A file is saved at once, unlike the fields above it. */
function Logo() {
  const { logo } = useStore(shownLook)
  const demo = useDemo()
  const input = useRef<HTMLInputElement>(null)
  const after = async (text: string) => {
    await readLook()
    await refresh()
    notify(text)
  }
  const send = useMutation({
    mutationFn: async (file: File) => {
      if (file.size > largest) throw Error(tr('The logo can have up to 100 KB.'))
      await api.uploadLogo(file)
      await after(tr('Logo saved'))
    },
    onSettled: () => {
      if (input.current) input.current.value = ''
    },
  })
  const remove = useMutation({ mutationFn: () => api.removeLogo().then(() => after(tr('Logo removed'))) })
  const busy = send.isPending || remove.isPending
  const error = send.error ?? remove.error
  if (demo) return <p className="mt-4 text-muted">{tr('A logo of your own is off in this demo.')}</p>
  return (
    <div data-slot="logo" className="mt-4">
      <h3 className="text-sm font-semibold">{tr('Logo')}</h3>
      <div className="mt-1 flex flex-wrap items-center gap-3">
        {logo && <img src={logo} alt={tr('The logo now')} className="max-h-8 max-w-40 object-contain" />}
        <Button aria-disabled={busy || undefined} data-action="logo" onClick={() => busy || input.current?.click()}>
          <Upload />
          {logo ? tr('Replace') : tr('Upload')}
        </Button>
        <Button variant="link" data-action="removelogo" disabled={!logo} title={logo ? undefined : tr('There is no logo')} aria-disabled={busy || undefined} onClick={() => busy || remove.mutate()}>
          {tr('Remove')}
        </Button>
        <span className="text-[13px] text-muted">{tr('PNG or plain SVG, up to 100 KB. It is saved at once.')}</span>
        <input ref={input} type="file" accept=".png,.svg" hidden aria-label={tr('Logo file')} onChange={(e) => e.target.files?.[0] && send.mutate(e.target.files[0])} />
      </div>
      <ErrorText>{error ? messageOf(error) : ''}</ErrorText>
    </div>
  )
}
