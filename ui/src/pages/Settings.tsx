import { tr } from '@/lang'
import { rich } from '@/rich'
import { useMutation, useSuspenseQuery } from '@tanstack/react-query'
import { Tabs } from 'radix-ui'
import { useLayoutEffect, useRef, useState, type SyntheticEvent } from 'react'
import * as api from '@/api'
import { ask, report } from '@/messages'
import { placeOfKeyboard } from '@/lib/keyboard'
import { useCurrentInView } from '@/lib/useCurrentInView'
import { correctAddress, unsaved, useShown } from '@/navigation'
import { PageHeader } from '@/parts/PageHeader'
import { tabList, tabLook } from '@/parts/tabs'
import { Button } from '@/parts/ui/button'
import { ErrorText } from '@/parts/ui/form'
import { NoRows } from '@/parts/ui/table'
import { client, drawn, isSending, refresh, settingsQuery, useData } from '@/queries'
import { listed } from '@/scanners'
import type { SettingKey } from '@/types'
import { readLook } from '@/looks'
import { messageOf } from '@/words'
import { editedTabs, onNewer, problemIn, settingNames, toDraft, toValues, type Draft, type SettingsTab } from './settings/draft'
import { AppearanceTab } from './settings/AppearanceTab'
import { GeneralTab } from './settings/GeneralTab'
import { HistoryTab } from './settings/HistoryTab'
import { HostFactsTab } from './settings/HostFactsTab'
import { hasChannel, NotifyTab } from './settings/NotifyTab'
import { TeamsTab } from './settings/TeamsTab'
import { TicketSystems } from './settings/TicketSystems'
import { Tokens } from './settings/Tokens'
import { Users } from './settings/Users'

export function Settings() {
  const { user } = useData()
  if (user.admin) return <Form />
  return (
    <>
      <PageHeader title={tr('Settings')} about={tr('Only administrators can change settings.')} />
      <NoRows>{tr('Ask an administrator when a deadline, a team or a notification should change.')}</NoRows>
    </>
  )
}

const tabs: [SettingsTab, string][] = [
  ['general', tr('General')],
  ['teams', tr('Teams')],
  ['host-facts', tr('Host facts')],
  ['notifications', tr('Notifications')],
  ['ticket-systems', tr('Ticket systems')],
  ['appearance', tr('Appearance')],
  ['access', tr('Access')],
  ['history', tr('Change history')],
]
const editors = { general: GeneralTab, teams: TeamsTab, 'host-facts': HostFactsTab, notifications: NotifyTab, appearance: AppearanceTab }
const isEdited = (tab: SettingsTab): tab is keyof typeof editors => tab in editors
const isTab = (tab = ''): tab is SettingsTab => tabs.some(([name]) => name === tab)
const showTab = (tab: SettingsTab) => correctAddress({ params: tab === 'general' ? {} : { tab } })

/** The whole page is one form: a change on one tab stays while another is looked at, and is saved with it. */
function Form() {
  const { groups, signIn, demo } = useData()
  const { params } = useShown()
  const { data: settings } = useSuspenseQuery(settingsQuery)
  const tab = isTab(params.tab) ? params.tab : 'general'
  const line = useCurrentInView<HTMLDivElement>(tab)
  const [draft, setDraft] = useState(() => toDraft(settings.values))
  const [problem, setProblem] = useState('')
  // Saved, here or by somebody else: the form goes on with what the server has now, and with what is not saved yet.
  const [seen, setSeen] = useState(settings)
  if (seen !== settings) {
    setSeen(settings)
    setDraft(unsaved.get() ? onNewer(draft, seen.values, settings.values) : toDraft(settings.values))
  }
  const editedMeanwhile = useRef(false)
  // At once, and not a moment later: by then somebody can be typing in the form that comes after this one.
  useLayoutEffect(() => () => unsaved.set(null), [])

  const save = useMutation({
    mutationKey: ['settings'],
    mutationFn: async (values: Partial<Record<SettingKey, unknown>>) => {
      editedMeanwhile.current = false
      try {
        await api.saveSettings(values as Parameters<typeof api.saveSettings>[0], settings.revision)
      } catch (e) {
        if (!(e instanceof api.ConflictError)) throw e
        await client.invalidateQueries({ queryKey: settingsQuery.queryKey })
        throw Error(tr('Another person saved settings meanwhile. The form shows them now and keeps your changes: check it, then save again.'))
      }
    },
    onSuccess: async () => {
      if (!editedMeanwhile.current) unsaved.set(null)
      await readLook().catch(report)
      await refresh().catch(report)
    },
  })
  function change(next: Partial<Draft>) {
    setDraft((d) => ({ ...d, ...next }))
    unsaved.set({ page: 'Settings', title: tr('Leave Settings?') })
    editedMeanwhile.current = true
    save.reset()
  }
  function submit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault()
    if (isSending('settings')) return
    const found = problemIn(draft)
    setProblem(found?.text ?? '')
    save.reset()
    if (!found) return save.mutate({ ...toValues(draft) })
    showTab(found.tab)
    const form = e.currentTarget
    // The field is there once its tab is.
    if (found.at) setTimeout(() => form.querySelector<HTMLElement>(found.at ?? '')?.focus(), 100)
  }
  async function reset(key: SettingKey) {
    if (!(await ask({ title: tr('Reset "{x1}"?', { x1: settingNames[key] }), text: tr('The value from the configuration of the server counts again, at once.{x1}', { x1: (unsaved.get() ? ' ' + tr('Unsaved changes on this page will be lost.') : '') }), ok: tr('Reset') }))) return
    setProblem('')
    // The button goes away with the value; the keyboard goes on to the page.
    await drawn()
    const back = placeOfKeyboard()
    save.mutate({ [key]: null }, { onSettled: () => void drawn().then(back) })
  }
  const edited = unsaved.get() ? editedTabs(draft, settings.values) : []
  const Editor = isEdited(tab) ? editors[tab] : null
  return (
    <Tabs.Root value={tab} onValueChange={(next) => {
      if (!isTab(next)) return
      // What was said about saving belongs to the tab where it was said.
      if (!save.isPending) save.reset()
      setProblem('')
      showTab(next)
    }} className="flex min-w-0 flex-1 flex-col">
      <PageHeader title={tr('Settings')} about={tr('What you save applies to everyone at once. Until you change a value here, the one from the configuration of the server applies.')} />
      <Tabs.List ref={line} aria-label={tr('Settings')} className={tabList}>
        {tabs.map(([name, text]) => (
          <Tabs.Trigger key={name} value={name} data-tabto={name} className={tabLook}>
            {text}
            {edited.includes(name) && <span data-slot="unsaved" className="ml-1.5 text-xs text-warn">{tr('not saved')}</span>}
          </Tabs.Trigger>
        ))}
      </Tabs.List>
      <Tabs.Content value={tab} tabIndex={-1} className="flex min-w-0 flex-1 flex-col">
        {Editor && (
          <form data-slot="settings" noValidate className="flex flex-1 flex-col" onSubmit={submit}>
            <Editor settings={settings} draft={draft} onChange={change} onReset={(key) => void reset(key)} />
            {/* The save button stays in view while a long tab scrolls. */}
            <div hidden={tab === 'notifications' && !hasChannel(settings.channels)} className="sticky bottom-0 mt-auto flex min-h-13 items-center gap-4 border-t bg-pane px-(--edge) py-2">
              <Button type="submit" variant="primary" aria-disabled={save.isPending || undefined}>
                {tr('Save settings')}
              </Button>
              {edited.some((name) => name !== tab) && <p data-slot="also-saved" className="text-muted">{rich('Also saves {x1}.', { x1: listed(tabs.flatMap(([name, text]) => (name !== tab && edited.includes(name) ? [text] : []))) })}</p>}
              <p role="status" data-slot="saved" className="text-muted empty:hidden">
                {save.isSuccess && tr('Saved.')}
              </p>
              <ErrorText>{problem || (save.error ? messageOf(save.error) : '')}</ErrorText>
            </div>
            <datalist id="group-names">
              {groups.map((g) => (
                <option key={g} value={g} />
              ))}
            </datalist>
          </form>
        )}
        {tab === 'ticket-systems' && <TicketSystems />}
        {tab === 'access' && (
          <>
            {demo ? <p className="border-t px-(--edge) py-4 text-muted">{tr('API tokens and accounts are off in this demo.')}</p> : <Tokens />}
            {signIn.local && <Users />}
          </>
        )}
        {tab === 'history' && <HistoryTab history={settings.history} />}
      </Tabs.Content>
    </Tabs.Root>
  )
}
