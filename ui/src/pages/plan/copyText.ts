import { tr } from '@/lang'
import { notify, report } from '@/messages'

export async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text)
    notify(tr('Copied'))
  } catch (e) {
    report(e)
  }
}
