import { notify, report } from '@/messages'

export async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text)
    notify('Copied')
  } catch (e) {
    report(e)
  }
}
