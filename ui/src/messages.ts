// Short messages at the bottom, and questions in the app's own window instead of the browser's.
import { createStore } from '@/lib/store'
import { SignedOutError } from './api'
import { messageOf } from './words'

export interface Action {
  label: string
  run: () => void
}
interface Message {
  text: string
  action?: Action
  /** Its button was pressed. */
  done?: boolean
  /** Something went wrong: the message stays longer and can be closed. */
  failed?: boolean
  /** The dialog that was open when the message came. */
  form: Element | null
}
export const toast = createStore<Message | null>(null)
let timer: ReturnType<typeof setTimeout> | undefined
export function closeToast() {
  clearTimeout(timer)
  toast.set(null)
}
function show(message: Omit<Message, 'form'>, time: number) {
  clearTimeout(timer)
  toast.set({ ...message, form: document.querySelector('#modal') })
  timer = setTimeout(closeToast, time)
}
/** With an action (Undo) the message stays longer and carries a button. */
export const notify = (text: string, action?: Action) => show({ text, action }, action ? 15_000 : 4000)
export const notifyFailed = (text: string, action?: Action) => show({ text, action, failed: true }, 15_000)
/** The button stays for a moment, so that the second click of a double click does not reach the row under the message. */
export function runAction() {
  const message = toast.get()
  if (!message?.action || message.done) return
  clearTimeout(timer)
  toast.set({ ...message, done: true })
  timer = setTimeout(closeToast, 700)
  message.action.run()
}
export function report(e: unknown) {
  if (e instanceof SignedOutError) return
  notifyFailed(messageOf(e))
  console.error(e)
}

export interface Field {
  name: string
  label: string
  type?: 'text' | 'email' | 'checkbox'
  maxLength?: number
}
interface Question {
  title: string
  text?: string
  ok: string
  /** Something to read, with nothing to decide. */
  only?: true
  loses?: true
  fields?: Field[]
}
export type Answer = Partial<Record<string, string>>
export const question = createStore<(Question & { resolve: (answer: Answer | null) => void }) | null>(null)
export function cancelQuestion() {
  const open = question.get()
  question.set(null)
  open?.resolve(null)
}
/** Resolves to what was filled in, or to null when it is cancelled. */
export const ask = (q: Question) =>
  new Promise<Answer | null>((resolve) => {
    question.set({ ...q, resolve })
  })
