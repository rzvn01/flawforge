import { Fragment, type ReactNode } from 'react'
import { many, tr } from './lang'

/** A sentence with links or other elements in it, whole for whoever translates it: {name} stands for a value, and <name>words</name>
 * for words inside an element. */
type Values = Record<string, ReactNode | ((inner: ReactNode) => ReactNode)>
export const rich = (text: string, values: Values): ReactNode => place(tr(text), values)
/** The same for a sentence that depends on a number. */
export const richMany = (n: number, one: string, other: string, values: Values): ReactNode => place(many(n, one, other), values)

function place(own: string, values: Values): ReactNode {
  const out: ReactNode[] = []
  let last = 0
  for (const m of own.matchAll(/\{(\w+)\}|<(\w+)>(.*?)<\/\2>/g)) {
    const value = values[m[1] ?? m[2] ?? '']
    if (value === undefined && !(m[1] && m[1] in values)) continue
    if (m.index > last) out.push(own.slice(last, m.index))
    out.push(typeof value === 'function' ? value(m[3]?.includes('{') ? place(m[3], values) : m[3]) : value)
    last = m.index + m[0].length
  }
  if (last < own.length) out.push(own.slice(last))
  return out.map((part, i) => <Fragment key={i}>{part}</Fragment>)
}
