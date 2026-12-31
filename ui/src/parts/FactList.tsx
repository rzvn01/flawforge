import type { ReactNode } from 'react'

/** Names on the left, what is known on the right. */
export const FactList = ({ facts }: { facts: [name: string, value: ReactNode][] }) => (
  <dl className="grid sm:grid-cols-[200px_minmax(0,1fr)]">
    {facts.map(([name, value]) => (
      <div key={name} className="contents [&>*]:border-b [&>*]:py-1.5">
        <dt className="pr-6 text-muted max-sm:border-b-0 max-sm:pb-0">{name}</dt>
        <dd className="wrap-anywhere max-sm:pt-0">{value}</dd>
      </div>
    ))}
  </dl>
)
