import { linkTo } from '@/address'
import { useSuspenseQuery } from '@tanstack/react-query'
import { cn } from '@/lib/cn'
import { go } from '@/navigation'
import { Settings } from 'lucide-react'
import { PageHeader } from '@/parts/PageHeader'
import { Button } from '@/parts/ui/button'
import { Cell, HeadCell, NoRows, Row, RowLink, SecondLine, Table, TableHead, Tail } from '@/parts/ui/table'
import { teamsQuery, useData } from '@/queries'
import { headOf, oneOf, placesText } from '@/scanners'
import { daysText, num, share } from '@/words'

/** All owner teams side by side. */
export function Teams() {
  const { hostRules, feeds, user, kinds } = useData()
  const { items: teams, days } = useSuspenseQuery(teamsQuery).data
  return (
    <>
      <PageHeader title="Teams" about={`Findings by the default owner of each ${oneOf(kinds)}, most past due first. Fixed and time to fix cover the last ${days} days and only fixes that are proven and lasted.`}>
        {user.admin && <Button asChild><a data-action="manage-teams" href="/settings/teams"><Settings />Manage teams</a></Button>}
      </PageHeader>
      {!hostRules && !user.teamReader && (
        <p className="border-t bg-raised px-(--edge) py-2">
          No default owners are set, so everything counts as having no owner team.{' '}
          {user.admin ? (
            <a className="text-action underline underline-offset-3" href="/settings/teams">
              Add them in Settings
            </a>
          ) : (
            'An administrator adds them in Settings.'
          )}
        </p>
      )}
      <section className="flex min-w-0 flex-col border-t desk:min-h-0">
        {!teams.length ? (
          <NoRows>{user.teamReader ? 'Your teams have no hosts and no decisions.' : 'No teams yet. An administrator adds them in Settings.'}</NoRows>
        ) : (
          <Table>
            <TableHead>
              <HeadCell>Team</HeadCell>
              <HeadCell numeric className="w-21 max-sm:hidden wide:w-28 wide:whitespace-normal">{headOf(kinds)}</HeadCell>
              <HeadCell numeric className="w-25">Open</HeadCell>
              <HeadCell numeric className="w-25 max-sm:hidden wide:w-37">Awaiting review</HeadCell>
              <HeadCell numeric className="w-28 max-desk:hidden wide:w-50">Critical awaiting review</HeadCell>
              <HeadCell numeric className="w-23 max-desk:hidden" title="Open findings of known exploited CVEs">KEV</HeadCell>
              <HeadCell numeric tail className="w-25 wide:w-52">Past due</HeadCell>
              <HeadCell numeric tail className="w-23 max-desk:hidden wide:w-50">Fixed</HeadCell>
              <HeadCell numeric className="w-30 max-desk:hidden wide:w-44">Median time to fix</HeadCell>
            </TableHead>
            <tbody>
              {teams.map((t) => (
                <Row key={t.id} data-team={t.id} onClick={() => go('Teams', { id: t.id })}>
                  <Cell className="font-semibold">
                    <RowLink data-cut href={linkTo('Teams', { id: t.id })} title={t.name}>{t.name}</RowLink>
                    <SecondLine title={placesText(t.kinds)}>{placesText(t.kinds)}</SecondLine>
                  </Cell>
                  <Cell numeric title={placesText(t.kinds)} className="max-sm:hidden">{num(t.hosts)}</Cell>
                  <Cell numeric>{num(t.open)}</Cell>
                  <Cell numeric className="max-sm:hidden">{num(t.pending)}</Cell>
                  <Cell numeric className="max-desk:hidden">{num(t.critical)}</Cell>
                  <Cell numeric className="max-desk:hidden">{feeds.loaded ? num(t.kev) : '–'}</Cell>
                  <Cell numeric className={cn(t.overdue && 'text-late')}>
                    {num(t.overdue)}
                    <Tail>{t.overdue ? `${share(t.overdue, t.open)} of open` : ''}</Tail>
                  </Cell>
                  <Cell numeric className="max-desk:hidden">
                    {num(t.fixed)}
                    <Tail>{t.fixed ? `${share(t.ontime, t.fixed)} in time` : ''}</Tail>
                  </Cell>
                  <Cell numeric className="max-desk:hidden">{daysText(t.medianDays ?? null)}</Cell>
                </Row>
              ))}
            </tbody>
          </Table>
        )}
      </section>
    </>
  )
}
