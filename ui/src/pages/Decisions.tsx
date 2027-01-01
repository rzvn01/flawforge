import { many, tr } from '@/lang'
import { rich } from '@/rich'
import { CheckCheck, Download, FileUp, Plus, Server } from 'lucide-react'
import { exportUrl } from '@/api'
import { linkTo, type PageName, type Params } from '@/address'
import { canEdit, stateName } from '@/decisions'
import { ask, report } from '@/messages'
import { useShown } from '@/navigation'
import { filterInPlace, useKnown } from '@/filters'
import { dialog } from '@/panels'
import { FilterSelect } from '@/parts/lists'
import { ListPage, useList } from '@/parts/ListPage'
import { Button, LinkButton } from '@/parts/ui/button'
import { Menu, MenuItem } from '@/parts/ui/menu'
import { useData } from '@/queries'
import { manyOf } from '@/scanners'
import type { DecisionRow, Summary } from '@/types'
import { num } from '@/words'
import { nothingOwned } from './vulnerabilities/RiskFilters'
import { approve } from './decisions/approve'
import { DecisionTable } from './decisions/DecisionTable'
import { DecisionTabs } from './decisions/DecisionTabs'
import { canApproveHere, whyNoneToApprove, whyNoReview, whyNotAll } from '@/parts/whyOff'

const kinds = { Rules: 'rules', Expiring: 'expiring', Approvals: 'approvals', Mine: 'my-teams', Exceptions: 'active' } as const
type DecisionPage = keyof typeof kinds
const isOne = (page: PageName): page is DecisionPage => page in kinds

const none: Record<DecisionPage, string> = {
  Exceptions: tr('No decisions yet. Decisions saved from a CVE or a host page appear here.'),
  Rules: tr('No rules yet. Open a CVE and choose Create rule to cover matching hosts now and later.'),
  Mine: tr('Your teams own no active decisions.'),
  Expiring: tr('No decision ends within this window.'),
  Approvals: tr('Nothing is awaiting approval.'),
}
/** The menu and the tabs open the last two lists narrowed to what their number counts. */
function nothing(page: DecisionPage, { approvable, work, covers }: Params, edit: boolean) {
  if (covers) return tr('Every decision here covers something.')
  if (page === 'Rules' && !edit) return tr('No rules yet. An analyst makes them from a CVE.')
  if (page === 'Approvals' && approvable) return tr('Nothing is awaiting your approval.')
  if (page === 'Mine' && work) return work === 'overdue' ? tr('No decision of your teams has past-due findings.') : tr('Your teams have no open work.')
  return none[page]
}
function about(page: DecisionPage, { user, approval }: Summary) {
  switch (page) {
    case 'Rules':
      return tr('Standing decisions that also apply to future matching hosts.')
    case 'Mine':
      if (user.groupsOverage) return tr('Your account is in too many groups for the sign-in token, so your teams are unknown. Ask for the app to send only groups assigned to it.')
      return user.groups?.length ? tr('Active decisions owned by your teams, those with past-due findings first.') : tr('You are not in an owner team. An administrator sets the owner teams and who belongs to them.')
    case 'Approvals':
      return tr('Decisions that close findings without a fix need a second person{x1}. Until then they are not in force: the findings stay awaiting review and their deadlines keep running.', { x1: approval === 'admin' ? tr(', who is an administrator') : '' })
    case 'Expiring':
      return tr('Decisions that end soon. When one ends, its hosts return to review unless another decision covers them.')
    case 'Exceptions':
      return tr('Decisions in force for a fixed set of hosts. Rules, which also cover future hosts, have their own tab.')
  }
}
async function approveAll(rows: DecisionRow[]) {
  const items = rows.filter(canApproveHere)
  if (await ask({ title: many(items.length, 'Approve {n} decision?', 'Approve {n} decisions?'), text: `${items.slice(0, 10).map((e) => `${e.cve}: ${stateName(e.state)}`).join('; ')}${items.length > 10 ? ' ' + tr('and {x1} more', { x1: num(items.length - 10) }) : ''}.${rows.length > items.length ? ' ' + many(rows.length - items.length, '{n} other row here is left out: you cannot approve it from this list.', '{n} other rows here are left out: you cannot approve them from this list.') : ''}`, ok: tr('Approve') })) await approve(items)
}

/** Current decisions, rules, what ends soon, what waits for approval, and the decisions of the own teams. */
export function Decisions() {
  const data = useData()
  const shown = useShown()
  const page = isOne(shown.page) ? shown.page : 'Exceptions'
  const list = useList(kinds[page])
  const noneToApprove = whyNoneToApprove(data, list.items)
  const notVex = whyNotAll(data) ?? (data.demo ? tr('This is off in the demo') : undefined)
  // What waits is not in force, and the audit log is about everything that ever was.
  const byCover = page !== 'Approvals' && !shown.params.history
  useKnown('covers', byCover ? ['nothing'] : [])
  return (
    <ListPage
      title={tr('Decisions')}
      about={shown.params.history ? tr('Everything that was ever saved, also what is over: decisions, changes, approvals, rejections and revocations, the newest first.') : shown.params.covers ? tr('Decisions in force that cover no finding now, and why. None of them goes by itself: revoke what is no longer needed. If a finding comes back, its decision can count again.') : about(page, data)}
      hint={tr('Search CVE, host, owner or note')}
      list={list}
      none={nothing(page, shown.params, canEdit(data))}
      loose={['approvable', 'work', 'covers']}
      above={<DecisionTabs page={page} />}
      actions={
        <>
          {page === 'Exceptions' && <MoreExports />}
          {page === 'Mine' && (
            <LinkButton href="/vulnerabilities?state=needs-review&mine=yes" why={data.myHosts ? undefined : nothingOwned}>{rich('{server}Findings on our {kinds}', { server: <Server />, kinds: manyOf(data.kinds) })}</LinkButton>
          )}
          {page === 'Approvals' && (
            <Button variant="primary" data-action="approveall" disabled={!!noneToApprove} title={noneToApprove} onClick={() => void approveAll(list.items).catch(report)}>
              <CheckCheck />
              {tr('Approve all shown')}
            </Button>
          )}
          {page === 'Exceptions' && (
            <Button data-action="vex" disabled={!!notVex} title={notVex} onClick={() => dialog.set({ kind: 'vex' })}>
              <FileUp />
              {tr('Read a VEX file')}
            </Button>
          )}
          {(page === 'Rules' || page === 'Exceptions') && (
            <LinkButton variant="primary" data-action="all" href={linkTo('Vulnerabilities')} why={page === 'Rules' ? whyNotAll(data) : whyNoReview(data)}>
              <Plus />
              {page === 'Rules' ? tr('Select CVE for rule') : tr('Review a CVE')}
            </LinkButton>
          )}
        </>
      }
      filters={
        <>
          {page !== 'Approvals' && <FilterSelect name="covers" label={tr('What they cover')} first={tr('Whatever they cover')} options={byCover ? [['nothing', tr('No longer covers anything')]] : []} unusable={!byCover && tr('Only for the decisions in force')} inPlace />}
          {page === 'Exceptions' && <FilterSelect name="history" label={tr('Decisions shown')} first={tr('Current only')} options={[['yes', tr('Full audit log')]]} inPlace />}
          {page === 'Approvals' && <FilterSelect name="approvable" label={tr('Awaiting approval')} first={tr('All awaiting approval')} options={[['yes', tr('You can approve')]]} inPlace />}
          {page === 'Mine' && (
            <FilterSelect
              name="work"
              label={tr('Decision')}
              first={tr('All decisions')}
              options={[
                ['open', tr('Open work only')],
                ['overdue', tr('With past-due findings')],
              ]}
              inPlace
            />
          )}
          {page === 'Mine' && (
            <Button data-action="allmine" disabled={!shown.params.work} title={shown.params.work ? undefined : tr('All decisions of your teams are shown')} onClick={() => filterInPlace({ work: undefined })}>
              {tr('Show all decisions of my teams')}
            </Button>
          )}
          {page === 'Expiring' && (
            <FilterSelect
              name="days"
              label={tr('Window')}
              options={[
                ['7', tr('Within 7 days')],
                ['', tr('Within 14 days')],
                ['30', tr('Within 30 days')],
                ['90', tr('Within 90 days')],
              ]}
              inPlace
            />
          )}
        </>
      }
    >
      <DecisionTable rows={list.items} page={page} />
    </ListPage>
  )
}

const files = [
  { file: 'audit-trail.xlsx', name: tr('Full audit trail (Excel)'), about: tr('The same as the CSV file, for Excel') },
  { file: 'audit-trail.csv', name: tr('Full audit trail (CSV)'), about: tr('Every decision, edit and revocation, and who brought the reports that changed findings, with times in UTC') },
  { file: 'csaf.json', name: 'VEX, CSAF (JSON)', about: tr('Decisions in force, for other tools') },
  { file: 'cyclonedx.json', name: tr('VEX, CycloneDX (JSON)'), about: tr('Decisions in force, for other tools') },
  { file: 'openvex.json', name: tr('VEX, OpenVEX (JSON)'), about: tr('Decisions in force, for other tools') },
]
/** The audit trail and the VEX documents, next to the CSV of the list. */
const MoreExports = () => {
  const { user, settingsSaves = 0 } = useData()
  const without = user.admin ? '' : many(settingsSaves, '. Without {n} change of the settings and those of accounts, which only administrators get', '. Without {n} changes of the settings and those of accounts, which only administrators get')
  return (
    <Menu
      button={
        <Button>
          <Download />
          {tr('More exports')}
        </Button>
      }
    >
      {files.map((f) => {
        const trail = f.file.startsWith('audit-trail')
        const off = trail && !!user.teamReader
        const text = (
          <span>
            {f.name}
            <small className="block text-xs text-muted">{off ? tr('Not for your role, because it is also about hosts of other teams') : <>{f.about}{trail && without}</>}</small>
          </span>
        )
        return (
          <MenuItem key={f.file} disabled={off}>
            {off ? <button type="button">{text}</button> : <a download href={exportUrl(f.file)}>{text}</a>}
          </MenuItem>
        )
      })}
    </Menu>
  )
}
